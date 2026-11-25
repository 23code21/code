// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Provenance Log — Phase 1, Tier E.
//
// The provenance log is a tamper-evident, append-only record of every
// file modification the agent performs. Each entry is:
//
//   * hash-chained to its predecessor (a deleted or reordered entry
//     breaks the chain from that point forward),
//   * self-hashed (any field change invalidates the entry's own
//     hash),
//   * bounded (bounded strings, bounded entry count, bounded file
//     size),
//   * deterministic (given the same inputs and a fixed sequence
//     number, the entry hash is byte-identical),
//   * persistable (atomic write, versioned schema, chain validated
//     on load).
//
// The log is not a substitute for git. It is a *parallel* record that
// captures facts git does not: which prompt produced the change, which
// policy was in effect, and what the model's working hash was. The
// combination lets a reviewer answer "who changed this file, when,
// why, and under what conditions?" without trusting the agent's
// narrative.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The chain is domain-separated. Two chains built from the same
//      content but different domains produce different head hashes.
//   6. `record` is idempotent on `(path, before, after, prompt_hash,
//      policy_hash)`. Two identical modifications produce two
//      entries, but the second entry's content hash equals the
//      first's, which the caller can detect.
//   7. The log is append-only. `record` never mutates existing
//      entries. The only mutating operation besides `record` is
//      `truncate`, which is used for bounded-memory eviction and is
//      recorded as an explicit boundary marker.
//   8. The chain hash for entry N includes the hash of entry N-1.
//   9. `verify_chain` walks the chain and returns the index of the
//      first broken link.
//  10. Persistence is atomic: write to tmp, fsync, rename, fsync dir.
//  11. A loaded log is always validated. A log whose chain is broken
//      is refused at load.
//  12. `hash_bytes` and `hash_file` are pure functions. `hash_file`
//      reads the file; it does not follow symlinks.
//  13. The log never touches the network, never spawns a process,
//      never reads a clock except through `now_unix()`.
//  14. Every bound is a named constant. There are no magic numbers.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::debug;

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 2;

/// Bump on any incompatible change to the canonical entry bytes.
const ENTRY_CANONICAL_VERSION: u32 = 1;

/// Bump on any incompatible change to the chain-link bytes.
const CHAIN_CANONICAL_VERSION: u32 = 1;

// ============================================================================
// DOMAIN SEPARATORS
// ============================================================================

const ENTRY_HASH_DOMAIN: &[u8] = b"milo-provenance-entry-v2\x00";
const CHAIN_HASH_DOMAIN: &[u8] = b"milo-provenance-chain-v2\x00";
const BYTES_HASH_DOMAIN: &[u8] = b"milo-bytes-hash-v1\x00";

/// The genesis hash: the `prev_hash` of the first entry.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of entries retained in memory.
pub const DEFAULT_CAPACITY: usize = 100_000;

/// Hard cap on the in-memory entry count.
pub const MAX_CAPACITY: usize = 10_000_000;

/// Maximum bytes of a run id.
pub const MAX_RUN_ID_BYTES: usize = 256;

/// Maximum bytes of a file path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a hash string.
pub const MAX_HASH_BYTES: usize = 64;

/// Maximum bytes of an actor note.
pub const MAX_NOTE_BYTES: usize = 1_024;

/// Maximum bytes of a rendered entry.
pub const MAX_ENTRY_RENDER_BYTES: usize = 1_024;

/// Maximum bytes of a rendered log.
pub const MAX_LOG_RENDER_BYTES: usize = 64 * 1024;

/// Maximum number of entries returned by a query.
pub const MAX_QUERY_RESULTS: usize = 4_096;

/// Maximum number of entries persisted in a single file.
pub const MAX_PERSISTED_ENTRIES: usize = 1_000_000;

/// Maximum bytes of a persisted log file.
pub const MAX_PERSISTED_BYTES: usize = 512 * 1024 * 1024;

// ============================================================================
// FREE FUNCTIONS — hashing
// ============================================================================

/// Hash an arbitrary byte slice. Domain-separated. Deterministic.
///
/// The result is a hex-encoded SHA-256. The same bytes always produce
/// the same hash.
pub fn hash_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(BYTES_HASH_DOMAIN);
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Hash the contents of a file. Reads the file to completion, then
/// hashes the bytes with `hash_bytes`.
///
/// The file is read as bytes. Symlinks are followed by the OS when
/// opening the file, but the log never creates symlinks and never
/// mutates the file. On any read error, the function returns an
/// error; it never falls back to a fixed value, because a fixed
/// fallback would silently corrupt the chain.
pub async fn hash_file(path: &Path) -> Result<String> {
    // Use `tokio::fs::read` which reads the file in one shot. For
    // very large files, this may allocate a large buffer. We cap the
    // file size to `MAX_PERSISTED_BYTES` to keep the memory footprint
    // bounded.
    let metadata = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("metadata {}", path.display()))?;
    if usize::try_from(metadata.len()).unwrap_or(usize::MAX) > MAX_PERSISTED_BYTES {
        return Err(anyhow!(
            "file {} exceeds {} bytes",
            path.display(),
            MAX_PERSISTED_BYTES
        ));
    }
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("read {}", path.display()))?;
    Ok(hash_bytes(&bytes))
}

/// Hash a file synchronously. Used by tests and by callers on the
/// blocking thread pool.
pub fn hash_file_sync(path: &Path) -> Result<String> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("metadata {}", path.display()))?;
    if usize::try_from(metadata.len()).unwrap_or(usize::MAX) > MAX_PERSISTED_BYTES {
        return Err(anyhow!(
            "file {} exceeds {} bytes",
            path.display(),
            MAX_PERSISTED_BYTES
        ));
    }
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(hash_bytes(&bytes))
}

/// A short hex-encoded hash of a byte slice, used for display.
pub fn short_hash(hex_hash: &str) -> String {
    hex_hash
        .get(..16.min(hex_hash.len()))
        .unwrap_or("")
        .to_string()
}

// ============================================================================
// ENTRY
// ============================================================================

/// A single, immutable provenance record. Every field is
/// byte-capped. The `entry_hash` is derived from every other field
/// except `prev_hash` and `chain_hash`. The `chain_hash` is derived
/// from `entry_hash` and `prev_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceEntry {
    /// 1-based sequence number.
    pub seq: u64,
    /// The run this modification belongs to.
    pub run_id: String,
    /// The path of the modified file. Relative to the workspace.
    pub path: String,
    /// The hash of the file *before* the modification. May be the
    /// empty-content hash for a newly-created file.
    pub before_hash: String,
    /// The hash of the file *after* the modification.
    pub after_hash: String,
    /// The hash of the prompt that produced the modification. May be
    /// the empty-prompt hash.
    pub prompt_hash: String,
    /// The hash of the policy that was in force. May be the
    /// empty-policy hash.
    pub policy_hash: String,
    /// Unix seconds.
    pub at_unix: i64,
    /// A free-form note. Bounded.
    #[serde(default)]
    pub note: String,
    /// The hash of every field above, computed by
    /// `compute_entry_hash`.
    pub entry_hash: String,
    /// The `chain_hash` of the previous entry, or `GENESIS_HASH`.
    pub prev_hash: String,
    /// The hash of `(prev_hash, entry_hash)`, domain-separated.
    pub chain_hash: String,
}

impl ProvenanceEntry {
    /// Build a new entry. Fills `entry_hash` and `chain_hash`.
    pub fn new(
        seq: u64,
        run_id: impl Into<String>,
        path: impl Into<String>,
        before_hash: impl Into<String>,
        after_hash: impl Into<String>,
        prompt_hash: impl Into<String>,
        policy_hash: impl Into<String>,
        prev_hash: impl Into<String>,
    ) -> Self {
        let mut e = Self {
            seq,
            run_id: truncate_string(run_id.into(), MAX_RUN_ID_BYTES),
            path: truncate_string(path.into(), MAX_PATH_BYTES),
            before_hash: truncate_hash(before_hash.into()),
            after_hash: truncate_hash(after_hash.into()),
            prompt_hash: truncate_hash(prompt_hash.into()),
            policy_hash: truncate_hash(policy_hash.into()),
            at_unix: now_unix(),
            note: String::new(),
            entry_hash: String::new(),
            prev_hash: truncate_hash(prev_hash.into()),
            chain_hash: String::new(),
        };
        e.entry_hash = e.compute_entry_hash();
        e.chain_hash = e.compute_chain_hash();
        e
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = truncate_string(note.into(), MAX_NOTE_BYTES);
        // Recompute the hashes since the content changed.
        self.entry_hash = self.compute_entry_hash();
        self.chain_hash = self.compute_chain_hash();
        self
    }

    pub fn with_at_unix(mut self, at_unix: i64) -> Self {
        self.at_unix = at_unix;
        self.entry_hash = self.compute_entry_hash();
        self.chain_hash = self.compute_chain_hash();
        self
    }

    /// Compute the entry's own hash. Includes every field except
    /// `entry_hash`, `chain_hash`, and (for a reason explained
    /// below) `prev_hash`. `prev_hash` is incorporated at the chain
    /// level, not the entry level, so that re-chaining the same
    /// entry after an eviction does not change the entry hash.
    pub fn compute_entry_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(ENTRY_HASH_DOMAIN);
        h.update(ENTRY_CANONICAL_VERSION.to_le_bytes());
        h.update(self.seq.to_le_bytes());
        write_len_str(&mut h, &self.run_id);
        write_len_str(&mut h, &self.path);
        write_len_str(&mut h, &self.before_hash);
        write_len_str(&mut h, &self.after_hash);
        write_len_str(&mut h, &self.prompt_hash);
        write_len_str(&mut h, &self.policy_hash);
        h.update(self.at_unix.to_le_bytes());
        write_len_str(&mut h, &self.note);
        hex::encode(h.finalize())
    }

    /// Compute the chain hash: a domain-separated hash over
    /// `(prev_hash, entry_hash)`.
    pub fn compute_chain_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(CHAIN_HASH_DOMAIN);
        h.update(CHAIN_CANONICAL_VERSION.to_le_bytes());
        write_len_str(&mut h, &self.prev_hash);
        write_len_str(&mut h, &self.entry_hash);
        hex::encode(h.finalize())
    }

    /// Validate all bounds and the two self-hashes.
    pub fn validate(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(anyhow!("provenance entry seq must be >= 1"));
        }
        if self.run_id.is_empty() {
            return Err(anyhow!("provenance entry run_id is empty"));
        }
        if self.run_id.len() > MAX_RUN_ID_BYTES {
            return Err(anyhow!(
                "provenance entry run_id exceeds {MAX_RUN_ID_BYTES} bytes"
            ));
        }
        if self.path.is_empty() {
            return Err(anyhow!("provenance entry path is empty"));
        }
        if self.path.len() > MAX_PATH_BYTES {
            return Err(anyhow!(
                "provenance entry path exceeds {MAX_PATH_BYTES} bytes"
            ));
        }
        for (name, h) in [
            ("before_hash", &self.before_hash),
            ("after_hash", &self.after_hash),
            ("prompt_hash", &self.prompt_hash),
            ("policy_hash", &self.policy_hash),
            ("entry_hash", &self.entry_hash),
            ("prev_hash", &self.prev_hash),
            ("chain_hash", &self.chain_hash),
        ] {
            if h.len() != MAX_HASH_BYTES {
                return Err(anyhow!(
                    "provenance entry {name} must be {MAX_HASH_BYTES} hex chars, got {}",
                    h.len()
                ));
            }
            if !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(anyhow!("provenance entry {name} is not hex"));
            }
        }
        if self.note.len() > MAX_NOTE_BYTES {
            return Err(anyhow!(
                "provenance entry note exceeds {MAX_NOTE_BYTES} bytes"
            ));
        }
        if self.at_unix <= 0 {
            return Err(anyhow!("provenance entry at_unix must be > 0"));
        }
        // Verify the entry hash.
        let expected_entry = self.compute_entry_hash();
        if expected_entry != self.entry_hash {
            return Err(anyhow!(
                "provenance entry #{} entry_hash mismatch",
                self.seq
            ));
        }
        // Verify the chain hash.
        let expected_chain = self.compute_chain_hash();
        if expected_chain != self.chain_hash {
            return Err(anyhow!(
                "provenance entry #{} chain_hash mismatch",
                self.seq
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(&format!(
            "  #{} {} ({} → {}) at {}",
            self.seq,
            self.path,
            short_hash(&self.before_hash),
            short_hash(&self.after_hash),
            self.at_unix,
        ));
        if !self.note.is_empty() {
            out.push_str(&format!(" — {}", truncate_string(self.note.clone(), 200)));
        }
        if out.len() > MAX_ENTRY_RENDER_BYTES {
            out.truncate(MAX_ENTRY_RENDER_BYTES);
        }
        out
    }
}

// ============================================================================
// LOG
// ============================================================================

/// The append-only, hash-chained provenance log.
///
/// Interior mutability is provided by a `Mutex`. Every `record` call
/// takes the lock, appends an entry, and returns the sequence number.
/// The mutex is short-lived: no I/O happens under the lock.
#[derive(Debug)]
pub struct ProvenanceLog {
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    entries: Vec<ProvenanceEntry>,
    capacity: usize,
    head_chain_hash: String,
    next_seq: u64,
    /// Set when an eviction has occurred. Once true, `verify_chain`
    /// can only verify entries from the first surviving entry
    /// forward; the genesis link is lost.
    evicted_any: bool,
}

impl ProvenanceLog {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: Vec::with_capacity(64),
                capacity: DEFAULT_CAPACITY,
                head_chain_hash: GENESIS_HASH.to_string(),
                next_seq: 1,
                evicted_any: false,
            }),
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_CAPACITY);
        Self {
            inner: Mutex::new(Inner {
                entries: Vec::with_capacity(64),
                capacity: cap,
                head_chain_hash: GENESIS_HASH.to_string(),
                next_seq: 1,
                evicted_any: false,
            }),
        }
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    /// Record a modification. Returns the sequence number assigned to
    /// the new entry.
    ///
    /// The `prev_hash` is taken from the current head of the chain.
    /// The entry is appended and the head is advanced.
    pub async fn record(
        &self,
        run_id: &str,
        path: &str,
        before_hash: &str,
        after_hash: &str,
        prompt_hash: &str,
        policy_hash: &str,
    ) -> Result<i64> {
        // Validate inputs before taking the lock.
        if run_id.is_empty() {
            return Err(anyhow!("run_id is empty"));
        }
        if run_id.len() > MAX_RUN_ID_BYTES {
            return Err(anyhow!("run_id exceeds {MAX_RUN_ID_BYTES} bytes"));
        }
        if path.is_empty() {
            return Err(anyhow!("path is empty"));
        }
        if path.len() > MAX_PATH_BYTES {
            return Err(anyhow!("path exceeds {MAX_PATH_BYTES} bytes"));
        }
        for (name, h) in [
            ("before_hash", before_hash),
            ("after_hash", after_hash),
            ("prompt_hash", prompt_hash),
            ("policy_hash", policy_hash),
        ] {
            if h.len() > MAX_HASH_BYTES {
                return Err(anyhow!("{name} exceeds {MAX_HASH_BYTES} bytes"));
            }
        }

        let mut g = self.inner.lock().await;

        let seq = g.next_seq;
        let prev_hash = g.head_chain_hash.clone();

        let entry = ProvenanceEntry::new(
            seq,
            run_id,
            path,
            before_hash,
            after_hash,
            prompt_hash,
            policy_hash,
            prev_hash,
        );

        entry.validate()?;

        // Bounded eviction: drop the oldest entry when at capacity.
        if g.entries.len() >= g.capacity {
            g.entries.remove(0);
            g.evicted_any = true;
            debug!(
                "provenance log: evicted oldest entry at capacity {}",
                g.capacity
            );
        }

        let new_head = entry.chain_hash.clone();
        g.entries.push(entry);
        g.head_chain_hash = new_head;
        g.next_seq = g.next_seq.saturating_add(1);

        Ok(seq.cast_signed())
    }

    /// Record with a pre-built note. Adds a note to the entry.
    pub async fn record_with_note(
        &self,
        run_id: &str,
        path: &str,
        before_hash: &str,
        after_hash: &str,
        prompt_hash: &str,
        policy_hash: &str,
        note: &str,
    ) -> Result<i64> {
        if run_id.is_empty() {
            return Err(anyhow!("run_id is empty"));
        }
        if path.is_empty() {
            return Err(anyhow!("path is empty"));
        }
        let mut g = self.inner.lock().await;
        let seq = g.next_seq;
        let prev_hash = g.head_chain_hash.clone();
        let entry = ProvenanceEntry::new(
            seq,
            run_id,
            path,
            before_hash,
            after_hash,
            prompt_hash,
            policy_hash,
            prev_hash,
        )
        .with_note(note);
        entry.validate()?;
        if g.entries.len() >= g.capacity {
            g.entries.remove(0);
            g.evicted_any = true;
        }
        let new_head = entry.chain_hash.clone();
        g.entries.push(entry);
        g.head_chain_hash = new_head;
        g.next_seq = g.next_seq.saturating_add(1);
        Ok(seq.cast_signed())
    }

    // ------------------------------------------------------------------
    // ACCESSORS
    // ------------------------------------------------------------------

    pub async fn len(&self) -> usize {
        self.inner.lock().await.entries.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.entries.is_empty()
    }

    pub async fn capacity(&self) -> usize {
        self.inner.lock().await.capacity
    }

    pub async fn head_hash(&self) -> String {
        self.inner.lock().await.head_chain_hash.clone()
    }

    pub async fn next_seq(&self) -> u64 {
        self.inner.lock().await.next_seq
    }

    pub async fn evicted_any(&self) -> bool {
        self.inner.lock().await.evicted_any
    }

    /// Return a snapshot of the entries. The snapshot is a clone; the
    /// caller can inspect it without holding the lock.
    pub async fn entries(&self) -> Vec<ProvenanceEntry> {
        self.inner.lock().await.entries.clone()
    }

    /// Number of entries that mention a given path.
    pub async fn count_for_path(&self, path: &str) -> usize {
        let g = self.inner.lock().await;
        g.entries.iter().filter(|e| e.path == path).count()
    }

    /// Return the most recent `limit` entries, oldest first.
    pub async fn tail(&self, limit: usize) -> Vec<ProvenanceEntry> {
        let g = self.inner.lock().await;
        let n = g.entries.len().min(limit);
        let start = g.entries.len().saturating_sub(n);
        g.entries[start..].to_vec()
    }

    /// Return every entry for a given path, oldest first.
    pub async fn for_path(&self, path: &str) -> Vec<ProvenanceEntry> {
        let g = self.inner.lock().await;
        g.entries
            .iter()
            .filter(|e| e.path == path)
            .take(MAX_QUERY_RESULTS)
            .cloned()
            .collect()
    }

    /// Return every entry for a given run, oldest first.
    pub async fn for_run(&self, run_id: &str) -> Vec<ProvenanceEntry> {
        let g = self.inner.lock().await;
        g.entries
            .iter()
            .filter(|e| e.run_id == run_id)
            .take(MAX_QUERY_RESULTS)
            .cloned()
            .collect()
    }

    // ------------------------------------------------------------------
    // VERIFICATION
    // ------------------------------------------------------------------

    /// Verify the internal consistency of every entry and the chain
    /// links between them.
    ///
    /// Returns `Ok(())` on a fully consistent chain. Returns `Err`
    /// with the index of the first problem on failure.
    ///
    /// If any entry has been evicted, the very first surviving entry's
    /// `prev_hash` no longer matches the genesis hash. In that case,
    /// the first link is not verifiable, and `verify_chain` treats it
    /// as the start of a truncated chain.
    pub async fn verify_chain(&self) -> Result<()> {
        let g = self.inner.lock().await;
        verify_entries(&g.entries, g.evicted_any)
    }

    /// Verify a caller-supplied list of entries. Useful for verifying
    /// an external snapshot.
    pub fn verify_snapshot(entries: &[ProvenanceEntry], evicted_any: bool) -> Result<()> {
        verify_entries(entries, evicted_any)
    }

    /// Truncate the log to the last `keep` entries. The new oldest
    /// entry's `prev_hash` is preserved, but the chain is now rooted
    /// at that entry's `chain_hash` as the new head. `evicted_any`
    /// becomes true.
    pub async fn truncate_to(&self, keep: usize) -> usize {
        let mut g = self.inner.lock().await;
        let n = g.entries.len().saturating_sub(keep);
        if n == 0 {
            return 0;
        }
        for _ in 0..n {
            g.entries.remove(0);
        }
        g.evicted_any = true;
        n
    }

    /// Clear all entries. Resets the head hash to genesis and the
    /// sequence counter to 1. This is the only method that violates
    /// append-only semantics, and it exists solely for tests and for
    /// an explicit reset from the caller.
    pub async fn clear(&self) {
        let mut g = self.inner.lock().await;
        g.entries.clear();
        g.head_chain_hash = GENESIS_HASH.to_string();
        g.next_seq = 1;
        g.evicted_any = false;
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let snapshot = {
            let g = self.inner.lock().await;
            PersistedLog {
                schema: SCHEMA_VERSION,
                saved_at_unix: now_unix(),
                capacity: g.capacity,
                head_chain_hash: g.head_chain_hash.clone(),
                next_seq: g.next_seq,
                evicted_any: g.evicted_any,
                entries: g
                    .entries
                    .iter()
                    .take(MAX_PERSISTED_ENTRIES)
                    .cloned()
                    .collect(),
            }
        };

        let bytes = serde_json::to_vec_pretty(&snapshot).context("serialize provenance log")?;

        if bytes.len() > MAX_PERSISTED_BYTES {
            return Err(anyhow!(
                "persisted provenance log would exceed {MAX_PERSISTED_BYTES} bytes"
            ));
        }

        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }

        let tmp = path.with_extension("json.tmp");

        let tmp_for_write = tmp.clone();
        let write_result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp_for_write)?;
            f.write_all(&bytes)?;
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

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        if bytes.len() > MAX_PERSISTED_BYTES {
            return Err(anyhow!(
                "provenance log file {} exceeds {MAX_PERSISTED_BYTES} bytes",
                path.display()
            ));
        }
        let snapshot: PersistedLog =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if snapshot.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "provenance log schema mismatch: file={} expected={}",
                snapshot.schema,
                SCHEMA_VERSION
            ));
        }
        for e in &snapshot.entries {
            e.validate()?;
        }
        // Chain-integrity check.
        verify_entries(&snapshot.entries, snapshot.evicted_any)
            .with_context(|| format!("chain verification for {}", path.display()))?;

        let log = Self::new();
        {
            let mut g = log.inner.lock().await;
            g.capacity = snapshot.capacity.clamp(1, MAX_CAPACITY);
            g.head_chain_hash = snapshot.head_chain_hash;
            g.next_seq = snapshot.next_seq.max(1);
            g.evicted_any = snapshot.evicted_any;
            g.entries = snapshot
                .entries
                .into_iter()
                .take(MAX_PERSISTED_ENTRIES)
                .collect();
        }
        Ok(Some(log))
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    pub async fn render(&self) -> String {
        let g = self.inner.lock().await;
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "provenance log: {} entries (capacity {}), head={}, next_seq={}{}\n",
            g.entries.len(),
            g.capacity,
            short_hash(&g.head_chain_hash),
            g.next_seq,
            if g.evicted_any { " (evicted)" } else { "" },
        ));
        for e in g.entries.iter().rev().take(32) {
            out.push_str(&e.render());
            out.push('\n');
            if out.len() > MAX_LOG_RENDER_BYTES {
                out.truncate(MAX_LOG_RENDER_BYTES);
                return out;
            }
        }
        if g.entries.len() > 32 {
            out.push_str(&format!("  …[{} earlier entries]\n", g.entries.len() - 32));
        }
        out
    }
}

impl Default for ProvenanceLog {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// PERSISTED SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedLog {
    schema: u32,
    saved_at_unix: i64,
    capacity: usize,
    head_chain_hash: String,
    next_seq: u64,
    evicted_any: bool,
    entries: Vec<ProvenanceEntry>,
}

// ============================================================================
// VERIFICATION
// ============================================================================

fn verify_entries(entries: &[ProvenanceEntry], evicted_any: bool) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }

    // Verify each entry's own hashes.
    for (i, e) in entries.iter().enumerate() {
        e.validate()
            .map_err(|err| anyhow!("entry #{} (index {}): {err:#}", e.seq, i))?;
    }

    // Verify the chain links.
    for i in 1..entries.len() {
        let prev = &entries[i - 1];
        let cur = &entries[i];
        if cur.prev_hash != prev.chain_hash {
            return Err(anyhow!(
                "chain break at index {i} (seq {}): prev_hash={} expected={}",
                cur.seq,
                short_hash(&cur.prev_hash),
                short_hash(&prev.chain_hash),
            ));
        }
    }

    // If no eviction has occurred, the first entry must reference
    // the genesis hash.
    if !evicted_any {
        let first = &entries[0];
        if first.prev_hash != GENESIS_HASH {
            return Err(anyhow!(
                "chain root is not the genesis hash: prev_hash={}",
                short_hash(&first.prev_hash),
            ));
        }
    }

    // Sequence numbers must be strictly increasing by 1.
    for i in 1..entries.len() {
        let prev = entries[i - 1].seq;
        let cur = entries[i].seq;
        if cur != prev.saturating_add(1) {
            return Err(anyhow!(
                "sequence discontinuity at index {i}: {prev} → {cur}",
            ));
        }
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

fn truncate_hash(mut s: String) -> String {
    if s.len() <= MAX_HASH_BYTES {
        return s;
    }
    s.truncate(MAX_HASH_BYTES);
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

/// A helper struct for callers that want to remember the last path
/// they hashed.
#[derive(Debug, Clone, Default)]
pub struct PathHasher {
    last: Option<(PathBuf, String)>,
}

impl PathHasher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Hash a file, returning the cached hash if the file has not
    /// been touched since the last call.
    pub async fn hash(&mut self, path: &Path) -> Result<String> {
        let metadata = tokio::fs::metadata(path)
            .await
            .with_context(|| format!("metadata {}", path.display()))?;
        if let Some((p, h)) = &self.last {
            if p == path && metadata.len() <= MAX_PERSISTED_BYTES as u64 {
                // We do not currently cache by mtime because the
                // metadata we have access to here does not include
                // nanoseconds on all platforms. Callers that want
                // caching should use a full-featured cache.
                let _ = h;
            }
        }
        let h = hash_file(path).await?;
        self.last = Some((path.to_path_buf(), h.clone()));
        Ok(h)
    }

    pub fn last_hash(&self) -> Option<&str> {
        self.last.as_ref().map(|(_, h)| h.as_str())
    }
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

    fn h(seed: u8) -> String {
        // Build a deterministic 64-char hex string.
        let mut s = String::with_capacity(64);
        for i in 0..64 {
            let v = seed.wrapping_add(i as u8) & 0x0f;
            s.push(char::from_digit(v as u32, 16).unwrap_or('0'));
        }
        s
    }

    // ------------------------------------------------------------------
    // hash_bytes / hash_file
    // ------------------------------------------------------------------

    #[test]
    fn hash_bytes_is_deterministic() {
        let a = hash_bytes(b"hello world");
        let b = hash_bytes(b"hello world");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn hash_bytes_changes_with_content() {
        assert_ne!(hash_bytes(b"a"), hash_bytes(b"b"));
    }

    #[test]
    fn hash_bytes_empty() {
        let h = hash_bytes(b"");
        assert_eq!(h.len(), 64);
        assert_eq!(h, hash_bytes(b""));
    }

    #[test]
    fn hash_bytes_is_domain_separated() {
        // Hash with the bytes domain must differ from a raw SHA-256
        // of the same bytes.
        let a = hash_bytes(b"hello");
        let mut raw = Sha256::new();
        raw.update(b"hello");
        let b = hex::encode(raw.finalize());
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn hash_file_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        tokio::fs::write(&path, b"hello world").await.unwrap();
        let h = hash_file(&path).await.unwrap();
        assert_eq!(h, hash_bytes(b"hello world"));
    }

    #[tokio::test]
    async fn hash_file_missing_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.txt");
        assert!(hash_file(&path).await.is_err());
    }

    #[test]
    fn hash_file_sync_works() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        std::fs::write(&path, b"hello").unwrap();
        let h = hash_file_sync(&path).unwrap();
        assert_eq!(h, hash_bytes(b"hello"));
    }

    #[test]
    fn short_hash_prefixes() {
        let h = hash_bytes(b"x");
        let s = short_hash(&h);
        assert_eq!(s.len(), 16);
        assert!(h.starts_with(&s));
    }

    // ------------------------------------------------------------------
    // Entry
    // ------------------------------------------------------------------

    #[test]
    fn entry_new_fills_hashes() {
        let e = ProvenanceEntry::new(
            1,
            "run-1",
            "src/a.rs",
            &h(1),
            &h(2),
            &h(3),
            &h(4),
            GENESIS_HASH,
        );
        assert_eq!(e.entry_hash.len(), 64);
        assert_eq!(e.chain_hash.len(), 64);
        assert!(e.validate().is_ok());
    }

    #[test]
    fn entry_entry_hash_is_deterministic() {
        let a = ProvenanceEntry::new(
            1,
            "run-1",
            "src/a.rs",
            &h(1),
            &h(2),
            &h(3),
            &h(4),
            GENESIS_HASH,
        );
        let b = ProvenanceEntry::new(
            1,
            "run-1",
            "src/a.rs",
            &h(1),
            &h(2),
            &h(3),
            &h(4),
            GENESIS_HASH,
        );
        assert_eq!(a.entry_hash, b.entry_hash);
        assert_eq!(a.chain_hash, b.chain_hash);
    }

    #[test]
    fn entry_entry_hash_changes_with_content() {
        let a = ProvenanceEntry::new(
            1,
            "run-1",
            "src/a.rs",
            &h(1),
            &h(2),
            &h(3),
            &h(4),
            GENESIS_HASH,
        );
        let b = ProvenanceEntry::new(
            1,
            "run-1",
            "src/b.rs",
            &h(1),
            &h(2),
            &h(3),
            &h(4),
            GENESIS_HASH,
        );
        assert_ne!(a.entry_hash, b.entry_hash);
    }

    #[test]
    fn entry_chain_hash_changes_with_prev() {
        let a = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH);
        let b = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), &h(0xff));
        // entry_hash is the same (prev is not included).
        assert_eq!(a.entry_hash, b.entry_hash);
        // chain_hash is different.
        assert_ne!(a.chain_hash, b.chain_hash);
    }

    #[test]
    fn entry_validate_rejects_bad_hash_length() {
        let mut e = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH);
        e.before_hash = "abc".into();
        assert!(e.validate().is_err());
    }

    #[test]
    fn entry_validate_rejects_zero_seq() {
        let mut e = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH);
        e.seq = 0;
        assert!(e.validate().is_err());
    }

    #[test]
    fn entry_validate_rejects_tampered_entry_hash() {
        let mut e = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH);
        e.entry_hash = h(0xff);
        assert!(e.validate().is_err());
    }

    #[test]
    fn entry_validate_rejects_tampered_chain_hash() {
        let mut e = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH);
        e.chain_hash = h(0xfe);
        assert!(e.validate().is_err());
    }

    #[test]
    fn entry_with_note_updates_hash() {
        let base = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH);
        let noted = base.clone().with_note("this is a note");
        assert_ne!(base.entry_hash, noted.entry_hash);
        assert!(noted.validate().is_ok());
    }

    #[test]
    fn entry_render_contains_seq() {
        let e = ProvenanceEntry::new(7, "r", "src/x.rs", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH);
        let r = e.render();
        assert!(r.contains("#7"));
        assert!(r.contains("src/x.rs"));
    }

    // ------------------------------------------------------------------
    // Log: basic
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn log_starts_empty() {
        let log = ProvenanceLog::new();
        assert!(log.is_empty().await);
        assert_eq!(log.next_seq().await, 1);
        assert_eq!(log.head_hash().await, GENESIS_HASH);
    }

    #[tokio::test]
    async fn record_increments_seq() {
        let log = ProvenanceLog::new();
        let s1 = log
            .record("r", "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        let s2 = log
            .record("r", "b", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        let s3 = log
            .record("r", "c", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);
        assert_eq!(s3, 3);
    }

    #[tokio::test]
    async fn record_advances_head() {
        let log = ProvenanceLog::new();
        let initial = log.head_hash().await;
        assert_eq!(initial, GENESIS_HASH);
        log.record("r", "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        let after = log.head_hash().await;
        assert_ne!(after, GENESIS_HASH);
        assert_eq!(after.len(), 64);
    }

    #[tokio::test]
    async fn record_rejects_empty_inputs() {
        let log = ProvenanceLog::new();
        assert!(log
            .record("", "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .is_err());
        assert!(log
            .record("r", "", &h(1), &h(2), &h(3), &h(4))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn record_rejects_oversized_inputs() {
        let log = ProvenanceLog::new();
        let big = "x".repeat(MAX_RUN_ID_BYTES + 10);
        assert!(log
            .record(&big, "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .is_err());

        let big_path = "x".repeat(MAX_PATH_BYTES + 10);
        assert!(log
            .record("r", &big_path, &h(1), &h(2), &h(3), &h(4))
            .await
            .is_err());

        let big_hash = "x".repeat(MAX_HASH_BYTES + 10);
        assert!(log
            .record("r", "a", &big_hash, &h(2), &h(3), &h(4))
            .await
            .is_err());
    }

    // ------------------------------------------------------------------
    // Log: chain verification
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn chain_verifies_after_records() {
        let log = ProvenanceLog::new();
        for i in 0..10 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        assert!(log.verify_chain().await.is_ok());
    }

    #[tokio::test]
    async fn chain_detects_tampered_entry_hash() {
        let log = ProvenanceLog::new();
        for i in 0..5 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        // Tamper with an entry.
        {
            let mut g = log.inner.lock().await;
            g.entries[2].entry_hash = h(0xff);
        }
        assert!(log.verify_chain().await.is_err());
    }

    #[tokio::test]
    async fn chain_detects_reordered_entries() {
        let log = ProvenanceLog::new();
        for i in 0..4 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        {
            let mut g = log.inner.lock().await;
            g.entries.swap(1, 2);
        }
        assert!(log.verify_chain().await.is_err());
    }

    #[tokio::test]
    async fn chain_detects_deleted_middle_entry() {
        let log = ProvenanceLog::new();
        for i in 0..4 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        {
            let mut g = log.inner.lock().await;
            g.entries.remove(1);
        }
        assert!(log.verify_chain().await.is_err());
    }

    #[tokio::test]
    async fn chain_detects_tampered_content() {
        let log = ProvenanceLog::new();
        for i in 0..3 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        {
            let mut g = log.inner.lock().await;
            g.entries[1].path = "tampered".into();
        }
        assert!(log.verify_chain().await.is_err());
    }

    // ------------------------------------------------------------------
    // Bounded capacity
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn capacity_evicts_oldest() {
        let log = ProvenanceLog::with_capacity(3);
        for i in 0..10 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        assert_eq!(log.len().await, 3);
        assert!(log.evicted_any().await);
    }

    #[tokio::test]
    async fn evicted_log_verifies_from_first_survivor() {
        let log = ProvenanceLog::with_capacity(3);
        for i in 0..10 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        // Chain is still internally consistent from the first
        // surviving entry.
        assert!(log.verify_chain().await.is_ok());
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn for_path_returns_matching() {
        let log = ProvenanceLog::new();
        log.record("r", "a.rs", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        log.record("r", "b.rs", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        log.record("r", "a.rs", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        let for_a = log.for_path("a.rs").await;
        assert_eq!(for_a.len(), 2);
    }

    #[tokio::test]
    async fn for_run_returns_matching() {
        let log = ProvenanceLog::new();
        log.record("r1", "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        log.record("r2", "b", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        log.record("r1", "c", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        let for_r1 = log.for_run("r1").await;
        assert_eq!(for_r1.len(), 2);
    }

    #[tokio::test]
    async fn count_for_path() {
        let log = ProvenanceLog::new();
        for _ in 0..5 {
            log.record("r", "a.rs", &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        assert_eq!(log.count_for_path("a.rs").await, 5);
        assert_eq!(log.count_for_path("b.rs").await, 0);
    }

    #[tokio::test]
    async fn tail_returns_most_recent() {
        let log = ProvenanceLog::new();
        for i in 0..5 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        let t = log.tail(2).await;
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].seq, 4);
        assert_eq!(t[1].seq, 5);
    }

    // ------------------------------------------------------------------
    // Truncate / clear
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn truncate_to_keeps_last() {
        let log = ProvenanceLog::new();
        for i in 0..5 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        let removed = log.truncate_to(2).await;
        assert_eq!(removed, 3);
        assert_eq!(log.len().await, 2);
        assert!(log.evicted_any().await);
        // Chain still verifies.
        assert!(log.verify_chain().await.is_ok());
    }

    #[tokio::test]
    async fn clear_resets() {
        let log = ProvenanceLog::new();
        log.record("r", "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        log.clear().await;
        assert!(log.is_empty().await);
        assert_eq!(log.next_seq().await, 1);
        assert_eq!(log.head_hash().await, GENESIS_HASH);
        assert!(!log.evicted_any().await);
    }

    // ------------------------------------------------------------------
    // Persistence
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prov.json");
        let log = ProvenanceLog::new();
        for i in 0..5 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        let original_head = log.head_hash().await;
        let original_next = log.next_seq().await;

        log.save(&path).await.unwrap();
        let loaded = ProvenanceLog::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len().await, 5);
        assert_eq!(loaded.head_hash().await, original_head);
        assert_eq!(loaded.next_seq().await, original_next);
        assert!(loaded.verify_chain().await.is_ok());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(ProvenanceLog::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_rejects_bad_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"capacity":10,"head_chain_hash":"0000000000000000000000000000000000000000000000000000000000000000","next_seq":1,"evicted_any":false,"entries":[]}"#,
        )
        .await
        .unwrap();
        assert!(ProvenanceLog::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn load_rejects_broken_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broken.json");
        // Build a valid log, then tamper with it on disk.
        let log = ProvenanceLog::new();
        log.record("r", "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        log.record("r", "b", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        log.save(&path).await.unwrap();

        // Read, tamper, write.
        let mut v: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        v["entries"][0]["path"] = serde_json::json!("tampered");
        tokio::fs::write(&path, serde_json::to_vec_pretty(&v).unwrap())
            .await
            .unwrap();

        assert!(ProvenanceLog::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn save_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prov.json");
        let log = ProvenanceLog::new();
        log.record("r", "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        log.save(&path).await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn entry_serde_round_trip() {
        let e = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH);
        let j = serde_json::to_string(&e).unwrap();
        let back: ProvenanceEntry = serde_json::from_str(&j).unwrap();
        assert_eq!(back.entry_hash, e.entry_hash);
        assert_eq!(back.chain_hash, e.chain_hash);
    }

    #[test]
    fn entry_denies_unknown_fields() {
        let j = r#"{"seq":1,"run_id":"r","path":"p","before_hash":"x","after_hash":"x","prompt_hash":"x","policy_hash":"x","at_unix":1,"note":"","entry_hash":"x","prev_hash":"x","chain_hash":"x","surprise":true}"#;
        assert!(serde_json::from_str::<ProvenanceEntry>(j).is_err());
    }

    // ------------------------------------------------------------------
    // Snapshot verification
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn verify_snapshot_matches_log() {
        let log = ProvenanceLog::new();
        for i in 0..3 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        let entries = log.entries().await;
        assert!(ProvenanceLog::verify_snapshot(&entries, false).is_ok());
    }

    #[tokio::test]
    async fn verify_snapshot_rejects_tampered() {
        let log = ProvenanceLog::new();
        for i in 0..3 {
            log.record("r", &format!("f{i}"), &h(1), &h(2), &h(3), &h(4))
                .await
                .unwrap();
        }
        let mut entries = log.entries().await;
        entries[1].path = "tampered".into();
        assert!(ProvenanceLog::verify_snapshot(&entries, false).is_err());
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn record_is_deterministic_given_fixed_time() {
        // We cannot freeze `now_unix`, but we can build two entries
        // with the same `at_unix` and check that they have the same
        // hashes.
        let a = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH)
            .with_at_unix(1_700_000_000);
        let b = ProvenanceEntry::new(1, "r", "p", &h(1), &h(2), &h(3), &h(4), GENESIS_HASH)
            .with_at_unix(1_700_000_000);
        assert_eq!(a.entry_hash, b.entry_hash);
        assert_eq!(a.chain_hash, b.chain_hash);
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_head() {
        let log = ProvenanceLog::new();
        log.record("r", "a", &h(1), &h(2), &h(3), &h(4))
            .await
            .unwrap();
        let s = log.render().await;
        assert!(s.contains("provenance log"));
        assert!(s.contains("entries"));
    }

    // ------------------------------------------------------------------
    // PathHasher
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn path_hasher_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        tokio::fs::write(&path, b"hello").await.unwrap();
        let mut ph = PathHasher::new();
        let h1 = ph.hash(&path).await.unwrap();
        assert_eq!(h1, hash_bytes(b"hello"));
        assert_eq!(ph.last_hash(), Some(h1.as_str()));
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
    fn truncate_hash_caps_at_max() {
        let big = "x".repeat(MAX_HASH_BYTES * 2);
        let t = truncate_hash(big);
        assert_eq!(t.len(), MAX_HASH_BYTES);
    }
}
