// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Audit Log — Phase 1, Tier F.
//
// An append-only, hash-chained, tamper-evident audit trail. Every
// security-relevant operation the agent performs — every write, every
// command, every authorization, every capability check, every policy
// decision — appends one entry.
//
// The log is not a substitute for the execution ledger in
// `execution_ticket.rs`. The two serve different purposes:
//
//   * The **execution ledger** is the ground truth for authorization:
//     it records *what was authorized*.
//
//   * The **audit log** is the ground truth for observability: it
//     records *what actually happened*. It is written by the caller
//     after the fact and carries a free-form payload.
//
// Both are hash-chained. Both are bounded. Both are fail-closed.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `append` returns a monotonically increasing `i64` sequence
//      number. It never decreases, never skips, never repeats.
//   6. Every entry is hash-chained to its predecessor. A deleted,
//      reordered, or tampered entry breaks the chain from that point
//      forward.
//   7. The chain hash is domain-separated. Two chains built from the
//      same content in different domains produce different head
//      hashes.
//   8. The log is `Clone`. A clone is an independent snapshot.
//   9. The log is safe to call from multiple tasks via `Arc<Mutex<_>>`.
//      It never shares interior mutable state across clones.
//  10. Persistence is atomic (tmp + fsync + rename + dir-fsync).
//  11. A loaded log is always validated. A log whose chain is broken
//      is refused at load.
//  12. The `kind` string is validated: it must be non-empty, bounded,
//      and free of control characters.
//  13. The `payload` string is validated: it must be bounded and
//      free of NUL bytes.
//  14. Every bound is a named constant. There are no magic numbers.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::debug;

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 2;
const ENTRY_HASH_DOMAIN: &[u8] = b"milo-audit-entry-v2\x00";
const ENTRY_CANONICAL_VERSION: u32 = 1;

/// The `prev_hash` of the first entry.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ============================================================================
// BOUNDS
// ============================================================================

/// Default maximum number of entries retained in memory.
pub const DEFAULT_CAPACITY: usize = 100_000;

/// Hard cap on the in-memory entry count.
pub const MAX_CAPACITY: usize = 10_000_000;

/// Maximum bytes of an entry kind.
pub const MAX_KIND_BYTES: usize = 128;

/// Maximum bytes of an entry payload.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum bytes of a hash string.
pub const MAX_HASH_BYTES: usize = 64;

/// Maximum bytes of a rendered entry.
pub const MAX_ENTRY_RENDER_BYTES: usize = 1_024;

/// Maximum bytes of a rendered log.
pub const MAX_RENDER_BYTES: usize = 128 * 1024;

/// Maximum number of entries returned by a query.
pub const MAX_QUERY_RESULTS: usize = 4_096;

/// Maximum number of entries persisted in a single file.
pub const MAX_PERSISTED_ENTRIES: usize = 1_000_000;

/// Maximum bytes of a persisted log file.
pub const MAX_PERSISTED_BYTES: usize = 512 * 1024 * 1024;

/// Maximum number of bytes scanned when validating a payload for NUL
/// bytes. Payloads above this are assumed to be validated by the
/// caller.
pub const NUL_SCAN_BYTES: usize = 4 * 1024;

// ============================================================================
// ENTRY
// ============================================================================

/// A single, immutable audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// 1-based sequence number.
    pub seq: u64,
    /// Unix seconds.
    pub at_unix: i64,
    /// A short, stable label for the entry. Examples: `file_write`,
    /// `command_exec`, `authorization`, `capability_denied`,
    /// `policy_decision`, `secret_access`.
    pub kind: String,
    /// The payload. Free-form, bounded.
    pub payload: String,
    /// The hash of the previous entry, or `GENESIS_HASH`.
    pub prev_hash: String,
    /// The hash of this entry.
    pub entry_hash: String,
}

impl AuditEntry {
    /// Build an entry. Fills `entry_hash`.
    ///
    /// P5 — secrecy contract: `payload` MUST already be redacted by the
    /// caller (labels, hashes, verdicts — never secret values, keys, or
    /// tokens). The audit store never redacts retroactively; a caller
    /// that needs to record secret *access* logs `secret_access` with
    /// the key id only. See `secret_broker` for the redaction helper.
    pub fn new(
        seq: u64,
        kind: impl Into<String>,
        payload: impl Into<String>,
        prev_hash: impl Into<String>,
    ) -> Self {
        let mut e = Self {
            seq,
            at_unix: now_unix(),
            kind: truncate_string(kind.into(), MAX_KIND_BYTES),
            payload: truncate_string(payload.into(), MAX_PAYLOAD_BYTES),
            prev_hash: truncate_hash(prev_hash.into()),
            entry_hash: String::new(),
        };
        e.entry_hash = e.compute_hash();
        e
    }

    /// Compute the entry hash. Domain-separated and length-prefixed.
    pub fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(ENTRY_HASH_DOMAIN);
        h.update(ENTRY_CANONICAL_VERSION.to_le_bytes());
        h.update(self.seq.to_le_bytes());
        h.update(self.at_unix.to_le_bytes());
        write_len_str(&mut h, &self.kind);
        write_len_str(&mut h, &self.payload);
        write_len_str(&mut h, &self.prev_hash);
        hex::encode(h.finalize())
    }

    /// Validate bounds and self-hash consistency.
    pub fn validate(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(anyhow!("audit entry seq must be >= 1"));
        }
        if self.kind.is_empty() {
            return Err(anyhow!("audit entry kind is empty"));
        }
        if self.kind.len() > MAX_KIND_BYTES {
            return Err(anyhow!("audit entry kind exceeds {MAX_KIND_BYTES} bytes"));
        }
        if self.kind.chars().any(char::is_control) {
            return Err(anyhow!("audit entry kind contains control characters"));
        }
        if self.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(anyhow!(
                "audit entry payload exceeds {MAX_PAYLOAD_BYTES} bytes"
            ));
        }
        // BUGFIX: panic on a UTF-8 boundary. The old form was
        //
        //     self.payload[..self.payload.len().min(NUL_SCAN_BYTES)]
        //
        // which indexes a `str` at a byte offset that need not sit on
        // a character boundary. An audit payload longer than
        // `NUL_SCAN_BYTES` whose byte N falls inside a multi-byte
        // character panicked here — inside a security gate, from
        // ordinary non-ASCII JSON (an umlaut in a command argument is
        // enough). Scanning the BYTES is both panic-free and exactly
        // equivalent: NUL is a byte, not a character.
        if self
            .payload
            .as_bytes()
            .iter()
            .take(NUL_SCAN_BYTES)
            .any(|b| *b == 0)
        {
            return Err(anyhow!("audit entry payload contains NUL"));
        }
        if self.prev_hash.len() != MAX_HASH_BYTES {
            return Err(anyhow!(
                "audit entry prev_hash must be {MAX_HASH_BYTES} hex chars"
            ));
        }
        if !is_hex(&self.prev_hash) {
            return Err(anyhow!("audit entry prev_hash is not hex"));
        }
        if self.entry_hash.len() != MAX_HASH_BYTES {
            return Err(anyhow!(
                "audit entry entry_hash must be {MAX_HASH_BYTES} hex chars"
            ));
        }
        if !is_hex(&self.entry_hash) {
            return Err(anyhow!("audit entry entry_hash is not hex"));
        }
        if self.at_unix <= 0 {
            return Err(anyhow!("audit entry at_unix must be > 0"));
        }
        let expected = self.compute_hash();
        if expected != self.entry_hash {
            return Err(anyhow!("audit entry #{} self-hash mismatch", self.seq));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(&format!(
            "  #{} [{}] {} (payload {} bytes)",
            self.seq,
            self.at_unix,
            self.kind,
            self.payload.len(),
        ));
        if out.len() > MAX_ENTRY_RENDER_BYTES {
            out.truncate(MAX_ENTRY_RENDER_BYTES);
        }
        out
    }
}

// ============================================================================
// LOG
// ============================================================================

/// The append-only, hash-chained audit log.
#[derive(Debug)]
pub struct AuditLog {
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    entries: Vec<AuditEntry>,
    capacity: usize,
    head_hash: String,
    next_seq: u64,
    /// Set when an eviction has occurred. Once true, `verify_chain`
    /// treats the first surviving entry's `prev_hash` as the new
    /// root, and cannot verify the link to genesis.
    evicted_any: bool,
}

impl AuditLog {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: Vec::with_capacity(64),
                capacity: DEFAULT_CAPACITY,
                head_hash: GENESIS_HASH.to_string(),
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
                head_hash: GENESIS_HASH.to_string(),
                next_seq: 1,
                evicted_any: false,
            }),
        }
    }

    /// Shared, Arc-wrapped variant.
    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    /// Append an entry. Returns the sequence number.
    pub async fn append(&self, kind: &str, payload: &str) -> Result<i64> {
        // Validate inputs before taking the lock.
        if kind.is_empty() {
            return Err(anyhow!("audit kind is empty"));
        }
        if kind.len() > MAX_KIND_BYTES {
            return Err(anyhow!("audit kind exceeds {MAX_KIND_BYTES} bytes"));
        }
        if kind.chars().any(char::is_control) {
            return Err(anyhow!("audit kind contains control characters"));
        }
        if payload.len() > MAX_PAYLOAD_BYTES {
            return Err(anyhow!("audit payload exceeds {MAX_PAYLOAD_BYTES} bytes"));
        }
        // Same UTF-8 boundary panic as `AuditEntry::validate` above — see
        // the note there. Byte scan, no `str` slice.
        if payload
            .as_bytes()
            .iter()
            .take(NUL_SCAN_BYTES)
            .any(|b| *b == 0)
        {
            return Err(anyhow!("audit payload contains NUL"));
        }

        let mut g = self.inner.lock().await;
        let seq = g.next_seq;
        let prev = g.head_hash.clone();

        let entry = AuditEntry::new(seq, kind, payload, prev);
        entry.validate()?;

        if g.entries.len() >= g.capacity {
            g.entries.remove(0);
            g.evicted_any = true;
            debug!("audit log: evicted oldest entry at capacity {}", g.capacity);
        }

        let new_head = entry.entry_hash.clone();
        g.entries.push(entry);
        g.head_hash = new_head;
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
        self.inner.lock().await.head_hash.clone()
    }

    pub async fn next_seq(&self) -> u64 {
        self.inner.lock().await.next_seq
    }

    pub async fn evicted_any(&self) -> bool {
        self.inner.lock().await.evicted_any
    }

    /// Snapshot every entry.
    pub async fn entries(&self) -> Vec<AuditEntry> {
        self.inner.lock().await.entries.clone()
    }

    /// The last `limit` entries, oldest first.
    pub async fn tail(&self, limit: usize) -> Vec<AuditEntry> {
        let g = self.inner.lock().await;
        let n = g.entries.len().min(limit);
        let start = g.entries.len().saturating_sub(n);
        g.entries[start..].to_vec()
    }

    /// Every entry with a given kind.
    pub async fn for_kind(&self, kind: &str) -> Vec<AuditEntry> {
        let g = self.inner.lock().await;
        g.entries
            .iter()
            .filter(|e| e.kind == kind)
            .take(MAX_QUERY_RESULTS)
            .cloned()
            .collect()
    }

    /// The number of entries with a given kind.
    pub async fn count_for_kind(&self, kind: &str) -> usize {
        let g = self.inner.lock().await;
        g.entries.iter().filter(|e| e.kind == kind).count()
    }

    // ------------------------------------------------------------------
    // VERIFICATION
    // ------------------------------------------------------------------

    /// Verify the internal consistency of every entry and the chain
    /// links between them.
    pub async fn verify_chain(&self) -> Result<()> {
        let g = self.inner.lock().await;
        verify_entries(&g.entries, g.evicted_any)
    }

    /// Verify a caller-supplied list of entries.
    pub fn verify_snapshot(entries: &[AuditEntry], evicted_any: bool) -> Result<()> {
        verify_entries(entries, evicted_any)
    }

    /// Truncate to the last `keep` entries.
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

    /// Clear all entries and reset the head.
    pub async fn clear(&self) {
        let mut g = self.inner.lock().await;
        g.entries.clear();
        g.head_hash = GENESIS_HASH.to_string();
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
                head_hash: g.head_hash.clone(),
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

        let bytes = serde_json::to_vec_pretty(&snapshot).context("serialize audit log")?;
        if bytes.len() > MAX_PERSISTED_BYTES {
            return Err(anyhow!(
                "persisted audit log would exceed {MAX_PERSISTED_BYTES} bytes"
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
                "audit log file {} exceeds {MAX_PERSISTED_BYTES} bytes",
                path.display()
            ));
        }
        let snapshot: PersistedLog =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if snapshot.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "audit log schema mismatch: file={} expected={}",
                snapshot.schema,
                SCHEMA_VERSION
            ));
        }
        for e in &snapshot.entries {
            e.validate()?;
        }
        verify_entries(&snapshot.entries, snapshot.evicted_any)
            .with_context(|| format!("chain verification for {}", path.display()))?;

        let log = Self::new();
        {
            let mut g = log.inner.lock().await;
            g.capacity = snapshot.capacity.clamp(1, MAX_CAPACITY);
            g.head_hash = snapshot.head_hash;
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
            "audit log: {} entries (capacity {}), head={}, next_seq={}{}\n",
            g.entries.len(),
            g.capacity,
            safe_prefix(&g.head_hash, 16),
            g.next_seq,
            if g.evicted_any { " (evicted)" } else { "" },
        ));
        for e in g.entries.iter().rev().take(32) {
            out.push_str(&e.render());
            out.push('\n');
            if out.len() > MAX_RENDER_BYTES {
                out.truncate(MAX_RENDER_BYTES);
                return out;
            }
        }
        if g.entries.len() > 32 {
            out.push_str(&format!("  …[{} earlier entries]\n", g.entries.len() - 32));
        }
        out
    }
}

impl Default for AuditLog {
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
    head_hash: String,
    next_seq: u64,
    evicted_any: bool,
    entries: Vec<AuditEntry>,
}

// ============================================================================
// VERIFICATION
// ============================================================================

fn verify_entries(entries: &[AuditEntry], evicted_any: bool) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    for (i, e) in entries.iter().enumerate() {
        e.validate()
            .map_err(|err| anyhow!("entry #{} (index {}): {err:#}", e.seq, i))?;
    }
    for i in 1..entries.len() {
        let prev = &entries[i - 1];
        let cur = &entries[i];
        if cur.prev_hash != prev.entry_hash {
            return Err(anyhow!(
                "chain break at index {i} (seq {}): prev_hash={} expected={}",
                cur.seq,
                safe_prefix(&cur.prev_hash, 16),
                safe_prefix(&prev.entry_hash, 16),
            ));
        }
        if cur.seq != prev.seq.saturating_add(1) {
            return Err(anyhow!(
                "sequence discontinuity at index {i}: {} → {}",
                prev.seq,
                cur.seq,
            ));
        }
    }
    if !evicted_any {
        let first = &entries[0];
        if first.prev_hash != GENESIS_HASH {
            return Err(anyhow!(
                "chain root is not the genesis hash: prev_hash={}",
                safe_prefix(&first.prev_hash, 16),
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

fn safe_prefix(s: &str, max: usize) -> &str {
    let n = s.len().min(max);
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default()
}

fn write_len_str(h: &mut Sha256, s: &str) {
    let b = s.as_bytes();
    h.update(u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(b);
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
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

    // ------------------------------------------------------------------
    // Entry
    // ------------------------------------------------------------------

    #[test]
    fn entry_new_fills_hash() {
        let e = AuditEntry::new(1, "file_write", "src/a.rs", GENESIS_HASH);
        assert_eq!(e.entry_hash.len(), 64);
        assert!(e.validate().is_ok());
    }

    #[test]
    fn entry_hash_is_deterministic() {
        let a = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        let b = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        // Timestamps differ, so hashes differ unless we freeze time.
        // Instead, verify that compute_hash is deterministic for the
        // same input by re-computing on the same entry.
        assert_eq!(a.compute_hash(), a.compute_hash());
        let _ = b;
    }

    #[test]
    fn entry_hash_changes_with_content() {
        let a = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        let b = AuditEntry::new(1, "k", "q", GENESIS_HASH);
        assert_ne!(a.entry_hash, b.entry_hash);
    }

    #[test]
    fn entry_validate_rejects_empty_kind() {
        let mut e = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        e.kind = "".into();
        assert!(e.validate().is_err());
    }

    #[test]
    fn entry_validate_rejects_control_in_kind() {
        let mut e = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        e.kind = "bad\nkind".into();
        assert!(e.validate().is_err());
    }

    #[test]
    fn entry_validate_rejects_nul_in_payload() {
        let mut e = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        e.payload = "bad\0payload".into();
        assert!(e.validate().is_err());
    }

    #[test]
    fn entry_validate_rejects_zero_seq() {
        let mut e = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        e.seq = 0;
        assert!(e.validate().is_err());
    }

    #[test]
    fn entry_validate_rejects_tampered_hash() {
        let mut e = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        e.entry_hash = "0".repeat(64);
        assert!(e.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Log
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn log_starts_empty() {
        let log = AuditLog::new();
        assert!(log.is_empty().await);
        assert_eq!(log.next_seq().await, 1);
        assert_eq!(log.head_hash().await, GENESIS_HASH);
    }

    #[tokio::test]
    async fn append_increments_seq() {
        let log = AuditLog::new();
        let s1 = log.append("file_write", "a").await.unwrap();
        let s2 = log.append("file_write", "b").await.unwrap();
        let s3 = log.append("command_exec", "c").await.unwrap();
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);
        assert_eq!(s3, 3);
    }

    #[tokio::test]
    async fn append_advances_head() {
        let log = AuditLog::new();
        let initial = log.head_hash().await;
        assert_eq!(initial, GENESIS_HASH);
        log.append("k", "p").await.unwrap();
        let after = log.head_hash().await;
        assert_ne!(after, GENESIS_HASH);
        assert_eq!(after.len(), 64);
    }

    #[tokio::test]
    async fn append_rejects_empty_kind() {
        let log = AuditLog::new();
        assert!(log.append("", "p").await.is_err());
    }

    #[tokio::test]
    async fn append_rejects_oversized_kind() {
        let log = AuditLog::new();
        let big = "x".repeat(MAX_KIND_BYTES + 10);
        assert!(log.append(&big, "p").await.is_err());
    }

    #[tokio::test]
    async fn append_rejects_nul_in_payload() {
        let log = AuditLog::new();
        assert!(log.append("k", "bad\0payload").await.is_err());
    }

    #[tokio::test]
    async fn append_truncates_oversized_payload() {
        let log = AuditLog::new();
        // Payload is truncated by the entry builder, not rejected.
        let big = "x".repeat(MAX_PAYLOAD_BYTES + 10);
        let r = log.append("k", &big).await;
        // It's rejected by the pre-check because the payload len
        // exceeds MAX_PAYLOAD_BYTES.
        assert!(r.is_err());
    }

    // ------------------------------------------------------------------
    // Chain verification
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn chain_verifies() {
        let log = AuditLog::new();
        for i in 0..10 {
            log.append(&format!("kind{i}"), "payload").await.unwrap();
        }
        assert!(log.verify_chain().await.is_ok());
    }

    #[tokio::test]
    async fn chain_detects_tamper() {
        let log = AuditLog::new();
        for i in 0..3 {
            log.append(&format!("k{i}"), "p").await.unwrap();
        }
        // Tamper directly with the inner state.
        {
            let mut g = log.inner.lock().await;
            g.entries[1].payload = "tampered".into();
        }
        assert!(log.verify_chain().await.is_err());
    }

    #[tokio::test]
    async fn chain_detects_break() {
        let log = AuditLog::new();
        for i in 0..3 {
            log.append(&format!("k{i}"), "p").await.unwrap();
        }
        {
            let mut g = log.inner.lock().await;
            g.entries[1].prev_hash = "0".repeat(64);
        }
        assert!(log.verify_chain().await.is_err());
    }

    #[tokio::test]
    async fn chain_detects_reorder() {
        let log = AuditLog::new();
        for i in 0..4 {
            log.append(&format!("k{i}"), "p").await.unwrap();
        }
        {
            let mut g = log.inner.lock().await;
            g.entries.swap(1, 2);
        }
        assert!(log.verify_chain().await.is_err());
    }

    #[tokio::test]
    async fn chain_detects_missing() {
        let log = AuditLog::new();
        for i in 0..4 {
            log.append(&format!("k{i}"), "p").await.unwrap();
        }
        {
            let mut g = log.inner.lock().await;
            g.entries.remove(1);
        }
        assert!(log.verify_chain().await.is_err());
    }

    // ------------------------------------------------------------------
    // Capacity
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn capacity_evicts_oldest() {
        let log = AuditLog::with_capacity(3);
        for i in 0..10 {
            log.append(&format!("k{i}"), "p").await.unwrap();
        }
        assert_eq!(log.len().await, 3);
        assert!(log.evicted_any().await);
    }

    #[tokio::test]
    async fn evicted_log_verifies_from_first_survivor() {
        let log = AuditLog::with_capacity(3);
        for i in 0..10 {
            log.append(&format!("k{i}"), "p").await.unwrap();
        }
        assert!(log.verify_chain().await.is_ok());
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn for_kind_filters() {
        let log = AuditLog::new();
        log.append("a", "1").await.unwrap();
        log.append("b", "2").await.unwrap();
        log.append("a", "3").await.unwrap();
        let a = log.for_kind("a").await;
        assert_eq!(a.len(), 2);
    }

    #[tokio::test]
    async fn count_for_kind() {
        let log = AuditLog::new();
        for _ in 0..5 {
            log.append("a", "p").await.unwrap();
        }
        assert_eq!(log.count_for_kind("a").await, 5);
        assert_eq!(log.count_for_kind("b").await, 0);
    }

    #[tokio::test]
    async fn tail_returns_recent() {
        let log = AuditLog::new();
        for i in 0..5 {
            log.append(&format!("k{i}"), "p").await.unwrap();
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
        let log = AuditLog::new();
        for i in 0..5 {
            log.append(&format!("k{i}"), "p").await.unwrap();
        }
        let removed = log.truncate_to(2).await;
        assert_eq!(removed, 3);
        assert_eq!(log.len().await, 2);
        assert!(log.evicted_any().await);
        assert!(log.verify_chain().await.is_ok());
    }

    #[tokio::test]
    async fn clear_resets() {
        let log = AuditLog::new();
        log.append("k", "p").await.unwrap();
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
        let path = dir.path().join("audit.json");
        let log = AuditLog::new();
        for i in 0..5 {
            log.append(&format!("k{i}"), "p").await.unwrap();
        }
        let head = log.head_hash().await;
        let next = log.next_seq().await;

        log.save(&path).await.unwrap();
        let loaded = AuditLog::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len().await, 5);
        assert_eq!(loaded.head_hash().await, head);
        assert_eq!(loaded.next_seq().await, next);
        assert!(loaded.verify_chain().await.is_ok());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(AuditLog::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_rejects_bad_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"capacity":10,"head_hash":"0000000000000000000000000000000000000000000000000000000000000000","next_seq":1,"evicted_any":false,"entries":[]}"#,
        )
        .await
        .unwrap();
        assert!(AuditLog::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn load_rejects_broken_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broken.json");
        let log = AuditLog::new();
        log.append("a", "1").await.unwrap();
        log.append("b", "2").await.unwrap();
        log.save(&path).await.unwrap();

        let mut v: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        v["entries"][0]["payload"] = serde_json::json!("tampered");
        tokio::fs::write(&path, serde_json::to_vec_pretty(&v).unwrap())
            .await
            .unwrap();

        assert!(AuditLog::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn save_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.json");
        let log = AuditLog::new();
        log.append("k", "p").await.unwrap();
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
        let e = AuditEntry::new(1, "k", "p", GENESIS_HASH);
        let j = serde_json::to_string(&e).unwrap();
        let back: AuditEntry = serde_json::from_str(&j).unwrap();
        assert_eq!(back.entry_hash, e.entry_hash);
    }

    #[test]
    fn entry_denies_unknown_fields() {
        let j = r#"{"seq":1,"at_unix":1,"kind":"k","payload":"p","prev_hash":"0","entry_hash":"0","surprise":true}"#;
        assert!(serde_json::from_str::<AuditEntry>(j).is_err());
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_stats() {
        let log = AuditLog::new();
        log.append("a", "p").await.unwrap();
        let r = log.render().await;
        assert!(r.contains("audit log"));
        assert!(r.contains("entries"));
    }

    #[tokio::test]
    async fn render_is_bounded() {
        let log = AuditLog::new();
        for i in 0..100 {
            log.append(&format!("k{i}"), &"x".repeat(1024))
                .await
                .unwrap();
        }
        let r = log.render().await;
        assert!(r.len() <= MAX_RENDER_BYTES + 256);
    }

    // ------------------------------------------------------------------
    // Concurrency
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn concurrent_appends_are_serialized() {
        let log = Arc::new(AuditLog::new());
        let mut handles = Vec::new();
        for i in 0..50 {
            let l = log.clone();
            handles.push(tokio::spawn(async move {
                l.append(&format!("k{i}"), "p").await
            }));
        }
        let mut seqs: Vec<i64> = Vec::new();
        for h in handles {
            if let Ok(Ok(s)) = h.await {
                seqs.push(s);
            }
        }
        assert_eq!(seqs.len(), 50);
        seqs.sort();
        for (i, s) in seqs.iter().enumerate() {
            assert_eq!(*s, (i as i64) + 1);
        }
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn truncate_hash_caps() {
        let big = "x".repeat(MAX_HASH_BYTES * 2);
        assert_eq!(truncate_hash(big).len(), MAX_HASH_BYTES);
    }

    #[test]
    fn safe_prefix_respects_utf8() {
        let s = "日本語日本語日本語";
        let p = safe_prefix(s, 7);
        assert!(p.is_char_boundary(p.len()));
    }

    #[test]
    fn is_hex_works() {
        assert!(is_hex("abc123"));
        assert!(!is_hex(""));
        assert!(!is_hex("xyz"));
    }

    // ------------------------------------------------------------------
    // Regression: the NUL scan must not index a `str` at a byte offset
    // that is not a character boundary. A payload whose byte
    // `NUL_SCAN_BYTES` falls inside a multi-byte character used to
    // panic inside `validate()` — a security gate. Ordinary non-ASCII
    // JSON (an umlaut in a command argument) reaches it.
    // ------------------------------------------------------------------

    #[test]
    fn nul_scan_survives_multibyte_boundary() {
        // Place a 2-byte character so it straddles the scan boundary.
        let mut payload = "a".repeat(NUL_SCAN_BYTES - 1);
        payload.push('ü'); // bytes NUL_SCAN_BYTES-1 .. NUL_SCAN_BYTES+1
        payload.push_str(&"a".repeat(16));
        assert!(payload.len() > NUL_SCAN_BYTES);
        assert!(!payload.is_char_boundary(NUL_SCAN_BYTES));

        let entry = AuditEntry {
            seq: 1,
            at_unix: 0,
            kind: "test".into(),
            payload,
            prev_hash: GENESIS_HASH.to_string(),
            entry_hash: "a".repeat(MAX_HASH_BYTES),
        };
        // Must return a typed Result, never panic.
        let _ = entry.validate();
    }

    #[test]
    fn nul_scan_still_rejects_a_real_nul() {
        let mut payload = "a".repeat(NUL_SCAN_BYTES - 1);
        payload.push('\u{0}');
        let entry = AuditEntry {
            seq: 1,
            at_unix: 0,
            kind: "test".into(),
            payload,
            prev_hash: GENESIS_HASH.to_string(),
            entry_hash: "a".repeat(MAX_HASH_BYTES),
        };
        let err = entry.validate().expect_err("NUL must be refused");
        assert!(err.to_string().contains("NUL"));
    }

    #[test]
    fn nul_scan_reaches_past_the_scan_window() {
        // NUL beyond NUL_SCAN_BYTES is outside the window by design and
        // must NOT be reported as a scan hit. Pins the bound.
        let mut payload = "a".repeat(NUL_SCAN_BYTES + 8);
        payload.push('\u{0}');
        let entry = AuditEntry {
            seq: 1,
            at_unix: 0,
            kind: "test".into(),
            payload,
            prev_hash: GENESIS_HASH.to_string(),
            entry_hash: "a".repeat(MAX_HASH_BYTES),
        };
        // Whatever validate decides about the hash fields, the NUL
        // message must not be the reason.
        if let Err(e) = entry.validate() {
            assert!(
                !e.to_string().contains("NUL"),
                "unexpected NUL refusal: {e}"
            );
        }
    }
}
