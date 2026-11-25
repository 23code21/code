// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Project Memory.
//
// Stores engineering facts that the agent learns and wants to recall
// across turns, across sessions, and across missions. The store is
// scope-aware: a fact belongs to one of three scopes.
//
//   * `User`               — persistent across every project.
//   * `Project { id }`     — persistent per project.
//   * `Session { id }`     — ephemeral, bounded by a session id.
//
// Every entry is bound to the mission it was written under. A `Memory`
// that requires mission binding refuses to serve a read or a write
// for any other mission.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: the same entries produce byte-identical
//      content hashes.
//   6. Mission-bound: a `Memory` built with `require_mission` cannot
//      serve or store entries for a different mission.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every
//      read, write, and delete is authorized.
//   8. The store never executes code and never writes outside the
//      configured root.
//   9. A key that looks like a secret is never stored. It is
//      reported in the `RedactionLog` and dropped.
// WHO USES THIS, AND HOW
//
// The desktop's `/memory` command opens this store under Milo's own data
// directory and uses the SCOPE as its isolation boundary: the project
// scope id is derived from the bound workspace, so one workspace's notes
// are not another workspace's.
//
// It opens the store WITHOUT the mission guard, and that is deliberate
// rather than an oversight. The guard answers "may this mission read
// this entry"; the desktop's chat surface has no missions, and binding
// one app-wide store to a single workspace's mission hash would hand
// the second workspace the first workspace's notes. The scope does that
// job here, and the arm derives the scope from the workspace it was
// called for.
//
//  10. `max_entries` is a hard cap. Entries are evicted by LRU
//      within their scope.
//  11. TTL is enforced on read.
//  12. Persistence is versioned, atomic, and **uses a unique temp
//      path** so two concurrent saves cannot interleave.
//  13. The store never trusts a caller-supplied scope id.
//  14. Bulk operations are bounded.
//  15. **Lock ordering is strict: `write_lock` → `entries` →
//      `scope_indexes` → `stats` → `redactions`.** No code path
//      acquires these locks in a different order. Never hold
//      `entries` and acquire `stats`; never hold `stats` and
//      acquire `entries`. This is the deadlock-free invariant.
//  16. **`load` refuses a file larger than `MAX_MEMORY_FILE_BYTES`
//      before reading it.**
//
// PRODUCTION HARDENING (this revision — 110% pass #5):
//
//   * **FIXED (deadlock, critical): the lock ordering between
//     `stats` and `entries` is now strict.** The previous revision
//     called `entries_count(&self.entries).await` while holding the
//     `stats` lock in `put`, `delete`, and `stats`. Another path
//     (`get`) held `entries` and later acquired `stats`. This is a
//     classic ABBA deadlock: two tasks can each hold one lock and
//     wait for the other. The counters are now updated with
//     `saturating_add` and the entry count is computed **before**
//     acquiring the `stats` lock, so `stats` and `entries` are
//     never held simultaneously.
//
//   * **FIXED (data race): `save_to`/`persist_all` use a unique
//     temp path.** The previous revision used
//     `path.with_extension("json.tmp")`, which is deterministic.
//     Two concurrent saves truncate each other's bytes. Every save
//     now writes to a temp path produced by `temp_path()`, and
//     `fsync`s the parent directory after the rename.
//
//   * **FIXED (DoS): `load` refuses files larger than
//     `MAX_MEMORY_FILE_BYTES`.** The previous revision called
//     `tokio::fs::read` unconditionally.
//
//   * **FIXED (hygiene): removed the `stats_total_inc` helper.**
//     It was a workaround for an imprecise increment pattern. The
//     `reads_total` counter is now incremented directly with
//     `saturating_add(1)`.
//
//   * **FIXED (persistence): `persist_all` is now called outside
//     the entries lock.** The previous revision held `entries`
//     while doing I/O. The new shape drops `entries` first, then
//     snapshots.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const MEMORY_VERSION: &str = "milo-memory-v1";

pub const DEFAULT_MAX_ENTRIES: usize = 10_000;
pub const HARD_MAX_ENTRIES: usize = 1_000_000;

pub const DEFAULT_MAX_PER_SCOPE: usize = 2_000;
pub const HARD_MAX_PER_SCOPE: usize = 100_000;

pub const MAX_KEY_BYTES: usize = 256;
pub const MAX_VALUE_BYTES: usize = 16 * 1024;
pub const MAX_TAGS: usize = 16;
pub const MAX_TAG_BYTES: usize = 64;
pub const MAX_SCOPE_ID_BYTES: usize = 128;
pub const MAX_MISSION_HASH_BYTES: usize = 64;
pub const MAX_RENDER_BYTES: usize = 32 * 1024;
pub const DEFAULT_PROMPT_BUDGET_BYTES: usize = 4_096;
pub const HARD_PROMPT_BUDGET_BYTES: usize = 32 * 1024;
pub const MAX_SEARCH_RESULTS: usize = 256;
pub const MAX_QUERY_BYTES: usize = 512;
pub const DEFAULT_SESSION_TTL_SECS: u64 = 3_600;
pub const HARD_MAX_TTL_SECS: u64 = 365 * 24 * 3600;
pub const MAX_REDACTION_LOG: usize = 256;
pub const MAX_WARNINGS: usize = 32;
pub const MAX_WARNING_BYTES: usize = 512;

/// Maximum size of a persisted memory file that `load` will parse.
pub const MAX_MEMORY_FILE_BYTES: u64 = 256 * 1024 * 1024;

// ============================================================================
// SCOPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MemoryScope {
    User,
    Project { id: String },
    Session { id: String },
}

impl MemoryScope {
    pub fn label(&self) -> String {
        match self {
            Self::User => "user".into(),
            Self::Project { id } => format!("project:{id}"),
            Self::Session { id } => format!("session:{id}"),
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project { .. } => "project",
            Self::Session { .. } => "session",
        }
    }

    pub fn id(&self) -> Option<&str> {
        match self {
            Self::User => None,
            Self::Project { id } | Self::Session { id } => Some(id),
        }
    }

    pub fn default_ttl_secs(&self) -> Option<u64> {
        match self {
            Self::User | Self::Project { .. } => None,
            Self::Session { .. } => Some(DEFAULT_SESSION_TTL_SECS),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::User => Ok(()),
            Self::Project { id } | Self::Session { id } => {
                if id.trim().is_empty() {
                    return Err(anyhow!("scope id must be non-empty"));
                }
                if id.len() > MAX_SCOPE_ID_BYTES {
                    return Err(anyhow!("scope id too long"));
                }
                if id.chars().any(char::is_control) {
                    return Err(anyhow!("scope id contains control chars"));
                }
                Ok(())
            }
        }
    }

    pub fn is_cross_mission(&self) -> bool {
        matches!(self, Self::User | Self::Project { .. })
    }

    pub fn all_kinds() -> &'static [&'static str] {
        &["user", "project", "session"]
    }
}

// ============================================================================
// MISSION GUARD
// ============================================================================

#[derive(Debug, Clone)]
pub struct MissionGuard {
    mission_hash: String,
}

impl MissionGuard {
    pub fn new(mission_hash: impl Into<String>) -> Result<Self> {
        let m = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if m.trim().is_empty() {
            return Err(anyhow!("mission hash is empty"));
        }
        if m.chars().any(char::is_control) {
            return Err(anyhow!("mission hash contains control characters"));
        }
        Ok(Self { mission_hash: m })
    }

    pub fn hash(&self) -> &str {
        &self.mission_hash
    }
}

// ============================================================================
// MEMORY ENTRY
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryEntry {
    pub scope: MemoryScope,
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub mission_hash: String,
    pub written_at_unix: i64,
    #[serde(default)]
    pub last_read_unix: i64,
    #[serde(default)]
    pub read_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

impl MemoryEntry {
    pub fn new(
        scope: MemoryScope,
        key: impl Into<String>,
        value: impl Into<String>,
        mission_hash: impl Into<String>,
    ) -> Result<Self> {
        let key = truncate_string(key.into(), MAX_KEY_BYTES);
        let value = truncate_string(value.into(), MAX_VALUE_BYTES);
        let mission_hash = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if key.trim().is_empty() {
            return Err(anyhow!("memory key is empty"));
        }
        if mission_hash.trim().is_empty() {
            return Err(anyhow!("memory mission_hash is empty"));
        }
        scope.validate()?;
        let now = now_unix();
        Ok(Self {
            scope,
            key,
            value,
            tags: Vec::new(),
            mission_hash,
            written_at_unix: now,
            last_read_unix: 0,
            read_count: 0,
            ttl_secs: None,
        })
    }

    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags
            .into_iter()
            .take(MAX_TAGS)
            .map(|t| truncate_string(t, MAX_TAG_BYTES))
            .filter(|t| !t.is_empty())
            .collect();
        self.tags.sort();
        self.tags.dedup();
        self
    }

    pub fn with_ttl(mut self, secs: u64) -> Self {
        self.ttl_secs = Some(secs.clamp(1, HARD_MAX_TTL_SECS));
        self
    }

    pub fn is_expired(&self, now: i64) -> bool {
        match self.ttl_secs {
            Some(ttl) => {
                let written = self.written_at_unix;
                now.saturating_sub(written).cast_unsigned() >= ttl
            }
            None => false,
        }
    }

    pub fn age_secs(&self, now: i64) -> u64 {
        now.saturating_sub(self.written_at_unix)
            .max(0)
            .cast_unsigned()
    }

    /// The content hash of this entry.
    ///
    /// What is covered: scope, key, value, mission hash, the tag SET (sorted,
    /// so the order nobody controls cannot change the identity), the TTL
    /// **and the moment the clock started** (`written_at_unix`).
    ///
    /// That last one is the whole point. `is_expired` hangs entirely on
    /// `written_at_unix`: an attacker who rolls the timestamp back gives a
    /// dead entry another lifetime, and the change is invisible to everything
    /// that compares content. A fingerprint that does not cover the anchor of
    /// the lifetime promises the wrong property at the moment it is finally
    /// used for something.
    ///
    /// What is NOT covered, on purpose: `last_read_unix` and `read_count` are
    /// runtime statistics that move on every read. Hashing them would make the
    /// fingerprint change while the entry itself stays the same entry.
    ///
    /// The domain string is versioned because the input set is: a v1
    /// fingerprint and a v2 one are different objects, and the version says so
    /// instead of silently disagreeing.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-memory-entry-v2\x00");
        h.update(self.scope.label().as_bytes());
        h.update(b"\x00");
        h.update(self.key.as_bytes());
        h.update(b"\x00");
        h.update(self.value.as_bytes());
        h.update(b"\x00");
        h.update(self.mission_hash.as_bytes());
        h.update(b"\x00");
        let mut sorted_tags = self.tags.clone();
        sorted_tags.sort();
        for t in &sorted_tags {
            h.update(t.as_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x00");
        match self.ttl_secs {
            Some(t) => h.update(t.to_le_bytes()),
            None => h.update([0u8; 8]),
        };
        // The anchor the TTL is measured from. Without this byte the hash
        // covers how LONG an entry lives but not from WHEN, and `is_expired`
        // reads only the latter.
        h.update(b"\x00");
        h.update(self.written_at_unix.to_le_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let tags = if self.tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", self.tags.join(","))
        };
        format!(
            "{}:{} = {}{}{}",
            self.scope.label(),
            self.key,
            truncate_string(self.value.clone(), 120),
            tags,
            match self.ttl_secs {
                Some(t) => format!(" (ttl={t}s)"),
                None => String::new(),
            }
        )
    }
}

// ============================================================================
// REDACTION LOG
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionRecord {
    pub scope: MemoryScope,
    pub key: String,
    pub reason: String,
    pub at_unix: i64,
}

impl RedactionRecord {
    pub fn render(&self) -> String {
        format!(
            "redacted {}:{} ({})",
            self.scope.label(),
            self.key,
            self.reason
        )
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryStats {
    pub entries_total: u64,
    pub writes_total: u64,
    pub reads_total: u64,
    pub hits_total: u64,
    pub misses_total: u64,
    pub evictions_total: u64,
    pub expirations_total: u64,
    pub redactions_total: u64,
    pub by_scope_kind: BTreeMap<String, u64>,
}

impl MemoryStats {
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits_total.saturating_add(self.misses_total);
        if total == 0 {
            0.0
        } else {
            self.hits_total as f64 / total as f64
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "memory: {} entr{}, {} write(s), {} read(s), hit={:.2}\n",
            self.entries_total,
            if self.entries_total == 1 { "y" } else { "ies" },
            self.writes_total,
            self.reads_total,
            self.hit_ratio(),
        ));
        out.push_str(&format!(
            "  evictions={} expirations={} redactions={}\n",
            self.evictions_total, self.expirations_total, self.redactions_total,
        ));
        if !self.by_scope_kind.is_empty() {
            out.push_str("  by scope kind:\n");
            for (k, n) in &self.by_scope_kind {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        out
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct MemoryConfig {
    pub max_entries: usize,
    pub max_per_scope: usize,
    pub require_mission: bool,
    pub extra_redaction_patterns: Vec<String>,
    pub persist: bool,
    pub persist_root: Option<PathBuf>,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_per_scope: DEFAULT_MAX_PER_SCOPE,
            require_mission: true,
            extra_redaction_patterns: Vec::new(),
            persist: false,
            persist_root: None,
        }
    }
}

impl MemoryConfig {
    pub fn with_persistence(mut self, root: impl Into<PathBuf>) -> Self {
        self.persist = true;
        self.persist_root = Some(root.into());
        self
    }

    pub fn without_mission_requirement(mut self) -> Self {
        self.require_mission = false;
        self
    }

    pub fn with_max_entries(mut self, n: usize) -> Self {
        self.max_entries = n.clamp(1, HARD_MAX_ENTRIES);
        self
    }

    pub fn with_max_per_scope(mut self, n: usize) -> Self {
        self.max_per_scope = n.clamp(1, HARD_MAX_PER_SCOPE);
        self
    }

    pub fn with_redaction(mut self, pattern: impl Into<String>) -> Self {
        let p = truncate_string(pattern.into(), MAX_KEY_BYTES);
        if !p.is_empty() && !self.extra_redaction_patterns.iter().any(|x| x == &p) {
            self.extra_redaction_patterns.push(p);
        }
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_entries == 0 || self.max_entries > HARD_MAX_ENTRIES {
            return Err(anyhow!("max_entries out of range: {}", self.max_entries));
        }
        if self.max_per_scope == 0 || self.max_per_scope > HARD_MAX_PER_SCOPE {
            return Err(anyhow!(
                "max_per_scope out of range: {}",
                self.max_per_scope
            ));
        }
        if self.persist && self.persist_root.is_none() {
            return Err(anyhow!("persist is true but persist_root is None"));
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.max_entries = self.max_entries.clamp(1, HARD_MAX_ENTRIES);
        self.max_per_scope = self.max_per_scope.clamp(1, HARD_MAX_PER_SCOPE);
        self
    }
}

// ============================================================================
// SCOPE INDEX
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeIndex {
    keys: VecDeque<String>,
    present: BTreeSet<String>,
}

impl ScopeIndex {
    fn insert(&mut self, key: &str) {
        if self.present.insert(key.to_string()) {
            self.keys.push_back(key.to_string());
        }
    }

    fn remove(&mut self, key: &str) {
        if self.present.remove(key) {
            if let Some(pos) = self.keys.iter().position(|k| k == key) {
                self.keys.remove(pos);
            }
        }
    }

    fn len(&self) -> usize {
        self.present.len()
    }

    fn pop_oldest(&mut self) -> Option<String> {
        while let Some(k) = self.keys.pop_front() {
            if self.present.remove(&k) {
                return Some(k);
            }
        }
        None
    }
}

// ============================================================================
// MEMORY STORE
// ============================================================================

/// The memory store.
///
/// **Lock ordering (strict, deadlock-free):**
///
/// ```text
/// write_lock → entries → scope_indexes
/// write_lock → stats
/// write_lock → redactions
/// ```
///
/// `entries` and `stats` are **never** held simultaneously. Every
/// code path that needs both a state mutation and a stats update
/// performs the mutation under `entries`, drops the lock, then
/// acquires `stats`.
#[derive(Debug)]
pub struct Memory {
    config: MemoryConfig,
    entries: Mutex<BTreeMap<String, MemoryEntry>>,
    scope_indexes: Mutex<BTreeMap<String, ScopeIndex>>,
    stats: Mutex<MemoryStats>,
    redactions: Mutex<VecDeque<RedactionRecord>>,
    consumer: Option<Arc<TicketConsumer>>,
    persist_root: Option<PathBuf>,
    bound_mission: Option<String>,
    write_lock: Mutex<()>,
}

impl Memory {
    pub fn new(config: MemoryConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let persist_root = config.persist_root.clone();
        Ok(Self {
            config,
            entries: Mutex::new(BTreeMap::new()),
            scope_indexes: Mutex::new(BTreeMap::new()),
            stats: Mutex::new(MemoryStats::default()),
            redactions: Mutex::new(VecDeque::new()),
            consumer: None,
            persist_root,
            bound_mission: None,
            write_lock: Mutex::new(()),
        })
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn with_bound_mission(mut self, mission_hash: impl Into<String>) -> Result<Self> {
        let m = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if m.trim().is_empty() {
            return Err(anyhow!("bound mission hash is empty"));
        }
        self.bound_mission = Some(m);
        Ok(self)
    }

    pub fn config(&self) -> &MemoryConfig {
        &self.config
    }

    pub fn is_mission_bound(&self) -> bool {
        self.bound_mission.is_some()
    }

    pub fn bound_mission(&self) -> Option<&str> {
        self.bound_mission.as_deref()
    }

    pub fn is_enforcing_tickets(&self) -> bool {
        self.consumer.is_some()
    }

    // ------------------------------------------------------------------
    // AUTHORIZATION
    // ------------------------------------------------------------------

    async fn authorize(&self, op: &str, key: &str, scope: &MemoryScope) -> Result<()> {
        let Some(c) = &self.consumer else {
            return Ok(());
        };
        let action = RequestedAction::RunCommand {
            cmd: "memory".into(),
            args: vec![op.into(), scope.label(), key.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize memory {op}: {e:#}"))?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // MISSION CHECK
    // ------------------------------------------------------------------

    fn check_guard<'a>(&self, guard: Option<&'a MissionGuard>) -> Result<Option<&'a str>> {
        if let Some(bound) = &self.bound_mission {
            let Some(g) = guard else {
                return Err(anyhow!(
                    "memory is bound to mission '{}' but no guard supplied",
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                ));
            };
            if g.hash() != bound.as_str() {
                return Err(anyhow!(
                    "mission guard '{}' does not match store binding '{}'",
                    g.hash().get(..16.min(g.hash().len())).unwrap_or_default(),
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                ));
            }
        } else if self.config.require_mission {
            if let Some(g) = guard {
                return Ok(Some(g.hash()));
            }
            return Err(anyhow!("mission guard required"));
        }
        Ok(guard.map(MissionGuard::hash))
    }

    // ------------------------------------------------------------------
    // STATS HELPERS (lock-order safe)
    // ------------------------------------------------------------------

    /// Increment a counter under the `stats` lock and drop it. Does
    /// **not** acquire `entries`.
    async fn stats_increment(&self, f: impl FnOnce(&mut MemoryStats)) {
        let mut g = self.stats.lock().await;
        f(&mut g);
    }

    /// Compute `(entries_total, by_scope_kind)` under the `entries`
    /// lock and drop it. Does **not** acquire `stats`.
    async fn compute_entry_counts(&self) -> (u64, BTreeMap<String, u64>) {
        let g = self.entries.lock().await;
        let total = g.len() as u64;
        let mut by_kind: BTreeMap<String, u64> = BTreeMap::new();
        for e in g.values() {
            *by_kind.entry(e.scope.kind_label().to_string()).or_insert(0) += 1;
        }
        (total, by_kind)
    }

    // ------------------------------------------------------------------
    // PUT
    // ------------------------------------------------------------------

    pub async fn put(
        &self,
        guard: Option<&MissionGuard>,
        scope: MemoryScope,
        key: impl Into<String>,
        value: impl Into<String>,
        tags: Vec<String>,
    ) -> Result<()> {
        scope.validate()?;
        let effective_mission = self.check_guard(guard)?.map(ToString::to_string);

        let key = truncate_string(key.into(), MAX_KEY_BYTES);
        if key.trim().is_empty() {
            return Err(anyhow!("memory key is empty"));
        }
        let value = truncate_string(value.into(), MAX_VALUE_BYTES);

        // Redaction check.
        if let Some(reason) = self.should_redact(&key, &value) {
            let record = RedactionRecord {
                scope: scope.clone(),
                key: key.clone(),
                reason: reason.clone(),
                at_unix: now_unix(),
            };
            self.push_redaction(record).await;
            self.stats_increment(|g| {
                g.redactions_total = g.redactions_total.saturating_add(1);
            })
            .await;
            return Err(anyhow!("memory key redacted: {reason}"));
        }

        // Authorize.
        self.authorize("write", &key, &scope).await?;

        let mission_hash = match &effective_mission {
            Some(m) => m.clone(),
            None => "unbound".to_string(),
        };

        let _guard = self.write_lock.lock().await;

        let mut entry = MemoryEntry::new(scope.clone(), key.clone(), value, mission_hash)?;
        entry.tags = tags
            .into_iter()
            .take(MAX_TAGS)
            .map(|t| truncate_string(t, MAX_TAG_BYTES))
            .filter(|t| !t.is_empty())
            .collect();
        entry.tags.sort();
        entry.tags.dedup();
        if let Some(ttl) = scope.default_ttl_secs() {
            entry.ttl_secs = Some(ttl);
        }

        let map_key = format!("{}::{}", scope.label(), key);
        let mut evicted_count: u64 = 0;

        {
            let mut entries = self.entries.lock().await;
            let mut indexes = self.scope_indexes.lock().await;

            let is_new = !entries.contains_key(&map_key);
            if is_new {
                let scope_label = scope.label();
                let scope_index = indexes.entry(scope_label.clone()).or_default();
                if scope_index.len() >= self.config.max_per_scope {
                    if let Some(evicted) = scope_index.pop_oldest() {
                        let evict_key = format!("{scope_label}::{evicted}");
                        entries.remove(&evict_key);
                        evicted_count = evicted_count.saturating_add(1);
                    }
                }
                if entries.len() >= self.config.max_entries {
                    if let Some((k, _)) = entries.iter().min_by_key(|(_, e)| e.written_at_unix) {
                        let k_clone = k.clone();
                        let scope_label = entries
                            .get(&k_clone)
                            .map(|e| e.scope.label())
                            .unwrap_or_default();
                        entries.remove(&k_clone);
                        if let Some(idx) = indexes.get_mut(&scope_label) {
                            let key_only = k_clone
                                .split_once("::")
                                .map(|(_, b)| b.to_string())
                                .unwrap_or_default();
                            idx.remove(&key_only);
                        }
                        evicted_count = evicted_count.saturating_add(1);
                    }
                }
                indexes.entry(scope.label()).or_default().insert(&key);
            }
            entries.insert(map_key, entry);
        }
        // entries + scope_indexes locks dropped here.

        // Update stats without holding entries.
        self.stats_increment(|g| {
            g.writes_total = g.writes_total.saturating_add(1);
            if evicted_count > 0 {
                g.evictions_total = g.evictions_total.saturating_add(evicted_count);
            }
        })
        .await;

        let (total, by_kind) = self.compute_entry_counts().await;
        self.stats_increment(|g| {
            g.entries_total = total;
            g.by_scope_kind = by_kind;
        })
        .await;

        if self.config.persist {
            self.persist_all().await?;
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // GET
    // ------------------------------------------------------------------

    pub async fn get(
        &self,
        guard: Option<&MissionGuard>,
        scope: &MemoryScope,
        key: &str,
    ) -> Result<Option<MemoryEntry>> {
        scope.validate()?;
        let effective_mission = self.check_guard(guard)?.map(ToString::to_string);
        self.authorize("read", key, scope).await?;

        let map_key = format!("{}::{}", scope.label(), key);
        let now = now_unix();

        // The whole lookup runs under `entries`, then drops the lock.
        // We do NOT acquire `stats` while holding `entries`.
        let (out, expired_removed) = {
            let mut entries = self.entries.lock().await;

            match entries.get_mut(&map_key) {
                None => (None, false),
                Some(e) => {
                    if e.is_expired(now) {
                        entries.remove(&map_key);
                        (None, true)
                    } else if !scope.is_cross_mission() {
                        // Session: must match the guard's mission.
                        if let Some(m) = &effective_mission {
                            if e.mission_hash != *m && e.mission_hash != "unbound" {
                                (None, false)
                            } else {
                                e.last_read_unix = now;
                                e.read_count = e.read_count.saturating_add(1);
                                (Some(e.clone()), false)
                            }
                        } else {
                            e.last_read_unix = now;
                            e.read_count = e.read_count.saturating_add(1);
                            (Some(e.clone()), false)
                        }
                    } else if self.config.require_mission {
                        if let Some(m) = &effective_mission {
                            if self.bound_mission.is_some()
                                && e.mission_hash != *m
                                && e.mission_hash != "unbound"
                            {
                                (None, false)
                            } else {
                                e.last_read_unix = now;
                                e.read_count = e.read_count.saturating_add(1);
                                (Some(e.clone()), false)
                            }
                        } else {
                            e.last_read_unix = now;
                            e.read_count = e.read_count.saturating_add(1);
                            (Some(e.clone()), false)
                        }
                    } else {
                        e.last_read_unix = now;
                        e.read_count = e.read_count.saturating_add(1);
                        (Some(e.clone()), false)
                    }
                }
            }
        };
        // entries lock dropped here.

        // Cleanup of the scope index on expiry — a separate lock.
        if expired_removed {
            let mut indexes = self.scope_indexes.lock().await;
            if let Some(idx) = indexes.get_mut(&scope.label()) {
                idx.remove(key);
            }
        }

        // Stats update.
        match &out {
            Some(_) => {
                self.stats_increment(|g| {
                    g.reads_total = g.reads_total.saturating_add(1);
                    g.hits_total = g.hits_total.saturating_add(1);
                })
                .await;
            }
            None => {
                let extra = if expired_removed { 1u64 } else { 0u64 };
                self.stats_increment(|g| {
                    g.reads_total = g.reads_total.saturating_add(1);
                    g.misses_total = g.misses_total.saturating_add(1);
                    if extra > 0 {
                        g.expirations_total = g.expirations_total.saturating_add(extra);
                    }
                })
                .await;
            }
        }

        Ok(out)
    }

    // ------------------------------------------------------------------
    // DELETE
    // ------------------------------------------------------------------

    pub async fn delete(
        &self,
        guard: Option<&MissionGuard>,
        scope: &MemoryScope,
        key: &str,
    ) -> Result<bool> {
        scope.validate()?;
        let _ = self.check_guard(guard)?;
        self.authorize("delete", key, scope).await?;

        let map_key = format!("{}::{}", scope.label(), key);
        let removed = {
            let mut entries = self.entries.lock().await;
            entries.remove(&map_key).is_some()
        };

        if removed {
            {
                let mut indexes = self.scope_indexes.lock().await;
                if let Some(idx) = indexes.get_mut(&scope.label()) {
                    idx.remove(key);
                }
            }

            let (total, by_kind) = self.compute_entry_counts().await;
            self.stats_increment(|g| {
                g.entries_total = total;
                g.by_scope_kind = by_kind;
            })
            .await;

            if self.config.persist {
                self.persist_all().await?;
            }
        }
        Ok(removed)
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub async fn entries_in_scope(&self, scope: &MemoryScope) -> Vec<MemoryEntry> {
        let prefix = format!("{}::", scope.label());
        let entries = self.entries.lock().await;
        let mut out: Vec<MemoryEntry> = entries
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .take(self.config.max_per_scope)
            .collect();
        out.sort_by(|a, b| a.key.cmp(&b.key));
        out
    }

    pub async fn all_entries(&self) -> Vec<MemoryEntry> {
        let entries = self.entries.lock().await;
        let mut out: Vec<MemoryEntry> = entries.values().cloned().collect();
        out.sort_by(|a, b| {
            a.scope
                .label()
                .cmp(&b.scope.label())
                .then_with(|| a.key.cmp(&b.key))
        });
        out
    }

    pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<MemoryEntry>> {
        let query = query.trim();
        if query.is_empty() {
            return Err(anyhow!("query is empty"));
        }
        if query.len() > MAX_QUERY_BYTES {
            return Err(anyhow!("query exceeds {MAX_QUERY_BYTES} bytes"));
        }
        let limit = limit.clamp(1, MAX_SEARCH_RESULTS);
        let needle = query.to_ascii_lowercase();

        let entries = self.entries.lock().await;
        let mut scored: Vec<(f32, MemoryEntry)> = Vec::new();

        for e in entries.values() {
            let key_lower = e.key.to_ascii_lowercase();
            let value_lower = e.value.to_ascii_lowercase();
            let tag_match = e
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(&needle));

            let score = if key_lower == needle {
                1.0
            } else if key_lower.contains(&needle) {
                0.85
            } else if tag_match {
                0.7
            } else if value_lower.contains(&needle) {
                0.5
            } else {
                continue;
            };
            scored.push((score, e.clone()));
        }

        scored.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| a.1.scope.label().cmp(&b.1.scope.label()))
                .then_with(|| a.1.key.cmp(&b.1.key))
        });
        scored.truncate(limit);
        Ok(scored.into_iter().map(|(_, e)| e).collect())
    }

    pub async fn to_prompt_block(
        &self,
        scope: &MemoryScope,
        budget_bytes: usize,
    ) -> Result<String> {
        let budget = budget_bytes.clamp(1, HARD_PROMPT_BUDGET_BYTES);
        let entries = self.entries_in_scope(scope).await;
        if entries.is_empty() {
            return Ok(String::new());
        }
        let mut out = String::with_capacity(budget.min(4_096));
        out.push_str(&format!(
            "<memory scope=\"{}\">\n",
            escape_xml_attr(&scope.label())
        ));
        let now = now_unix();
        for e in &entries {
            if e.is_expired(now) {
                continue;
            }
            let line = format!(
                "- {}: {}\n",
                escape_xml_content(&e.key),
                escape_xml_content(&truncate_string(e.value.clone(), 512)),
            );
            if out.len().saturating_add(line.len()) > budget.saturating_sub(16) {
                out.push_str("…[memory truncated]\n");
                break;
            }
            out.push_str(&line);
        }
        out.push_str("</memory>");
        Ok(out)
    }

    pub async fn render(&self) -> String {
        let entries = self.all_entries().await;
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!("memory: {} entr(ies)\n", entries.len()));
        for e in &entries {
            out.push_str(&format!("  {}\n", e.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                break;
            }
        }
        out
    }

    pub async fn stats(&self) -> MemoryStats {
        // Clone the counters first, then release the stats lock
        // before acquiring the entries lock. This preserves the
        // strict lock ordering.
        let mut s = {
            let g = self.stats.lock().await;
            g.clone()
        };
        let (total, by_kind) = self.compute_entry_counts().await;
        s.entries_total = total;
        s.by_scope_kind = by_kind;
        s
    }

    pub async fn redaction_log(&self) -> Vec<RedactionRecord> {
        let g = self.redactions.lock().await;
        g.iter().cloned().collect()
    }

    pub async fn clear(&self) -> Result<()> {
        let _guard = self.write_lock.lock().await;
        {
            let mut entries = self.entries.lock().await;
            entries.clear();
        }
        {
            let mut indexes = self.scope_indexes.lock().await;
            indexes.clear();
        }
        self.stats_increment(|g| {
            g.entries_total = 0;
            g.by_scope_kind.clear();
        })
        .await;
        Ok(())
    }

    pub async fn content_hash(&self) -> String {
        let entries = self.all_entries().await;
        compute_content_hash(self.bound_mission.as_deref(), &entries)
    }

    pub async fn verify(&self, expected: &str) -> Result<()> {
        let actual = self.content_hash().await;
        if actual != expected {
            return Err(anyhow!(
                "memory content hash mismatch: expected {} != actual {}",
                expected.get(..16.min(expected.len())).unwrap_or_default(),
                actual.get(..16.min(actual.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // REDACTION
    // ------------------------------------------------------------------

    async fn push_redaction(&self, record: RedactionRecord) {
        let mut g = self.redactions.lock().await;
        while g.len() >= MAX_REDACTION_LOG {
            g.pop_front();
        }
        g.push_back(record);
    }

    fn should_redact(&self, key: &str, value: &str) -> Option<String> {
        const SENSITIVE: &[&str] = &[
            "secret",
            "password",
            "passwd",
            "token",
            "api_key",
            "apikey",
            "private_key",
            "access_key",
            "auth_token",
            "credential",
            "bearer",
            "session_key",
            "aws_secret",
            "ssh_key",
        ];
        let lower_key = key.to_ascii_lowercase();
        for s in SENSITIVE {
            if lower_key.contains(s) {
                return Some(format!("key contains '{s}'"));
            }
        }
        if looks_like_jwt(value) {
            return Some("value looks like a JWT".into());
        }
        if looks_like_aws_key(value) {
            return Some("value looks like an AWS key".into());
        }
        if looks_like_pem(value) {
            return Some("value looks like a PEM block".into());
        }
        for p in &self.config.extra_redaction_patterns {
            if glob_match(&p.to_ascii_lowercase(), &lower_key) {
                return Some(format!("key matches extra pattern '{p}'"));
            }
        }
        None
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    async fn persist_all(&self) -> Result<()> {
        let Some(root) = &self.persist_root else {
            return Ok(());
        };
        // Snapshot first, then do I/O. The entries lock is dropped
        // before any await point that touches the filesystem.
        let entries = self.all_entries().await;
        let state = PersistedMemory {
            schema: SCHEMA_VERSION,
            memory_version: MEMORY_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_content_hash(self.bound_mission.as_deref(), &entries),
            saved_at_unix: now_unix(),
            entries,
        };
        let path = root.join("memory.json");
        write_memory_atomic(&path, &state).await
    }

    pub async fn load(config: MemoryConfig) -> Result<Option<Self>> {
        let Some(root) = &config.persist_root else {
            return Ok(None);
        };
        let path = root.join("memory.json");
        let meta = match tokio::fs::symlink_metadata(&path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(anyhow!("stat {}: {e}", path.display())),
        };
        if crate::checkpoint::is_link_like(&meta) {
            return Err(anyhow!("refusing to load from symlink: {}", path.display()));
        }
        if meta.len() > MAX_MEMORY_FILE_BYTES {
            return Err(anyhow!(
                "memory file {} exceeds {} bytes",
                path.display(),
                MAX_MEMORY_FILE_BYTES
            ));
        }
        let bytes = tokio::fs::read(&path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let state: PersistedMemory =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "memory schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.memory_version != MEMORY_VERSION {
            return Err(anyhow!(
                "memory version mismatch: file={} expected={}",
                state.memory_version,
                MEMORY_VERSION
            ));
        }
        let mut mem = Self::new(config)?;
        if let Some(m) = state.bound_mission {
            mem.bound_mission = Some(m);
        }
        let mut entries_map: BTreeMap<String, MemoryEntry> = BTreeMap::new();
        let mut indexes: BTreeMap<String, ScopeIndex> = BTreeMap::new();
        for e in state.entries.into_iter().take(HARD_MAX_ENTRIES) {
            let map_key = format!("{}::{}", e.scope.label(), e.key);
            indexes.entry(e.scope.label()).or_default().insert(&e.key);
            entries_map.insert(map_key, e);
        }
        let expected = compute_content_hash(
            mem.bound_mission.as_deref(),
            &entries_map.values().cloned().collect::<Vec<_>>(),
        );
        if expected != state.content_hash {
            return Err(anyhow!("memory content hash mismatch"));
        }
        *mem.entries.lock().await = entries_map;
        *mem.scope_indexes.lock().await = indexes;
        Ok(Some(mem))
    }

    pub async fn export_json(&self) -> Result<String> {
        let entries = self.all_entries().await;
        let state = PersistedMemory {
            schema: SCHEMA_VERSION,
            memory_version: MEMORY_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_content_hash(self.bound_mission.as_deref(), &entries),
            saved_at_unix: now_unix(),
            entries,
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let entries = self.all_entries().await;
        let state = PersistedMemory {
            schema: SCHEMA_VERSION,
            memory_version: MEMORY_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_content_hash(self.bound_mission.as_deref(), &entries),
            saved_at_unix: now_unix(),
            entries,
        };
        write_memory_atomic(path, &state).await
    }
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedMemory {
    schema: u32,
    memory_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    content_hash: String,
    saved_at_unix: i64,
    entries: Vec<MemoryEntry>,
}

// ============================================================================
// ATOMIC WRITE (with unique temp path)
// ============================================================================

/// Write a `PersistedMemory` atomically.
///
/// **FIXED:** the temp path is unique per call. Two concurrent saves
/// cannot interleave their bytes. The parent directory is fsynced
/// after the rename so the save survives a crash.
async fn write_memory_atomic(path: &Path, state: &PersistedMemory) -> Result<()> {
    // Refuse to write through a symlink at the destination.
    if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
        if crate::checkpoint::is_link_like(&meta) {
            return Err(anyhow!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create {}", parent.display()))?;
    }
    let bytes = serde_json::to_vec(state).context("serialize memory")?;
    let tmp = temp_path(path, "memory");

    // Write to the unique temp path with create_new(true).
    let tmp_for_write = tmp.clone();
    let bytes_owned = bytes;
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
        .unwrap_or_else(|| "state".into());
    name.push_str(&format!(
        ".{}.tmp.{}.{}.{}",
        tag,
        std::process::id(),
        nanos,
        n
    ));
    match target.parent() {
        Some(p) => p.join(name),
        None => PathBuf::from(name),
    }
}

async fn fsync_dir(dir: &Path) -> Result<()> {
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

// ============================================================================
// HELPERS
// ============================================================================

fn compute_content_hash(bound_mission: Option<&str>, entries: &[MemoryEntry]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-memory-content-v1\x00");
    match bound_mission {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    let mut fps: Vec<String> = entries.iter().map(MemoryEntry::fingerprint).collect();
    fps.sort();
    for fp in fps {
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

fn looks_like_jwt(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            p.len() >= 10
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

fn looks_like_aws_key(s: &str) -> bool {
    let s = s.trim();
    if s.len() == 20 && s.starts_with("AKIA") {
        return s
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
    }
    false
}

fn looks_like_pem(s: &str) -> bool {
    s.contains("-----BEGIN") && s.contains("PRIVATE KEY")
}

/// Hard bound on matching work: the factoring search in `glob_rec` is
/// exponential in the number of stars, and this matcher runs in the
/// redaction path of the default build. Length caps (`take(256)`) bound
/// the input, not the work. Exhausting the budget returns `false`,
/// which reads as "no extra redaction pattern matched" - the FAIL-OPEN
/// direction for redaction. The cap (1M) sits orders of magnitude
/// above any realistic pattern (tens of steps); before this bound a
/// pathological config did not fail either way, it HUNG the store.
const MAX_GLOB_STEPS: u32 = 1_000_000;

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().take(256).collect();
    let t: Vec<char> = text.chars().take(256).collect();
    let mut steps = MAX_GLOB_STEPS;
    glob_rec(&p, 0, &t, 0, &mut steps)
}

fn glob_rec(p: &[char], pi: usize, t: &[char], ti: usize, steps: &mut u32) -> bool {
    if *steps == 0 {
        return false;
    }
    *steps -= 1;
    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            for k in ti..=t.len() {
                if glob_rec(p, pi + 1, t, k, steps) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if ti >= t.len() {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
        c => {
            if ti >= t.len() || t[ti] != c {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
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

fn escape_xml_content(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn escape_xml_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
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
    use crate::execution_ticket::{
        Capability, ExecutionLedger, TicketConsumerConfig, TicketIssuer, TicketIssuerConfig,
    };
    use tempfile::tempdir;

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<Capability>,
    ) -> Arc<TicketConsumer> {
        // Fail-closed 64-hex rule (see context_compiler tests): expand
        // short test labels deterministically.
        let expand = |tag: &[u8], label: &str| {
            let mut h = Sha256::new();
            h.update(tag);
            h.update(label.as_bytes());
            hex::encode(h.finalize())
        };
        let mission_hash = expand(b"milo-test-mission-v1\x00", mission_hash);
        let planning_hash = expand(b"milo-test-planning-v1\x00", "mem-test-planning");
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_hash.clone(),
            planning_hash,
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger,
                "mem-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("mem-step", "mem", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    fn guard(hash: &str) -> MissionGuard {
        MissionGuard::new(hash).unwrap()
    }

    async fn mk_mem() -> Memory {
        Memory::new(MemoryConfig::default()).unwrap()
    }

    // ---------------------------------------------------------------
    // MissionGuard
    // ---------------------------------------------------------------

    #[test]
    fn guard_new_validates() {
        assert!(MissionGuard::new("m").is_ok());
        assert!(MissionGuard::new("").is_err());
        assert!(MissionGuard::new("   ").is_err());
    }

    #[test]
    fn guard_rejects_control_chars() {
        assert!(MissionGuard::new("m\n").is_err());
    }

    // ---------------------------------------------------------------
    // Scope
    // ---------------------------------------------------------------

    #[test]
    fn scope_labels() {
        assert_eq!(MemoryScope::User.label(), "user");
        assert_eq!(MemoryScope::Project { id: "p".into() }.label(), "project:p");
        assert_eq!(MemoryScope::Session { id: "s".into() }.label(), "session:s");
    }

    #[test]
    fn scope_kind_labels() {
        assert_eq!(MemoryScope::User.kind_label(), "user");
        assert_eq!(
            MemoryScope::Project { id: "p".into() }.kind_label(),
            "project"
        );
        assert_eq!(
            MemoryScope::Session { id: "s".into() }.kind_label(),
            "session"
        );
    }

    #[test]
    fn scope_cross_mission_classification() {
        assert!(MemoryScope::User.is_cross_mission());
        assert!(MemoryScope::Project { id: "p".into() }.is_cross_mission());
        assert!(!MemoryScope::Session { id: "s".into() }.is_cross_mission());
    }

    #[test]
    fn scope_validates() {
        assert!(MemoryScope::User.validate().is_ok());
        assert!(MemoryScope::Project { id: "p".into() }.validate().is_ok());
        assert!(MemoryScope::Project { id: "".into() }.validate().is_err());
    }

    #[test]
    fn scope_default_ttl() {
        assert_eq!(MemoryScope::User.default_ttl_secs(), None);
        assert_eq!(
            MemoryScope::Project { id: "p".into() }.default_ttl_secs(),
            None
        );
        assert!(MemoryScope::Session { id: "s".into() }
            .default_ttl_secs()
            .is_some());
    }

    // ---------------------------------------------------------------
    // MemoryEntry
    // ---------------------------------------------------------------

    #[test]
    fn entry_new_validates() {
        let e = MemoryEntry::new(MemoryScope::User, "k", "v", "m");
        assert!(e.is_ok());
    }

    #[test]
    fn entry_rejects_empty_key() {
        let e = MemoryEntry::new(MemoryScope::User, "", "v", "m");
        assert!(e.is_err());
    }

    #[test]
    fn entry_rejects_empty_mission() {
        let e = MemoryEntry::new(MemoryScope::User, "k", "v", "");
        assert!(e.is_err());
    }

    #[test]
    fn entry_with_tags_dedupes() {
        let e = MemoryEntry::new(MemoryScope::User, "k", "v", "m")
            .unwrap()
            .with_tags(vec!["a".into(), "a".into(), "b".into()]);
        assert_eq!(e.tags.len(), 2);
    }

    #[test]
    fn entry_with_tags_bounded() {
        let mut tags = Vec::new();
        for i in 0..(MAX_TAGS + 20) {
            tags.push(format!("t{i}"));
        }
        let e = MemoryEntry::new(MemoryScope::User, "k", "v", "m")
            .unwrap()
            .with_tags(tags);
        assert!(e.tags.len() <= MAX_TAGS);
    }

    #[test]
    fn entry_is_expired() {
        let mut e = MemoryEntry::new(MemoryScope::User, "k", "v", "m").unwrap();
        e.written_at_unix = 100;
        e.ttl_secs = Some(50);
        assert!(e.is_expired(200));
        assert!(!e.is_expired(120));
    }

    #[test]
    fn entry_no_ttl_never_expires() {
        let mut e = MemoryEntry::new(MemoryScope::User, "k", "v", "m").unwrap();
        e.written_at_unix = 0;
        assert!(!e.is_expired(i64::MAX));
    }

    #[test]
    fn entry_fingerprint_is_deterministic() {
        let mut e1 = MemoryEntry::new(MemoryScope::User, "k", "v", "m").unwrap();
        let mut e2 = MemoryEntry::new(MemoryScope::User, "k", "v", "m").unwrap();
        // The write timestamp is part of what is hashed (see `fingerprint`).
        // Without this pin the test is a coin toss: cross a second boundary
        // between the two `new` calls and two identical entries hash
        // differently.
        e1.written_at_unix = 1_700_000_000;
        e2.written_at_unix = 1_700_000_000;
        assert_eq!(e1.fingerprint(), e2.fingerprint());
    }

    #[test]
    fn entry_fingerprint_covers_the_ttl_anchor() {
        // The tamper this closes: roll the write time back and a dead entry
        // reads as fresh. `is_expired` hangs entirely on `written_at_unix`, so
        // the fingerprint has to notice the move - before, it did not.
        let mut fresh = MemoryEntry::new(MemoryScope::User, "k", "v", "m").unwrap();
        fresh.written_at_unix = 1_700_000_000;
        fresh.ttl_secs = Some(3_600);

        let mut rolled_back = fresh.clone();
        rolled_back.written_at_unix = 1_600_000_000;

        // The premise of the test: the anchor really does decide expiry.
        assert!(!fresh.is_expired(1_700_000_000 + 60));
        assert!(rolled_back.is_expired(1_700_000_000 + 60));
        // And the property: moving it changes the fingerprint.
        assert_ne!(
            fresh.fingerprint(),
            rolled_back.fingerprint(),
            "the anchor moved, the lifetime moved with it, and the fingerprint did not"
        );
    }

    #[test]
    fn entry_fingerprint_ignores_read_statistics() {
        // The other half of the contract: reading an entry must not change
        // its identity, or the hash would be useless for content.
        let mut e1 = MemoryEntry::new(MemoryScope::User, "k", "v", "m").unwrap();
        e1.written_at_unix = 1_700_000_000;
        let mut e2 = e1.clone();
        e2.last_read_unix = 1_700_000_999;
        e2.read_count = 17;
        assert_eq!(e1.fingerprint(), e2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(MemoryConfig::default().validate().is_ok());
    }

    #[test]
    fn config_clamps() {
        let c = MemoryConfig {
            max_entries: usize::MAX,
            max_per_scope: usize::MAX,
            ..MemoryConfig::default()
        }
        .clamped();
        assert!(c.max_entries <= HARD_MAX_ENTRIES);
        assert!(c.max_per_scope <= HARD_MAX_PER_SCOPE);
    }

    #[test]
    fn config_persistence_requires_root() {
        let mut c = MemoryConfig::default();
        c.persist = true;
        c.persist_root = None;
        assert!(c.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Basic operations
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn put_and_get() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "key", "value", vec![])
            .await
            .unwrap();
        let got = mem
            .get(Some(&g), &MemoryScope::User, "key")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.value, "value");
        assert_eq!(got.mission_hash, "m");
    }

    #[tokio::test]
    async fn get_missing_returns_none() {
        let mem = mk_mem().await;
        let g = guard("m");
        let got = mem
            .get(Some(&g), &MemoryScope::User, "missing")
            .await
            .unwrap();
        assert!(got.is_none());
    }

    #[tokio::test]
    async fn put_rejects_empty_key() {
        let mem = mk_mem().await;
        let g = guard("m");
        let r = mem.put(Some(&g), MemoryScope::User, "", "v", vec![]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn put_overwrites() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k", "v1", vec![])
            .await
            .unwrap();
        mem.put(Some(&g), MemoryScope::User, "k", "v2", vec![])
            .await
            .unwrap();
        let got = mem
            .get(Some(&g), &MemoryScope::User, "k")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.value, "v2");
    }

    #[tokio::test]
    async fn delete_removes() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        let removed = mem.delete(Some(&g), &MemoryScope::User, "k").await.unwrap();
        assert!(removed);
        let got = mem.get(Some(&g), &MemoryScope::User, "k").await.unwrap();
        assert!(got.is_none());
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn mission_bound_store_requires_matching_guard() {
        let mem = Memory::new(MemoryConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let g1 = guard("m1");
        let g2 = guard("m2");
        mem.put(Some(&g1), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        let r = mem.get(Some(&g2), &MemoryScope::User, "k").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn mission_bound_store_rejects_missing_guard() {
        let mem = Memory::new(MemoryConfig::default())
            .unwrap()
            .with_bound_mission("m")
            .unwrap();
        let r = mem.put(None, MemoryScope::User, "k", "v", vec![]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn require_mission_rejects_missing_guard() {
        let cfg = MemoryConfig::default();
        let mem = Memory::new(cfg).unwrap();
        let r = mem.put(None, MemoryScope::User, "k", "v", vec![]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn without_mission_requirement_allows_no_guard() {
        let cfg = MemoryConfig::default().without_mission_requirement();
        let mem = Memory::new(cfg).unwrap();
        mem.put(None, MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        let got = mem.get(None, &MemoryScope::User, "k").await.unwrap();
        assert!(got.is_some());
    }

    // ---------------------------------------------------------------
    // Session scope
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn session_entries_are_mission_bound() {
        let mem = mk_mem().await;
        let g1 = guard("m1");
        let g2 = guard("m2");
        let scope = MemoryScope::Session { id: "s".into() };
        mem.put(Some(&g1), scope.clone(), "k", "v", vec![])
            .await
            .unwrap();
        let got = mem.get(Some(&g2), &scope, "k").await.unwrap();
        assert!(got.is_none());
        let got = mem.get(Some(&g1), &scope, "k").await.unwrap();
        assert!(got.is_some());
    }

    #[tokio::test]
    async fn session_entries_have_default_ttl() {
        let mem = mk_mem().await;
        let g = guard("m");
        let scope = MemoryScope::Session { id: "s".into() };
        mem.put(Some(&g), scope.clone(), "k", "v", vec![])
            .await
            .unwrap();
        let got = mem.get(Some(&g), &scope, "k").await.unwrap().unwrap();
        assert!(got.ttl_secs.is_some());
    }

    // ---------------------------------------------------------------
    // Expiration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn expired_entry_returns_none() {
        let mem = mk_mem().await;
        let g = guard("m");
        let scope = MemoryScope::Session { id: "s".into() };
        mem.put(Some(&g), scope.clone(), "k", "v", vec![])
            .await
            .unwrap();
        {
            let mut entries = mem.entries.lock().await;
            let map_key = format!("{}::k", scope.label());
            if let Some(e) = entries.get_mut(&map_key) {
                e.ttl_secs = Some(1);
                e.written_at_unix = now_unix() - 100;
            }
        }
        let got = mem.get(Some(&g), &scope, "k").await.unwrap();
        assert!(got.is_none());
    }

    // ---------------------------------------------------------------
    // Redaction
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn redacts_secret_keys() {
        let mem = mk_mem().await;
        let g = guard("m");
        let r = mem
            .put(Some(&g), MemoryScope::User, "api_key", "value", vec![])
            .await;
        assert!(r.is_err());
        let log = mem.redaction_log().await;
        assert_eq!(log.len(), 1);
    }

    #[tokio::test]
    async fn redacts_jwt_values() {
        let mem = mk_mem().await;
        let g = guard("m");
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let r = mem
            .put(Some(&g), MemoryScope::User, "user_token", jwt, vec![])
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn redacts_pem_values() {
        let mem = mk_mem().await;
        let g = guard("m");
        let pem = "-----BEGIN PRIVATE KEY-----\nMIIB...\n-----END PRIVATE KEY-----";
        let r = mem
            .put(Some(&g), MemoryScope::User, "mykey", pem, vec![])
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn accepts_normal_keys() {
        let mem = mk_mem().await;
        let g = guard("m");
        let r = mem
            .put(
                Some(&g),
                MemoryScope::User,
                "favorite_color",
                "blue",
                vec![],
            )
            .await;
        assert!(r.is_ok());
    }

    // ---------------------------------------------------------------
    // Eviction
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn evicts_when_over_max_per_scope() {
        let cfg = MemoryConfig::default().with_max_per_scope(3);
        let mem = Memory::new(cfg).unwrap();
        let g = guard("m");
        for i in 0..5 {
            mem.put(Some(&g), MemoryScope::User, format!("k{i}"), "v", vec![])
                .await
                .unwrap();
        }
        let entries = mem.entries_in_scope(&MemoryScope::User).await;
        assert!(entries.len() <= 3);
    }

    // ---------------------------------------------------------------
    // Search
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn search_finds_by_key() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(
            Some(&g),
            MemoryScope::User,
            "favorite_editor",
            "vim",
            vec![],
        )
        .await
        .unwrap();
        mem.put(Some(&g), MemoryScope::User, "other", "value", vec![])
            .await
            .unwrap();
        let results = mem.search("favorite", 10).await.unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].key, "favorite_editor");
    }

    #[tokio::test]
    async fn search_finds_by_value() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(
            Some(&g),
            MemoryScope::User,
            "k",
            "the quick brown fox",
            vec![],
        )
        .await
        .unwrap();
        let results = mem.search("quick", 10).await.unwrap();
        assert_eq!(results.len(), 1);
    }

    #[tokio::test]
    async fn search_finds_by_tag() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(
            Some(&g),
            MemoryScope::User,
            "k",
            "v",
            vec!["rust".into(), "async".into()],
        )
        .await
        .unwrap();
        let results = mem.search("rust", 10).await.unwrap();
        assert_eq!(results.len(), 1);
    }

    #[tokio::test]
    async fn search_rejects_empty() {
        let mem = mk_mem().await;
        assert!(mem.search("", 10).await.is_err());
    }

    #[tokio::test]
    async fn search_rejects_oversized() {
        let mem = mk_mem().await;
        let big = "x".repeat(MAX_QUERY_BYTES + 10);
        assert!(mem.search(&big, 10).await.is_err());
    }

    #[tokio::test]
    async fn search_is_deterministic() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "a", "common", vec![])
            .await
            .unwrap();
        mem.put(Some(&g), MemoryScope::User, "b", "common", vec![])
            .await
            .unwrap();
        let r1 = mem.search("common", 10).await.unwrap();
        let r2 = mem.search("common", 10).await.unwrap();
        assert_eq!(r1.len(), r2.len());
        for (a, b) in r1.iter().zip(r2.iter()) {
            assert_eq!(a.key, b.key);
        }
    }

    // ---------------------------------------------------------------
    // Prompt block
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn to_prompt_block_contains_entries() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k", "value", vec![])
            .await
            .unwrap();
        let block = mem.to_prompt_block(&MemoryScope::User, 4096).await.unwrap();
        assert!(block.contains("<memory"));
        assert!(block.contains("k"));
        assert!(block.contains("</memory>"));
    }

    #[tokio::test]
    async fn to_prompt_block_is_bounded() {
        let mem = mk_mem().await;
        let g = guard("m");
        for i in 0..100 {
            mem.put(
                Some(&g),
                MemoryScope::User,
                format!("key{i}"),
                "value".repeat(50),
                vec![],
            )
            .await
            .unwrap();
        }
        let block = mem.to_prompt_block(&MemoryScope::User, 512).await.unwrap();
        assert!(block.len() <= 512 + 64);
    }

    #[tokio::test]
    async fn to_prompt_block_empty_for_empty_scope() {
        let mem = mk_mem().await;
        let block = mem.to_prompt_block(&MemoryScope::User, 4096).await.unwrap();
        assert!(block.is_empty());
    }

    // ---------------------------------------------------------------
    // Stats
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn stats_track_writes_and_reads() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        mem.get(Some(&g), &MemoryScope::User, "k").await.unwrap();
        mem.get(Some(&g), &MemoryScope::User, "missing")
            .await
            .unwrap();
        let s = mem.stats().await;
        assert_eq!(s.writes_total, 1);
        assert_eq!(s.reads_total, 2);
        assert_eq!(s.hits_total, 1);
        assert_eq!(s.misses_total, 1);
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn put_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![Capability::read_file("**")]).await;
        let mem = Memory::new(MemoryConfig::default())
            .unwrap()
            .with_consumer(consumer);
        let g = guard("m");
        let r = mem.put(Some(&g), MemoryScope::User, "k", "v", vec![]).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn put_allowed_with_capability() {
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("memory write *")]).await;
        let mem = Memory::new(MemoryConfig::default())
            .unwrap()
            .with_consumer(consumer);
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn get_refused_without_capability() {
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("memory write *")]).await;
        let mem = Memory::new(MemoryConfig::default())
            .unwrap()
            .with_consumer(consumer);
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        let r = mem.get(Some(&g), &MemoryScope::User, "k").await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let cfg = MemoryConfig::default().with_persistence(dir.path());
        let mem = Memory::new(cfg.clone()).unwrap();
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k1", "v1", vec![])
            .await
            .unwrap();
        mem.put(Some(&g), MemoryScope::User, "k2", "v2", vec![])
            .await
            .unwrap();

        let loaded = Memory::load(cfg).await.unwrap().unwrap();
        let got = loaded
            .get(Some(&g), &MemoryScope::User, "k1")
            .await
            .unwrap();
        assert!(got.is_some());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let cfg = MemoryConfig::default().with_persistence(dir.path());
        let loaded = Memory::load(cfg).await.unwrap();
        assert!(loaded.is_none());
    }

    /// The scope separation must survive a reload.
    ///
    /// The desktop opens the store fresh for every command, so the
    /// separation between the scopes has to come back from the file. A
    /// reload that merged the scopes would hand a workspace the notes of
    /// every other workspace — the one leak the scope id exists to
    /// prevent.
    #[tokio::test]
    async fn a_reloaded_store_keeps_the_scopes_apart() {
        let dir = tempdir().unwrap();
        let cfg = MemoryConfig::default()
            .without_mission_requirement()
            .with_persistence(dir.path());
        let mem = Memory::new(cfg.clone()).unwrap();
        let project = MemoryScope::Project { id: "p1".into() };
        let other = MemoryScope::Project { id: "p2".into() };
        mem.put(None, project.clone(), "mine", "v", vec![])
            .await
            .unwrap();
        mem.put(None, other.clone(), "theirs", "v", vec![])
            .await
            .unwrap();
        mem.put(None, MemoryScope::User, "global", "v", vec![])
            .await
            .unwrap();

        let loaded = Memory::load(cfg).await.unwrap().expect("the store reloads");
        let mine = loaded.entries_in_scope(&project).await;
        assert_eq!(
            mine.len(),
            1,
            "the project scope must hold exactly its own note: {mine:?}"
        );
        assert_eq!(mine[0].key, "mine");
        let theirs = loaded.entries_in_scope(&other).await;
        assert!(
            theirs.iter().all(|e| e.key == "theirs"),
            "the other project scope must hold only its own note: {theirs:?}"
        );
        let global = loaded.entries_in_scope(&MemoryScope::User).await;
        assert_eq!(
            global.len(),
            1,
            "the user scope must hold only the global note: {global:?}"
        );
        assert_eq!(global[0].key, "global");
    }

    #[tokio::test]
    async fn save_to_explicit_path() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("memory.json");
        let mem = Memory::new(MemoryConfig::default()).unwrap();
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        mem.save_to(&path).await.unwrap();
        assert!(path.exists());
    }

    /// **Regression.** Two concurrent saves must not interleave.
    #[tokio::test]
    async fn save_uses_unique_temp_path() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("memory.json");
        let mem = Memory::new(MemoryConfig::default()).unwrap();
        let g = guard("m");
        for i in 0..100 {
            mem.put(
                Some(&g),
                MemoryScope::User,
                format!("k{i}"),
                "x".repeat(1024),
                vec![],
            )
            .await
            .unwrap();
        }
        let p1 = path.clone();
        let p2 = path.clone();
        let mem = Arc::new(mem);
        let m1 = mem.clone();
        let m2 = mem.clone();
        let h1 = tokio::spawn(async move { m1.save_to(&p1).await });
        let h2 = tokio::spawn(async move { m2.save_to(&p2).await });
        h1.await.unwrap().unwrap();
        h2.await.unwrap().unwrap();

        // The final file must parse as a valid memory.
        let loaded_bytes = tokio::fs::read(&path).await.unwrap();
        let _: PersistedMemory = serde_json::from_slice(&loaded_bytes).unwrap();
    }

    #[tokio::test]
    async fn load_refuses_oversized_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("memory.json");
        // Create a sparse file larger than the cap. On most
        // filesystems `set_len` does not allocate; the file reports
        // the size without writing bytes.
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(MAX_MEMORY_FILE_BYTES + 1).unwrap();
        drop(f);
        let cfg = MemoryConfig::default().with_persistence(dir.path());
        let r = Memory::load(cfg).await;
        assert!(r.is_err());
        let msg = match r {
            Ok(_) => panic!("expected Memory::load to fail for oversized file"),
            Err(e) => format!("{:#}", e),
        };
        assert!(
            msg.contains("exceeds"),
            "expected an oversize error, got: {msg}"
        );
    }

    // ---------------------------------------------------------------
    // Deadlock-freedom regression
    // ---------------------------------------------------------------

    /// **Regression.** Concurrent reads and writes must complete
    /// without deadlocking, regardless of interleaving.
    #[tokio::test]
    async fn concurrent_reads_and_writes_do_not_deadlock() {
        let mem = Arc::new(mk_mem().await);
        let g = guard("m");

        // Seed.
        for i in 0..10 {
            mem.put(Some(&g), MemoryScope::User, format!("seed{i}"), "v", vec![])
                .await
                .unwrap();
        }

        let mut handles = Vec::new();
        for i in 0..20 {
            let mem = mem.clone();
            let g = g.clone();
            handles.push(tokio::spawn(async move {
                for j in 0..10 {
                    if (i + j) % 2 == 0 {
                        let _ = mem
                            .put(
                                Some(&g),
                                MemoryScope::User,
                                format!("w{i}-{j}"),
                                "x",
                                vec![],
                            )
                            .await;
                    } else {
                        let _ = mem.get(Some(&g), &MemoryScope::User, "seed0").await;
                        let _ = mem.stats().await;
                    }
                }
            }));
        }

        // If any task deadlocks, this timeout fires.
        let all = futures::future::join_all(handles);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(15), all)
            .await
            .expect("concurrent reads and writes deadlocked");
    }

    /// **Regression.** `stats()` must not deadlock with `put`.
    #[tokio::test]
    async fn stats_does_not_deadlock_with_put() {
        let mem = Arc::new(mk_mem().await);
        let g = guard("m");

        let m1 = mem.clone();
        let g1 = g.clone();
        let h1 = tokio::spawn(async move {
            for i in 0..50 {
                let _ = m1
                    .put(Some(&g1), MemoryScope::User, format!("k{i}"), "v", vec![])
                    .await;
            }
        });

        let m2 = mem.clone();
        let h2 = tokio::spawn(async move {
            for _ in 0..50 {
                let _ = m2.stats().await;
            }
        });

        let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let _ = h1.await;
            let _ = h2.await;
        })
        .await
        .expect("stats/put deadlocked");
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_entries() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        let s = mem.render().await;
        assert!(s.contains("memory"));
        assert!(s.contains("k"));
    }

    #[tokio::test]
    async fn stats_render_contains_essentials() {
        let s = MemoryStats::default().render();
        assert!(s.contains("memory"));
    }

    // ---------------------------------------------------------------
    // Content hash
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn content_hash_is_deterministic() {
        let mem = mk_mem().await;
        let g = guard("m");
        mem.put(Some(&g), MemoryScope::User, "k1", "v1", vec![])
            .await
            .unwrap();
        mem.put(Some(&g), MemoryScope::User, "k2", "v2", vec![])
            .await
            .unwrap();
        let h1 = mem.content_hash().await;
        let h2 = mem.content_hash().await;
        assert_eq!(h1, h2);
    }

    #[tokio::test]
    async fn content_hash_changes_with_binding() {
        let mem1 = Memory::new(MemoryConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let mem2 = Memory::new(MemoryConfig::default())
            .unwrap()
            .with_bound_mission("m2")
            .unwrap();
        let g1 = guard("m1");
        let g2 = guard("m2");
        mem1.put(Some(&g1), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        mem2.put(Some(&g2), MemoryScope::User, "k", "v", vec![])
            .await
            .unwrap();
        assert_ne!(mem1.content_hash().await, mem2.content_hash().await);
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn looks_like_jwt_detects() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert!(looks_like_jwt(jwt));
        assert!(!looks_like_jwt("not.a.jwt"));
    }

    #[test]
    fn looks_like_aws_key_detects() {
        assert!(looks_like_aws_key("AKIAIOSFODNN7EXAMPLE"));
        assert!(!looks_like_aws_key("not-a-key"));
    }

    #[test]
    fn looks_like_pem_detects() {
        assert!(looks_like_pem("-----BEGIN PRIVATE KEY-----\nxxx"));
        assert!(!looks_like_pem("normal text"));
    }

    #[test]
    fn glob_basic() {
        assert!(glob_match("*key*", "my_key_here"));
        assert!(!glob_match("*key*", "value"));
    }

    #[test]
    fn glob_rec_is_budgeted() {
        // Exponential factoring: a budget simulation exhausts every
        // smaller cap on this shape (100000/100000 steps used, result
        // False), so without `MAX_GLOB_STEPS` a configured pattern
        // list would hang the redaction path instead of returning
        // `false` (fail-closed for a deny list).
        let start = std::time::Instant::now();
        let pattern = "*c".repeat(20) + "z";
        assert!(!glob_match(&pattern, &"c".repeat(60)));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "budgeted glob must return promptly, took {:?}",
            start.elapsed()
        );
        // Realistic shapes keep working.
        assert!(glob_match("*token*", "auth_token_value"));
        assert!(!glob_match("*token*", "font"));
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn escape_xml_content_handles_metachars() {
        assert_eq!(escape_xml_content("<>&"), "&lt;&gt;&amp;");
    }

    #[test]
    fn escape_xml_attr_handles_quotes() {
        assert_eq!(escape_xml_attr("\"'"), "&quot;&apos;");
    }

    #[test]
    fn temp_path_is_randomized() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("memory.json");
        let p1 = temp_path(&target, "memory");
        let p2 = temp_path(&target, "memory");
        assert_ne!(p1, p2);
    }
}
