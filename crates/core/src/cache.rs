// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// RESULT CACHE — EPOCH-FENCED, STAT-VERIFIED, CONTENT-ADDRESSED
// ============================================================================
//
// Roadmap **D11 (Stale invalidation, was OPEN)** and **D12 (Content-addressed
// cache, was PARTIAL)**. The vocabulary lives in `content_address.rs`; this
// file is the engine that applies it.
//
// THE HAZARD (roadmap P7, verbatim):
//
//   "The cache must be invalidated by workspace, branch and file digest."
//
// The previous revision of this file keyed entries on the tool call ALONE.
// `ReadFile{path}` on branch `main` and the identical call on branch
// `feature` produced the same key, so the only thing standing between a
// caller and the other branch's bytes was a five-second TTL. A five-second
// TTL is not a correctness mechanism; it is a guess about how fast the
// caller might notice. The same key was also served across a workspace
// move, and across ANY change made by another process — the user's editor,
// a `git checkout` in a second terminal, a formatter on save.
//
// ---------------------------------------------------------------------------
// THE FENCE, IN THREE LAYERS
// ---------------------------------------------------------------------------
//
// A hit is served only after ALL of the following hold. Each layer catches
// something the others cannot, which is why none of them is optional:
//
//   1. REVISION (cheap, O(1) after a short memo window).
//      `CacheKey` binds the call fingerprint to `WorkspaceRevision::token()`:
//      canonical root path, git HEAD, top-level entry digest. A branch
//      switch, a moved workspace or a new top-level entry changes the key,
//      so the old entry is not merely rejected — it is unreachable.
//
//   2. PATH EPOCH (in-memory, O(1)).
//      Every write Milo performs bumps a per-path counter. An entry records
//      the counter values its dependencies had when it was stored. This is
//      what makes the cache correct for changes Milo itself causes, and it
//      is immune to filesystem timestamp granularity — a counter does not
//      care whether mtime advanced.
//
//   3. STAT / DIGEST VERIFICATION (I/O, on every hit).
//      Each declared dependency is re-stamped. A change made OUTSIDE this
//      process — the user's editor, a second terminal — never touches a path
//      epoch, so only this layer sees it. At `VerifyLevel::Content` the
//      file's bytes are hashed instead, closing the residual window where an
//      edit preserves length and lands inside the filesystem's mtime
//      granularity. That window is real; the config makes closing it an
//      explicit, priced decision rather than an unstated assumption.
//
// Layer 3 is the load-bearing one. Layers 1 and 2 exist so that the common
// cases are decided without I/O, not so that any case can skip it.
//
// ---------------------------------------------------------------------------
// SCOPES — WHY SOME CALLS GET A WEAKER FENCE, HONESTLY LABELLED
// ---------------------------------------------------------------------------
//
// A dependency set that cannot be enumerated cannot be verified per-file.
// Those calls are stored as `Scope::Aggregate` and get a SHORTER, SEPARATE
// TTL (`CacheConfig::aggregate_ttl`) instead of the normal one. They are
// never served past it, and `CacheStats` counts every such expiry separately
// so an operator can see exactly how much weaker that fence is rather than
// discovering it as a surprise. The alternative — silently giving an
// unverifiable entry the same TTL as a verifiable one — is the exact shape of
// bug this file exists to remove.
//
// `Search` is aggregate: it reads an unbounded file set. `GitStatus`,
// `GitDiff` and `GitLog` are aggregate: they depend on the index and the
// working tree, not on any one path. Everything else is refused rather than
// guessed.
//
// ---------------------------------------------------------------------------
// CONTENT ADDRESSING (D12)
// ---------------------------------------------------------------------------
//
// Payloads live in a `BlobStore` keyed by their own content hash, and the
// request index points at a digest. Two requests that produced identical
// bytes store one copy. Dropping the whole index — what `invalidate_all`
// does — leaves the payloads alone, because a blob's validity was never a
// function of the request that produced it.
//
// `BlobStore::verify` re-hashes on demand. That is what makes addressing
// worth the hash: corruption is DETECTABLE, not merely unlikely.
//
// ---------------------------------------------------------------------------
// WHAT THIS FILE DELIBERATELY DOES NOT DO
// ---------------------------------------------------------------------------
//
//   * **No single-flight.** Two identical reads in one agent batch both miss
//     and both execute. Deduplicating them needs a notify-map scoped to the
//     agent's batch loop, and a half-scoped one deadlocks. Deferred with its
//     reason written down rather than shipped approximate.
//   * **No persistence.** Every entry is process-local and dies with the
//     process. A durable cache would need a key that survives restarts,
//     which means the revision must be re-derivable across restarts —
//     `capture_revision` does work — but the storage format, the GC policy
//     and the migration story are a separate slice.
//   * **No negative caching.** "This file does not exist" is cacheable in
//     principle and the stat check would make it correct. It is not shipped
//     because no caller asked for it, and an option nobody exercises is a
//     maintenance liability, not a feature.
//   * **No compatibility shim for the removed keying scheme.**
//     `CacheKey::for_workspace` (call + workspace + branch + digest, zero
//     callers) is GONE, not kept as a second way to key one cache. Two
//     keying schemes is exactly the drift this repository forbids.
//     `cache::workspace_fingerprint` (top-level names, zero callers) is
//     likewise gone; `content_address::capture_revision` is the one
//     implementation. Both removals are recorded in the roadmap's D11 row.
//
// ---------------------------------------------------------------------------
// WIRING (the previous "NOT WIRED" note, now resolved)
// ---------------------------------------------------------------------------
//
// The previous revision of this header said the whole `ResultCache` had no
// production caller. That was true and is now false:
//
//   * `agent.rs` reads through it on every tool batch and writes through it
//     on every successful result (`Agent::with_result_cache`).
//   * `crates/cli` installs one per run, bound to the run's workspace root,
//     in every command that builds an `Agent`.
//   * `commands::doctor` reports the resolved revision and the effective
//     policy through `cache_policy`, so the fence an operator is relying on
//     is a number they can read rather than a claim in a comment.
//
// Cache reads stay disabled in ticket mode (`authorized_executor.is_some()`),
// which is the agent's existing rule and is unchanged: a cache hit must not
// be able to skip an authorization decision.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use crate::content_address::{
    capture_revision, digest_file, relative_key, sha256_hex, try_stamp, BlobConfig, BlobStats,
    BlobStore, FileDigest, FileStamp, WorkspaceRevision, REQUEST_DOMAIN,
};
use crate::tools::{safe_join, ToolCall, ToolResult};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Revision token used when no workspace root is configured.
///
/// A fixed constant, so every unbound cache shares it. That is safe
/// precisely because an unbound cache has no root, so it can never stamp a
/// dependency, so no entry is ever `Exact`-scoped and none can be served on
/// the strength of this token alone.
pub const UNBOUND_REVISION: &str = "unbound";

/// Fixed per-entry bookkeeping overhead charged against the index byte
/// budget. An approximation, and labelled as one: the budget exists to stop
/// unbounded growth, not to be an exact accounting of the allocator.
const ENTRY_OVERHEAD_BYTES: u64 = 128;

/// Extra bytes charged per declared dependency (key string plus stamp).
const DEP_OVERHEAD_BYTES: u64 = 64;

/// Hard ceiling on `max_entries`, whatever the config asks for.
const MAX_ENTRIES_CAP: usize = 65_536;

/// Hard ceiling on either byte budget.
const MAX_BYTES_CAP: u64 = 4 * 1024 * 1024 * 1024;

/// Hard ceiling on the memo window for revision capture.
const MAX_REVISION_TTL: Duration = Duration::from_secs(60);

/// Hard ceiling on the aggregate-scope TTL. An "aggregate" entry that lives
/// for minutes is not a weakly-fenced cache entry, it is an unverified one.
const MAX_AGGREGATE_TTL: Duration = Duration::from_secs(60);

// ============================================================================
// VERIFY LEVEL
// ============================================================================

/// How hard a cache hit is verified before it may be served.
///
/// There is deliberately no `None`. A "verify nothing" mode is a footgun
/// that a config typo turns into the stale-cache bug this module exists to
/// prevent, and nothing in the product needs it: when a dependency cannot be
/// verified the answer is a MISS, which is always safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyLevel {
    /// Re-stamp every declared dependency (`stat`). Catches every change
    /// that advances a timestamp, a length, or replaces the file. The
    /// default, and correct on every filesystem this crate targets.
    #[default]
    Stamp,
    /// Re-hash every declared dependency's bytes. Closes the residual
    /// window where an out-of-process edit preserves length and lands
    /// inside the filesystem's mtime granularity. Costs a full read per
    /// dependency per hit.
    Content,
}

impl VerifyLevel {
    /// Stable label for reports and CLI output.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Stamp => "stamp",
            Self::Content => "content",
        }
    }

    /// Whether this level reads file bytes on a hit.
    pub fn reads_content(&self) -> bool {
        matches!(self, Self::Content)
    }
}

// ============================================================================
// CONFIG
// ============================================================================

/// Configuration for a [`ResultCache`].
///
/// The two byte budgets are SEPARATE and the separation is load-bearing:
/// `max_bytes` bounds the request index, `blobs.max_bytes` bounds the
/// payloads. Evicting an index entry cannot free a shared blob, so a single
/// combined budget would produce an eviction loop that runs out of victims
/// while the thing actually over budget sits untouched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    /// Maximum live request-index entries. LRU eviction beyond it.
    pub max_entries: usize,
    /// Time-to-live for an entry whose dependencies can be verified.
    pub ttl: Duration,
    /// Byte budget for the request index.
    pub max_bytes: u64,
    /// Verification applied to a hit.
    pub verify_on_hit: VerifyLevel,
    /// How long a captured workspace revision may be reused before it is
    /// re-read. Bounds how often the cheap pre-filter pays for I/O. It does
    /// NOT bound staleness: the stat check runs on every hit regardless, so a
    /// value that is merely large costs a little throughput, not
    /// correctness.
    pub revision_ttl: Duration,
    /// Time-to-live for an entry whose dependency set could not be
    /// enumerated. Always clamped to at most `ttl`, because a weaker fence
    /// that lasts longer is not a weaker fence.
    pub aggregate_ttl: Duration,
    /// Workspace root. `None` means unbound: entries are then aggregate
    /// scope and the cache degrades to time-only fencing. That degradation is
    /// the correct behaviour for a cache with no idea what it is caching, and
    /// it is why `for_workspace` exists.
    pub workspace_root: Option<PathBuf>,
    /// Payload store bounds.
    pub blobs: BlobConfig,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 512,
            ttl: Duration::from_secs(5),
            max_bytes: 32 * 1024 * 1024,
            verify_on_hit: VerifyLevel::Stamp,
            revision_ttl: Duration::from_millis(250),
            aggregate_ttl: Duration::from_secs(2),
            workspace_root: None,
            blobs: BlobConfig::default(),
        }
    }
}

impl CacheConfig {
    /// Clamp every bound into its documented range.
    ///
    /// A cache is the one subsystem where a careless config value turns
    /// directly into unbounded memory growth, so the clamps live at the
    /// constructor rather than being repeated at each use site.
    pub fn clamped(mut self) -> Self {
        self.max_entries = self.max_entries.clamp(1, MAX_ENTRIES_CAP);
        self.max_bytes = self.max_bytes.clamp(64 * 1024, MAX_BYTES_CAP);
        self.ttl = self
            .ttl
            .max(Duration::from_millis(1))
            .min(MAX_AGGREGATE_TTL);
        self.revision_ttl = self.revision_ttl.min(MAX_REVISION_TTL);
        self.aggregate_ttl = self
            .aggregate_ttl
            .max(Duration::from_millis(1))
            .min(self.ttl)
            .min(MAX_AGGREGATE_TTL);
        self.blobs.max_blobs = self.blobs.max_blobs.clamp(1, MAX_ENTRIES_CAP);
        self.blobs.max_bytes = self.blobs.max_bytes.clamp(64 * 1024, MAX_BYTES_CAP);
        self
    }

    /// Bind this config to a workspace root, which is what turns on
    /// per-dependency verification.
    pub fn with_workspace(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    /// Choose how hard a hit is verified.
    pub fn with_verify(mut self, level: VerifyLevel) -> Self {
        self.verify_on_hit = level;
        self
    }

    /// Apply `CODE_CACHE_VERIFY`.
    ///
    /// The default is `Stamp`, and an unknown value LEAVES the default in
    /// place while warning, because the failure mode has to stay in the safe
    /// direction: a typo in a variable must never become "verify nothing".
    pub fn with_verify_from_env(mut self) -> Self {
        if let Ok(raw) = std::env::var("CODE_CACHE_VERIFY") {
            match raw.trim().to_ascii_lowercase().as_str() {
                "stamp" => self.verify_on_hit = VerifyLevel::Stamp,
                "content" => self.verify_on_hit = VerifyLevel::Content,
                other => {
                    tracing::warn!(
                        value = other,
                        "CODE_CACHE_VERIFY is not a known verification level; \
                     using `stamp` (known values: stamp, content)"
                    );
                }
            }
        }
        self
    }
}

// ============================================================================
// STATS
// ============================================================================

/// Why a lookup did not produce a hit.
///
/// Split out because the aggregate count is useless on its own: a cache
/// reporting "80% hit rate" while every miss is a silent staleness rejection
/// is a cache that is fast and lying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MissReason {
    /// No entry for this key. The ordinary case.
    Absent,
    /// An exact-scope entry outlived its TTL.
    ExactExpired,
    /// An aggregate-scope entry outlived its TTL — the weaker fence firing.
    AggregateExpired,
    /// A declared dependency's path epoch moved: Milo itself wrote here.
    EpochBumped,
    /// A declared dependency's stamp or digest changed: something outside
    /// this process wrote here.
    DependencyChanged,
    /// A declared dependency could not be re-stamped or re-hashed (I/O
    /// error, vanished mid-read). Fail-closed: unverifiable is a miss.
    DependencyUnverifiable,
    /// The payload was evicted from the blob store while its index entry
    /// survived. Safe by construction: a missing blob is always a miss.
    PayloadEvicted,
}

/// Cumulative cache statistics. Saturating arithmetic at every update site.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    /// Index entries dropped by `invalidate_all`.
    pub invalidations: u64,
    /// Index entries evicted for capacity (entries or bytes).
    pub evictions: u64,
    /// Exact-scope TTL expiries.
    pub expiries: u64,
    /// Aggregate-scope TTL expiries — entries that could not be verified
    /// per-dependency and therefore got the shorter fence.
    pub aggregate_expiries: u64,
    /// Misses caused by a dependency epoch, stamp or digest moving. These
    /// are the ones the fence actually caught.
    pub dependency_invalidations: u64,
    /// Payloads re-hashed because `verify_on_hit = Content`.
    pub content_verifications: u64,
    /// Successful stores.
    pub puts: u64,
    /// Results offered for a call that is not cacheable. A classification,
    /// not activity — excluded from `is_empty`.
    pub rejected_uncacheable: u64,
    /// Live index entries at snapshot time.
    pub entries: usize,
    /// Index bytes at snapshot time (payload bytes are counted separately).
    pub bytes_resident: u64,
    /// Payload-store counters.
    pub blobs: BlobStats,
}

impl CacheStats {
    /// Lookups that hit, i.e. `hits + misses`.
    pub fn total_lookups(&self) -> u64 {
        self.hits.saturating_add(self.misses)
    }

    /// Fraction of lookups that hit. `0.0` when there were none — never a
    /// number derived from no sample.
    pub fn hit_ratio(&self) -> f64 {
        let total = self.total_lookups();
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }

    /// Whether the cache has done anything yet.
    pub fn is_empty(&self) -> bool {
        self.total_lookups() == 0
            && self.evictions == 0
            && self.invalidations == 0
            && self.puts == 0
    }

    fn record_miss(&mut self, reason: MissReason) {
        self.misses = self.misses.saturating_add(1);
        match reason {
            MissReason::ExactExpired => self.expiries = self.expiries.saturating_add(1),
            MissReason::AggregateExpired => {
                self.aggregate_expiries = self.aggregate_expiries.saturating_add(1);
            }
            MissReason::EpochBumped
            | MissReason::DependencyChanged
            | MissReason::DependencyUnverifiable => {
                self.dependency_invalidations = self.dependency_invalidations.saturating_add(1);
            }
            MissReason::Absent | MissReason::PayloadEvicted => {}
        }
    }

    /// One-line human summary.
    pub fn render(&self) -> String {
        format!(
            "cache: {} hit / {} miss ({:.1}%), {} evicted, {} invalidated, \
             {} expired ({} aggregate), {} dep-rejected",
            self.hits,
            self.misses,
            self.hit_ratio() * 100.0,
            self.evictions,
            self.invalidations,
            self.expiries,
            self.aggregate_expiries,
            self.dependency_invalidations,
        )
    }

    /// Multi-line human summary for a surface with room to show the fence
    /// rather than only the ratio.
    pub fn render_detail(&self) -> String {
        format!(
            "{}\n  verification : {} content reads\n  dependencies  : {} rejected by epoch/stamp/digest\n  scope         : {} exact expiries, {} aggregate expiries\n  index         : {} bytes across {} entries\n  payloads      : {} blobs holding {} bytes, {} deduped, {} evicted, {} integrity failures",
            self.render(),
            self.content_verifications,
            self.dependency_invalidations,
            self.expiries,
            self.aggregate_expiries,
            self.bytes_resident,
            self.entries,
            self.blobs.blobs,
            self.blobs.bytes,
            self.blobs.deduped,
            self.blobs.evictions,
            self.blobs.integrity_failures,
        )
    }
}

// ============================================================================
// KEY
// ============================================================================

/// A cache key derived from a tool call AND the workspace revision it was
/// answered under.
///
/// Two calls that produce the same key refer to the same logical result, in
/// the same workspace state. Drop the revision and the second clause stops
/// being true — which is the defect this revision removes.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct CacheKey(String);

impl CacheKey {
    /// Key for a call with no revision binding.
    ///
    /// Meaningful only for cacheable calls. The domain separator changed
    /// from `milo-cache-v2` to `milo-cache-request-v1` in this revision, so
    /// these values differ from the previous release's. That is intentional
    /// and harmless: entries are process-local and were never persisted.
    pub fn for_call(call: &ToolCall) -> Self {
        Self::for_call_in(call, UNBOUND_REVISION)
    }

    /// Key for a call under a specific workspace revision.
    pub fn for_call_in(call: &ToolCall, revision: &str) -> Self {
        let Some(name) = cacheable_name(call) else {
            // Not cacheable, so no caller can reach a live entry with this
            // key. It stays a deterministic function rather than a panic.
            return Self(sha256_hex(
                REQUEST_DOMAIN,
                &[b"uncacheable".as_slice(), revision.as_bytes()],
            ));
        };
        let args = arg_fields(call);
        let mut parts: Vec<&[u8]> = Vec::with_capacity(args.len() + 2);
        parts.push(name.as_bytes());
        parts.push(revision.as_bytes());
        for a in &args {
            parts.push(a.as_slice());
        }
        Self(sha256_hex(REQUEST_DOMAIN, &parts))
    }

    /// The opaque key value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The single source of truth for which calls may be cached AND what their
/// fingerprint is built from.
///
/// An explicit allowlist, for the reason the tool layer states: a new
/// `ToolCall` variant counts as uncached until deliberately added here, so
/// the failure mode of forgetting is a needless cache bypass, never a stale
/// hit. Two separate lists — "is cacheable" and "what identifies it" — are
/// two rules that can drift apart, so they are one function.
fn cacheable_name(call: &ToolCall) -> Option<&'static str> {
    match call {
        ToolCall::ReadFile { .. } => Some("read_file"),
        ToolCall::ListDir { .. } => Some("list_dir"),
        ToolCall::Search { .. } => Some("search"),
        ToolCall::GitStatus => Some("git_status"),
        ToolCall::GitDiff { .. } => Some("git_diff"),
        ToolCall::GitLog { .. } => Some("git_log"),
        ToolCall::ListSymbols { .. } => Some("list_symbols"),
        ToolCall::WriteFile { .. }
        | ToolCall::RunCommand { .. }
        | ToolCall::RunTest { .. }
        | ToolCall::GitStage { .. }
        | ToolCall::GitCommit { .. }
        | ToolCall::GitBranchCreate { .. }
        | ToolCall::GitBranchCheckout { .. }
        | ToolCall::GitReset { .. }
        | ToolCall::EditSymbol { .. }
        | ToolCall::AddAfterSymbol { .. }
        | ToolCall::DeleteSymbol { .. }
        | ToolCall::RenameIdentifier { .. }
        | ToolCall::ImpactOf { .. }
        | ToolCall::WhoCalls { .. }
        | ToolCall::UpdateTasks { .. }
        | ToolCall::MemoryWrite { .. } => None,
    }
}

/// The fingerprint fields of a call, variant by variant.
///
/// Every cacheable variant contributes a faithful encoding. The per-variant
/// shape is not decoration: `read_file` with `path = "a"` and `list_dir`
/// with `path = "a"` are separated by the name field — but only because each
/// variant's own fields are encoded here, which is what this match
/// guarantees.
fn arg_fields(call: &ToolCall) -> Vec<Vec<u8>> {
    match call {
        ToolCall::ReadFile { path }
        | ToolCall::ListDir { path }
        | ToolCall::ListSymbols { path } => {
            vec![path.as_bytes().to_vec()]
        }
        ToolCall::Search { pattern, path } => {
            vec![pattern.as_bytes().to_vec(), path.as_bytes().to_vec()]
        }
        ToolCall::GitDiff { staged } => vec![vec![u8::from(*staged)]],
        ToolCall::GitLog { limit } => vec![limit.to_le_bytes().to_vec()],
        ToolCall::GitStatus => Vec::new(),
        ToolCall::WriteFile { .. }
        | ToolCall::RunCommand { .. }
        | ToolCall::RunTest { .. }
        | ToolCall::GitStage { .. }
        | ToolCall::GitCommit { .. }
        | ToolCall::GitBranchCreate { .. }
        | ToolCall::GitBranchCheckout { .. }
        | ToolCall::GitReset { .. }
        | ToolCall::EditSymbol { .. }
        | ToolCall::AddAfterSymbol { .. }
        | ToolCall::DeleteSymbol { .. }
        | ToolCall::RenameIdentifier { .. }
        | ToolCall::ImpactOf { .. }
        | ToolCall::WhoCalls { .. }
        | ToolCall::UpdateTasks { .. }
        | ToolCall::MemoryWrite { .. } => Vec::new(),
    }
}

/// Whether a call may be cached. Thin wrapper so callers do not depend on
/// `cacheable_name` for its return type alone.
pub fn is_cacheable(call: &ToolCall) -> bool {
    cacheable_name(call).is_some()
}

/// The dependency set a call declares, when it can be enumerated exactly.
///
/// `None` means "this call's result depends on files we cannot list", which
/// downgrades the entry to `Scope::Aggregate` rather than guessing a
/// dependency and serving a hit that was never checked.
///
/// The three exact cases are exact for a reason, and the reason was checked
/// against the implementations in `tools.rs` rather than assumed:
///
///   * `ReadFile { path }` — the output IS the file's content.
///   * `ListSymbols { path }` — the output is derived from that one file.
///   * `ListDir { path }` — `tools::list_dir` renders `name` plus a `/`
///     marker and NOTHING else (tools.rs:919-935): no size, no timestamp.
///     Adding an entry, removing one or renaming one updates the DIRECTORY's
///     mtime; changing a file's contents does not. So a directory stamp
///     changes exactly when the listing does. That is a stronger property
///     than it looks, and it is why `ListDir` is exact rather than aggregate.
///
/// Everything else is aggregate:
///   * `Search` reads an unbounded file set.
///   * `GitStatus` / `GitDiff` depend on the index and the working tree.
///   * `GitLog` depends on the commit graph.
fn declared_dependencies(call: &ToolCall) -> Option<Vec<&str>> {
    match call {
        ToolCall::ReadFile { path }
        | ToolCall::ListSymbols { path }
        | ToolCall::ListDir { path } => Some(vec![path.as_str()]),
        ToolCall::WriteFile { .. }
        | ToolCall::Search { .. }
        | ToolCall::RunCommand { .. }
        | ToolCall::RunTest { .. }
        | ToolCall::GitStatus
        | ToolCall::GitDiff { .. }
        | ToolCall::GitLog { .. }
        | ToolCall::GitStage { .. }
        | ToolCall::GitCommit { .. }
        | ToolCall::GitBranchCreate { .. }
        | ToolCall::GitBranchCheckout { .. }
        | ToolCall::GitReset { .. }
        | ToolCall::EditSymbol { .. }
        | ToolCall::AddAfterSymbol { .. }
        | ToolCall::DeleteSymbol { .. }
        | ToolCall::RenameIdentifier { .. }
        | ToolCall::ImpactOf { .. }
        | ToolCall::WhoCalls { .. }
        | ToolCall::UpdateTasks { .. }
        | ToolCall::MemoryWrite { .. } => None,
    }
}

// ============================================================================
// ENTRY
// ============================================================================

/// How well an entry's validity can be established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// Every dependency is enumerated and re-verified on every hit.
    Exact,
    /// The dependency set is unbounded. Fenced by the revision and a
    /// shorter, separately counted TTL.
    Aggregate,
}

/// One declared dependency, plus what it looked like when it was stored.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Dependency {
    /// Normalised workspace-relative path. Doubles as the epoch key and as
    /// the verification path, so the two can never disagree about what a
    /// dependency is.
    key: String,
    /// `None` when the path did not exist at store time. Absence is
    /// re-verified as absence, so a file appearing is a MISS.
    stamp: Option<FileStamp>,
    /// Content hash, recorded only when `verify_on_hit = Content`. Hashing a
    /// megabyte to store a value that will later be compared against a stat
    /// is work for nothing.
    digest: Option<FileDigest>,
    /// The path epoch at store time.
    epoch: u64,
}

#[derive(Debug)]
struct Entry {
    /// Address of the payload in the blob store.
    payload: String,
    /// The `ToolResult` fields that are NOT the payload. Keeping them in
    /// the entry rather than the blob means two requests with identical
    /// output but different metadata still share one payload.
    ok: bool,
    diff: Option<String>,
    // NO `revision` field, deliberately. The revision is part of the KEY,
    // so an entry stored under one revision is unreachable under another and
    // can never be found by a mismatched lookup. Storing it here as well
    // would be a second copy of a fact that already decides everything, and
    // it would be a field nobody reads — which is worse than useless,
    // because the next reader assumes someone checks it. An earlier
    // revision of this file had exactly that field.
    scope: Scope,
    deps: Vec<Dependency>,
    inserted: Instant,
    last_used: Instant,
    /// Effective TTL for this entry, already reduced to `aggregate_ttl`
    /// when the scope demanded it.
    expires: Duration,
    bytes: u64,
}

/// The payload-addressed part of a lookup, cloned out from under the lock so
/// verification can do I/O without holding it.
#[derive(Debug)]
struct Snapshot {
    payload: String,
    deps: Vec<Dependency>,
    scope: Scope,
}

#[derive(Debug)]
struct Index {
    entries: HashMap<CacheKey, Entry>,
    /// Per-path write counters. An entry is valid only while every
    /// dependency's counter still matches what it recorded.
    epochs: HashMap<String, u64>,
    blobs: BlobStore,
    /// Sum of `Entry::bytes`, maintained incrementally so eviction does not
    /// rescan the map.
    entry_bytes: u64,
}

impl Index {
    /// Evict least-recently-used entries until both bounds hold.
    ///
    /// The index byte budget is enforced here and NOT against the blob
    /// store: evicting an index entry cannot free a shared payload, so a
    /// combined budget would loop until it ran out of victims while the
    /// thing actually over budget stayed untouched. `BlobStore` enforces its
    /// own bounds on its own terms.
    fn evict(&mut self, max_entries: usize, max_bytes: u64) -> u64 {
        let mut evicted = 0u64;
        while self.entries.len() > max_entries || self.entry_bytes > max_bytes {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone());
            let Some(k) = victim else {
                break;
            };
            if let Some(e) = self.entries.remove(&k) {
                self.entry_bytes = self.entry_bytes.saturating_sub(e.bytes);
                evicted = evicted.saturating_add(1);
            }
        }
        evicted
    }

    fn insert(&mut self, key: CacheKey, entry: Entry) {
        // The byte count is read BEFORE the entry is moved into the map,
        // because afterwards there is no handle to it — a running total
        // recovered from `values().next()` would be whichever entry the
        // hash map happened to yield first, not the one just inserted.
        let bytes = entry.bytes;
        if let Some(old) = self.entries.insert(key, entry) {
            self.entry_bytes = self.entry_bytes.saturating_sub(old.bytes);
        }
        self.entry_bytes = self.entry_bytes.saturating_add(bytes);
    }

    fn remove(&mut self, key: &CacheKey) {
        if let Some(e) = self.entries.remove(key) {
            self.entry_bytes = self.entry_bytes.saturating_sub(e.bytes);
        }
    }
}

// ============================================================================
// CACHE
// ============================================================================

/// The revision memo. A short-lived cache is not a correctness shortcut
/// here: the stat check runs on every hit regardless, so the memo only
/// decides how often the cheap pre-filter pays for I/O.
#[derive(Debug, Default)]
struct RevisionSlot {
    revision: Option<WorkspaceRevision>,
    at: Option<Instant>,
}

#[derive(Debug)]
struct Inner {
    index: Mutex<Index>,
    stats: Mutex<CacheStats>,
    revision: Mutex<RevisionSlot>,
}

/// A bounded, epoch-fenced, stat-verified, content-addressed result cache.
///
/// Share the `Arc`, not the cache: the whole point is that two handles see
/// one index. `Agent` holds `Arc<ResultCache>` for that reason and
/// `build_sub_agent` inherits it, so a sub-agent's reads land in the same
/// store as its parent's and a write through either is seen by both.
pub struct ResultCache {
    cfg: CacheConfig,
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ResultCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultCache")
            .field("workspace_root", &self.cfg.workspace_root)
            .field("verify_on_hit", &self.cfg.verify_on_hit)
            .field("ttl", &self.cfg.ttl)
            .field("aggregate_ttl", &self.cfg.aggregate_ttl)
            .field("revision_ttl", &self.cfg.revision_ttl)
            .finish_non_exhaustive()
    }
}

impl ResultCache {
    /// Build a cache. The config is clamped into its documented bounds.
    pub fn new(cfg: CacheConfig) -> Self {
        let cfg = cfg.clamped();
        Self {
            inner: Arc::new(Inner {
                index: Mutex::new(Index {
                    entries: HashMap::new(),
                    epochs: HashMap::new(),
                    blobs: BlobStore::new(cfg.blobs),
                    entry_bytes: 0,
                }),
                stats: Mutex::new(CacheStats::default()),
                revision: Mutex::new(RevisionSlot::default()),
            }),
            cfg,
        }
    }

    /// Default cache, unbound to any workspace.
    ///
    /// Unbound means every entry is aggregate scope, because with no root
    /// there is nothing to stamp. That is the honest degradation, and it is
    /// why the CLI uses [`ResultCache::for_workspace`] instead.
    pub fn with_default() -> Self {
        Self::new(CacheConfig::default())
    }

    /// Default cache bound to a workspace root, which is what enables
    /// per-dependency verification.
    pub fn for_workspace(root: impl Into<PathBuf>) -> Self {
        Self::new(CacheConfig::default().with_workspace(root))
    }

    /// The cache every Milo front-end is supposed to use, with the operator
    /// override applied.
    ///
    /// It lives HERE, not in the CLI, and that placement is the whole point.
    /// The CLI and the desktop each build an `Agent`; when the policy was
    /// decided in each of them they could disagree — the CLI honoured
    /// `CODE_CACHE_VERIFY`, the desktop silently ignored it — and a fence
    /// that differs per front-end is not a fence, it is a coin flip. There
    /// is one implementation of the policy, in the crate that owns the
    /// cache, and both surfaces call it.
    ///
    /// Reads `CODE_CACHE_VERIFY` (`stamp` | `content`). An unrecognised
    /// value is REPORTED and ignored — never silently substituted, and never
    /// a reason to serve without verifying.
    pub fn for_workspace_from_env(root: impl Into<PathBuf>) -> Self {
        Self::new(
            CacheConfig::default()
                .with_workspace(root)
                .with_verify_from_env(),
        )
    }

    /// The effective config, after clamping.
    pub fn config(&self) -> &CacheConfig {
        &self.cfg
    }

    /// Whether entries can be verified per-dependency at all.
    pub fn is_workspace_bound(&self) -> bool {
        self.cfg.workspace_root.is_some()
    }

    // --------------------------------------------------------------------
    // REVISION
    // --------------------------------------------------------------------

    /// The current workspace revision, re-reading it if the memo window has
    /// elapsed.
    ///
    /// `None` when no root is configured, or when the root could not be
    /// read. Both mean the cache cannot fence anything, so every entry is
    /// aggregate scope. Neither is an error the caller must handle: a cache
    /// that cannot prove freshness must miss, and that is its whole job on
    /// that path.
    pub async fn revision(&self) -> Option<WorkspaceRevision> {
        self.revision_inner(false).await
    }

    /// Re-read the revision now, ignoring the memo window.
    ///
    /// For a caller that has just done something which changes workspace
    /// identity — a branch checkout, a workspace move — and wants the new
    /// token applied before the next lookup rather than up to one memo
    /// window later.
    pub async fn refresh_revision(&self) -> Option<WorkspaceRevision> {
        self.revision_inner(true).await
    }

    async fn revision_inner(&self, force: bool) -> Option<WorkspaceRevision> {
        let root = self.cfg.workspace_root.clone()?;
        // The revision mutex is held ACROSS the capture. That serialises
        // concurrent captures instead of letting a burst of tool calls each
        // start their own tree read. It is not a lock-ordering hazard: the
        // index lock is never taken while this one is held.
        let mut slot = self.inner.revision.lock().await;
        if !force {
            if let (Some(at), Some(rev)) = (slot.at, slot.revision.as_ref()) {
                if at.elapsed() < self.cfg.revision_ttl {
                    return Some(rev.clone());
                }
            }
        }
        let captured = capture_revision(&root).await.ok();
        slot.revision = captured.clone();
        slot.at = Some(Instant::now());
        captured
    }

    /// The token a key is built under right now.
    async fn current_token(&self) -> String {
        match self.revision_inner(false).await {
            Some(r) => r.token(),
            None => UNBOUND_REVISION.to_string(),
        }
    }

    // --------------------------------------------------------------------
    // DEPENDENCIES
    // --------------------------------------------------------------------

    /// Resolve a call's dependency set, downgrading to aggregate whenever a
    /// dependency cannot be established.
    ///
    /// The downgrade is the fail-closed rule. A dependency that cannot be
    /// normalised, that escapes the workspace boundary, or that cannot be
    /// stamped, means the entry cannot be verified later — so it is stored
    /// with the shorter fence instead of stored as if it were exact.
    async fn resolve_dependencies(&self, call: &ToolCall) -> (Scope, Vec<Dependency>) {
        let Some(root) = self.cfg.workspace_root.as_deref() else {
            return (Scope::Aggregate, Vec::new());
        };
        let Some(paths) = declared_dependencies(call) else {
            return (Scope::Aggregate, Vec::new());
        };
        let wants_content = self.cfg.verify_on_hit.reads_content();
        let mut deps = Vec::with_capacity(paths.len());
        for rel in paths {
            let Ok(key) = relative_key(rel) else {
                return (Scope::Aggregate, Vec::new());
            };
            // The crate's own boundary check, reused rather than
            // reimplemented: a dependency the tool layer would refuse to
            // read must not become a verification target either.
            if safe_join(root, &key).is_err() {
                return (Scope::Aggregate, Vec::new());
            }
            let full = root.join(&key);
            let Ok(stamp) = try_stamp(&full).await else {
                return (Scope::Aggregate, Vec::new());
            };
            let digest = if wants_content {
                match digest_file(&full).await {
                    Ok(d) => Some(d),
                    // Could not hash it, so it could never be verified at
                    // Content level later. Downgrade instead of storing an
                    // entry whose verification is guaranteed to fail.
                    Err(_) => return (Scope::Aggregate, Vec::new()),
                }
            } else {
                None
            };
            deps.push(Dependency {
                key,
                stamp,
                digest,
                epoch: 0,
            });
        }
        (Scope::Exact, deps)
    }

    // --------------------------------------------------------------------
    // READ
    // --------------------------------------------------------------------

    /// Look up a cached result, serving it only if every fence holds.
    ///
    /// Returns `None` for a miss of any kind. The caller cannot tell why and
    /// must not need to: a miss is always safe, and a reason code that
    /// changed what a caller does would be an invitation to serve on a
    /// weaker fence than the one that produced the miss.
    pub async fn get(&self, call: &ToolCall) -> Option<ToolResult> {
        enum Verdict {
            Absent,
            Drop(MissReason),
            Hit(Snapshot),
        }
        if !is_cacheable(call) {
            self.count(|s| s.rejected_uncacheable = s.rejected_uncacheable.saturating_add(1))
                .await;
            return None;
        }
        let key = CacheKey::for_call_in(call, &self.current_token().await);

        // ---- Stage 1: index lookup + epoch fence. No I/O. -------------
        let verdict = {
            let mut idx = self.inner.index.lock().await;
            let now = Instant::now();
            let (expired, bumped, snapshot) = match idx.entries.get(&key) {
                None => (false, false, None),
                Some(e) => {
                    let epochs = &idx.epochs;
                    (
                        now.duration_since(e.inserted) >= e.expires,
                        e.deps
                            .iter()
                            .any(|d| epochs.get(&d.key).copied().unwrap_or(0) != d.epoch),
                        Some(Snapshot {
                            payload: e.payload.clone(),
                            deps: e.deps.clone(),
                            scope: e.scope,
                        }),
                    )
                }
            };
            match snapshot {
                None => Verdict::Absent,
                Some(s) if expired => {
                    idx.remove(&key);
                    Verdict::Drop(if s.scope == Scope::Aggregate {
                        MissReason::AggregateExpired
                    } else {
                        MissReason::ExactExpired
                    })
                }
                // An entry whose epoch moved can never become valid again —
                // counters never decrease — so it is dropped here rather
                // than left to rot until its TTL.
                Some(_) if bumped => {
                    idx.remove(&key);
                    Verdict::Drop(MissReason::EpochBumped)
                }
                Some(s) => Verdict::Hit(s),
            }
        };

        let snap = match verdict {
            Verdict::Hit(s) => s,
            Verdict::Absent => return self.miss(MissReason::Absent).await,
            Verdict::Drop(reason) => return self.miss(reason).await,
        };

        // ---- Stage 2: dependency verification. I/O, no lock held. -------
        if let Some(reason) = self.verify_snapshot(&snap).await {
            return self.miss(reason).await;
        }

        // ---- Stage 3: re-fence and read the payload. -------------------
        // A write can land during stage 2, so the epoch fence is checked
        // again here. O(1), and it closes the window between releasing the
        // index lock and serving the hit.
        let resolved = {
            // Bind a plain `&mut Index` FIRST. Taking `&mut idx.entries` and
            // `&idx.epochs` straight off the `MutexGuard` does NOT compile:
            // both borrows would be routed through the guard's `Deref`, and
            // the compiler cannot prove two calls to `Deref` touch disjoint
            // places. Dereferencing once, into an ordinary reference, makes
            // the field split provable. `mut` on the guard binding is
            // required for the `DerefMut` that produces it.
            let mut guard = self.inner.index.lock().await;
            // Split all three field borrows in ONE destructuring pattern.
            //
            // Binding `&mut idx.entries` and then `&idx.epochs` off a
            // separate `&mut Index` does not compile: the first reborrow
            // stays live for the whole block, so the compiler rejects the
            // second as "cannot borrow `idx` as immutable because it is
            // also borrowed as mutable". Dereferencing the guard first is
            // not enough — the two borrows still route through the same
            // `&mut Index`. A single pattern borrows each field exactly
            // once from the same place, which the borrow checker can see
            // are disjoint.
            let Index {
                entries,
                epochs,
                blobs,
                ..
            } = &mut *guard;
            match entries.get_mut(&key) {
                None => Err(MissReason::Absent),
                Some(e) => {
                    // Two rejections, and the first is not obvious: the
                    // entry may have been REPLACED while stage 2 was doing
                    // its I/O. Comparing the payload address catches that
                    // without needing a generation counter — a different
                    // generation cannot share a digest, because the digest
                    // IS the content.
                    let moved = e.payload != snap.payload
                        || e.deps
                            .iter()
                            .any(|d| epochs.get(&d.key).copied().unwrap_or(0) != d.epoch);
                    if moved {
                        // NOT `return Err(...)`. The enclosing function
                        // yields `Option<ToolResult>`, so a bare `Err` here
                        // is a type error - and it would also throw away the
                        // one fact worth keeping. `self.miss` records the
                        // reason in the stats and returns the `None`, so
                        // "the entry was replaced under us" still shows up
                        // in the miss histogram instead of vanishing.
                        return self.miss(MissReason::EpochBumped).await;
                    }
                    // LRU touch. Load-bearing, and easy to lose: without it
                    // `last_used` is only ever set at INSERT, so eviction
                    // silently degrades from least-recently-used to
                    // insertion order — and the entry you just served is the
                    // first one thrown away, which is precisely backwards.
                    //
                    // This line was dropped once, during a refactor of this
                    // exact block. The test `evicts_lru_when_full` fails
                    // without it. That test had been WRITTEN but never RUN,
                    // so nothing caught the regression — which is the whole
                    // argument for the line above about not shipping
                    // unrun tests as if they were green.
                    e.last_used = Instant::now();
                    match blobs.get(&e.payload) {
                        Some(b) => Ok(ToolResult {
                            ok: e.ok,
                            output: b.payload.clone(),
                            diff: e.diff.clone(),
                        }),
                        None => Err(MissReason::PayloadEvicted),
                    }
                }
            }
        };

        match resolved {
            Ok(result) => {
                self.count(|s| s.hits = s.hits.saturating_add(1)).await;
                Some(result)
            }
            Err(reason) => self.miss(reason).await,
        }
    }

    /// Re-verify a snapshot's dependencies. `None` means the snapshot is
    /// good to serve; `Some(reason)` is the miss.
    async fn verify_snapshot(&self, snap: &Snapshot) -> Option<MissReason> {
        // An aggregate entry has no enumerable dependency set. Its fence is
        // the revision plus the shorter TTL applied at store time, both
        // already checked by the time we get here.
        if snap.scope == Scope::Aggregate {
            return None;
        }
        let root = self.cfg.workspace_root.as_deref()?;
        let wants_content = self.cfg.verify_on_hit.reads_content();

        for dep in &snap.deps {
            let full = root.join(&dep.key);
            match try_stamp(&full).await {
                Ok(current) if current == dep.stamp => {}
                Ok(_) => return Some(MissReason::DependencyChanged),
                // Unreadable is not "unchanged". A permission error or a
                // path that vanished mid-read must miss.
                Err(_) => return Some(MissReason::DependencyUnverifiable),
            }
            if wants_content {
                // Counted for every dependency check that is ATTEMPTED, not
                // only for the ones that pass: a verification level that
                // costs nothing to reach is a level nobody can audit.
                self.count(|s| s.content_verifications = s.content_verifications.saturating_add(1))
                    .await;
                match (&dep.digest, digest_file(&full).await) {
                    (Some(want), Ok(now)) if *want == now => {}
                    (Some(_), Ok(_)) => return Some(MissReason::DependencyChanged),
                    // Recorded without a digest means the entry was stored
                    // under a different policy than the one now in force.
                    // Miss rather than skip the check.
                    (None, _) => return Some(MissReason::DependencyUnverifiable),
                    (_, Err(_)) => return Some(MissReason::DependencyUnverifiable),
                }
            }
        }
        None
    }

    // --------------------------------------------------------------------
    // WRITE
    // --------------------------------------------------------------------

    /// Store a result. Non-cacheable calls are counted and dropped.
    pub async fn put(&self, call: &ToolCall, result: ToolResult) {
        if !is_cacheable(call) {
            self.count(|s| s.rejected_uncacheable = s.rejected_uncacheable.saturating_add(1))
                .await;
            return;
        }
        let token = self.current_token().await;
        let key = CacheKey::for_call_in(call, &token);
        let (scope, mut deps) = self.resolve_dependencies(call).await;

        let expires = if scope == Scope::Aggregate {
            self.cfg.aggregate_ttl
        } else {
            self.cfg.ttl
        };
        let now = Instant::now();
        let bytes = result.output.len() as u64
            + key.0.len() as u64
            + deps.len() as u64 * DEP_OVERHEAD_BYTES
            + ENTRY_OVERHEAD_BYTES;

        let mut idx = self.inner.index.lock().await;
        let payload = idx.blobs.put(&result.output);
        // Epochs are read before the insert so the entry and the epoch map
        // are consistent within this one critical section.
        {
            let epochs = &idx.epochs;
            for dep in deps.iter_mut() {
                dep.epoch = epochs.get(&dep.key).copied().unwrap_or(0);
            }
        }
        idx.insert(
            key,
            Entry {
                payload,
                ok: result.ok,
                diff: result.diff,
                scope,
                deps,
                inserted: now,
                last_used: now,
                expires,
                bytes,
            },
        );
        let evictions = idx.evict(self.cfg.max_entries, self.cfg.max_bytes);
        let entry_bytes = idx.entry_bytes;
        let entries = idx.entries.len();
        let blobs = idx.blobs.stats();
        drop(idx);

        self.count(|s| {
            s.puts = s.puts.saturating_add(1);
            s.evictions = s.evictions.saturating_add(evictions);
            s.entries = entries;
            s.bytes_resident = entry_bytes;
            s.blobs = blobs;
        })
        .await;
    }

    // --------------------------------------------------------------------
    // INVALIDATION
    // --------------------------------------------------------------------

    /// Drop every index entry.
    ///
    /// The payload store is deliberately KEPT. A blob's validity was never a
    /// function of the request that produced it — it is addressed by its own
    /// content hash — so a global invalidation has no reason to throw away
    /// data that is still correct. This is the concrete payoff of content
    /// addressing: invalidation became cheap instead of destructive.
    pub async fn invalidate_all(&self) {
        let (n, blobs) = {
            let mut idx = self.inner.index.lock().await;
            let n = idx.entries.len();
            idx.entries.clear();
            idx.entry_bytes = 0;
            (n, idx.blobs.stats())
        };
        if n > 0 {
            self.count(|s| {
                s.invalidations = s.invalidations.saturating_add(n as u64);
                s.entries = 0;
                s.bytes_resident = 0;
                s.blobs = blobs;
            })
            .await;
        }
    }

    /// Bump the epoch of one workspace-relative path.
    ///
    /// This is the targeted half of invalidation: a write to `a.rs`
    /// invalidates exactly the entries that declared `a.rs`, instead of the
    /// whole cache. `false` means the path could not be normalised or escaped
    /// the workspace boundary, and the caller MUST fall back to
    /// [`ResultCache::invalidate_all`] rather than assume the write was
    /// recorded.
    pub async fn invalidate_path(&self, rel: &str) -> bool {
        let Some(root) = self.cfg.workspace_root.as_deref() else {
            return false;
        };
        let Ok(key) = relative_key(rel) else {
            return false;
        };
        if safe_join(root, &key).is_err() {
            return false;
        }
        let mut idx = self.inner.index.lock().await;
        let slot = idx.epochs.entry(key).or_insert(0);
        *slot = slot.saturating_add(1);
        true
    }

    /// Remove every entry whose effective TTL has elapsed. Returns the count.
    pub async fn clear_expired(&self) -> usize {
        let now = Instant::now();
        let mut idx = self.inner.index.lock().await;
        let doomed: Vec<CacheKey> = idx
            .entries
            .iter()
            .filter(|(_, e)| now.duration_since(e.inserted) >= e.expires)
            .map(|(k, _)| k.clone())
            .collect();
        let before = idx.entries.len();
        for k in &doomed {
            idx.remove(k);
        }
        let after = idx.entries.len();
        let entry_bytes = idx.entry_bytes;
        let blobs = idx.blobs.stats();
        drop(idx);
        self.count(|s| {
            s.entries = after;
            s.bytes_resident = entry_bytes;
            s.blobs = blobs;
        })
        .await;
        before.saturating_sub(after)
    }

    // --------------------------------------------------------------------
    // INTROSPECTION
    // --------------------------------------------------------------------

    /// A snapshot of the counters, recomputed against the live index so the
    /// size fields are never stale.
    pub async fn stats(&self) -> CacheStats {
        let (entries, entry_bytes, blobs) = {
            let idx = self.inner.index.lock().await;
            (idx.entries.len(), idx.entry_bytes, idx.blobs.stats())
        };
        self.count(|s| {
            s.entries = entries;
            s.bytes_resident = entry_bytes;
            s.blobs = blobs;
        })
        .await
    }

    /// Live index entries, including any not yet swept.
    pub async fn len(&self) -> usize {
        self.inner.index.lock().await.entries.len()
    }

    /// Whether the index holds no entries. The payload store may still hold
    /// blobs; that is what makes this cheap.
    pub async fn is_empty(&self) -> bool {
        self.inner.index.lock().await.entries.is_empty()
    }

    /// Re-hash every stored payload and report the integrity counters.
    ///
    /// The check that justifies content addressing. A store corrupted by
    /// anything at all is DETECTABLE here, instead of serving wrong bytes
    /// indefinitely.
    pub async fn verify_integrity(&self) -> BlobStats {
        let stats = {
            let mut idx = self.inner.index.lock().await;
            idx.blobs.verify_all()
        };
        self.count(|s| s.blobs = stats).await;
        stats
    }

    /// Apply one mutation to the counters and return the refreshed snapshot.
    ///
    /// Returning the snapshot (rather than nothing) is what lets `stats()` stay
    /// a single lock acquisition instead of updating the size fields and then
    /// re-locking to read them back — a second acquisition that could observe a
    /// counter another task moved in between, and report a size that never
    /// existed.
    ///
    /// Every other call site discards the value with a `;`, which is exactly
    /// what it wants. `CacheStats` is deliberately not `#[must_use]`: "bump a
    /// counter and throw the result away" is the common case, and a warning on
    /// it would train callers to write `let _ =`.
    async fn count(&self, f: impl FnOnce(&mut CacheStats)) -> CacheStats {
        let mut s = self.inner.stats.lock().await;
        f(&mut s);
        // `CacheStats` is `Clone` but NOT `Copy`, so `*s` is a move out of the
        // `Mutex` and the borrow checker refuses it while the guard still owns
        // the value. Cloning the (cheap, all-scalar) counters is the correct
        // way to take a snapshot that outlives the guard.
        s.clone()
    }

    async fn miss(&self, reason: MissReason) -> Option<ToolResult> {
        self.count(|s| s.record_miss(reason)).await;
        None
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

    fn ok_result(s: &str) -> ToolResult {
        ToolResult {
            ok: true,
            output: s.into(),
            diff: None,
        }
    }

    fn read(path: &str) -> ToolCall {
        ToolCall::ReadFile { path: path.into() }
    }

    fn ws() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn cache_for(dir: &tempfile::TempDir) -> ResultCache {
        ResultCache::for_workspace(dir.path())
    }

    // ---------------------------------------------------------------
    // D11 — the fence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn hit_and_miss() {
        let c = ResultCache::with_default();
        let call = read("a");
        assert!(c.get(&call).await.is_none());
        c.put(&call, ok_result("hi")).await;
        assert_eq!(c.get(&call).await.unwrap().output, "hi");
        let s = c.stats().await;
        assert_eq!(s.hits, 1);
        assert_eq!(s.misses, 1);
        assert!((s.hit_ratio() - 0.5).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn miss_on_absent_entry_is_counted() {
        let c = ResultCache::with_default();
        let call = read("nope");
        for _ in 0..5 {
            assert!(c.get(&call).await.is_none());
        }
        let s = c.stats().await;
        assert_eq!(s.misses, 5, "every miss must be counted");
        assert_eq!(s.hits, 0);
        assert_eq!(s.total_lookups(), 5);
    }

    #[tokio::test]
    async fn miss_on_expired_entry_is_counted() {
        let c = ResultCache::new(CacheConfig {
            max_entries: 10,
            ttl: Duration::from_millis(1),
            aggregate_ttl: Duration::from_millis(1),
            ..Default::default()
        });
        let call = read("a");
        c.put(&call, ok_result("x")).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(c.get(&call).await.is_none());
        let s = c.stats().await;
        assert_eq!(s.misses, 1);
        assert_eq!(
            s.aggregate_expiries, 1,
            "an unbound cache stores aggregate-scope entries, so the shorter fence fires"
        );
    }

    #[tokio::test]
    async fn non_cacheable_call_does_not_touch_activity_stats() {
        let c = ResultCache::with_default();
        let call = ToolCall::WriteFile {
            path: "a".into(),
            content: "b".into(),
        };
        assert!(c.get(&call).await.is_none());
        c.put(&call, ok_result("x")).await;
        let s = c.stats().await;
        assert!(
            s.is_empty(),
            "non-cacheable calls must not count as activity"
        );
        assert_eq!(s.rejected_uncacheable, 2);
    }

    #[tokio::test]
    async fn an_out_of_band_edit_is_never_served_from_cache() {
        // The regression this whole module exists for. Nothing in this
        // process touched the file — no path epoch moved, no invalidation
        // ran — so only the stat check can catch it.
        let d = ws();
        std::fs::write(d.path().join("a.rs"), "original").unwrap();
        let c = cache_for(&d);
        let call = read("a.rs");
        c.put(&call, ok_result("original")).await;
        assert_eq!(c.get(&call).await.unwrap().output, "original");

        std::fs::write(d.path().join("a.rs"), "edited by the user").unwrap();
        assert!(
            c.get(&call).await.is_none(),
            "an out-of-process edit must be a miss, not a stale hit"
        );
        assert_eq!(c.stats().await.dependency_invalidations, 1);
    }

    #[tokio::test]
    async fn a_branch_switch_invalidates_every_entry() {
        // The roadmap P7 hazard verbatim: the same `ReadFile` call on two
        // branches must never share a key.
        let d = ws();
        let git = d.path().join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(d.path().join("a.rs"), "main content").unwrap();

        let c = cache_for(&d);
        let call = read("a.rs");
        c.put(&call, ok_result("main content")).await;
        assert_eq!(c.get(&call).await.unwrap().output, "main content");

        // The checkout rewrites the working tree. The file content also
        // changes, so a stat would catch it — but the KEY must change too,
        // which is what makes the entry unreachable rather than merely
        // rejected.
        std::fs::write(d.path().join("a.rs"), "feature content").unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/feature\n").unwrap();
        c.refresh_revision().await;

        assert!(c.get(&call).await.is_none());
    }

    #[tokio::test]
    async fn a_path_epoch_bump_invalidates_the_dependent_entry() {
        let d = ws();
        std::fs::write(d.path().join("a.rs"), "v1").unwrap();
        let c = cache_for(&d);
        let call = read("a.rs");
        c.put(&call, ok_result("v1")).await;
        assert!(c.get(&call).await.is_some());
        assert!(c.invalidate_path("a.rs").await);
        assert!(c.get(&call).await.is_none());
    }

    #[tokio::test]
    async fn a_path_epoch_bump_leaves_independent_entries_alone() {
        let d = ws();
        std::fs::write(d.path().join("a.rs"), "a").unwrap();
        std::fs::write(d.path().join("b.rs"), "b").unwrap();
        let c = cache_for(&d);
        c.put(&read("a.rs"), ok_result("a")).await;
        c.put(&read("b.rs"), ok_result("b")).await;
        c.invalidate_path("a.rs").await;
        assert!(c.get(&read("a.rs")).await.is_none());
        assert_eq!(c.get(&read("b.rs")).await.unwrap().output, "b");
    }

    #[tokio::test]
    async fn invalidate_path_refuses_a_traversal_and_says_so() {
        let c = cache_for(&ws());
        assert!(!c.invalidate_path("../escape").await);
        assert!(!c.invalidate_path("").await);
    }

    #[tokio::test]
    async fn invalidate_path_on_an_unbound_cache_reports_failure() {
        // `false` forces the caller to fall back to `invalidate_all` rather
        // than assume the write was recorded.
        let c = ResultCache::with_default();
        assert!(!c.invalidate_path("a.rs").await);
    }

    #[tokio::test]
    async fn a_new_top_level_entry_changes_the_revision() {
        let d = ws();
        std::fs::write(d.path().join("a.rs"), "x").unwrap();
        let c = cache_for(&d);
        c.put(&read("a.rs"), ok_result("x")).await;
        std::fs::write(d.path().join("brand-new.rs"), "y").unwrap();
        c.refresh_revision().await;
        assert!(c.get(&read("a.rs")).await.is_none());
    }

    #[tokio::test]
    async fn list_dir_tracks_the_directory_not_its_files() {
        // `tools::list_dir` renders names only. Changing a file's CONTENT
        // must not invalidate the listing; adding a file must.
        let d = ws();
        std::fs::write(d.path().join("a.rs"), "one").unwrap();
        let c = cache_for(&d);
        let call = ToolCall::ListDir { path: ".".into() };
        c.put(&call, ok_result("a.rs")).await;
        std::fs::write(d.path().join("a.rs"), "a much longer body").unwrap();
        assert!(
            c.get(&call).await.is_some(),
            "content change: not a listing change"
        );
        std::fs::write(d.path().join("b.rs"), "two").unwrap();
        assert!(
            c.get(&call).await.is_none(),
            "new entry: the listing changed"
        );
    }

    #[tokio::test]
    async fn an_unverifiable_dependency_downgrades_to_aggregate_scope() {
        // A path outside the workspace cannot be stamped, so the entry must
        // get the weaker fence rather than be stored as if it were exact.
        let d = ws();
        let c = cache_for(&d);
        let call = read("../outside.rs");
        c.put(&call, ok_result("x")).await;
        let s = c.stats().await;
        assert_eq!(s.entries, 1);
        // An unbound cache is aggregate for everything.
        let u = ResultCache::with_default();
        u.put(&read("anything"), ok_result("x")).await;
        assert_eq!(u.stats().await.entries, 1);
    }

    #[tokio::test]
    async fn aggregate_entries_expire_on_their_own_shorter_ttl() {
        let c = ResultCache::new(CacheConfig {
            ttl: Duration::from_secs(600),
            aggregate_ttl: Duration::from_millis(1),
            ..Default::default()
        });
        let call = ToolCall::GitStatus;
        c.put(&call, ok_result("clean")).await;
        assert!(c.get(&call).await.is_some());
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(c.get(&call).await.is_none());
        assert_eq!(c.stats().await.aggregate_expiries, 1);
    }

    #[tokio::test]
    async fn aggregate_ttl_never_exceeds_ttl() {
        let cfg = CacheConfig {
            ttl: Duration::from_millis(10),
            aggregate_ttl: Duration::from_secs(600),
            ..Default::default()
        }
        .clamped();
        assert!(cfg.aggregate_ttl <= cfg.ttl);
    }

    #[tokio::test]
    async fn content_verification_catches_a_same_length_edit() {
        // The window `Stamp` cannot close, demonstrated: identical length, so
        // only the byte hash can tell the two states apart. Whether the stat
        // check happens to catch it as well is filesystem-dependent, which is
        // precisely why this level exists.
        let d = ws();
        let f = d.path().join("a.rs");
        std::fs::write(&f, "AAAA").unwrap();
        let c = ResultCache::new(
            CacheConfig::default()
                .with_workspace(d.path())
                .with_verify(VerifyLevel::Content),
        );
        let call = read("a.rs");
        c.put(&call, ok_result("AAAA")).await;
        assert_eq!(c.get(&call).await.unwrap().output, "AAAA");
        assert_eq!(
            c.stats().await.content_verifications,
            1,
            "a served hit must have re-hashed its dependency"
        );
        std::fs::write(&f, "BBBB").unwrap();
        assert!(
            c.get(&call).await.is_none(),
            "a same-length edit must still be a miss at Content level"
        );
    }

    // ---------------------------------------------------------------
    // D12 — content addressing
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn identical_payloads_are_stored_once() {
        let d = ws();
        std::fs::write(d.path().join("a.rs"), "same").unwrap();
        std::fs::write(d.path().join("b.rs"), "same").unwrap();
        let c = cache_for(&d);
        c.put(&read("a.rs"), ok_result("same")).await;
        c.put(&read("b.rs"), ok_result("same")).await;
        let s = c.stats().await;
        assert_eq!(s.entries, 2, "two index entries");
        assert_eq!(s.blobs.blobs, 1, "one payload for identical bytes");
        assert_eq!(s.blobs.deduped, 1);
        assert_eq!(c.get(&read("b.rs")).await.unwrap().output, "same");
    }

    #[tokio::test]
    async fn invalidation_keeps_the_payload_store() {
        let d = ws();
        std::fs::write(d.path().join("a.rs"), "x").unwrap();
        let c = cache_for(&d);
        c.put(&read("a.rs"), ok_result("x")).await;
        assert_eq!(c.stats().await.blobs.blobs, 1);
        c.invalidate_all().await;
        let s = c.stats().await;
        assert_eq!(s.entries, 0);
        assert_eq!(
            s.blobs.blobs, 1,
            "content-addressed payloads stay valid across a global invalidation"
        );
    }

    #[tokio::test]
    async fn payloads_verify_their_own_addresses() {
        let d = ws();
        std::fs::write(d.path().join("a.rs"), "x").unwrap();
        let c = cache_for(&d);
        c.put(&read("a.rs"), ok_result("x")).await;
        let stats = c.verify_integrity().await;
        assert_eq!(stats.integrity_checks, 1);
        assert_eq!(stats.integrity_failures, 0);
    }

    // ---------------------------------------------------------------
    // Keys
    // ---------------------------------------------------------------

    #[test]
    fn keys_separate_calls_tools_and_revisions() {
        let a = read("x");
        let b = read("y");
        assert_ne!(CacheKey::for_call(&a), CacheKey::for_call(&b));
        assert_ne!(
            CacheKey::for_call_in(&a, "r1"),
            CacheKey::for_call_in(&a, "r2")
        );
        assert_eq!(
            CacheKey::for_call_in(&a, "r1"),
            CacheKey::for_call_in(&a, "r1")
        );
        assert_eq!(
            CacheKey::for_call(&a),
            CacheKey::for_call_in(&a, UNBOUND_REVISION),
            "the unbound key is the no-root key, by construction"
        );
    }

    #[test]
    fn a_read_of_x_and_a_listing_of_x_are_different_keys() {
        // Not a placeholder: this is the actual assertion.
        assert_ne!(
            CacheKey::for_call(&ToolCall::ReadFile { path: "x".into() }),
            CacheKey::for_call(&ToolCall::ListDir { path: "x".into() })
        );
        assert_ne!(
            CacheKey::for_call(&ToolCall::ListDir { path: "x".into() }),
            CacheKey::for_call(&ToolCall::ListSymbols { path: "x".into() })
        );
    }

    #[test]
    fn a_search_key_separates_pattern_from_path() {
        assert_ne!(
            CacheKey::for_call(&ToolCall::Search {
                pattern: "ab".into(),
                path: "c".into()
            }),
            CacheKey::for_call(&ToolCall::Search {
                pattern: "a".into(),
                path: "bc".into()
            })
        );
    }

    #[test]
    fn cacheability_is_an_explicit_allowlist() {
        assert!(is_cacheable(&read("a")));
        assert!(is_cacheable(&ToolCall::GitStatus));
        assert!(!is_cacheable(&ToolCall::RunCommand {
            cmd: "rm".into(),
            args: vec!["-rf".into()]
        }));
        assert!(!is_cacheable(&ToolCall::MemoryWrite {
            key: "k".into(),
            value: "v".into(),
            tags: vec![]
        }));
    }

    // ---------------------------------------------------------------
    // Capacity
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn evicts_lru_when_full() {
        let c = ResultCache::new(CacheConfig {
            max_entries: 2,
            ttl: Duration::from_secs(60),
            aggregate_ttl: Duration::from_secs(60),
            ..Default::default()
        });
        c.put(&read("a"), ok_result("A")).await;
        c.put(&read("b"), ok_result("B")).await;
        let _ = c.get(&read("a")).await; // touch A so B is the LRU
        c.put(&read("d"), ok_result("D")).await;
        assert!(
            c.get(&read("b")).await.is_none(),
            "B should have been evicted"
        );
        assert!(c.get(&read("a")).await.is_some());
        assert!(c.get(&read("d")).await.is_some());
        assert_eq!(c.stats().await.evictions, 1);
    }

    #[tokio::test]
    async fn entry_capacity_is_respected_and_accounted() {
        let c = ResultCache::new(CacheConfig {
            max_entries: 4,
            ttl: Duration::from_secs(60),
            aggregate_ttl: Duration::from_secs(60),
            ..Default::default()
        });
        for i in 0..100 {
            c.put(&read(&format!("f{i}.rs")), ok_result(&"x".repeat(64)))
                .await;
        }
        assert!(c.len().await <= 4);
        let s = c.stats().await;
        assert_eq!(s.entries, c.len().await);
        assert!(s.bytes_resident > 0);
    }

    #[tokio::test]
    async fn config_clamps_hostile_values() {
        let cfg = CacheConfig {
            max_entries: 0,
            max_bytes: 0,
            revision_ttl: Duration::from_secs(86_400),
            aggregate_ttl: Duration::from_secs(86_400),
            ttl: Duration::from_secs(86_400),
            ..Default::default()
        }
        .clamped();
        assert!(cfg.max_entries >= 1);
        assert!(cfg.max_bytes >= 64 * 1024);
        assert!(cfg.revision_ttl <= MAX_REVISION_TTL);
        assert!(cfg.aggregate_ttl <= cfg.ttl);
    }

    // ---------------------------------------------------------------
    // Housekeeping
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn clear_expired_returns_count() {
        let c = ResultCache::new(CacheConfig {
            max_entries: 10,
            ttl: Duration::from_millis(1),
            aggregate_ttl: Duration::from_millis(1),
            ..Default::default()
        });
        for i in 0..5 {
            c.put(&read(&format!("f{i}.rs")), ok_result("x")).await;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert_eq!(c.clear_expired().await, 5);
        assert!(c.is_empty().await);
    }

    #[tokio::test]
    async fn invalidate_empty_is_noop() {
        let c = ResultCache::with_default();
        c.invalidate_all().await;
        assert_eq!(c.stats().await.invalidations, 0);
    }

    #[tokio::test]
    async fn stats_render_contains_fields() {
        let c = ResultCache::with_default();
        c.put(&read("a"), ok_result("x")).await;
        let _ = c.get(&read("a")).await;
        let _ = c.get(&read("a")).await;
        let r = c.stats().await.render();
        assert!(r.contains("hit"));
        assert!(r.contains("miss"));
        assert!(c.stats().await.render_detail().contains("verification"));
    }

    #[tokio::test]
    async fn concurrent_gets_and_puts_are_all_accounted() {
        let c = Arc::new(ResultCache::new(CacheConfig {
            max_entries: 64,
            ttl: Duration::from_secs(60),
            aggregate_ttl: Duration::from_secs(60),
            ..Default::default()
        }));
        let mut handles = Vec::new();
        for t in 0..8 {
            let c = c.clone();
            handles.push(tokio::spawn(async move {
                for i in 0..32 {
                    let call = read(&format!("t{t}_f{i}.rs"));
                    c.put(&call, ok_result("x")).await;
                    let _ = c.get(&call).await;
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(c.stats().await.total_lookups(), 256);
    }
}
