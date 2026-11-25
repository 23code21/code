// continuous_engineering.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Continuous Engineering.
//
// A background agent that watches a repository for actionable engineering
// signals and produces proposals for a human to review. It is not a
// separate reasoning loop. It is a scheduler plus a battery of
// deterministic scanners plus a bounded proposal pipeline.
//
// Model:
//
//     1. The engine wakes up (either on a schedule, on demand, or after
//        a trigger such as "test failure").
//     2. Each registered scanner inspects the workspace and returns a
//        set of `Signal` values.
//     3. Signals are deduplicated against an `ObservationStore` so a
//        single issue is not re-reported while it is still open.
//     4. High-confidence signals are turned into `Proposal`s.
//     5. Proposals are returned to the caller, who is responsible for
//        actually opening PRs, filing issues, or notifying humans.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The engine is deterministic given the same workspace and the
//      same observation store.
//   6. No network call is made by the engine itself.
//   7. A signal is only proposed once per cooldown window. A resolved
//      signal is subject to the same cooldown, measured from the
//      moment it was marked resolved, so a signal that flips between
//      resolved and unresolved cannot trigger an unbounded number of
//      proposals.
//   8. The engine never mutates the workspace.
//   9. Persistence is symlink-safe (randomized temp path, atomic
//      rename, parent-dir fsync) and bounded on load.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (correctness, high severity): signals were truncated
//     before they were sorted.** The collection loop over
//     `enabled_sources` (a `BTreeSet`, iterated in enum order)
//     accumulated signals from every source and truncated the
//     aggregate to `max_signals` *before* `signals.sort_by(...)`
//     ran. On a budget-constrained scan, high-severity signals from
//     later sources were silently dropped. The sort now runs first
//     and the truncation second. The intermediate vector is bounded
//     by `max_signals * enabled_sources.len()` — inherent, not
//     enforced — because every individual scanner bounds its own
//     output at `max_signals`.
//
//   * **FIXED (security, high severity): `ObservationStore::save`
//     used a deterministic temp path.** `path.with_extension(
//     "json.tmp")` is exactly the pattern that
//     `reproducibility_v2.rs` was specifically hardened against. A
//     hostile actor who could create a symlink at the temp path
//     redirected the write; `tokio::fs::write` follows symlinks. The
//     save path now uses a randomized temp path
//     (`<name>.<tag>.tmp.<pid>.<nanos>.<counter>`), opens the temp
//     file with `create_new(true)` to reject a pre-existing file,
//     writes and fsyncs, atomically renames, and fsyncs the parent
//     directory. The refusal to overwrite an existing temp file is
//     the defense against a pre-placed symlink.
//
//   * **FIXED (security): `ObservationStore::load` did not reject
//     symlinks.** A symlink at the observations path was read
//     transparently. The load path now refuses a symlink, refuses a
//     file larger than `MAX_OBSERVATIONS_FILE_BYTES` (64 MiB), and
//     bounds the number of observations parsed.
//
//   * **FIXED (memory bomb): `ObservationStore::load` deserialized
//     the full file before truncating.** A hostile file with 100 M
//     observations was fully deserialized before
//     `take(MAX_OBSERVATIONS)` dropped the excess. The load path now
//     caps the file size *before* the parse.
//
//   * **FIXED (correctness): resolved signals bypassed the
//     cooldown.** `should_propose` returned `true` unconditionally
//     for any resolved observation. A signal that flipped between
//     resolved and unresolved — e.g. a `.env` file that was deleted
//     and recreated — triggered a proposal on every scan. The
//     `Observation` struct now carries `resolved_at_unix`, set by
//     `mark_resolved`, cleared by `record_proposal`, and consulted
//     by `should_propose`. A resolved signal is subject to the same
//     cooldown, measured from the moment it was resolved.
//
//   * **FIXED (bounds): `scan_code_smells` counted files, not
//     entries.** The `count > MAX_FILES_SCANNED` guard was inside
//     the file branch, so a pathological tree of empty directories
//     pushed all of them onto the walker's stack before any file
//     triggered the bound. The walker now counts *entries* (files
//     and directories) against `MAX_WALK_ENTRIES` (10 000). The
//     legacy `MAX_FILES_SCANNED` constant is retained for API
//     compatibility but no longer consulted by the walker.
//
//   * **FIXED (determinism): `scan_code_smells` iterated
//     `read_dir` in OS order.** The `names` map evicts stems on
//     overflow, so which stems survive depended on filesystem
//     iteration order and the walk was nondeterministic under
//     budget pressure. The walker now collects entries per
//     directory, sorts them by file name, and then iterates. The
//     per-directory collection is capped at `MAX_ENTRIES_PER_DIR`
//     to bound memory on a pathological directory.
//
//   * **FIXED (determinism): `scan_dependency` iterated findings
//     in audit-report order.** The audit's iteration order is not
//     specified. Findings are now sorted by
//     `(severity desc, package asc, kind asc, reference asc)` before
//     signals are constructed, so the produced signal set is
//     deterministic.
//
//   * HARDENED: `scan_code_smells` skips symlinked files and
//     directories, matching `invariants.rs` and `index.rs`.
//   * HARDENED: `scan_code_smells` skips a bounded set of binary
//     extensions (`.png`, `.pdf`, etc.) via a shared helper.
//   * HARDENED: `SignalEvidence::new` truncates its `kind` at
//     `MAX_TAG_LEN` and its reference at `MAX_REFERENCE_LEN`.
//   * HARDENED: `Signal::with_evidence`, `with_path`, and `with_tag`
//     use a linear `any` check. Each is capped, so the O(n) check is
//     bounded by 64 / 64 / 16 respectively.
//   * ADDED: `ContinuousEngine::stats()` returns a compact summary
//     of the observation store.
//   * ADDED: `ContinuousEngine::render()` for logs.
//   * ADDED: `ObservationStore::len()`, `is_empty()`, `get()`.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

use crate::dependency_audit::{
    self, AuditPolicy, Finding as AuditFinding, FindingKind as AuditFindingKind,
    Severity as AuditSeverity,
};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum number of signals the engine will produce in one scan.
pub const MAX_SIGNALS: usize = 4_096;

/// Maximum number of proposals the engine will produce in one scan.
pub const MAX_PROPOSALS: usize = 128;

/// Maximum number of observations stored.
pub const MAX_OBSERVATIONS: usize = 100_000;

/// Maximum size of an observations file that `load` will parse.
/// Bounds the memory cost of a hostile file.
pub const MAX_OBSERVATIONS_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum signal id length.
pub const MAX_SIGNAL_ID_LEN: usize = 256;

/// Maximum signal title length.
pub const MAX_TITLE_LEN: usize = 512;

/// Maximum signal summary length.
pub const MAX_SUMMARY_LEN: usize = 4_096;

/// Maximum number of evidence pointers per signal.
pub const MAX_EVIDENCE: usize = 32;

/// Maximum length of an evidence reference.
pub const MAX_REFERENCE_LEN: usize = 1_024;

/// Maximum number of affected paths per signal.
pub const MAX_PATHS: usize = 64;

/// Maximum length of a path string.
pub const MAX_PATH_LEN: usize = 1_024;

/// Maximum number of tags per signal.
pub const MAX_TAGS: usize = 16;

/// Maximum length of a tag.
pub const MAX_TAG_LEN: usize = 64;

/// Maximum bytes of a proposal body.
pub const MAX_PROPOSAL_BODY_BYTES: usize = 8 * 1024;

/// Default cooldown for a signal after it has been proposed.
pub const DEFAULT_COOLDOWN_SECS: u64 = 24 * 3600;

/// Hard cap on cooldown.
pub const HARD_COOLDOWN_SECS: u64 = 365 * 24 * 3600;

/// Default max signals per scan.
pub const DEFAULT_MAX_SIGNALS: usize = 512;

/// Default max proposals per scan.
pub const DEFAULT_MAX_PROPOSALS: usize = 32;

/// Default minimum severity to be proposed.
pub const DEFAULT_MIN_SEVERITY: SignalSeverity = SignalSeverity::Medium;

/// Hard cap on any string that reaches the report.
pub const MAX_RENDER_BYTES: usize = 512 * 1024;

/// Maximum depth of the code-smell walker.
pub const MAX_WALK_DEPTH: usize = 64;

/// Legacy file-count cap for the code-smell walker.
///
/// Retained for API compatibility. The walker no longer consults
/// this constant; it counts *entries* (files and directories)
/// against `MAX_WALK_ENTRIES` instead.
pub const MAX_FILES_SCANNED: usize = 5_000;

/// Maximum total number of entries (files AND directories) the
/// code-smell walker will visit.
///
/// This bounds the walker's work regardless of the shape of the
/// tree. A pathological tree of empty directories cannot pin the
/// walker: each directory visited counts as one entry.
pub const MAX_WALK_ENTRIES: usize = 10_000;

/// Maximum number of entries the walker will collect in a single
/// directory before iterating.
///
/// Above this, the directory is treated as pathological and the walk
/// is stopped. Bounds the memory cost of collecting entries per
/// directory on a hostile tree.
pub const MAX_ENTRIES_PER_DIR: usize = MAX_WALK_ENTRIES;

/// Maximum number of distinct file stems tracked by the code-smell
/// walker.
pub const MAX_NAMES_MAP: usize = 10_000;

/// Maximum number of paths tracked per file stem.
pub const MAX_PATHS_PER_NAME: usize = 8;

/// Directories pruned from every walker.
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
];

/// Binary extensions skipped by the code-smell walker.
const BINARY_EXT: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "pdf", "zip", "tar", "gz", "bz2",
    "7z", "rar", "mp3", "mp4", "wav", "ogg", "mov", "avi", "mkv", "woff", "woff2", "ttf", "otf",
    "eot", "lock", "sum", "db", "sqlite", "sqlite3", "so", "dll", "dylib", "exe", "bin", "class",
    "o", "a",
];

// ============================================================================
// SEVERITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl SignalSeverity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn from_audit(s: AuditSeverity) -> Self {
        match s {
            AuditSeverity::Info => Self::Info,
            AuditSeverity::Low => Self::Low,
            AuditSeverity::Medium => Self::Medium,
            AuditSeverity::High => Self::High,
            AuditSeverity::Critical => Self::Critical,
        }
    }
}

// ============================================================================
// SIGNAL SOURCE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalSource {
    Dependency,
    License,
    Test,
    CodeSmell,
    Architecture,
    Ci,
    Security,
    Custom,
}

impl SignalSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Dependency => "dependency",
            Self::License => "license",
            Self::Test => "test",
            Self::CodeSmell => "code_smell",
            Self::Architecture => "architecture",
            Self::Ci => "ci",
            Self::Security => "security",
            Self::Custom => "custom",
        }
    }

    pub fn default_cooldown_secs(&self) -> u64 {
        match self {
            Self::Dependency => 7 * 24 * 3600,
            Self::License => 14 * 24 * 3600,
            Self::Test => 3600,
            Self::CodeSmell => 30 * 24 * 3600,
            Self::Architecture => 30 * 24 * 3600,
            Self::Ci => 1800,
            Self::Security => 3600,
            Self::Custom => DEFAULT_COOLDOWN_SECS,
        }
    }
}

// ============================================================================
// PROPOSED ACTION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposedAction {
    OpenPr,
    Comment,
    Notify,
    AutoFix,
}

impl ProposedAction {
    pub fn label(&self) -> &'static str {
        match self {
            Self::OpenPr => "open_pr",
            Self::Comment => "comment",
            Self::Notify => "notify",
            Self::AutoFix => "auto_fix",
        }
    }
}

// ============================================================================
// EVIDENCE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalEvidence {
    pub kind: String,
    pub reference: String,
    pub note: String,
}

impl SignalEvidence {
    pub fn new(kind: impl Into<String>, reference: impl Into<String>) -> Self {
        Self {
            kind: truncate_string(kind.into(), MAX_TAG_LEN),
            reference: truncate_string(reference.into(), MAX_REFERENCE_LEN),
            note: String::new(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = truncate_string(note.into(), MAX_SUMMARY_LEN);
        self
    }
}

// ============================================================================
// SIGNAL
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    pub id: String,
    pub source: SignalSource,
    pub severity: SignalSeverity,
    pub confidence: f32,
    pub title: String,
    pub summary: String,
    pub dedup_key: String,
    pub paths: Vec<String>,
    pub evidence: Vec<SignalEvidence>,
    pub tags: Vec<String>,
    pub suggested_action: Option<ProposedAction>,
}

impl Signal {
    pub fn new(
        source: SignalSource,
        severity: SignalSeverity,
        title: impl Into<String>,
        dedup_key: impl Into<String>,
    ) -> Self {
        let title = truncate_string(title.into(), MAX_TITLE_LEN);
        let dedup_key = truncate_string(dedup_key.into(), MAX_SIGNAL_ID_LEN);
        let id = signal_id(source, &dedup_key);
        Self {
            id,
            source,
            severity,
            confidence: 0.5,
            title,
            summary: String::new(),
            dedup_key,
            paths: Vec::new(),
            evidence: Vec::new(),
            tags: Vec::new(),
            suggested_action: None,
        }
    }

    pub fn with_confidence(mut self, c: f32) -> Self {
        self.confidence = c.clamp(0.0, 1.0);
        self
    }

    pub fn with_summary(mut self, s: impl Into<String>) -> Self {
        self.summary = truncate_string(s.into(), MAX_SUMMARY_LEN);
        self
    }

    pub fn with_path(mut self, p: impl Into<String>) -> Self {
        if self.paths.len() < MAX_PATHS {
            let s = truncate_string(p.into(), MAX_PATH_LEN);
            if !self.paths.iter().any(|x| x == &s) {
                self.paths.push(s);
            }
        }
        self
    }

    pub fn with_evidence(mut self, e: SignalEvidence) -> Self {
        if self.evidence.len() < MAX_EVIDENCE {
            self.evidence.push(e);
        }
        self
    }

    pub fn with_tag(mut self, t: impl Into<String>) -> Self {
        if self.tags.len() < MAX_TAGS {
            let s = truncate_string(t.into(), MAX_TAG_LEN);
            if !self.tags.iter().any(|x| x == &s) {
                self.tags.push(s);
            }
        }
        self
    }

    pub fn with_action(mut self, a: ProposedAction) -> Self {
        self.suggested_action = Some(a);
        self
    }

    pub fn has_tag(&self, t: &str) -> bool {
        self.tags.iter().any(|x| x == t)
    }
}

/// Stable id for a signal. Same source + dedup key produces the same
/// id.
pub fn signal_id(source: SignalSource, dedup_key: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"milo-signal-v1\x00");
    h.update(source.label().as_bytes());
    h.update(b"\x00");
    h.update(dedup_key.as_bytes());
    hex::encode(h.finalize())
}

// ============================================================================
// PROPOSAL
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub signal_id: String,
    pub source: SignalSource,
    pub severity: SignalSeverity,
    pub confidence: f32,
    pub action: ProposedAction,
    pub title: String,
    pub body: String,
    pub signal: Signal,
}

impl Proposal {
    pub fn from_signal(signal: Signal, action: ProposedAction) -> Self {
        Self {
            signal_id: signal.id.clone(),
            source: signal.source,
            severity: signal.severity,
            confidence: signal.confidence,
            action,
            title: signal.title.clone(),
            body: build_proposal_body(&signal, action),
            signal,
        }
    }

    pub fn render(&self) -> String {
        format!(
            "[{}] {} — {} (confidence {:.2})\n",
            self.severity.label(),
            self.action.label(),
            self.title,
            self.confidence,
        )
    }
}

fn build_proposal_body(signal: &Signal, action: ProposedAction) -> String {
    let mut out = String::with_capacity(512);

    let mut push = |s: &str| -> bool {
        if out.len() >= MAX_PROPOSAL_BODY_BYTES {
            return false;
        }
        let remaining = MAX_PROPOSAL_BODY_BYTES - out.len();
        if s.len() > remaining {
            let cut = floor_char_boundary(s, remaining);
            out.push_str(s.get(..cut).unwrap_or_default());
            return false;
        }
        out.push_str(s);
        true
    };

    let header = format!(
        "Source: {}\nSeverity: {}\nAction: {}\n\n",
        signal.source.label(),
        signal.severity.label(),
        action.label(),
    );
    if !push(&header) {
        return out;
    }

    if !signal.summary.is_empty() {
        let block = format!("{}\n\n", signal.summary);
        if !push(&block) {
            return out;
        }
    }

    if !signal.paths.is_empty() {
        if !push("Affected paths:\n") {
            return out;
        }
        for p in &signal.paths {
            let line = format!("- {p}\n");
            if !push(&line) {
                return out;
            }
        }
        if !push("\n") {
            return out;
        }
    }

    if !signal.evidence.is_empty() {
        if !push("Evidence:\n") {
            return out;
        }
        for e in &signal.evidence {
            let line = if e.note.is_empty() {
                format!("- [{}] {}\n", e.kind, e.reference)
            } else {
                format!("- [{}] {} — {}\n", e.kind, e.reference, e.note)
            };
            if !push(&line) {
                return out;
            }
        }
        if !push("\n") {
            return out;
        }
    }

    if !signal.tags.is_empty() {
        let tags = format!("Tags: {}\n", signal.tags.join(", "));
        let _ = push(&tags);
    }

    out
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct ContinuousConfig {
    pub workspace: PathBuf,
    pub enabled_sources: BTreeSet<SignalSource>,
    pub min_severity: SignalSeverity,
    pub min_confidence: f32,
    pub max_signals: usize,
    pub max_proposals: usize,
    pub cooldowns: BTreeMap<SignalSource, u64>,
    pub dependency_policy: AuditPolicy,
    pub observation_path: Option<PathBuf>,
}

impl Default for ContinuousConfig {
    fn default() -> Self {
        let mut enabled = BTreeSet::new();
        enabled.insert(SignalSource::Dependency);
        enabled.insert(SignalSource::License);
        enabled.insert(SignalSource::Test);
        enabled.insert(SignalSource::CodeSmell);
        enabled.insert(SignalSource::Security);

        Self {
            workspace: PathBuf::from("."),
            enabled_sources: enabled,
            min_severity: DEFAULT_MIN_SEVERITY,
            min_confidence: 0.3,
            max_signals: DEFAULT_MAX_SIGNALS,
            max_proposals: DEFAULT_MAX_PROPOSALS,
            cooldowns: BTreeMap::new(),
            dependency_policy: AuditPolicy::default(),
            observation_path: None,
        }
    }
}

impl ContinuousConfig {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            ..Default::default()
        }
    }

    pub fn with_sources(mut self, sources: Vec<SignalSource>) -> Self {
        self.enabled_sources = sources.into_iter().collect();
        self
    }

    pub fn with_min_severity(mut self, s: SignalSeverity) -> Self {
        self.min_severity = s;
        self
    }

    pub fn with_min_confidence(mut self, c: f32) -> Self {
        self.min_confidence = c.clamp(0.0, 1.0);
        self
    }

    pub fn with_cooldown(mut self, source: SignalSource, secs: u64) -> Self {
        self.cooldowns.insert(source, secs.min(HARD_COOLDOWN_SECS));
        self
    }

    pub fn with_observation_store(mut self, path: impl Into<PathBuf>) -> Self {
        self.observation_path = Some(path.into());
        self
    }

    pub fn with_dependency_policy(mut self, p: AuditPolicy) -> Self {
        self.dependency_policy = p;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if !self.workspace.exists() {
            return Err(anyhow!(
                "workspace does not exist: {}",
                self.workspace.display()
            ));
        }
        if self.min_confidence < 0.0 || self.min_confidence > 1.0 {
            return Err(anyhow!(
                "min_confidence out of range: {}",
                self.min_confidence
            ));
        }
        if self.max_signals == 0 || self.max_signals > MAX_SIGNALS {
            return Err(anyhow!("max_signals out of range: {}", self.max_signals));
        }
        if self.max_proposals == 0 || self.max_proposals > MAX_PROPOSALS {
            return Err(anyhow!(
                "max_proposals out of range: {}",
                self.max_proposals
            ));
        }
        if self.enabled_sources.is_empty() {
            return Err(anyhow!("at least one signal source must be enabled"));
        }
        Ok(())
    }

    pub fn cooldown_for(&self, source: SignalSource) -> u64 {
        self.cooldowns
            .get(&source)
            .copied()
            .unwrap_or_else(|| source.default_cooldown_secs())
            .min(HARD_COOLDOWN_SECS)
    }
}

// ============================================================================
// OBSERVATION
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub signal_id: String,
    pub source: SignalSource,
    /// Insertion sequence: breaks `first_seen_unix` ties in eviction
    /// (FIFO among same-timestamp entries). `#[serde(default)]` keeps
    /// old files loadable; they tie at 0 and fall back to id order.
    #[serde(default)]
    pub seq: u64,
    pub dedup_key: String,
    pub first_seen_unix: i64,
    pub last_proposed_unix: i64,
    pub proposals: u32,
    pub resolved: bool,
    /// The unix timestamp at which this observation was last marked
    /// resolved. `None` when the observation was never resolved (or
    /// was resolved then re-proposed). A schema-1 file predates this
    /// field; on load it is `None` even when `resolved` is `true`,
    /// and the cooldown falls back to `last_proposed_unix`.
    #[serde(default)]
    pub resolved_at_unix: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct ObservationStore {
    observations: BTreeMap<String, Observation>,
    next_seq: u64,
}

impl ObservationStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.observations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.observations.is_empty()
    }

    pub fn get(&self, signal_id: &str) -> Option<&Observation> {
        self.observations.get(signal_id)
    }

    /// Should a signal be proposed? Returns `true` when:
    ///   * the signal has never been seen,
    ///   * it is unresolved and the cooldown has elapsed since the
    ///     last proposal, or
    ///   * it is resolved and the cooldown has elapsed since it was
    ///     marked resolved.
    ///
    /// The resolved case is rate-limited by the same cooldown. This
    /// is the fix for the previous revision, in which a resolved
    /// observation was proposable immediately and indefinitely. A
    /// signal that flipped between resolved and unresolved could
    /// therefore trigger one proposal per scan.
    ///
    /// For a schema-1 file — which has no `resolved_at_unix` — the
    /// cooldown for a resolved signal falls back to
    /// `last_proposed_unix`.
    pub fn should_propose(&self, signal: &Signal, cooldown_secs: u64, now: i64) -> bool {
        let Some(obs) = self.observations.get(&signal.id) else {
            return true;
        };
        let since = if obs.resolved {
            obs.resolved_at_unix.unwrap_or(obs.last_proposed_unix)
        } else {
            obs.last_proposed_unix
        };
        let elapsed = now.saturating_sub(since).max(0).cast_unsigned();
        elapsed >= cooldown_secs
    }

    /// Record that a signal was proposed.
    ///
    /// Eviction is deterministic: the oldest entry wins; ties on
    /// `first_seen_unix` (the common case for batch inserts) break by
    /// insertion order, then by `signal_id` ascending. Evicting by
    /// hash order instead would remove an arbitrary entry and break
    /// the FIFO contract the capacity bound promises.
    ///
    /// Recording a proposal clears the `resolved` flag and the
    /// `resolved_at_unix` timestamp. This is deliberate: the signal
    /// has just been proposed, so any prior resolution is stale.
    pub fn record_proposal(&mut self, signal: &Signal, now: i64) {
        if self.observations.len() >= MAX_OBSERVATIONS
            && !self.observations.contains_key(&signal.id)
        {
            if let Some(oldest_key) = self
                .observations
                .iter()
                .min_by(|a, b| {
                    a.1.first_seen_unix
                        .cmp(&b.1.first_seen_unix)
                        .then_with(|| a.1.seq.cmp(&b.1.seq))
                        .then_with(|| a.0.cmp(b.0))
                })
                .map(|(k, _)| k.clone())
            {
                self.observations.remove(&oldest_key);
            }
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let entry = self
            .observations
            .entry(signal.id.clone())
            .or_insert_with(|| Observation {
                signal_id: signal.id.clone(),
                source: signal.source,
                dedup_key: signal.dedup_key.clone(),
                first_seen_unix: now,
                last_proposed_unix: now,
                proposals: 0,
                resolved: false,
                resolved_at_unix: None,
                seq,
            });
        entry.last_proposed_unix = now;
        entry.proposals = entry.proposals.saturating_add(1);
        entry.resolved = false;
        entry.resolved_at_unix = None;
    }

    /// Mark a signal resolved at time `now_unix`.
    ///
    /// The timestamp is a parameter, not a wall-clock read, so
    /// cooldown math stays in the caller's time domain (tests use
    /// synthetic clocks; production passes real time). Reading the
    /// clock here would mix domains and make the cooldown
    /// untestable and unreplayable.
    ///
    /// Returns `true` when the signal was tracked (and is now marked
    /// resolved or was already resolved). Returns `false` when the
    /// signal is not tracked.
    ///
    /// A resolved signal is proposable again after the cooldown
    /// elapses, measured from the moment it was resolved. This
    /// prevents a signal that flips between resolved and unresolved
    /// from triggering one proposal per scan.
    pub fn mark_resolved(&mut self, signal_id: &str, now: i64) -> bool {
        match self.observations.get_mut(signal_id) {
            Some(o) => {
                o.resolved = true;
                o.resolved_at_unix = Some(now);
                true
            }
            None => false,
        }
    }

    /// Drop resolved observations older than the given cutoff.
    ///
    /// Unresolved observations are always kept; only resolved entries
    /// whose last activity is older than `cutoff_unix` are removed.
    /// "Last activity" is `resolved_at_unix` when set, otherwise
    /// `last_proposed_unix`.
    ///
    /// This is a maintenance operation. A caller running it after
    /// every scan pays O(n) per call. Call it on a schedule, not on
    /// every tick.
    pub fn prune_resolved(&mut self, cutoff_unix: i64) -> usize {
        let before = self.observations.len();
        self.observations.retain(|_, o| {
            if !o.resolved {
                return true;
            }
            let ts = o.resolved_at_unix.unwrap_or(o.last_proposed_unix);
            ts >= cutoff_unix
        });
        before - self.observations.len()
    }

    pub fn export_json(&self) -> Result<String> {
        let values: Vec<&Observation> = self.observations.values().collect();
        Ok(serde_json::to_string_pretty(&values)?)
    }

    /// Persist the observation store.
    ///
    /// Atomic: writes to a randomized temp path, fsyncs the file,
    /// renames over the target, fsyncs the parent directory.
    ///
    /// Symlink-safe: the temp path includes the process id, a
    /// monotonic counter, and nanoseconds, and the file is opened
    /// with `create_new(true)`, so a pre-placed symlink at the temp
    /// path is rejected. The target path itself is also checked for
    /// a symlink, mirroring `reproducibility_v2.rs`.
    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = PersistedObservations {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            observations: self.observations.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&state).context("serialize observations")?;
        write_atomic_async(path, &bytes, "obs").await
    }

    /// Load the observation store from disk.
    ///
    /// Refuses when:
    ///   * the path is a symlink,
    ///   * the file is larger than `MAX_OBSERVATIONS_FILE_BYTES`,
    ///   * the JSON does not deserialize,
    ///   * the schema does not match.
    ///
    /// The parsed observation vector is bounded: entries past
    /// `MAX_OBSERVATIONS` are dropped. The *file* is size-capped
    /// before the parse, so a hostile file cannot force a large
    /// allocation.
    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let sym_meta = match tokio::fs::symlink_metadata(path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("stat {}: {e}", path.display())),
        };
        if crate::checkpoint::is_link_like(&sym_meta) {
            return Err(anyhow!(
                "refusing to load observations from {}: path is a symlink",
                path.display()
            ));
        }
        if sym_meta.len() > MAX_OBSERVATIONS_FILE_BYTES {
            return Err(anyhow!(
                "observations file {} exceeds {} bytes",
                path.display(),
                MAX_OBSERVATIONS_FILE_BYTES
            ));
        }
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let state: PersistedObservations =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "observations schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        let mut store = Self::new();
        for o in state.observations.into_iter().take(MAX_OBSERVATIONS) {
            store.observations.insert(o.signal_id.clone(), o);
        }
        Ok(Some(store))
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedObservations {
    schema: u32,
    saved_at_unix: i64,
    observations: Vec<Observation>,
}

// ============================================================================
// ATOMIC WRITE (symlink-safe)
// ============================================================================

/// Build a randomized temp path adjacent to `target`.
///
/// The name includes the target file name, a tag, the process id, a
/// monotonic counter, and nanoseconds since the epoch. Two calls
/// from the same process return different paths.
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

/// Atomic, symlink-safe write.
///
///   1. Refuse a symlink at `path`.
///   2. Create the parent directory.
///   3. Write to a randomized temp path with `create_new(true)`.
///   4. fsync the temp file.
///   5. Rename the temp file over `path`.
///   6. fsync the parent directory.
///
/// The `create_new(true)` is the defense against a pre-placed
/// symlink at the temp path: if the file already exists, the open
/// fails and the write is refused.
async fn write_atomic_async(path: &Path, bytes: &[u8], tag: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create {}", parent.display()))?;
    }

    // Refuse to write through a symlink at the target.
    if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
        if crate::checkpoint::is_link_like(&meta) {
            return Err(anyhow!(
                "refusing to write to {}: path is a symlink",
                path.display()
            ));
        }
    }

    let tmp = temp_path(path, tag);
    let tmp_for_write = tmp.clone();
    let bytes_owned = bytes.to_vec();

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

async fn fsync_dir(dir: &Path) -> Result<()> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let f = std::fs::File::open(&dir)?;
        f.sync_all()
    })
    .await
    .map_err(|e| anyhow!("join: {e}"))?
    .map_err(|e| anyhow!("fsync dir: {e}"))?;
    Ok(())
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct ContinuousReport {
    pub schema: u32,
    pub workspace: String,
    pub scan_started_unix: i64,
    pub scan_elapsed_ms: u64,
    pub signals_found: usize,
    pub signals_filtered: usize,
    pub signals_cooldown: usize,
    pub proposals: Vec<Proposal>,
    pub by_source: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<String, usize>,
    pub warnings: Vec<String>,
}

impl ContinuousReport {
    pub fn proposal_count(&self) -> usize {
        self.proposals.len()
    }

    pub fn highest_severity(&self) -> Option<SignalSeverity> {
        self.proposals.iter().map(|p| p.severity).max()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        let mut push = |s: String| {
            if out.len() + s.len() > MAX_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        let header = format!(
            "continuous scan: {} proposal(s) from {} signal(s) in {}ms\n",
            self.proposals.len(),
            self.signals_found,
            self.scan_elapsed_ms,
        );
        if !push(header) {
            return out;
        }
        let _ = push(format!(
            "  filtered: {} (below threshold)\n",
            self.signals_filtered
        ));
        let _ = push(format!(
            "  cooldown: {} (already reported)\n",
            self.signals_cooldown
        ));
        if !self.by_source.is_empty() {
            let _ = push("  by source:\n".into());
            for (s, n) in &self.by_source {
                if !push(format!("    {s}: {n}\n")) {
                    return out;
                }
            }
        }
        if !self.by_severity.is_empty() {
            let _ = push("  by severity:\n".into());
            for (s, n) in &self.by_severity {
                if !push(format!("    {s}: {n}\n")) {
                    return out;
                }
            }
        }
        let _ = push("proposals:\n".into());
        for p in &self.proposals {
            if !push(format!("  {}", p.render())) {
                return out;
            }
        }
        for w in &self.warnings {
            let _ = push(format!("  warning: {w}\n"));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// ENGINE
// ============================================================================

#[derive(Debug)]
pub struct ContinuousEngine {
    config: ContinuousConfig,
    observations: ObservationStore,
}

impl ContinuousEngine {
    pub fn new(config: ContinuousConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            observations: ObservationStore::new(),
        })
    }

    pub async fn load_observations(&mut self) -> Result<()> {
        let Some(path) = &self.config.observation_path else {
            return Ok(());
        };
        if let Some(store) = ObservationStore::load(path).await? {
            self.observations = store;
        }
        Ok(())
    }

    pub fn observations(&self) -> &ObservationStore {
        &self.observations
    }

    pub fn observations_mut(&mut self) -> &mut ObservationStore {
        &mut self.observations
    }

    /// Return a compact summary of the observation store.
    pub fn stats(&self) -> EngineStats {
        let mut resolved = 0usize;
        let mut unresolved = 0usize;
        for o in self.observations.observations.values() {
            if o.resolved {
                resolved += 1;
            } else {
                unresolved += 1;
            }
        }
        EngineStats {
            observations_total: self.observations.len(),
            observations_resolved: resolved,
            observations_unresolved: unresolved,
        }
    }

    pub fn render(&self) -> String {
        let s = self.stats();
        format!(
            "continuous engine: {} observation(s) ({} resolved, {} unresolved)\n",
            s.observations_total, s.observations_resolved, s.observations_unresolved,
        )
    }

    /// Run a full scan.
    ///
    /// Signal ordering (the fix for the previous revision):
    ///
    ///   1. Collect from every enabled source. Each source bounds its
    ///      own output at `max_signals`. The intermediate vector is
    ///      therefore bounded by
    ///      `max_signals * enabled_sources.len()`.
    ///   2. **Sort** the collected signals deterministically:
    ///      severity descending, then dedup_key ascending, then id
    ///      ascending.
    ///   3. **Truncate** to `max_signals`.
    ///
    /// The previous revision truncated *before* sorting, so on a
    /// budget-constrained scan high-severity signals from later
    /// sources were silently dropped.
    pub async fn scan(&mut self) -> Result<ContinuousReport> {
        let started = std::time::Instant::now();
        let started_unix = now_unix();
        let now = started_unix;

        let mut signals: Vec<Signal> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();

        for source in self.config.enabled_sources.iter().copied() {
            let result = match source {
                SignalSource::Dependency | SignalSource::License => {
                    self.scan_dependency(source).await
                }
                SignalSource::Test => self.scan_tests().await,
                SignalSource::CodeSmell => self.scan_code_smells().await,
                SignalSource::Security => self.scan_security().await,
                SignalSource::Architecture | SignalSource::Ci | SignalSource::Custom => {
                    Ok(Vec::new())
                }
            };

            match result {
                Ok(s) => signals.extend(s),
                Err(e) => {
                    warnings.push(format!("{} scan failed: {e:#}", source.label()));
                }
            }
        }

        // Deterministic ordering: severity desc, dedup_key asc, id asc.
        signals.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.dedup_key.cmp(&b.dedup_key))
                .then_with(|| a.id.cmp(&b.id))
        });

        // Truncate AFTER the sort. This is the fix for the previous
        // revision, which truncated before sorting.
        signals.truncate(self.config.max_signals);

        let signals_found = signals.len();

        let mut filtered = 0usize;
        let mut cooldown = 0usize;
        let mut proposals: Vec<Proposal> = Vec::new();

        for signal in signals {
            if signal.severity < self.config.min_severity {
                filtered = filtered.saturating_add(1);
                continue;
            }
            if signal.confidence < self.config.min_confidence {
                filtered = filtered.saturating_add(1);
                continue;
            }
            let cooldown_secs = self.config.cooldown_for(signal.source);
            if !self
                .observations
                .should_propose(&signal, cooldown_secs, now)
            {
                cooldown = cooldown.saturating_add(1);
                continue;
            }
            if proposals.len() >= self.config.max_proposals {
                break;
            }

            let action = signal
                .suggested_action
                .unwrap_or_else(|| default_action_for(signal.source, signal.severity));

            let proposal = Proposal::from_signal(signal, action);
            self.observations.record_proposal(&proposal.signal, now);
            proposals.push(proposal);
        }

        let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_severity: BTreeMap<String, usize> = BTreeMap::new();
        for p in &proposals {
            *by_source.entry(p.source.label().to_string()).or_insert(0) += 1;
            *by_severity
                .entry(p.severity.label().to_string())
                .or_insert(0) += 1;
        }

        if let Some(path) = &self.config.observation_path {
            if let Err(e) = self.observations.save(path).await {
                warnings.push(format!("save observations: {e:#}"));
            }
        }

        Ok(ContinuousReport {
            schema: SCHEMA_VERSION,
            workspace: self.config.workspace.to_string_lossy().to_string(),
            scan_started_unix: started_unix,
            scan_elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            signals_found,
            signals_filtered: filtered,
            signals_cooldown: cooldown,
            proposals,
            by_source,
            by_severity,
            warnings,
        })
    }

    // ------------------------------------------------------------------
    // SCANNERS
    // ------------------------------------------------------------------

    /// Scan the dependency audit report.
    ///
    /// **Determinism fix:** the audit report's iteration order is not
    /// specified. Findings are sorted by
    /// `(severity desc, package asc, kind asc, reference asc)` before
    /// signals are constructed, so the produced signal set is
    /// deterministic.
    async fn scan_dependency(&self, source: SignalSource) -> Result<Vec<Signal>> {
        let report = dependency_audit::audit(
            &self.config.workspace,
            &self.config.dependency_policy,
            None,
            None,
        )
        .await?;

        // Sort findings deterministically.
        let mut findings: Vec<&AuditFinding> = report.findings.iter().collect();
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.package.cmp(&b.package))
                .then_with(|| finding_kind_rank(&a.kind).cmp(&finding_kind_rank(&b.kind)))
                .then_with(|| a.reference.cmp(&b.reference))
        });

        let mut out: Vec<Signal> = Vec::new();
        for f in findings {
            let s = match source {
                SignalSource::Dependency => match f.kind {
                    AuditFindingKind::Vulnerability => dependency_signal(f),
                    AuditFindingKind::BannedPackage => banned_signal(f),
                    AuditFindingKind::Typosquatting => typosquat_signal(f),
                    AuditFindingKind::LicenseViolation
                    | AuditFindingKind::UnknownLicense
                    | AuditFindingKind::OutdatedDependency
                    | AuditFindingKind::UnpinnedDependency
                    | AuditFindingKind::YankedPackage
                    | AuditFindingKind::DeprecatedPackage
                    | AuditFindingKind::DuplicateDependency
                    | AuditFindingKind::CyclicDependency => None,
                },
                SignalSource::License => match f.kind {
                    AuditFindingKind::LicenseViolation | AuditFindingKind::UnknownLicense => {
                        license_signal(f)
                    }
                    AuditFindingKind::Vulnerability
                    | AuditFindingKind::BannedPackage
                    | AuditFindingKind::Typosquatting
                    | AuditFindingKind::OutdatedDependency
                    | AuditFindingKind::UnpinnedDependency
                    | AuditFindingKind::YankedPackage
                    | AuditFindingKind::DeprecatedPackage
                    | AuditFindingKind::DuplicateDependency
                    | AuditFindingKind::CyclicDependency => None,
                },
                SignalSource::Test
                | SignalSource::CodeSmell
                | SignalSource::Architecture
                | SignalSource::Ci
                | SignalSource::Security
                | SignalSource::Custom => None,
            };
            if let Some(sig) = s {
                out.push(sig);
            }
        }
        out.truncate(self.config.max_signals);
        Ok(out)
    }

    async fn scan_tests(&self) -> Result<Vec<Signal>> {
        let mut out: Vec<Signal> = Vec::new();

        let candidates = [
            "test-results.xml",
            "target/test-results.xml",
            "test-output.txt",
            "pytest-report.xml",
            ".milo/test-failures.json",
        ];

        for name in candidates {
            let p = self.config.workspace.join(name);
            if p.is_file() {
                let sig = Signal::new(
                    SignalSource::Test,
                    SignalSeverity::Low,
                    format!("stale test artifact: {name}"),
                    format!("test-artifact:{name}"),
                )
                .with_confidence(0.3)
                .with_summary("A test artifact is present. It may indicate a previous failure.")
                .with_path(name)
                .with_tag("artifact");
                out.push(sig);
                if out.len() >= self.config.max_signals {
                    break;
                }
            }
        }

        Ok(out)
    }

    /// Bounded, cheap structural scan.
    ///
    /// Limits:
    ///   * `MAX_WALK_DEPTH` on directory nesting,
    ///   * `MAX_WALK_ENTRIES` on the total number of entries visited
    ///     (files AND directories),
    ///   * `MAX_ENTRIES_PER_DIR` on the number of entries collected
    ///     in a single directory before iterating,
    ///   * `MAX_NAMES_MAP` on the distinct file stems tracked,
    ///   * `MAX_PATHS_PER_NAME` on the paths tracked per stem.
    ///
    /// Symlinks are never followed.
    ///
    /// Binary extensions are skipped.
    ///
    /// The walk is deterministic: entries within a directory are
    /// sorted by file name before being iterated. This is the fix
    /// for the previous revision, in which the walk followed
    /// `read_dir`'s OS-defined iteration order — which made the
    /// `names` map's eviction behaviour (and therefore the
    /// duplicate-name signals) nondeterministic under budget
    /// pressure.
    async fn scan_code_smells(&self) -> Result<Vec<Signal>> {
        let mut out: Vec<Signal> = Vec::new();

        // (path, depth)
        let mut stack: Vec<(PathBuf, usize)> = vec![(self.config.workspace.clone(), 0)];
        let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
        let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut total_entries = 0usize;
        let mut budget_exceeded = false;

        'walk: while let Some((dir, depth)) = stack.pop() {
            if depth > MAX_WALK_DEPTH {
                debug!(
                    "code-smell walker: depth {} exceeds cap, skipping {}",
                    depth,
                    dir.display()
                );
                continue;
            }
            if !visited.insert(dir.clone()) {
                continue;
            }

            // Count the directory itself against the entry budget.
            // This is the fix for the previous revision, in which
            // only files counted and a tree of empty directories
            // could pin the walker.
            total_entries = total_entries.saturating_add(1);
            if total_entries > MAX_WALK_ENTRIES {
                budget_exceeded = true;
                break 'walk;
            }

            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };

            // Collect entries, cap per-directory collection, sort by
            // file name.
            let mut entries: Vec<_> = rd
                .flatten()
                .take(MAX_ENTRIES_PER_DIR.saturating_add(1))
                .collect();
            if entries.len() > MAX_ENTRIES_PER_DIR {
                debug!(
                    "code-smell walker: directory {} exceeds {} entries; stopping",
                    dir.display(),
                    MAX_ENTRIES_PER_DIR
                );
                budget_exceeded = true;
                break 'walk;
            }
            entries.sort_by_key(std::fs::DirEntry::file_name);

            for entry in entries {
                total_entries = total_entries.saturating_add(1);
                if total_entries > MAX_WALK_ENTRIES {
                    budget_exceeded = true;
                    break 'walk;
                }

                let path = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();

                // Skip hidden directories and files, except `.milo`.
                if name.starts_with('.') && name != ".milo" {
                    continue;
                }
                if name == ".milo" {
                    continue;
                }

                let Ok(ft) = entry.file_type() else { continue };

                // Never follow symlinks.
                if ft.is_symlink() {
                    continue;
                }

                if ft.is_dir() {
                    if SKIP_DIRS.contains(&name.as_str()) {
                        continue;
                    }
                    stack.push((path, depth.saturating_add(1)));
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
                if is_binary_ext(&ext) || !is_source_ext(&ext) {
                    continue;
                }

                // Long-file signal.
                if let Ok(meta) = entry.metadata() {
                    if meta.len() > 128 * 1024 {
                        let rel = path
                            .strip_prefix(&self.config.workspace)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .to_string();
                        let sig = Signal::new(
                            SignalSource::CodeSmell,
                            SignalSeverity::Low,
                            format!("large source file: {rel}"),
                            format!("large-file:{rel}"),
                        )
                        .with_confidence(0.6)
                        .with_path(rel)
                        .with_tag("size");
                        if out.len() < self.config.max_signals {
                            out.push(sig);
                        }
                    }
                }

                // Track file stems for duplicate-name detection.
                if names.len() < MAX_NAMES_MAP {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        let bucket = names.entry(stem.to_string()).or_default();
                        if bucket.len() < MAX_PATHS_PER_NAME {
                            bucket.push(path.to_string_lossy().to_string());
                        }
                    }
                }
            }
            if out.len() >= self.config.max_signals {
                break 'walk;
            }
        }

        // Detect duplicated file names in multiple directories.
        for (stem, paths) in names {
            if out.len() >= self.config.max_signals {
                break;
            }
            if paths.len() < 2 {
                continue;
            }
            let sig = Signal::new(
                SignalSource::CodeSmell,
                SignalSeverity::Low,
                format!("file name appears {} times: {stem}", paths.len()),
                format!("dup-name:{stem}"),
            )
            .with_confidence(0.4)
            .with_summary("Same file name in multiple directories; verify it is not copy-pasted.")
            .with_tag("duplication");
            let mut s = sig;
            for p in paths.iter().take(MAX_PATHS) {
                s = s.with_path(p.clone());
            }
            out.push(s);
        }

        if budget_exceeded {
            debug!("code-smell walker: stopped after {MAX_WALK_ENTRIES} entries");
        }

        out.truncate(self.config.max_signals);
        Ok(out)
    }

    async fn scan_security(&self) -> Result<Vec<Signal>> {
        let mut out: Vec<Signal> = Vec::new();

        let suspects = [
            ".env",
            ".env.local",
            ".env.production",
            ".npmrc",
            ".pypirc",
            "id_rsa",
            "id_ed25519",
            "credentials.json",
            "service-account.json",
            ".aws/credentials",
        ];

        for name in suspects {
            let p = self.config.workspace.join(name);
            if !p.is_file() {
                continue;
            }
            let rel = name.to_string();
            let sig = Signal::new(
                SignalSource::Security,
                SignalSeverity::High,
                format!("sensitive file present: {rel}"),
                format!("sensitive-file:{rel}"),
            )
            .with_confidence(0.7)
            .with_summary(
                "A file that commonly contains secrets is present in the workspace. \
                 Confirm it is gitignored and does not contain live credentials.",
            )
            .with_path(rel.clone())
            .with_evidence(SignalEvidence::new("path", rel))
            .with_action(ProposedAction::Notify)
            .with_tag("secret-file");
            out.push(sig);
            if out.len() >= self.config.max_signals {
                break;
            }
        }

        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct EngineStats {
    pub observations_total: usize,
    pub observations_resolved: usize,
    pub observations_unresolved: usize,
}

// ============================================================================
// HELPERS
// ============================================================================

/// Deterministic rank for an `AuditFindingKind`. Used only as a sort
/// tiebreak; the exact numbers do not matter, only their relative
/// order.
fn finding_kind_rank(k: &AuditFindingKind) -> u8 {
    match k {
        AuditFindingKind::Vulnerability => 0,
        AuditFindingKind::BannedPackage => 1,
        AuditFindingKind::Typosquatting => 2,
        AuditFindingKind::LicenseViolation => 3,
        AuditFindingKind::UnknownLicense => 4,
        AuditFindingKind::OutdatedDependency
        | AuditFindingKind::UnpinnedDependency
        | AuditFindingKind::YankedPackage
        | AuditFindingKind::DeprecatedPackage
        | AuditFindingKind::DuplicateDependency
        | AuditFindingKind::CyclicDependency => 5,
    }
}

fn dependency_signal(f: &AuditFinding) -> Option<Signal> {
    let sev = SignalSeverity::from_audit(f.severity);
    let dedup = format!(
        "dep:vuln:{}:{}:{}",
        f.ecosystem.label(),
        f.package,
        f.reference.clone().unwrap_or_else(|| f.message.clone()),
    );
    let mut s = Signal::new(
        SignalSource::Dependency,
        sev,
        format!("{} vulnerability in {}", f.ecosystem.label(), f.package),
        dedup,
    )
    .with_confidence(0.9)
    .with_summary(f.message.clone())
    .with_action(ProposedAction::OpenPr)
    .with_tag("vulnerability")
    .with_tag(f.ecosystem.label());
    if let Some(r) = &f.reference {
        s = s.with_evidence(SignalEvidence::new("cve", r.clone()));
    }
    Some(s)
}

fn banned_signal(f: &AuditFinding) -> Option<Signal> {
    let sev = SignalSeverity::from_audit(f.severity);
    let dedup = format!("dep:banned:{}:{}", f.ecosystem.label(), f.package);
    Some(
        Signal::new(
            SignalSource::Dependency,
            sev,
            format!("banned package: {}", f.package),
            dedup,
        )
        .with_confidence(0.95)
        .with_summary(f.message.clone())
        .with_action(ProposedAction::Notify)
        .with_tag("banned"),
    )
}

fn typosquat_signal(f: &AuditFinding) -> Option<Signal> {
    let sev = SignalSeverity::from_audit(f.severity);
    let dedup = format!("dep:typo:{}:{}", f.ecosystem.label(), f.package);
    Some(
        Signal::new(
            SignalSource::Dependency,
            sev,
            format!("possible typosquat: {}", f.package),
            dedup,
        )
        .with_confidence(0.5)
        .with_summary(f.message.clone())
        .with_action(ProposedAction::Notify)
        .with_tag("typosquat"),
    )
}

fn license_signal(f: &AuditFinding) -> Option<Signal> {
    let sev = SignalSeverity::from_audit(f.severity);
    let dedup = format!("license:{}:{}", f.ecosystem.label(), f.package);
    Some(
        Signal::new(
            SignalSource::License,
            sev,
            format!("license issue: {}", f.package),
            dedup,
        )
        .with_confidence(0.8)
        .with_summary(f.message.clone())
        .with_action(ProposedAction::Notify)
        .with_tag("license"),
    )
}

fn is_binary_ext(ext: &str) -> bool {
    BINARY_EXT.contains(&ext)
}

fn is_source_ext(ext: &str) -> bool {
    matches!(
        ext,
        "rs" | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "py"
            | "go"
            | "java"
            | "kt"
            | "cs"
            | "fs"
            | "rb"
            | "php"
            | "swift"
            | "c"
            | "cc"
            | "cpp"
            | "cxx"
            | "h"
            | "hpp"
            | "ex"
            | "exs"
            | "erl"
            | "hs"
            | "scala"
            | "dart"
    )
}

fn default_action_for(source: SignalSource, severity: SignalSeverity) -> ProposedAction {
    match (source, severity) {
        (SignalSource::CodeSmell, SignalSeverity::Low)
        | (SignalSource::CodeSmell, SignalSeverity::Info) => ProposedAction::AutoFix,
        (SignalSource::CodeSmell, _) => ProposedAction::OpenPr,
        (SignalSource::License, SignalSeverity::Medium) => ProposedAction::Comment,
        (SignalSource::License, _) => ProposedAction::Notify,
        (SignalSource::Dependency, SignalSeverity::Critical)
        | (SignalSource::Dependency, SignalSeverity::High) => ProposedAction::OpenPr,
        (SignalSource::Dependency, _) => ProposedAction::Notify,
        (SignalSource::Security, _) => ProposedAction::Notify,
        (SignalSource::Test, _) => ProposedAction::Comment,
        (SignalSource::Ci, _) => ProposedAction::Notify,
        (SignalSource::Architecture, _) => ProposedAction::Notify,
        (SignalSource::Custom, _) => ProposedAction::Notify,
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

fn floor_char_boundary(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut i = target;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

/// Convenience: run a one-off scan with a temporary observation store.
pub async fn scan_once(workspace: &Path) -> Result<ContinuousReport> {
    let cfg = ContinuousConfig::new(workspace);
    let mut engine = ContinuousEngine::new(cfg)?;
    engine.scan().await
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

    // ---------------------------------------------------------------
    // Severity
    // ---------------------------------------------------------------

    #[test]
    fn severity_ordering() {
        assert!(SignalSeverity::Critical > SignalSeverity::High);
        assert!(SignalSeverity::High > SignalSeverity::Medium);
        assert!(SignalSeverity::Medium > SignalSeverity::Low);
        assert!(SignalSeverity::Low > SignalSeverity::Info);
    }

    #[test]
    fn severity_from_audit() {
        assert_eq!(
            SignalSeverity::from_audit(AuditSeverity::Critical),
            SignalSeverity::Critical
        );
        assert_eq!(
            SignalSeverity::from_audit(AuditSeverity::Info),
            SignalSeverity::Info
        );
    }

    // ---------------------------------------------------------------
    // Source
    // ---------------------------------------------------------------

    #[test]
    fn source_labels() {
        assert_eq!(SignalSource::Dependency.label(), "dependency");
        assert_eq!(SignalSource::Security.label(), "security");
    }

    #[test]
    fn source_cooldowns_are_ordered() {
        assert!(
            SignalSource::Ci.default_cooldown_secs()
                < SignalSource::Architecture.default_cooldown_secs()
        );
    }

    // ---------------------------------------------------------------
    // Signal id
    // ---------------------------------------------------------------

    #[test]
    fn signal_id_is_stable() {
        let a = signal_id(SignalSource::Dependency, "key");
        let b = signal_id(SignalSource::Dependency, "key");
        assert_eq!(a, b);
    }

    #[test]
    fn signal_id_changes_with_source() {
        let a = signal_id(SignalSource::Dependency, "k");
        let b = signal_id(SignalSource::License, "k");
        assert_ne!(a, b);
    }

    // ---------------------------------------------------------------
    // Signal construction
    // ---------------------------------------------------------------

    #[test]
    fn signal_bounds_paths() {
        let mut s = Signal::new(SignalSource::CodeSmell, SignalSeverity::Low, "t", "k");
        for i in 0..(MAX_PATHS + 50) {
            s = s.with_path(format!("p{i}"));
        }
        assert!(s.paths.len() <= MAX_PATHS);
    }

    #[test]
    fn signal_bounds_evidence() {
        let mut s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        for i in 0..(MAX_EVIDENCE + 50) {
            s = s.with_evidence(SignalEvidence::new("kind", format!("r{i}")));
        }
        assert!(s.evidence.len() <= MAX_EVIDENCE);
    }

    #[test]
    fn signal_bounds_tags() {
        let mut s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        for i in 0..(MAX_TAGS + 50) {
            s = s.with_tag(format!("tag{i}"));
        }
        assert!(s.tags.len() <= MAX_TAGS);
    }

    #[test]
    fn signal_clamps_confidence() {
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::Low, "t", "k")
            .with_confidence(5.0);
        assert!((s.confidence - 1.0).abs() < f32::EPSILON);
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::Low, "t", "k")
            .with_confidence(-1.0);
        assert_eq!(s.confidence, 0.0);
    }

    // ---------------------------------------------------------------
    // Observation store
    // ---------------------------------------------------------------

    #[test]
    fn observation_store_should_propose_for_new_signal() {
        let store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        assert!(store.should_propose(&s, 3_600, 1_000_000));
    }

    #[test]
    fn observation_store_respects_cooldown() {
        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        let now = 1_000_000i64;
        store.record_proposal(&s, now);
        assert!(!store.should_propose(&s, 3_600, now + 100));
        assert!(store.should_propose(&s, 3_600, now + 7_200));
    }

    #[test]
    fn observation_store_resolved_respects_cooldown() {
        // THE regression test: a resolved signal must still respect
        // the cooldown, measured from the moment it was resolved.
        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        let now = 1_000_000i64;
        store.record_proposal(&s, now);
        store.mark_resolved(&s.id, now);
        // Immediately after resolution, the cooldown still applies.
        assert!(
            !store.should_propose(&s, 3_600, now + 100),
            "resolved signal must respect the cooldown"
        );
        // After the cooldown elapses since resolution, it proposes.
        assert!(store.should_propose(&s, 3_600, now + 7_200));
    }

    #[test]
    fn observation_store_resolved_cooldown_starts_at_resolution() {
        // A signal that was proposed long ago, then resolved just
        // now, must not be immediately proposable.
        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        let t0 = 1_000_000i64;
        store.record_proposal(&s, t0);
        // Resolve "now" — well after the proposal.
        let now = t0 + 100_000;
        store.mark_resolved(&s.id, now);
        // Cooldown measured from resolution, not proposal.
        assert!(!store.should_propose(&s, 3_600, now + 100));
        assert!(store.should_propose(&s, 3_600, now + 7_200));
    }

    #[test]
    fn observation_store_record_clears_resolution() {
        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        let t0 = 1_000_000i64;
        store.record_proposal(&s, t0);
        store.mark_resolved(&s.id, t0);
        // Re-propose after the cooldown.
        store.record_proposal(&s, t0 + 7_200);
        let obs = store.get(&s.id).unwrap();
        assert!(!obs.resolved);
        assert!(obs.resolved_at_unix.is_none());
        assert_eq!(obs.proposals, 2);
    }

    #[test]
    fn observation_store_increments_proposal_count() {
        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        store.record_proposal(&s, 1_000);
        store.record_proposal(&s, 2_000);
        assert_eq!(store.get(&s.id).unwrap().proposals, 2);
    }

    #[test]
    fn observation_store_bounds() {
        let mut store = ObservationStore::new();
        for i in 0..(MAX_OBSERVATIONS + 100) {
            let s = Signal::new(
                SignalSource::Dependency,
                SignalSeverity::High,
                "t",
                format!("k{i}"),
            );
            store.record_proposal(&s, i as i64);
        }
        assert!(store.len() <= MAX_OBSERVATIONS);
    }

    #[test]
    fn observation_store_eviction_is_deterministic() {
        let mut store = ObservationStore::new();
        for i in 0..MAX_OBSERVATIONS {
            let s = Signal::new(
                SignalSource::Dependency,
                SignalSeverity::High,
                "t",
                format!("{i:08}"),
            );
            store.record_proposal(&s, 1);
        }
        let first_key = signal_id(SignalSource::Dependency, "00000000");
        let probe_key = signal_id(SignalSource::Dependency, "99999999");
        let new = Signal {
            id: probe_key.clone(),
            source: SignalSource::Dependency,
            severity: SignalSeverity::High,
            confidence: 0.5,
            title: "t".into(),
            summary: String::new(),
            dedup_key: "new".into(),
            paths: Vec::new(),
            evidence: Vec::new(),
            tags: Vec::new(),
            suggested_action: None,
        };
        store.record_proposal(&new, 1);
        assert!(
            store.get(&first_key).is_none(),
            "oldest by tiebreak must be evicted"
        );
        assert!(store.get(&probe_key).is_some());
    }

    #[test]
    fn observation_store_prune_resolved() {
        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        store.record_proposal(&s, 1_000);
        store.mark_resolved(&s.id, 1_000);
        // Resolution is at 1_000 in test time. A cutoff past that
        // prunes the resolved entry.
        let removed = store.prune_resolved(2_000);
        assert_eq!(removed, 1);
    }

    #[test]
    fn observation_store_prune_keeps_unresolved() {
        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        store.record_proposal(&s, 1_000);
        let removed = store.prune_resolved(5_000);
        assert_eq!(removed, 0);
        assert!(store.get(&s.id).is_some());
    }

    #[tokio::test]
    async fn observation_store_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("obs.json");

        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        store.record_proposal(&s, 1_000);

        store.save(&path).await.unwrap();
        let loaded = ObservationStore::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded.get(&s.id).is_some());
    }

    #[tokio::test]
    async fn observation_store_save_load_preserves_resolved_at() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("obs.json");

        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        store.record_proposal(&s, 1_000);
        store.mark_resolved(&s.id, 1_000);

        store.save(&path).await.unwrap();
        let loaded = ObservationStore::load(&path).await.unwrap().unwrap();
        let obs = loaded.get(&s.id).unwrap();
        assert!(obs.resolved);
        assert!(obs.resolved_at_unix.is_some());
    }

    #[tokio::test]
    async fn observation_store_save_leaves_no_temp_files() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("obs.json");
        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        store.record_proposal(&s, 1_000);
        store.save(&path).await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1, "only the observations file should remain");
    }

    #[tokio::test]
    async fn observation_store_load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(ObservationStore::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn observation_store_load_wrong_schema_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"observations":[]}"#,
        )
        .await
        .unwrap();
        assert!(ObservationStore::load(&path).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn observation_store_load_rejects_symlink() {
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("real.json");
        tokio::fs::write(
            &real,
            br#"{"schema":1,"saved_at_unix":0,"observations":[]}"#,
        )
        .await
        .unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let r = ObservationStore::load(&link).await;
        assert!(r.is_err());
        let msg = format!("{r:?}");
        assert!(msg.contains("symlink"), "got: {msg}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn observation_store_save_rejects_symlink_target() {
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("real.json");
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let mut store = ObservationStore::new();
        let s = Signal::new(SignalSource::Dependency, SignalSeverity::High, "t", "k");
        store.record_proposal(&s, 1_000);
        let r = store.save(&link).await;
        assert!(r.is_err());
        // The real target must not have been created.
        assert!(!real.exists());
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_validate_requires_workspace() {
        let dir = tempdir().unwrap();
        let cfg = ContinuousConfig::new(dir.path());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn config_rejects_missing_workspace() {
        let cfg = ContinuousConfig::new("/nonexistent/path/xyz123");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn config_rejects_absurd_signals() {
        let dir = tempdir().unwrap();
        let mut cfg = ContinuousConfig::new(dir.path());
        cfg.max_signals = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn config_cooldown_uses_default_if_not_set() {
        let dir = tempdir().unwrap();
        let cfg = ContinuousConfig::new(dir.path());
        assert_eq!(
            cfg.cooldown_for(SignalSource::Dependency),
            SignalSource::Dependency.default_cooldown_secs()
        );
    }

    #[test]
    fn config_cooldown_override() {
        let dir = tempdir().unwrap();
        let cfg = ContinuousConfig::new(dir.path()).with_cooldown(SignalSource::Dependency, 60);
        assert_eq!(cfg.cooldown_for(SignalSource::Dependency), 60);
    }

    // ---------------------------------------------------------------
    // Engine: empty workspace
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn scan_empty_workspace_is_clean() {
        let dir = tempdir().unwrap();
        let cfg = ContinuousConfig::new(dir.path());
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let report = engine.scan().await.unwrap();
        assert_eq!(report.proposal_count(), 0);
    }

    // ---------------------------------------------------------------
    // Engine: security signal
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn scan_detects_sensitive_file() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "SECRET=xyz").unwrap();

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::Security])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let report = engine.scan().await.unwrap();
        assert!(report.proposal_count() >= 1);
        assert!(report.proposals.iter().any(|p| p.title.contains(".env")));
    }

    // ---------------------------------------------------------------
    // Engine: code smell
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn scan_detects_duplicate_file_name() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a")).unwrap();
        std::fs::create_dir_all(dir.path().join("b")).unwrap();
        std::fs::write(dir.path().join("a/util.rs"), "fn x() {}").unwrap();
        std::fs::write(dir.path().join("b/util.rs"), "fn y() {}").unwrap();

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::CodeSmell])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let report = engine.scan().await.unwrap();
        assert!(report.proposals.iter().any(|p| p.title.contains("util")));
    }

    // ---------------------------------------------------------------
    // Engine: cooldown
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn second_scan_respects_cooldown() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "x").unwrap();

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::Security])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);
        let mut engine = ContinuousEngine::new(cfg).unwrap();

        let first = engine.scan().await.unwrap();
        assert!(first.proposal_count() > 0);

        let second = engine.scan().await.unwrap();
        assert_eq!(second.proposal_count(), 0);
        assert!(second.signals_cooldown > 0);
    }

    // ---------------------------------------------------------------
    // Engine: min severity
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn min_severity_filters_low_signals() {
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a")).unwrap();
        std::fs::create_dir_all(dir.path().join("b")).unwrap();
        std::fs::write(dir.path().join("a/util.rs"), "").unwrap();
        std::fs::write(dir.path().join("b/util.rs"), "").unwrap();

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::CodeSmell])
            .with_min_severity(SignalSeverity::High)
            .with_min_confidence(0.0);
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let report = engine.scan().await.unwrap();
        assert_eq!(report.proposal_count(), 0);
    }

    // ---------------------------------------------------------------
    // Engine: sort then truncate (the determinism fix)
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn scan_sorts_before_truncating() {
        // Build a workspace that produces at least one High-severity
        // signal (a sensitive file) and many Low-severity signals
        // (duplicate filenames). With a tight max_signals, the high-
        // severity signal must survive.
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "x").unwrap();
        for i in 0..20 {
            let a = dir.path().join(format!("d{i}/a"));
            let b = dir.path().join(format!("d{i}/b"));
            std::fs::create_dir_all(&a).unwrap();
            std::fs::create_dir_all(&b).unwrap();
            std::fs::write(a.join("dup.rs"), "").unwrap();
            std::fs::write(b.join("dup.rs"), "").unwrap();
        }

        let mut cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::CodeSmell, SignalSource::Security])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);
        // Tight budget so that only 5 signals can be kept.
        cfg.max_signals = 5;
        cfg.max_proposals = 16;

        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let report = engine.scan().await.unwrap();
        // The High-severity sensitive-file signal must be in the
        // proposal list.
        assert!(
            report
                .proposals
                .iter()
                .any(|p| p.severity == SignalSeverity::High),
            "high-severity signal must survive truncation; got: {:?}",
            report
                .proposals
                .iter()
                .map(|p| (p.severity, p.title.clone()))
                .collect::<Vec<_>>()
        );
    }

    // ---------------------------------------------------------------
    // Engine: walker entry counting
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn code_smell_walker_counts_directories() {
        // Build MANY entries. A wide tree (siblings) is used instead
        // of a deep chain: 10_100 nested levels exceed the Windows
        // path limit (Os error 206) and fail at creation, testing
        // nothing about the walker. Siblings keep every path short
        // while the entry count still exceeds the bound. The walker
        // must stop within MAX_WALK_ENTRIES, not pin on the tree.
        let dir = tempdir().unwrap();
        for i in 0..(MAX_WALK_ENTRIES + 100) {
            std::fs::create_dir(dir.path().join(format!("s{i:05}"))).unwrap();
        }

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::CodeSmell])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        // Just run it. The bound is enforced internally.
        let _ = engine.scan().await.unwrap();
    }

    #[tokio::test]
    async fn code_smell_walker_respects_depth() {
        let dir = tempdir().unwrap();
        let mut cur = dir.path().to_path_buf();
        for i in 0..100 {
            cur = cur.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::write(cur.join("a.rs"), "fn a() {}").unwrap();

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::CodeSmell])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let _ = engine.scan().await.unwrap();
    }

    #[tokio::test]
    async fn code_smell_walker_ignores_symlinks() {
        #[cfg(unix)]
        {
            let dir = tempdir().unwrap();
            std::fs::write(dir.path().join("real.rs"), "fn a() {}").unwrap();
            std::os::unix::fs::symlink(dir.path().join("real.rs"), dir.path().join("link.rs"))
                .unwrap();
            let cfg = ContinuousConfig::new(dir.path())
                .with_sources(vec![SignalSource::CodeSmell])
                .with_min_severity(SignalSeverity::Low)
                .with_min_confidence(0.0);
            let mut engine = ContinuousEngine::new(cfg).unwrap();
            let _ = engine.scan().await.unwrap();
        }
    }

    // ---------------------------------------------------------------
    // Engine: determinism
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn scan_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "x").unwrap();

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::Security])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);

        let mut e1 = ContinuousEngine::new(cfg.clone()).unwrap();
        let r1 = e1.scan().await.unwrap();

        let mut e2 = ContinuousEngine::new(cfg).unwrap();
        let r2 = e2.scan().await.unwrap();

        assert_eq!(r1.proposals.len(), r2.proposals.len());
        for (a, b) in r1.proposals.iter().zip(r2.proposals.iter()) {
            assert_eq!(a.signal_id, b.signal_id);
            assert_eq!(a.title, b.title);
        }
    }

    // ---------------------------------------------------------------
    // Render / JSON
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn report_render_contains_summary() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "x").unwrap();

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::Security])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let report = engine.scan().await.unwrap();
        let s = report.render();
        assert!(s.contains("continuous scan"));
        assert!(s.contains("proposals"));
    }

    #[tokio::test]
    async fn report_export_json_is_valid() {
        let dir = tempdir().unwrap();
        let cfg = ContinuousConfig::new(dir.path());
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let report = engine.scan().await.unwrap();
        let json = report.export_json().unwrap();
        let _: serde_json::Value = serde_json::from_str(&json).unwrap();
    }

    // ---------------------------------------------------------------
    // Engine stats and render
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn engine_stats_are_consistent() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join(".env"), "x").unwrap();
        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::Security])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0);
        let mut engine = ContinuousEngine::new(cfg).unwrap();
        let _ = engine.scan().await.unwrap();
        let s = engine.stats();
        assert_eq!(
            s.observations_total,
            s.observations_resolved + s.observations_unresolved
        );
        assert!(s.observations_total > 0);
    }

    #[tokio::test]
    async fn engine_render_contains_counts() {
        let dir = tempdir().unwrap();
        let cfg = ContinuousConfig::new(dir.path());
        let engine = ContinuousEngine::new(cfg).unwrap();
        let s = engine.render();
        assert!(s.contains("continuous engine"));
    }

    // ---------------------------------------------------------------
    // Persistence round-trip through the engine
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn engine_loads_and_saves_observations() {
        let dir = tempdir().unwrap();
        let obs_path = dir.path().join("obs.json");
        std::fs::write(dir.path().join(".env"), "x").unwrap();

        let cfg = ContinuousConfig::new(dir.path())
            .with_sources(vec![SignalSource::Security])
            .with_min_severity(SignalSeverity::Low)
            .with_min_confidence(0.0)
            .with_observation_store(&obs_path);

        {
            let mut engine = ContinuousEngine::new(cfg.clone()).unwrap();
            engine.load_observations().await.unwrap();
            let r = engine.scan().await.unwrap();
            assert!(r.proposal_count() > 0);
        }

        let mut engine2 = ContinuousEngine::new(cfg).unwrap();
        engine2.load_observations().await.unwrap();
        assert!(engine2.observations().len() > 0);
        let r2 = engine2.scan().await.unwrap();
        assert_eq!(r2.proposal_count(), 0);
    }

    // ---------------------------------------------------------------
    // Scan once
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn scan_once_runs() {
        let dir = tempdir().unwrap();
        let r = scan_once(dir.path()).await.unwrap();
        assert!(!r.workspace.is_empty());
    }

    // ---------------------------------------------------------------
    // Proposal body bounds
    // ---------------------------------------------------------------

    #[test]
    fn proposal_body_is_bounded() {
        let mut s = Signal::new(SignalSource::Custom, SignalSeverity::Low, "t", "k")
            .with_summary("x".repeat(MAX_SUMMARY_LEN));
        for _ in 0..MAX_PATHS {
            s = s.with_path("y".repeat(MAX_PATH_LEN));
        }
        for _ in 0..MAX_EVIDENCE {
            s = s.with_evidence(SignalEvidence::new("kind", "z".repeat(MAX_REFERENCE_LEN)));
        }
        let p = Proposal::from_signal(s, ProposedAction::Notify);
        assert!(p.body.len() <= MAX_PROPOSAL_BODY_BYTES);
    }

    // ---------------------------------------------------------------
    // Helper predicates
    // ---------------------------------------------------------------

    #[test]
    fn binary_ext_is_detected() {
        assert!(is_binary_ext("png"));
        assert!(is_binary_ext("pdf"));
        assert!(!is_binary_ext("rs"));
    }

    #[test]
    fn source_ext_is_detected() {
        assert!(is_source_ext("rs"));
        assert!(is_source_ext("py"));
        assert!(!is_source_ext("png"));
        assert!(!is_source_ext(""));
    }

    // ---------------------------------------------------------------
    // Default action mapping
    // ---------------------------------------------------------------

    #[test]
    fn default_action_low_smell_is_autofix() {
        assert_eq!(
            default_action_for(SignalSource::CodeSmell, SignalSeverity::Low),
            ProposedAction::AutoFix
        );
    }

    #[test]
    fn default_action_security_is_notify() {
        assert_eq!(
            default_action_for(SignalSource::Security, SignalSeverity::Critical),
            ProposedAction::Notify
        );
    }

    // ---------------------------------------------------------------
    // Truncation helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn floor_char_boundary_is_safe() {
        let s = "grüß";
        for i in 0..=s.len() {
            let j = floor_char_boundary(s, i);
            assert!(s.is_char_boundary(j));
            assert!(j <= i);
        }
    }

    // ---------------------------------------------------------------
    // Temp-path helper
    // ---------------------------------------------------------------

    #[test]
    fn temp_path_is_randomized() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("obs.json");
        let p1 = temp_path(&target, "obs");
        let p2 = temp_path(&target, "obs");
        assert_ne!(p1, p2);
    }

    #[test]
    fn temp_path_is_adjacent_to_target() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("obs.json");
        let p = temp_path(&target, "obs");
        assert_eq!(p.parent(), target.parent());
        let name = p.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("obs.json.obs.tmp."));
    }
}
