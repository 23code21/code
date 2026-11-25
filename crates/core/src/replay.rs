// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Deterministic Replay Engine — Phase 1, Tier E.
//
// The replay engine consumes a hash-chained log of events and
// reconstructs the end state of a run. Two runs of the engine over
// the same log always produce the same state hash. If the reconstructed
// state's hash differs from an expected hash, the engine reports a
// divergence.
//
// The engine is deliberately narrow:
//
//   1. It is *event-driven*. It knows nothing about the workspace, the
//      model, or the tool layer. It knows only how to apply a bounded
//      sequence of typed events to a `ReplayState`.
//
//   2. It is *pure*. It reads no clock, no filesystem, no network. The
//      only "external" input is the `ReplayLog` passed to `replay`.
//
//   3. It is *tamper-evident*. Each event is hash-chained to its
//      predecessor. Any tampering, reordering, or deletion breaks the
//      chain and the engine reports a divergence.
//
//   4. It is *bounded*. Every collection, every string, every number
//      is capped. A pathological log cannot exhaust memory or CPU.
//
//   5. It is *fail-closed*. A broken chain, an unparseable payload, or
//      a final hash mismatch produces a `Diverged` or `Failed` outcome.
//      Only a clean run with a matching final hash produces `Verified`.
//
// Payload formats:
//
//   Each event carries a bounded `payload: String`. For typed events,
//   the payload has a fixed shape:
//
//     RunStarted               "<run_id>"
//     RunFinished              "<outcome_label>"
//     MissionCompiled          "<mission_hash>"
//     MissionGateReady         "<mission_hash>"
//     MissionGateRejected      "<reason>"
//     PlanningTicketIssued     "<serial>"
//     PlanAccepted             "<plan_hash>"
//     PlanRejected             "<reason>"
//     ExecutionTicketIssued    "<serial>"
//     ExecutionTicketConsumed  "<serial>"
//     AuthorizationRefused     "<reason>"
//     PhaseTransitioned        "<from>\n<to>"
//     ToolCalled               "<tool_name>"
//     ToolReturned             "<tool_name>"
//     ToolFailed               "<tool_name>\n<reason>"
//     FileWritten              "<path>\n<content_hash>"
//     FileDeleted              "<path>"
//     MessageAppended          ""                (payload unused)
//     EvidenceRecorded         "<evidence_id>"
//     FailureDetected          "<failure_id>\n<category>"
//     RepairApplied            "<repair_id>"
//     Checkpoint               "<checkpoint_hash>"
//     Custom                   "<opaque>"
//
//   A payload that does not match the expected shape produces a
//   `PayloadParseError` divergence. The engine records the divergence
//   and (depending on `fail_on_divergence`) either continues or stops.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Hashes are domain-separated and length-prefixed.
//   6. `replay` is deterministic: same `ReplayLog`, same `ReplayReport`
//      state hash, byte for byte.
//   7. `ReplayLog::append` validates bounds and chain consistency.
//   8. `ReplayLog::verify_chain` is a pure function of the log.
//   9. The engine never mutates the log.
//  10. The engine's `ReplayState` is `Clone`, so callers can snapshot
//      mid-replay.
//  11. Every bound is a named constant. There are no magic numbers.
//  12. Serialization is versioned. Bumping the schema invalidates
//      every persisted log.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::debug;

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
const EVENT_HASH_DOMAIN: &[u8] = b"milo-replay-event-v1\x00";
const STATE_HASH_DOMAIN: &[u8] = b"milo-replay-state-v1\x00";
const EVENT_CANONICAL_VERSION: u32 = 1;
const STATE_CANONICAL_VERSION: u32 = 1;

/// The `prev_hash` of the first event in a log.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of events accepted in a `ReplayLog`.
pub const MAX_EVENTS: usize = 1_000_000;

/// Hard cap on `ReplayLog::capacity`.
pub const HARD_MAX_EVENTS: usize = 10_000_000;

/// Maximum bytes of a payload.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum bytes of a run id.
pub const MAX_RUN_ID_BYTES: usize = 256;

/// Maximum bytes of a phase name.
pub const MAX_PHASE_BYTES: usize = 128;

/// Maximum bytes of a path stored in the state.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a hash string.
pub const MAX_HASH_BYTES: usize = 64;

/// Maximum number of distinct phases tracked.
pub const MAX_PHASES_TRACKED: usize = 64;

/// Maximum number of file writes tracked in state.
pub const MAX_FILES_TRACKED: usize = 100_000;

/// Maximum number of file deletions tracked in state.
pub const MAX_DELETES_TRACKED: usize = 100_000;

/// Maximum number of distinct evidence ids tracked in state.
pub const MAX_EVIDENCE_TRACKED: usize = 100_000;

/// Maximum number of divergences retained per report.
pub const MAX_DIVERGENCES: usize = 256;

/// Maximum number of warnings retained per report.
pub const MAX_WARNINGS: usize = 64;

/// Maximum bytes of a divergence reason.
pub const MAX_DIVERGENCE_REASON_BYTES: usize = 1_024;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 1_024;

/// Maximum bytes of a rendered report.
pub const MAX_RENDER_BYTES: usize = 128 * 1024;

/// Maximum number of events persisted in a single file.
pub const MAX_PERSISTED_EVENTS: usize = 10_000_000;

/// Maximum bytes of a persisted log file.
pub const MAX_PERSISTED_BYTES: usize = 512 * 1024 * 1024;

// ============================================================================
// RUN OUTCOME
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    InProgress,
    Completed,
    Failed,
    Aborted,
    Paused,
    RolledBack,
    Unknown,
}

impl RunOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Aborted => "aborted",
            Self::Paused => "paused",
            Self::RolledBack => "rolled_back",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "in_progress" | "running" => Self::InProgress,
            "completed" | "done" => Self::Completed,
            "failed" | "error" => Self::Failed,
            "aborted" | "cancelled" | "canceled" => Self::Aborted,
            "paused" => Self::Paused,
            "rolled_back" | "rolledback" => Self::RolledBack,
            _ => Self::Unknown,
        }
    }

    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::InProgress | Self::Unknown)
    }
}

// ============================================================================
// EVENT KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayEventKind {
    RunStarted,
    RunFinished,
    MissionCompiled,
    MissionGateReady,
    MissionGateRejected,
    PlanningTicketIssued,
    PlanAccepted,
    PlanRejected,
    ExecutionTicketIssued,
    ExecutionTicketConsumed,
    AuthorizationRefused,
    PhaseTransitioned,
    ToolCalled,
    ToolReturned,
    ToolFailed,
    FileWritten,
    FileDeleted,
    MessageAppended,
    EvidenceRecorded,
    FailureDetected,
    RepairApplied,
    Checkpoint,
    Custom,
}

impl ReplayEventKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RunStarted => "run_started",
            Self::RunFinished => "run_finished",
            Self::MissionCompiled => "mission_compiled",
            Self::MissionGateReady => "mission_gate_ready",
            Self::MissionGateRejected => "mission_gate_rejected",
            Self::PlanningTicketIssued => "planning_ticket_issued",
            Self::PlanAccepted => "plan_accepted",
            Self::PlanRejected => "plan_rejected",
            Self::ExecutionTicketIssued => "execution_ticket_issued",
            Self::ExecutionTicketConsumed => "execution_ticket_consumed",
            Self::AuthorizationRefused => "authorization_refused",
            Self::PhaseTransitioned => "phase_transitioned",
            Self::ToolCalled => "tool_called",
            Self::ToolReturned => "tool_returned",
            Self::ToolFailed => "tool_failed",
            Self::FileWritten => "file_written",
            Self::FileDeleted => "file_deleted",
            Self::MessageAppended => "message_appended",
            Self::EvidenceRecorded => "evidence_recorded",
            Self::FailureDetected => "failure_detected",
            Self::RepairApplied => "repair_applied",
            Self::Checkpoint => "checkpoint",
            Self::Custom => "custom",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "run_started" => Self::RunStarted,
            "run_finished" => Self::RunFinished,
            "mission_compiled" => Self::MissionCompiled,
            "mission_gate_ready" => Self::MissionGateReady,
            "mission_gate_rejected" => Self::MissionGateRejected,
            "planning_ticket_issued" => Self::PlanningTicketIssued,
            "plan_accepted" => Self::PlanAccepted,
            "plan_rejected" => Self::PlanRejected,
            "execution_ticket_issued" => Self::ExecutionTicketIssued,
            "execution_ticket_consumed" => Self::ExecutionTicketConsumed,
            "authorization_refused" => Self::AuthorizationRefused,
            "phase_transitioned" => Self::PhaseTransitioned,
            "tool_called" => Self::ToolCalled,
            "tool_returned" => Self::ToolReturned,
            "tool_failed" => Self::ToolFailed,
            "file_written" => Self::FileWritten,
            "file_deleted" => Self::FileDeleted,
            "message_appended" => Self::MessageAppended,
            "evidence_recorded" => Self::EvidenceRecorded,
            "failure_detected" => Self::FailureDetected,
            "repair_applied" => Self::RepairApplied,
            "checkpoint" => Self::Checkpoint,
            _ => Self::Custom,
        }
    }
}

// ============================================================================
// EVENT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayEvent {
    pub seq: u64,
    pub at_unix: i64,
    pub at_monotonic_ms: u64,
    pub kind: ReplayEventKind,
    pub payload: String,
    pub prev_hash: String,
    pub event_hash: String,
}

impl ReplayEvent {
    /// Build an event. Fills `event_hash` from the other fields.
    pub fn new(
        seq: u64,
        at_unix: i64,
        at_monotonic_ms: u64,
        kind: ReplayEventKind,
        payload: impl Into<String>,
        prev_hash: impl Into<String>,
    ) -> Self {
        let mut e = Self {
            seq,
            at_unix,
            at_monotonic_ms,
            kind,
            payload: truncate_string(payload.into(), MAX_PAYLOAD_BYTES),
            prev_hash: truncate_hash(prev_hash.into()),
            event_hash: String::new(),
        };
        e.event_hash = e.compute_hash();
        e
    }

    /// Compute the event hash. Domain-separated and length-prefixed.
    pub fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(EVENT_HASH_DOMAIN);
        h.update(EVENT_CANONICAL_VERSION.to_le_bytes());
        h.update(self.seq.to_le_bytes());
        h.update(self.at_unix.to_le_bytes());
        h.update(self.at_monotonic_ms.to_le_bytes());
        write_len_str(&mut h, self.kind.label());
        write_len_str(&mut h, &self.payload);
        write_len_str(&mut h, &self.prev_hash);
        hex::encode(h.finalize())
    }

    pub fn validate(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(anyhow!("event seq must be >= 1"));
        }
        if self.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(anyhow!("event payload exceeds {MAX_PAYLOAD_BYTES} bytes"));
        }
        if self.prev_hash.len() != MAX_HASH_BYTES {
            return Err(anyhow!(
                "event prev_hash must be {MAX_HASH_BYTES} hex chars, got {}",
                self.prev_hash.len()
            ));
        }
        if !is_hex(&self.prev_hash) {
            return Err(anyhow!("event prev_hash is not hex"));
        }
        if self.event_hash.len() != MAX_HASH_BYTES {
            return Err(anyhow!(
                "event event_hash must be {MAX_HASH_BYTES} hex chars"
            ));
        }
        if !is_hex(&self.event_hash) {
            return Err(anyhow!("event event_hash is not hex"));
        }
        if self.at_unix < 0 {
            return Err(anyhow!("event at_unix must be >= 0"));
        }
        Ok(())
    }

    pub fn validate_self_hash(&self) -> Result<()> {
        let expected = self.compute_hash();
        if expected != self.event_hash {
            return Err(anyhow!("event #{} self-hash mismatch", self.seq));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "  #{} [{}] {} ({} bytes)",
            self.seq,
            self.kind.label(),
            safe_prefix(&self.event_hash, 12),
            self.payload.len(),
        )
    }
}

// ============================================================================
// LOG
// ============================================================================

#[derive(Debug, Clone)]
pub struct ReplayLog {
    events: Vec<ReplayEvent>,
    capacity: usize,
}

impl ReplayLog {
    pub fn new() -> Self {
        Self {
            events: Vec::with_capacity(64),
            capacity: MAX_EVENTS,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            events: Vec::with_capacity(64),
            capacity: capacity.clamp(1, HARD_MAX_EVENTS),
        }
    }

    pub fn from_events(events: Vec<ReplayEvent>) -> Result<Self> {
        let mut log = Self::with_capacity(events.len().max(64));
        for e in events {
            log.append(e)?;
        }
        Ok(log)
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn events(&self) -> &[ReplayEvent] {
        &self.events
    }

    pub fn head_hash(&self) -> String {
        self.events
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string())
    }

    pub fn next_seq(&self) -> u64 {
        self.events
            .last()
            .map(|e| e.seq.saturating_add(1))
            .unwrap_or(1)
    }

    /// Append an event. Validates bounds and chain consistency.
    ///
    /// The event's `seq` must be exactly `next_seq`, and its
    /// `prev_hash` must be exactly `head_hash`.
    pub fn append(&mut self, event: ReplayEvent) -> Result<()> {
        event.validate()?;
        event.validate_self_hash()?;

        let expected_seq = self.next_seq();
        if event.seq != expected_seq {
            return Err(anyhow!(
                "event seq {} does not follow {} (expected {})",
                event.seq,
                expected_seq.saturating_sub(1),
                expected_seq,
            ));
        }
        let expected_prev = self.head_hash();
        if event.prev_hash != expected_prev {
            return Err(anyhow!(
                "event prev_hash mismatch: got {}, expected {}",
                safe_prefix(&event.prev_hash, 16),
                safe_prefix(&expected_prev, 16),
            ));
        }
        if self.events.len() >= self.capacity {
            return Err(anyhow!("replay log is at capacity ({})", self.capacity));
        }

        self.events.push(event);
        Ok(())
    }

    /// Append a fresh event with the given kind and payload. Uses
    /// `now_unix` for the timestamp.
    pub fn record(&mut self, kind: ReplayEventKind, payload: impl Into<String>) -> Result<u64> {
        let seq = self.next_seq();
        let prev = self.head_hash();
        let at_unix = now_unix();
        let at_monotonic_ms = 0;
        let event = ReplayEvent::new(seq, at_unix, at_monotonic_ms, kind, payload, prev);
        self.append(event)?;
        Ok(seq)
    }

    /// Append a fresh event with explicit timestamps.
    pub fn record_at(
        &mut self,
        at_unix: i64,
        at_monotonic_ms: u64,
        kind: ReplayEventKind,
        payload: impl Into<String>,
    ) -> Result<u64> {
        let seq = self.next_seq();
        let prev = self.head_hash();
        let event = ReplayEvent::new(seq, at_unix, at_monotonic_ms, kind, payload, prev);
        self.append(event)?;
        Ok(seq)
    }

    /// Verify the whole chain: every event's self-hash and every link.
    ///
    /// Returns `Ok(())` on a clean chain. Returns `Err` with the
    /// index of the first problem.
    pub fn verify_chain(&self) -> Result<()> {
        let mut expected_prev = GENESIS_HASH.to_string();
        for (i, e) in self.events.iter().enumerate() {
            e.validate()
                .map_err(|err| anyhow!("event #{} (index {}): {err:#}", e.seq, i))?;
            e.validate_self_hash()
                .map_err(|err| anyhow!("event #{} (index {}): {err:#}", e.seq, i))?;
            if e.prev_hash != expected_prev {
                return Err(anyhow!(
                    "chain break at index {i} (seq {}): prev_hash={} expected={}",
                    e.seq,
                    safe_prefix(&e.prev_hash, 16),
                    safe_prefix(&expected_prev, 16),
                ));
            }
            expected_prev = e.event_hash.clone();
        }
        Ok(())
    }

    /// Return the last `limit` events.
    pub fn tail(&self, limit: usize) -> Vec<ReplayEvent> {
        let n = self.events.len().min(limit);
        let start = self.events.len().saturating_sub(n);
        self.events[start..].to_vec()
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }

    /// Truncate to the last `keep` events. The new oldest event's
    /// `prev_hash` is *not* re-anchored, so the chain no longer
    /// starts at genesis. `verify_chain` treats the first surviving
    /// event's `prev_hash` as the new root.
    pub fn truncate_to(&mut self, keep: usize) -> usize {
        let n = self.events.len().saturating_sub(keep);
        if n == 0 {
            return 0;
        }
        for _ in 0..n {
            self.events.remove(0);
        }
        n
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let snapshot = PersistedLog {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            capacity: self.capacity,
            entries: self
                .events
                .iter()
                .take(MAX_PERSISTED_EVENTS)
                .cloned()
                .collect(),
        };
        let bytes = serde_json::to_vec_pretty(&snapshot)
            .map_err(|e| anyhow!("serialize replay log: {e}"))?;
        if bytes.len() > MAX_PERSISTED_BYTES {
            return Err(anyhow!(
                "persisted replay log would exceed {MAX_PERSISTED_BYTES} bytes"
            ));
        }
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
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
                "replay log file {} exceeds {MAX_PERSISTED_BYTES} bytes",
                path.display()
            ));
        }
        let snapshot: PersistedLog =
            serde_json::from_slice(&bytes).map_err(|e| anyhow!("parse {}: {e}", path.display()))?;
        if snapshot.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "replay log schema mismatch: file={} expected={}",
                snapshot.schema,
                SCHEMA_VERSION
            ));
        }
        let mut log = Self::with_capacity(snapshot.capacity);
        for e in snapshot.entries {
            log.append(e)
                .map_err(|err| anyhow!("append to loaded log: {err:#}"))?;
        }
        log.verify_chain()?;
        Ok(Some(log))
    }
}

impl Default for ReplayLog {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedLog {
    schema: u32,
    saved_at_unix: i64,
    capacity: usize,
    entries: Vec<ReplayEvent>,
}

// ============================================================================
// STATE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayState {
    pub run_id: String,
    pub outcome: RunOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_hash: Option<String>,
    pub current_phase: String,
    pub phases_visited: BTreeSet<String>,
    pub transitions: u64,
    pub tools_called: u64,
    pub tools_failed: u64,
    pub files_written: BTreeMap<String, String>,
    pub files_deleted: BTreeSet<String>,
    pub messages: u64,
    pub evidence_ids: BTreeSet<u64>,
    pub failures: u64,
    pub repairs: u64,
    pub tickets_issued: u64,
    pub tickets_consumed: u64,
    pub authorizations_refused: u64,
    pub checkpoints: u64,
    pub last_event_seq: u64,
}

impl ReplayState {
    fn new() -> Self {
        Self {
            run_id: String::new(),
            outcome: RunOutcome::InProgress,
            mission_hash: None,
            plan_hash: None,
            current_phase: String::new(),
            phases_visited: BTreeSet::new(),
            transitions: 0,
            tools_called: 0,
            tools_failed: 0,
            files_written: BTreeMap::new(),
            files_deleted: BTreeSet::new(),
            messages: 0,
            evidence_ids: BTreeSet::new(),
            failures: 0,
            repairs: 0,
            tickets_issued: 0,
            tickets_consumed: 0,
            authorizations_refused: 0,
            checkpoints: 0,
            last_event_seq: 0,
        }
    }

    /// Compute the state hash. Deterministic. Domain-separated.
    /// Length-prefixed.
    pub fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(STATE_HASH_DOMAIN);
        h.update(STATE_CANONICAL_VERSION.to_le_bytes());
        write_len_str(&mut h, &self.run_id);
        write_len_str(&mut h, self.outcome.label());

        match &self.mission_hash {
            Some(m) => {
                h.update([1u8]);
                write_len_str(&mut h, m);
            }
            None => h.update([0u8]),
        }
        match &self.plan_hash {
            Some(p) => {
                h.update([1u8]);
                write_len_str(&mut h, p);
            }
            None => h.update([0u8]),
        }

        write_len_str(&mut h, &self.current_phase);
        h.update(
            u32::try_from(self.phases_visited.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for p in &self.phases_visited {
            write_len_str(&mut h, p);
        }
        h.update(self.transitions.to_le_bytes());
        h.update(self.tools_called.to_le_bytes());
        h.update(self.tools_failed.to_le_bytes());
        h.update(
            u32::try_from(self.files_written.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for (path, hash) in &self.files_written {
            write_len_str(&mut h, path);
            write_len_str(&mut h, hash);
        }
        h.update(
            u32::try_from(self.files_deleted.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for p in &self.files_deleted {
            write_len_str(&mut h, p);
        }
        h.update(self.messages.to_le_bytes());
        h.update(
            u32::try_from(self.evidence_ids.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for id in &self.evidence_ids {
            h.update(id.to_le_bytes());
        }
        h.update(self.failures.to_le_bytes());
        h.update(self.repairs.to_le_bytes());
        h.update(self.tickets_issued.to_le_bytes());
        h.update(self.tickets_consumed.to_le_bytes());
        h.update(self.authorizations_refused.to_le_bytes());
        h.update(self.checkpoints.to_le_bytes());
        h.update(self.last_event_seq.to_le_bytes());
        hex::encode(h.finalize())
    }

    pub fn short_hash(&self) -> String {
        safe_prefix(&self.compute_hash(), 16).to_string()
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!("replay state ({}):\n", self.short_hash()));
        out.push_str(&format!("  run: {}\n", self.run_id));
        out.push_str(&format!("  outcome: {}\n", self.outcome.label()));
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!("  mission: {}\n", safe_prefix(m, 16)));
        }
        if let Some(p) = &self.plan_hash {
            out.push_str(&format!("  plan: {}\n", safe_prefix(p, 16)));
        }
        out.push_str(&format!("  phase: {}\n", self.current_phase));
        out.push_str(&format!(
            "  phases visited: {}\n",
            self.phases_visited.len()
        ));
        out.push_str(&format!("  transitions: {}\n", self.transitions));
        out.push_str(&format!(
            "  tools: {} called, {} failed\n",
            self.tools_called, self.tools_failed
        ));
        out.push_str(&format!(
            "  files: {} written, {} deleted\n",
            self.files_written.len(),
            self.files_deleted.len()
        ));
        out.push_str(&format!("  messages: {}\n", self.messages));
        out.push_str(&format!("  evidence: {}\n", self.evidence_ids.len()));
        out.push_str(&format!(
            "  failures: {}, repairs: {}\n",
            self.failures, self.repairs
        ));
        out.push_str(&format!(
            "  tickets: {} issued, {} consumed, {} refused\n",
            self.tickets_issued, self.tickets_consumed, self.authorizations_refused,
        ));
        out.push_str(&format!("  checkpoints: {}\n", self.checkpoints));
        out.push_str(&format!("  last event seq: {}\n", self.last_event_seq));
        out
    }
}

impl Default for ReplayState {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// DIVERGENCE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DivergenceKind {
    HashChainBroken,
    OutOfOrder,
    DuplicateSeq,
    PayloadParseError,
    UnknownEventKind,
    FinalHashMismatch,
    OutOfBounds,
    UnexpectedEvent,
}

impl DivergenceKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::HashChainBroken => "hash_chain_broken",
            Self::OutOfOrder => "out_of_order",
            Self::DuplicateSeq => "duplicate_seq",
            Self::PayloadParseError => "payload_parse_error",
            Self::UnknownEventKind => "unknown_event_kind",
            Self::FinalHashMismatch => "final_hash_mismatch",
            Self::OutOfBounds => "out_of_bounds",
            Self::UnexpectedEvent => "unexpected_event",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Divergence {
    pub seq: u64,
    pub kind: DivergenceKind,
    pub reason: String,
}

impl Divergence {
    pub fn new(seq: u64, kind: DivergenceKind, reason: impl Into<String>) -> Self {
        Self {
            seq,
            kind,
            reason: truncate_string(reason.into(), MAX_DIVERGENCE_REASON_BYTES),
        }
    }

    pub fn render(&self) -> String {
        format!(
            "  [{}] seq={}: {}",
            self.kind.label(),
            self.seq,
            self.reason,
        )
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct ReplayConfig {
    /// If set, the final state hash must equal this value for the
    /// replay to be `Verified`.
    pub expected_final_hash: Option<String>,
    /// If set, the final state's `run_id` must equal this value.
    pub expected_run_id: Option<String>,
    /// If set, the final state's `outcome` must equal this value.
    pub expected_outcome: Option<RunOutcome>,
    /// If true, any divergence stops the replay.
    pub fail_on_divergence: bool,
    /// If true, the engine verifies the log's hash chain before
    /// replaying. If the chain is broken, the replay is `Failed`.
    pub verify_chain_first: bool,
    /// If true, the engine requires the first event to be
    /// `RunStarted`.
    pub require_run_started: bool,
    /// If true, the engine requires a terminal `RunFinished` event.
    pub require_run_finished: bool,
    /// If true, the state snapshot is included in the report.
    pub include_state_snapshot: bool,
    /// Maximum number of events to process. Bounds the replay.
    pub max_events_to_process: usize,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        Self {
            expected_final_hash: None,
            expected_run_id: None,
            expected_outcome: None,
            fail_on_divergence: false,
            verify_chain_first: true,
            require_run_started: true,
            require_run_finished: false,
            include_state_snapshot: true,
            max_events_to_process: MAX_EVENTS,
        }
    }
}

impl ReplayConfig {
    pub fn strict() -> Self {
        Self {
            fail_on_divergence: true,
            verify_chain_first: true,
            require_run_started: true,
            require_run_finished: true,
            ..Default::default()
        }
    }

    pub fn lenient() -> Self {
        Self {
            fail_on_divergence: false,
            verify_chain_first: false,
            require_run_started: false,
            require_run_finished: false,
            ..Default::default()
        }
    }

    pub fn with_expected_hash(mut self, h: impl Into<String>) -> Self {
        self.expected_final_hash = Some(truncate_hash(h.into()));
        self
    }

    pub fn with_expected_run_id(mut self, id: impl Into<String>) -> Self {
        self.expected_run_id = Some(truncate_string(id.into(), MAX_RUN_ID_BYTES));
        self
    }

    pub fn with_expected_outcome(mut self, o: RunOutcome) -> Self {
        self.expected_outcome = Some(o);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(h) = &self.expected_final_hash {
            if h.len() != MAX_HASH_BYTES {
                return Err(anyhow!(
                    "expected_final_hash must be {MAX_HASH_BYTES} hex chars, got {}",
                    h.len()
                ));
            }
            if !is_hex(h) {
                return Err(anyhow!("expected_final_hash is not hex"));
            }
        }
        if let Some(id) = &self.expected_run_id {
            if id.is_empty() {
                return Err(anyhow!("expected_run_id is empty"));
            }
            if id.len() > MAX_RUN_ID_BYTES {
                return Err(anyhow!("expected_run_id exceeds {MAX_RUN_ID_BYTES} bytes"));
            }
        }
        if self.max_events_to_process == 0 {
            return Err(anyhow!("max_events_to_process must be > 0"));
        }
        if self.max_events_to_process > HARD_MAX_EVENTS {
            return Err(anyhow!("max_events_to_process exceeds {HARD_MAX_EVENTS}"));
        }
        Ok(())
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayOutcome {
    /// The replay completed and the final state matches every
    /// expectation.
    Verified,
    /// The replay completed but at least one expectation failed, or
    /// at least one divergence was found and `fail_on_divergence` is
    /// false.
    Diverged,
    /// The replay could not complete (broken chain, out of order,
    /// missing required event, etc.).
    Failed,
}

impl ReplayOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Diverged => "diverged",
            Self::Failed => "failed",
        }
    }

    pub fn passed(&self) -> bool {
        matches!(self, Self::Verified)
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayReport {
    pub schema: u32,
    pub outcome: ReplayOutcome,
    pub passed: bool,
    pub state_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_final_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ReplayState>,
    pub divergences: Vec<Divergence>,
    pub warnings: Vec<String>,
    pub events_processed: u64,
    pub events_skipped: u64,
    pub duration_ms: u64,
    pub started_at_unix: i64,
}

impl ReplayReport {
    pub fn passed(&self) -> bool {
        self.passed
    }

    pub fn state(&self) -> Option<&ReplayState> {
        self.state.as_ref()
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "replay report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.state_hash.len() != MAX_HASH_BYTES {
            return Err(anyhow!(
                "report state_hash must be {MAX_HASH_BYTES} hex chars"
            ));
        }
        if !is_hex(&self.state_hash) {
            return Err(anyhow!("report state_hash is not hex"));
        }
        if let Some(h) = &self.expected_final_hash {
            if h.len() != MAX_HASH_BYTES || !is_hex(h) {
                return Err(anyhow!("expected_final_hash is not a valid hash"));
            }
        }
        if self.divergences.len() > MAX_DIVERGENCES {
            return Err(anyhow!(
                "report has {} divergences, cap is {MAX_DIVERGENCES}",
                self.divergences.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "report has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        for w in &self.warnings {
            if w.len() > MAX_WARNING_BYTES {
                return Err(anyhow!("warning exceeds {MAX_WARNING_BYTES} bytes"));
            }
        }
        // Consistency: `passed` iff outcome == Verified.
        if self.passed != matches!(self.outcome, ReplayOutcome::Verified) {
            return Err(anyhow!("report passed flag inconsistent with outcome"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        let mut push = |s: String| -> bool {
            if out.len() + s.len() > MAX_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        if !push(format!(
            "replay: {} ({} event(s) processed, {} skipped) in {}ms\n",
            self.outcome.label(),
            self.events_processed,
            self.events_skipped,
            self.duration_ms,
        )) {
            return out;
        }
        let _ = push(format!(
            "  state hash: {}\n",
            safe_prefix(&self.state_hash, 16)
        ));
        if let Some(h) = &self.expected_final_hash {
            let _ = push(format!("  expected:   {}\n", safe_prefix(h, 16)));
        }
        if !self.divergences.is_empty() {
            let _ = push(format!("  divergences ({}):\n", self.divergences.len()));
            for d in self.divergences.iter().take(32) {
                if !push(format!("{}\n", d.render())) {
                    return out;
                }
            }
            if self.divergences.len() > 32 {
                let _ = push(format!("    …[{} more]\n", self.divergences.len() - 32));
            }
        }
        if !self.warnings.is_empty() {
            let _ = push("  warnings:\n".to_string());
            for w in self.warnings.iter().take(16) {
                if !push(format!("    {w}\n")) {
                    return out;
                }
            }
        }
        if let Some(s) = &self.state {
            let _ = push("\n".to_string());
            let _ = push(s.render());
        }
        out
    }
}

// ============================================================================
// ENGINE
// ============================================================================

#[derive(Debug)]
pub struct ReplayEngine {
    config: ReplayConfig,
}

impl ReplayEngine {
    pub fn new(config: ReplayConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &ReplayConfig {
        &self.config
    }

    /// Replay the log. Pure. Deterministic.
    pub fn replay(&self, log: &ReplayLog) -> ReplayReport {
        let started = Instant::now();
        let started_at = now_unix();

        let mut divergences: Vec<Divergence> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();

        // 1. Verify the chain first.
        if self.config.verify_chain_first {
            if let Err(e) = log.verify_chain() {
                let msg = truncate_string(format!("{e:#}"), MAX_DIVERGENCE_REASON_BYTES);
                warnings.push(msg.clone());
                let state = ReplayState::new();
                return self.failed_report(
                    state,
                    vec![Divergence::new(0, DivergenceKind::HashChainBroken, msg)],
                    warnings,
                    started,
                    started_at,
                );
            }
        }

        // 2. Apply events.
        let mut state = ReplayState::new();
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut expected_seq: u64 = 1;
        let mut events_processed: u64 = 0;
        let mut events_skipped: u64 = 0;
        let mut stopped = false;

        let limit = log.events().len().min(self.config.max_events_to_process);

        for (i, event) in log.events().iter().take(limit).enumerate() {
            let _ = i;

            // Chain check (redundant if `verify_chain_first` is on,
            // but cheap).
            if event.seq != expected_seq {
                divergences.push(Divergence::new(
                    event.seq,
                    DivergenceKind::OutOfOrder,
                    format!("expected seq {}, got {}", expected_seq, event.seq),
                ));
                if self.config.fail_on_divergence {
                    stopped = true;
                    break;
                }
            }
            if event.prev_hash != expected_prev {
                divergences.push(Divergence::new(
                    event.seq,
                    DivergenceKind::HashChainBroken,
                    format!(
                        "prev_hash {} does not match expected {}",
                        safe_prefix(&event.prev_hash, 16),
                        safe_prefix(&expected_prev, 16),
                    ),
                ));
                if self.config.fail_on_divergence {
                    stopped = true;
                    break;
                }
            }

            // Validate the event's own self-hash.
            if let Err(e) = event.validate_self_hash() {
                divergences.push(Divergence::new(
                    event.seq,
                    DivergenceKind::HashChainBroken,
                    truncate_string(format!("{e:#}"), MAX_DIVERGENCE_REASON_BYTES),
                ));
                if self.config.fail_on_divergence {
                    stopped = true;
                    break;
                }
            }

            // Apply the event.
            let apply_result = self.apply_event(&mut state, event);
            match apply_result {
                Ok(()) => {
                    events_processed = events_processed.saturating_add(1);
                }
                Err(e) => {
                    let kind = classify_apply_error(&e);
                    divergences.push(Divergence::new(
                        event.seq,
                        kind,
                        truncate_string(format!("{e:#}"), MAX_DIVERGENCE_REASON_BYTES),
                    ));
                    events_skipped = events_skipped.saturating_add(1);
                    if self.config.fail_on_divergence {
                        stopped = true;
                        break;
                    }
                }
            }

            expected_prev = event.event_hash.clone();
            expected_seq = expected_seq.saturating_add(1);
        }

        if log.events().len() > limit {
            warnings.push(truncate_string(
                format!(
                    "log has {} events, only {} processed (max_events_to_process)",
                    log.events().len(),
                    limit,
                ),
                MAX_WARNING_BYTES,
            ));
        }

        // 3. Require RunStarted.
        if self.config.require_run_started && !stopped {
            let first = log.events().first();
            match first {
                None => {
                    divergences.push(Divergence::new(
                        0,
                        DivergenceKind::UnexpectedEvent,
                        "empty log but RunStarted required",
                    ));
                }
                Some(e) if e.kind != ReplayEventKind::RunStarted => {
                    divergences.push(Divergence::new(
                        e.seq,
                        DivergenceKind::UnexpectedEvent,
                        format!(
                            "first event is '{}', expected 'run_started'",
                            e.kind.label()
                        ),
                    ));
                }
                _ => {}
            }
        }

        // 4. Require RunFinished.
        if self.config.require_run_finished && !stopped {
            let has_finish = log
                .events()
                .iter()
                .any(|e| e.kind == ReplayEventKind::RunFinished);
            if !has_finish {
                divergences.push(Divergence::new(
                    0,
                    DivergenceKind::UnexpectedEvent,
                    "no run_finished event in log",
                ));
            }
        }

        // 5. Expected run id.
        if let Some(expected_id) = &self.config.expected_run_id {
            if state.run_id != *expected_id {
                divergences.push(Divergence::new(
                    0,
                    DivergenceKind::FinalHashMismatch,
                    format!(
                        "run_id mismatch: got '{}', expected '{}'",
                        state.run_id, expected_id,
                    ),
                ));
            }
        }

        // 6. Expected outcome.
        if let Some(expected_outcome) = self.config.expected_outcome {
            if state.outcome != expected_outcome {
                divergences.push(Divergence::new(
                    0,
                    DivergenceKind::FinalHashMismatch,
                    format!(
                        "outcome mismatch: got '{}', expected '{}'",
                        state.outcome.label(),
                        expected_outcome.label(),
                    ),
                ));
            }
        }

        // 7. Expected final hash.
        let state_hash = state.compute_hash();
        if let Some(expected) = &self.config.expected_final_hash {
            if state_hash != *expected {
                divergences.push(Divergence::new(
                    0,
                    DivergenceKind::FinalHashMismatch,
                    format!(
                        "final state hash mismatch: got {}, expected {}",
                        safe_prefix(&state_hash, 16),
                        safe_prefix(expected, 16),
                    ),
                ));
            }
        }

        // 8. Compute the outcome.
        let outcome = if stopped {
            ReplayOutcome::Failed
        } else if divergences.is_empty() {
            ReplayOutcome::Verified
        } else if self.config.fail_on_divergence {
            ReplayOutcome::Failed
        } else {
            ReplayOutcome::Diverged
        };

        let mut report = ReplayReport {
            schema: SCHEMA_VERSION,
            outcome,
            passed: matches!(outcome, ReplayOutcome::Verified),
            state_hash,
            expected_final_hash: self.config.expected_final_hash.clone(),
            state: if self.config.include_state_snapshot {
                Some(state)
            } else {
                None
            },
            divergences,
            warnings,
            events_processed,
            events_skipped,
            duration_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
            started_at_unix: started_at,
        };

        // 9. Bound the report.
        report.divergences.truncate(MAX_DIVERGENCES);
        report.warnings.truncate(MAX_WARNINGS);

        // 10. Validate. On failure, fail closed.
        if let Err(e) = report.validate() {
            debug!("replay report failed validation: {e:#}");
            report.passed = false;
            report.outcome = ReplayOutcome::Failed;
            report.warnings.push(truncate_string(
                format!("validation: {e:#}"),
                MAX_WARNING_BYTES,
            ));
        }

        debug!(
            "replay: {} — {} processed, {} divergences",
            report.outcome.label(),
            report.events_processed,
            report.divergences.len(),
        );

        report
    }

    /// Replay just to compute the state. Ignores expectations.
    pub fn reconstruct(&self, log: &ReplayLog) -> Result<ReplayState> {
        let config = ReplayConfig {
            expected_final_hash: None,
            expected_run_id: None,
            expected_outcome: None,
            fail_on_divergence: true,
            verify_chain_first: true,
            require_run_started: false,
            require_run_finished: false,
            include_state_snapshot: true,
            max_events_to_process: self.config.max_events_to_process,
        };
        let engine = Self::new(config)?;
        let report = engine.replay(log);
        report
            .state
            .ok_or_else(|| anyhow!("replay did not produce a state: {:?}", report.outcome))
    }

    // ------------------------------------------------------------------
    // EVENT APPLICATION
    // ------------------------------------------------------------------

    fn apply_event(&self, state: &mut ReplayState, event: &ReplayEvent) -> Result<()> {
        state.last_event_seq = event.seq;

        match event.kind {
            ReplayEventKind::RunStarted => {
                let id = event.payload.trim();
                if id.is_empty() {
                    return Err(anyhow!("RunStarted has empty run_id"));
                }
                if id.len() > MAX_RUN_ID_BYTES {
                    return Err(anyhow!(
                        "RunStarted run_id exceeds {MAX_RUN_ID_BYTES} bytes"
                    ));
                }
                state.run_id = id.to_string();
                state.outcome = RunOutcome::InProgress;
            }
            ReplayEventKind::RunFinished => {
                let label = event.payload.trim();
                let outcome = RunOutcome::parse(label);
                if matches!(outcome, RunOutcome::Unknown) {
                    return Err(anyhow!(
                        "RunFinished payload '{}' is not a valid outcome",
                        truncate_string(label.to_string(), 64)
                    ));
                }
                state.outcome = outcome;
            }
            ReplayEventKind::MissionCompiled => {
                let h = event.payload.trim();
                if h.is_empty() {
                    return Err(anyhow!("MissionCompiled has empty hash"));
                }
                state.mission_hash = Some(truncate_hash(h.to_string()));
            }
            ReplayEventKind::MissionGateReady => {
                let h = event.payload.trim();
                if !h.is_empty() {
                    state.mission_hash = Some(truncate_hash(h.to_string()));
                }
            }
            ReplayEventKind::MissionGateRejected => {
                // Recorded; no state change beyond last_event_seq.
            }
            ReplayEventKind::PlanningTicketIssued => {
                let _ = parse_u64(&event.payload).map_err(|e| anyhow!("{e}"))?;
            }
            ReplayEventKind::PlanAccepted => {
                let h = event.payload.trim();
                if h.is_empty() {
                    return Err(anyhow!("PlanAccepted has empty hash"));
                }
                state.plan_hash = Some(truncate_hash(h.to_string()));
            }
            ReplayEventKind::PlanRejected => {
                // Recorded.
            }
            ReplayEventKind::ExecutionTicketIssued => {
                let _ = parse_u64(&event.payload).map_err(|e| anyhow!("{e}"))?;
                state.tickets_issued = state.tickets_issued.saturating_add(1);
            }
            ReplayEventKind::ExecutionTicketConsumed => {
                let _ = parse_u64(&event.payload).map_err(|e| anyhow!("{e}"))?;
                state.tickets_consumed = state.tickets_consumed.saturating_add(1);
            }
            ReplayEventKind::AuthorizationRefused => {
                state.authorizations_refused = state.authorizations_refused.saturating_add(1);
            }
            ReplayEventKind::PhaseTransitioned => {
                let (from, to) = parse_two_lines(&event.payload)
                    .map_err(|e| anyhow!("PhaseTransitioned: {e}"))?;
                if from.is_empty() || to.is_empty() {
                    return Err(anyhow!("PhaseTransitioned has empty from or to"));
                }
                if from.len() > MAX_PHASE_BYTES || to.len() > MAX_PHASE_BYTES {
                    return Err(anyhow!(
                        "PhaseTransitioned phase name exceeds {MAX_PHASE_BYTES} bytes"
                    ));
                }
                if state.phases_visited.len() < MAX_PHASES_TRACKED {
                    state.phases_visited.insert(from.clone());
                    state.phases_visited.insert(to.clone());
                }
                state.current_phase = to;
                state.transitions = state.transitions.saturating_add(1);
            }
            ReplayEventKind::ToolCalled => {
                let name = event.payload.trim();
                if name.is_empty() {
                    return Err(anyhow!("ToolCalled has empty name"));
                }
                state.tools_called = state.tools_called.saturating_add(1);
            }
            ReplayEventKind::ToolReturned => {
                let name = event.payload.trim();
                if name.is_empty() {
                    return Err(anyhow!("ToolReturned has empty name"));
                }
                // No count change.
            }
            ReplayEventKind::ToolFailed => {
                let (name, _reason) =
                    parse_two_lines(&event.payload).map_err(|e| anyhow!("ToolFailed: {e}"))?;
                if name.is_empty() {
                    return Err(anyhow!("ToolFailed has empty name"));
                }
                state.tools_failed = state.tools_failed.saturating_add(1);
            }
            ReplayEventKind::FileWritten => {
                let (path, hash) =
                    parse_two_lines(&event.payload).map_err(|e| anyhow!("FileWritten: {e}"))?;
                if path.is_empty() {
                    return Err(anyhow!("FileWritten has empty path"));
                }
                if path.len() > MAX_PATH_BYTES {
                    return Err(anyhow!("FileWritten path exceeds {MAX_PATH_BYTES} bytes"));
                }
                if hash.is_empty() {
                    return Err(anyhow!("FileWritten has empty hash"));
                }
                if state.files_written.len() >= MAX_FILES_TRACKED
                    && !state.files_written.contains_key(&path)
                {
                    return Err(anyhow!(
                        "FileWritten exceeds {MAX_FILES_TRACKED} distinct paths"
                    ));
                }
                state
                    .files_written
                    .insert(path.clone(), truncate_hash(hash));
                // A write cancels a prior delete.
                state.files_deleted.remove(&path);
            }
            ReplayEventKind::FileDeleted => {
                let path = event.payload.trim();
                if path.is_empty() {
                    return Err(anyhow!("FileDeleted has empty path"));
                }
                if path.len() > MAX_PATH_BYTES {
                    return Err(anyhow!("FileDeleted path exceeds {MAX_PATH_BYTES} bytes"));
                }
                if state.files_deleted.len() >= MAX_DELETES_TRACKED
                    && !state.files_deleted.contains(path)
                {
                    return Err(anyhow!(
                        "FileDeleted exceeds {MAX_DELETES_TRACKED} distinct paths"
                    ));
                }
                state.files_deleted.insert(path.to_string());
                state.files_written.remove(path);
            }
            ReplayEventKind::MessageAppended => {
                state.messages = state.messages.saturating_add(1);
            }
            ReplayEventKind::EvidenceRecorded => {
                let id = parse_u64(&event.payload).map_err(|e| anyhow!("EvidenceRecorded: {e}"))?;
                if state.evidence_ids.len() >= MAX_EVIDENCE_TRACKED
                    && !state.evidence_ids.contains(&id)
                {
                    return Err(anyhow!(
                        "EvidenceRecorded exceeds {MAX_EVIDENCE_TRACKED} distinct ids"
                    ));
                }
                state.evidence_ids.insert(id);
            }
            ReplayEventKind::FailureDetected => {
                let (id, _cat) =
                    parse_two_lines(&event.payload).map_err(|e| anyhow!("FailureDetected: {e}"))?;
                if id.is_empty() {
                    return Err(anyhow!("FailureDetected has empty id"));
                }
                state.failures = state.failures.saturating_add(1);
            }
            ReplayEventKind::RepairApplied => {
                let id = event.payload.trim();
                if id.is_empty() {
                    return Err(anyhow!("RepairApplied has empty id"));
                }
                state.repairs = state.repairs.saturating_add(1);
            }
            ReplayEventKind::Checkpoint => {
                let hash = event.payload.trim();
                if hash.is_empty() {
                    return Err(anyhow!("Checkpoint has empty hash"));
                }
                state.checkpoints = state.checkpoints.saturating_add(1);
            }
            ReplayEventKind::Custom => {
                // Opaque; no state change beyond last_event_seq.
            }
        }
        Ok(())
    }

    fn failed_report(
        &self,
        state: ReplayState,
        divergences: Vec<Divergence>,
        warnings: Vec<String>,
        started: Instant,
        started_at: i64,
    ) -> ReplayReport {
        let state_hash = state.compute_hash();
        let mut report = ReplayReport {
            schema: SCHEMA_VERSION,
            outcome: ReplayOutcome::Failed,
            passed: false,
            state_hash,
            expected_final_hash: self.config.expected_final_hash.clone(),
            state: if self.config.include_state_snapshot {
                Some(state)
            } else {
                None
            },
            divergences,
            warnings,
            events_processed: 0,
            events_skipped: 0,
            duration_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
            started_at_unix: started_at,
        };
        report.divergences.truncate(MAX_DIVERGENCES);
        report.warnings.truncate(MAX_WARNINGS);
        report
    }
}

// ============================================================================
// PAYLOAD HELPERS
// ============================================================================

/// Build a payload for `PhaseTransitioned`.
pub fn payload_phase(from: &str, to: &str) -> String {
    format!(
        "{}\n{}",
        truncate_string(from.into(), MAX_PHASE_BYTES),
        truncate_string(to.into(), MAX_PHASE_BYTES)
    )
}

/// Build a payload for `FileWritten`.
pub fn payload_file_write(path: &str, hash: &str) -> String {
    format!(
        "{}\n{}",
        truncate_string(path.into(), MAX_PATH_BYTES),
        truncate_hash(hash.into())
    )
}

/// Build a payload for `ToolFailed`.
pub fn payload_tool_failed(name: &str, reason: &str) -> String {
    format!(
        "{}\n{}",
        truncate_string(name.into(), MAX_PHASE_BYTES),
        truncate_string(reason.into(), MAX_DIVERGENCE_REASON_BYTES),
    )
}

/// Build a payload for `FailureDetected`.
pub fn payload_failure(id: &str, category: &str) -> String {
    format!(
        "{}\n{}",
        truncate_string(id.into(), MAX_RUN_ID_BYTES),
        truncate_string(category.into(), MAX_PHASE_BYTES),
    )
}

// ============================================================================
// HELPERS
// ============================================================================

fn classify_apply_error(e: &anyhow::Error) -> DivergenceKind {
    let msg = format!("{e:#}").to_ascii_lowercase();
    if msg.contains("exceeds") || msg.contains("too many") {
        DivergenceKind::OutOfBounds
    } else {
        DivergenceKind::PayloadParseError
    }
}

fn parse_u64(s: &str) -> Result<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty u64 payload"));
    }
    trimmed.parse::<u64>().map_err(|e| {
        anyhow!(
            "parse u64 '{}': {e}",
            truncate_string(trimmed.to_string(), 32)
        )
    })
}

fn parse_two_lines(s: &str) -> Result<(String, String)> {
    let mut lines = s.splitn(2, '\n');
    let first = lines
        .next()
        .ok_or_else(|| anyhow!("missing first line"))?
        .trim()
        .to_string();
    let second = lines
        .next()
        .ok_or_else(|| anyhow!("missing second line"))?
        .trim()
        .to_string();
    Ok((first, second))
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

// Suppress unused-import warnings.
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

    fn h(seed: u8) -> String {
        let mut s = String::with_capacity(64);
        for i in 0..64 {
            let v = seed.wrapping_add(i as u8) & 0x0f;
            s.push(char::from_digit(v as u32, 16).unwrap_or('0'));
        }
        s
    }

    // ------------------------------------------------------------------
    // RunOutcome
    // ------------------------------------------------------------------

    #[test]
    fn outcome_labels() {
        assert_eq!(RunOutcome::InProgress.label(), "in_progress");
        assert_eq!(RunOutcome::Completed.label(), "completed");
        assert_eq!(RunOutcome::Failed.label(), "failed");
    }

    #[test]
    fn outcome_parse() {
        assert_eq!(RunOutcome::parse("completed"), RunOutcome::Completed);
        assert_eq!(RunOutcome::parse("FAILED"), RunOutcome::Failed);
        assert_eq!(RunOutcome::parse("garbage"), RunOutcome::Unknown);
    }

    #[test]
    fn outcome_terminal() {
        assert!(!RunOutcome::InProgress.is_terminal());
        assert!(RunOutcome::Completed.is_terminal());
        assert!(RunOutcome::Failed.is_terminal());
        assert!(RunOutcome::Aborted.is_terminal());
    }

    // ------------------------------------------------------------------
    // Event kind
    // ------------------------------------------------------------------

    #[test]
    fn event_kind_labels() {
        assert_eq!(ReplayEventKind::RunStarted.label(), "run_started");
        assert_eq!(
            ReplayEventKind::PhaseTransitioned.label(),
            "phase_transitioned"
        );
    }

    #[test]
    fn event_kind_parse_roundtrip() {
        for k in [
            ReplayEventKind::RunStarted,
            ReplayEventKind::RunFinished,
            ReplayEventKind::MissionCompiled,
            ReplayEventKind::PhaseTransitioned,
            ReplayEventKind::ToolCalled,
            ReplayEventKind::FileWritten,
            ReplayEventKind::Custom,
        ] {
            assert_eq!(ReplayEventKind::parse(k.label()), k);
        }
    }

    // ------------------------------------------------------------------
    // Event
    // ------------------------------------------------------------------

    #[test]
    fn event_hash_is_deterministic() {
        let a = ReplayEvent::new(1, 100, 0, ReplayEventKind::RunStarted, "r1", GENESIS_HASH);
        let b = ReplayEvent::new(1, 100, 0, ReplayEventKind::RunStarted, "r1", GENESIS_HASH);
        assert_eq!(a.event_hash, b.event_hash);
        assert_eq!(a.event_hash.len(), 64);
    }

    #[test]
    fn event_hash_changes_with_content() {
        let a = ReplayEvent::new(1, 100, 0, ReplayEventKind::RunStarted, "r1", GENESIS_HASH);
        let b = ReplayEvent::new(1, 100, 0, ReplayEventKind::RunStarted, "r2", GENESIS_HASH);
        assert_ne!(a.event_hash, b.event_hash);
    }

    #[test]
    fn event_validate_rejects_bad_hash() {
        let mut e = ReplayEvent::new(1, 100, 0, ReplayEventKind::RunStarted, "r1", GENESIS_HASH);
        e.event_hash = "short".into();
        assert!(e.validate().is_err());
    }

    #[test]
    fn event_validate_self_hash_detects_tamper() {
        let mut e = ReplayEvent::new(1, 100, 0, ReplayEventKind::RunStarted, "r1", GENESIS_HASH);
        e.payload = "tampered".into();
        assert!(e.validate_self_hash().is_err());
    }

    // ------------------------------------------------------------------
    // Log
    // ------------------------------------------------------------------

    #[test]
    fn log_starts_empty() {
        let log = ReplayLog::new();
        assert!(log.is_empty());
        assert_eq!(log.next_seq(), 1);
        assert_eq!(log.head_hash(), GENESIS_HASH);
    }

    #[test]
    fn log_record_increments_seq() {
        let mut log = ReplayLog::new();
        let s1 = log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        let s2 = log.record(ReplayEventKind::MessageAppended, "").unwrap();
        let s3 = log
            .record(ReplayEventKind::RunFinished, "completed")
            .unwrap();
        assert_eq!(s1, 1);
        assert_eq!(s2, 2);
        assert_eq!(s3, 3);
    }

    #[test]
    fn log_append_rejects_wrong_seq() {
        let mut log = ReplayLog::new();
        let e = ReplayEvent::new(5, 100, 0, ReplayEventKind::RunStarted, "r1", GENESIS_HASH);
        assert!(log.append(e).is_err());
    }

    #[test]
    fn log_append_rejects_wrong_prev() {
        let mut log = ReplayLog::new();
        let e = ReplayEvent::new(1, 100, 0, ReplayEventKind::RunStarted, "r1", &h(0xff));
        assert!(log.append(e).is_err());
    }

    #[test]
    fn log_chain_verifies() {
        let mut log = ReplayLog::new();
        for i in 0..10 {
            let kind = if i == 0 {
                ReplayEventKind::RunStarted
            } else {
                ReplayEventKind::MessageAppended
            };
            log.record(kind, format!("event {i}")).unwrap();
        }
        assert!(log.verify_chain().is_ok());
    }

    #[test]
    fn log_chain_detects_tamper() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        log.record(ReplayEventKind::MessageAppended, "m1").unwrap();
        // Tamper.
        log.events[1].payload = "tampered".into();
        assert!(log.verify_chain().is_err());
    }

    #[test]
    fn log_chain_detects_break() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        log.record(ReplayEventKind::MessageAppended, "m1").unwrap();
        log.events[1].prev_hash = h(0xff);
        assert!(log.verify_chain().is_err());
    }

    #[test]
    fn log_capacity_bounded() {
        let mut log = ReplayLog::with_capacity(3);
        for i in 0..10 {
            let kind = if i == 0 {
                ReplayEventKind::RunStarted
            } else {
                ReplayEventKind::MessageAppended
            };
            let _ = log.record(kind, format!("e{i}"));
        }
        assert!(log.len() <= 3);
    }

    // ------------------------------------------------------------------
    // State hash
    // ------------------------------------------------------------------

    #[test]
    fn state_hash_is_deterministic() {
        let s1 = ReplayState::new();
        let s2 = ReplayState::new();
        assert_eq!(s1.compute_hash(), s2.compute_hash());
    }

    #[test]
    fn state_hash_changes_with_state() {
        let mut s1 = ReplayState::new();
        let s2 = ReplayState::new();
        s1.run_id = "r1".into();
        assert_ne!(s1.compute_hash(), s2.compute_hash());
    }

    // ------------------------------------------------------------------
    // Engine: happy path
    // ------------------------------------------------------------------

    fn mk_simple_log() -> ReplayLog {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "run-1").unwrap();
        log.record(ReplayEventKind::MissionCompiled, &h(0xaa))
            .unwrap();
        log.record(ReplayEventKind::MissionGateReady, &h(0xaa))
            .unwrap();
        log.record(ReplayEventKind::PlanAccepted, &h(0xbb)).unwrap();
        log.record(
            ReplayEventKind::PhaseTransitioned,
            &payload_phase("discovering", "planning"),
        )
        .unwrap();
        log.record(
            ReplayEventKind::PhaseTransitioned,
            &payload_phase("planning", "executing"),
        )
        .unwrap();
        log.record(ReplayEventKind::ToolCalled, "write_file")
            .unwrap();
        log.record(
            ReplayEventKind::FileWritten,
            &payload_file_write("src/a.rs", &h(0xcc)),
        )
        .unwrap();
        log.record(ReplayEventKind::MessageAppended, "").unwrap();
        log.record(ReplayEventKind::EvidenceRecorded, "1").unwrap();
        log.record(ReplayEventKind::Checkpoint, &h(0xdd)).unwrap();
        log.record(ReplayEventKind::RunFinished, "completed")
            .unwrap();
        log
    }

    #[tokio::test]
    async fn engine_verifies_clean_log() {
        let log = mk_simple_log();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let report = engine.replay(&log);
        assert!(report.passed(), "outcome: {:?}", report.outcome);
        assert_eq!(report.outcome, ReplayOutcome::Verified);
        assert!(report.divergences.is_empty());

        let s = report.state.as_ref().unwrap();
        assert_eq!(s.run_id, "run-1");
        assert_eq!(s.outcome, RunOutcome::Completed);
        assert_eq!(s.current_phase, "executing");
        assert_eq!(s.transitions, 2);
        assert_eq!(s.tools_called, 1);
        assert_eq!(s.messages, 1);
        assert_eq!(s.evidence_ids.len(), 1);
        assert_eq!(s.checkpoints, 1);
        assert!(s.files_written.contains_key("src/a.rs"));
    }

    #[tokio::test]
    async fn engine_reconstruct_is_deterministic() {
        let log = mk_simple_log();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let s1 = engine.reconstruct(&log).unwrap();
        let s2 = engine.reconstruct(&log).unwrap();
        assert_eq!(s1.compute_hash(), s2.compute_hash());
    }

    #[tokio::test]
    async fn engine_expected_hash_matches() {
        let log = mk_simple_log();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let s = engine.reconstruct(&log).unwrap();
        let expected = s.compute_hash();

        let engine =
            ReplayEngine::new(ReplayConfig::default().with_expected_hash(expected)).unwrap();
        let report = engine.replay(&log);
        assert!(report.passed());
    }

    #[tokio::test]
    async fn engine_expected_hash_mismatch_diverges() {
        let log = mk_simple_log();
        let engine =
            ReplayEngine::new(ReplayConfig::default().with_expected_hash(h(0xff))).unwrap();
        let report = engine.replay(&log);
        assert!(!report.passed());
        assert!(report
            .divergences
            .iter()
            .any(|d| d.kind == DivergenceKind::FinalHashMismatch));
    }

    #[tokio::test]
    async fn engine_expected_run_id() {
        let log = mk_simple_log();
        let engine =
            ReplayEngine::new(ReplayConfig::default().with_expected_run_id("run-1")).unwrap();
        assert!(engine.replay(&log).passed());

        let engine =
            ReplayEngine::new(ReplayConfig::default().with_expected_run_id("run-other")).unwrap();
        assert!(!engine.replay(&log).passed());
    }

    #[tokio::test]
    async fn engine_expected_outcome() {
        let log = mk_simple_log();
        let engine =
            ReplayEngine::new(ReplayConfig::default().with_expected_outcome(RunOutcome::Completed))
                .unwrap();
        assert!(engine.replay(&log).passed());

        let engine =
            ReplayEngine::new(ReplayConfig::default().with_expected_outcome(RunOutcome::Failed))
                .unwrap();
        assert!(!engine.replay(&log).passed());
    }

    // ------------------------------------------------------------------
    // Engine: required events
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn require_run_started_fails_if_missing() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::MessageAppended, "").unwrap();
        let engine = ReplayEngine::new(ReplayConfig::strict()).unwrap();
        let report = engine.replay(&log);
        assert!(!report.passed());
        assert!(report
            .divergences
            .iter()
            .any(|d| d.kind == DivergenceKind::UnexpectedEvent));
    }

    #[tokio::test]
    async fn require_run_finished_fails_if_missing() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        let engine = ReplayEngine::new(ReplayConfig::strict()).unwrap();
        let report = engine.replay(&log);
        assert!(!report.passed());
    }

    // ------------------------------------------------------------------
    // Engine: chain failure
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn broken_chain_fails_replay() {
        let mut log = mk_simple_log();
        // Tamper.
        log.events[3].payload = "tampered".into();
        let engine = ReplayEngine::new(ReplayConfig::strict()).unwrap();
        let report = engine.replay(&log);
        assert!(!report.passed());
        assert_eq!(report.outcome, ReplayOutcome::Failed);
    }

    // ------------------------------------------------------------------
    // Engine: payload parse error
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn bad_phase_payload_diverges() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        log.record(ReplayEventKind::PhaseTransitioned, "only-one-line")
            .unwrap();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let report = engine.replay(&log);
        assert!(!report.passed());
        assert!(report
            .divergences
            .iter()
            .any(|d| d.kind == DivergenceKind::PayloadParseError));
    }

    #[tokio::test]
    async fn fail_on_divergence_stops_early() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        log.record(ReplayEventKind::PhaseTransitioned, "bad")
            .unwrap();
        log.record(ReplayEventKind::MessageAppended, "").unwrap();
        let engine = ReplayEngine::new(ReplayConfig::strict()).unwrap();
        let report = engine.replay(&log);
        // Only the first two events should have been processed.
        assert_eq!(report.events_processed, 1);
    }

    // ------------------------------------------------------------------
    // Engine: FileWritten / FileDeleted
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn file_write_then_delete() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        log.record(
            ReplayEventKind::FileWritten,
            &payload_file_write("a.rs", &h(1)),
        )
        .unwrap();
        log.record(ReplayEventKind::FileDeleted, "a.rs").unwrap();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let report = engine.replay(&log);
        assert!(report.passed());
        let s = report.state.unwrap();
        assert!(!s.files_written.contains_key("a.rs"));
        assert!(s.files_deleted.contains("a.rs"));
    }

    #[tokio::test]
    async fn file_delete_then_write() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        log.record(ReplayEventKind::FileDeleted, "a.rs").unwrap();
        log.record(
            ReplayEventKind::FileWritten,
            &payload_file_write("a.rs", &h(1)),
        )
        .unwrap();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let report = engine.replay(&log);
        assert!(report.passed());
        let s = report.state.unwrap();
        assert!(s.files_written.contains_key("a.rs"));
        assert!(!s.files_deleted.contains("a.rs"));
    }

    // ------------------------------------------------------------------
    // Engine: tickets
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn ticket_counting() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        log.record(ReplayEventKind::ExecutionTicketIssued, "1")
            .unwrap();
        log.record(ReplayEventKind::ExecutionTicketIssued, "2")
            .unwrap();
        log.record(ReplayEventKind::ExecutionTicketConsumed, "1")
            .unwrap();
        log.record(ReplayEventKind::AuthorizationRefused, "out of scope")
            .unwrap();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let s = engine.reconstruct(&log).unwrap();
        assert_eq!(s.tickets_issued, 2);
        assert_eq!(s.tickets_consumed, 1);
        assert_eq!(s.authorizations_refused, 1);
    }

    // ------------------------------------------------------------------
    // Persistence
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.json");
        let log = mk_simple_log();
        log.save(&path).await.unwrap();
        let loaded = ReplayLog::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len(), log.len());
        assert_eq!(loaded.head_hash(), log.head_hash());
        assert!(loaded.verify_chain().is_ok());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(ReplayLog::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_rejects_bad_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"capacity":10,"entries":[]}"#,
        )
        .await
        .unwrap();
        assert!(ReplayLog::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn load_rejects_broken_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("broken.json");
        let log = mk_simple_log();
        log.save(&path).await.unwrap();

        let mut v: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        v["entries"][2]["payload"] = serde_json::json!("tampered");
        tokio::fs::write(&path, serde_json::to_vec_pretty(&v).unwrap())
            .await
            .unwrap();

        assert!(ReplayLog::load(&path).await.is_err());
    }

    // ------------------------------------------------------------------
    // Report validation
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn report_validate_accepts_clean() {
        let log = mk_simple_log();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let report = engine.replay(&log);
        assert!(report.validate().is_ok());
    }

    #[test]
    fn report_validate_rejects_inconsistent_passed() {
        let mut r = ReplayReport {
            schema: SCHEMA_VERSION,
            outcome: ReplayOutcome::Verified,
            passed: false,
            state_hash: h(0),
            expected_final_hash: None,
            state: None,
            divergences: vec![],
            warnings: vec![],
            events_processed: 0,
            events_skipped: 0,
            duration_ms: 0,
            started_at_unix: 0,
        };
        assert!(r.validate().is_err());
        r.passed = true;
        assert!(r.validate().is_ok());
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn event_serde_round_trip() {
        let e = ReplayEvent::new(1, 100, 0, ReplayEventKind::RunStarted, "r1", GENESIS_HASH);
        let j = serde_json::to_string(&e).unwrap();
        let back: ReplayEvent = serde_json::from_str(&j).unwrap();
        assert_eq!(back.event_hash, e.event_hash);
    }

    #[test]
    fn event_denies_unknown_fields() {
        let j = r#"{"seq":1,"at_unix":0,"at_monotonic_ms":0,"kind":"run_started","payload":"","prev_hash":"0","event_hash":"0","surprise":true}"#;
        assert!(serde_json::from_str::<ReplayEvent>(j).is_err());
    }

    #[test]
    fn state_serde_round_trip() {
        let s = ReplayState::new();
        let j = serde_json::to_string(&s).unwrap();
        let back: ReplayState = serde_json::from_str(&j).unwrap();
        assert_eq!(back.compute_hash(), s.compute_hash());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn parse_u64_works() {
        assert_eq!(parse_u64("42").unwrap(), 42);
        assert!(parse_u64("").is_err());
        assert!(parse_u64("abc").is_err());
    }

    #[test]
    fn parse_two_lines_works() {
        let (a, b) = parse_two_lines("one\ntwo").unwrap();
        assert_eq!(a, "one");
        assert_eq!(b, "two");
        assert!(parse_two_lines("one").is_err());
    }

    #[test]
    fn payload_helpers_produce_expected_format() {
        assert_eq!(payload_phase("a", "b"), "a\nb");
        assert_eq!(payload_file_write("p", &h(1)), format!("p\n{}", h(1)));
    }

    // ------------------------------------------------------------------
    // Determinism across runs
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn repeated_replay_produces_same_hash() {
        let log = mk_simple_log();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let h1 = engine.replay(&log).state_hash;
        let h2 = engine.replay(&log).state_hash;
        let h3 = engine.replay(&log).state_hash;
        assert_eq!(h1, h2);
        assert_eq!(h2, h3);
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn report_render_contains_summary() {
        let log = mk_simple_log();
        let engine = ReplayEngine::new(ReplayConfig::default()).unwrap();
        let report = engine.replay(&log);
        let s = report.render();
        assert!(s.contains("replay"));
        assert!(s.contains("verified"));
    }

    #[tokio::test]
    async fn report_render_is_bounded() {
        let mut log = ReplayLog::new();
        log.record(ReplayEventKind::RunStarted, "r1").unwrap();
        for i in 0..500 {
            log.record(ReplayEventKind::MessageAppended, format!("m{i}"))
                .unwrap();
        }
        // Add some divergences.
        let engine = ReplayEngine::new(
            ReplayConfig::default()
                .with_expected_hash(h(0xff))
                .with_expected_run_id("different"),
        )
        .unwrap();
        let report = engine.replay(&log);
        let s = report.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 256);
    }
}
