// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Mission Gate — Phase 1, Enforcement Layer.
//
// The Mission Gate is the boundary between "we have a mission" and
// "we are allowed to plan and execute". It enforces one rule with no
// exceptions: a mission that carries any `RequiresHumanDecision`
// epistemic status cannot proceed until a human resolves every such
// item. There is no bypass, no override, no timeout that auto-resolves.
//
// A ready gate issues `PlanningTicket`s. A ticket is:
//
//   * content-hashed over (mission_hash, serial, issued_at,
//     expires_at, resolutions_hash)
//   * time-bounded (default 1 hour, min 60s, max 7 days)
//   * single-mission (a ticket for mission A never validates against
//     mission B)
//   * invalidated by any change to the gate's resolutions
//
// When the gate is rejected, every previously-issued ticket becomes
// invalid automatically, because the resolutions hash changes and the
// state moves to `Rejected`.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. No silent auto-resolution. A `RequiresHumanDecision` item is
//      resolved by a human or it stays pending. There is no timeout
//      that resolves it, no "assume the default", no "the model
//      decided".
//   6. `MissionGate::new` always recomputes the mission's content
//      hash so the ticket binding is exact.
//   7. The ticket hash is domain-separated (`milo-planning-ticket-v1`)
//      and includes the resolutions hash, so a resolution change
//      invalidates every outstanding ticket.
//   8. `verify_ticket` is a pure function of (gate, ticket, now). No
//      state, no I/O, no clock read except the caller's `now`.
//   9. A rejected gate never issues a new ticket, never accepts a
//      new resolution, and never returns to a non-rejected state.
//  10. Serialization is versioned. A version bump is required for any
//      incompatible change to the canonical shape.
//  11. The gate owns the mission. Every accessor that returns mission
//      data goes through `&self` and cannot mutate.
//  12. No clock is read except via `now_unix()`. This makes the gate
//      testable and deterministic given a fixed `now`.
//  13. The `resolutions` map never exceeds `MAX_RESOLUTIONS`. The
//      bound is enforced by a check that counts the *number of
//      entries the operation will insert* before the insert runs.
//      A rejection inserts two entries (the decision, plus the
//      reserved rejection key); a plain resolution inserts one.
//  14. **The gate refuses a mission whose total pending-decision
//      count exceeds `MAX_RESOLVABLE_PENDING`.** Without this
//      check, a mission with more blocking items than the gate can
//      accommodate would leave the gate permanently stuck in
//      `AwaitingDecisions`: every `resolve` past the cap fails, and
//      a `reject` also fails because the rejection key has nowhere
//      to go. The check is the load-bearing guarantee behind the
//      doc comment on `MAX_RESOLUTIONS`.
//  15. **Every issued ticket verifies at its issue time.** The
//      serial allocator refuses to issue when
//      `next_ticket_serial == u64::MAX`, because a ticket with that
//      serial would fail `verify_ticket`'s `serial < next_serial`
//      bound — the allocator cannot hand out a value that the
//      verifier rejects.
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (silent deadlock, critical): `MissionGate::new` now
//     refuses a mission whose blocking-item count exceeds
//     `MAX_RESOLVABLE_PENDING`.** The previous revision documented
//     `MAX_RESOLUTIONS` as "one entry per pending decision, plus
//     one slot for the rejection key", but `pending_count()` (which
//     is uncapped) could exceed `MAX_PENDING_DECISIONS`. A mission
//     with more than `MAX_PENDING_DECISIONS` blocking items was
//     accepted, and once the caller had resolved
//     `MAX_PENDING_DECISIONS` of them, every further `resolve`
//     returned `Err`, and `reject` returned `Err` too. The gate
//     was permanently stuck in `AwaitingDecisions`. The fix adds
//     `check_pending_capacity`, called from `new`, which refuses
//     the mission up front with a typed error. The
//     `MAX_RESOLUTIONS` doc comment is now a truthful invariant,
//     not a claim the code did not enforce.
//
//   * **FIXED (issue-then-invalid ticket, critical):
//     `issue_ticket` now refuses at `next_ticket_serial ==
//     u64::MAX`.** The previous revision emitted a ticket with
//     `serial = u64::MAX` and then saturated the counter; the
//     verifier's `serial >= next_ticket_serial` check then
//     rejected that same ticket. The allocator could hand out a
//     value that never verified. The fix refuses issuance before
//     the counter would overflow, so every issued ticket
//     continues to verify.
//
//   * **FIXED (deserialization tamper, moderate): `validate` now
//     checks that the reserved rejection key holds a `Rejected`
//     resolution.** A hand-crafted serialized gate could place any
//     `Resolution` at `GATE_REJECTED_KEY`. The check refuses the
//     malformed gate.
//
//   * **ADDED (regression tests):**
//     `mission_with_too_many_pending_is_refused`,
//     `mission_at_pending_capacity_is_accepted`,
//     `validate_rejects_wrong_kind_at_rejection_key`,
//     `issue_ticket_refuses_at_serial_overflow`.
//
// All previous hardening preserved:
//
//   * `MAX_RESOLUTIONS` capacity is counted per-insert, not
//     per-call.
//   * `reject` checks capacity before inserting the reserved key.
//   * `resolve` counts the entries a rejection will insert (the
//     decision entry, plus the rejection key when it is new).
//   * `compute_resolutions_hash` length-prefixes every
//     variable-length field.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

use crate::mission::Mission;

// ============================================================================
// SCHEMA
// ============================================================================

/// Bump on any incompatible change to the gate's serialized shape.
pub const SCHEMA_VERSION: u32 = 1;

/// Bump on any change to the canonical bytes that feed the ticket
/// hash. A bump invalidates every existing planning ticket.
const TICKET_CANONICAL_VERSION: u32 = 1;

/// Bump on any change to the resolutions-hash input shape.
const RESOLUTIONS_CANONICAL_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of pending decisions a mission may carry.
///
/// The gate *refuses* a mission whose total pending count exceeds
/// this bound (`check_pending_capacity`, called from
/// `MissionGate::new`). The `pending_decisions` accessor also
/// truncates its output at this value, which is now a
/// defence-in-depth measure against a hand-crafted deserialized
/// gate rather than a routine occurrence.
pub const MAX_PENDING_DECISIONS: usize = 512;

/// Maximum number of resolution entries the gate's map may hold.
///
/// The maximum is one entry per pending decision plus one reserved
/// slot for the rejection key: a caller who has resolved every
/// pending decision can still reject the gate, and a caller who
/// rejects before resolving everything uses two slots in a single
/// `resolve` call (the decision, plus the rejection key).
///
/// The runtime capacity check in `resolve` and `reject` is the
/// enforcement point; the size check in `MissionGate::new` is what
/// makes the bound achievable — a mission with more pending
/// decisions than `MAX_RESOLVABLE_PENDING` is refused up front, so
/// the gate can always reach `Ready` (or be rejected) without
/// hitting the cap.
pub const MAX_RESOLUTIONS: usize = MAX_PENDING_DECISIONS + 1;

/// Maximum number of pending decisions the gate can resolve.
///
/// This is `MAX_RESOLUTIONS - 1`: one slot is reserved for the
/// rejection key, which must be insertable even when every pending
/// decision has been resolved. A mission whose `pending_count()`
/// exceeds this value is refused by `MissionGate::new`.
pub const MAX_RESOLVABLE_PENDING: usize = MAX_RESOLUTIONS - 1;

pub const MAX_DECISION_ID_BYTES: usize = 64;
pub const MAX_RESOLUTION_VALUE_BYTES: usize = 4 * 1024;
pub const MAX_RESOLUTION_BY_BYTES: usize = 256;
pub const MAX_REASON_BYTES: usize = 2 * 1024;
pub const MAX_TICKET_HASH_BYTES: usize = 64;
pub const MAX_TICKET_RENDER_BYTES: usize = 512;

/// Minimum ticket lifetime. A caller cannot make a ticket live for
/// less than one minute.
pub const MIN_TICKET_LIFETIME_SECS: u64 = 60;

/// Maximum ticket lifetime. A caller cannot make a ticket live for
/// more than seven days.
pub const HARD_TICKET_LIFETIME_SECS: u64 = 7 * 24 * 3_600;

/// Default ticket lifetime.
pub const DEFAULT_TICKET_LIFETIME_SECS: u64 = 3_600;

/// The reserved resolution key that marks a rejected gate.
pub const GATE_REJECTED_KEY: &str = "__gate_rejected__";

// ============================================================================
// MISSION GATE STATE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissionGateState {
    /// One or more `RequiresHumanDecision` items remain unresolved.
    AwaitingDecisions,
    /// Every `RequiresHumanDecision` item is resolved. Tickets may be
    /// issued.
    Ready,
    /// The mission was rejected by a human. Terminal. No new tickets,
    /// no new resolutions, no return to a non-rejected state.
    Rejected,
}

impl MissionGateState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::AwaitingDecisions => "awaiting_decisions",
            Self::Ready => "ready",
            Self::Rejected => "rejected",
        }
    }

    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready)
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Rejected)
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::AwaitingDecisions)
    }
}

// ============================================================================
// RESOLUTION KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionKind {
    /// The human supplied a concrete answer.
    Provided,
    /// The human decided to proceed without an answer. The decision
    /// is recorded for audit.
    Deferred,
    /// The requirement is waived. The decision is recorded for audit.
    Waived,
    /// The mission is rejected. Terminal.
    Rejected,
}

impl ResolutionKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Provided => "provided",
            Self::Deferred => "deferred",
            Self::Waived => "waived",
            Self::Rejected => "rejected",
        }
    }

    /// Whether this resolution unblocks the gate.
    pub fn unblocks(&self) -> bool {
        matches!(self, Self::Provided | Self::Deferred | Self::Waived)
    }
}

// ============================================================================
// RESOLUTION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    pub kind: ResolutionKind,
    pub value: String,
    pub resolved_by: String,
    pub resolved_at_unix: i64,
    #[serde(default)]
    pub note: String,
}

impl Resolution {
    pub fn provided(value: impl Into<String>, by: impl Into<String>) -> Self {
        Self::new(ResolutionKind::Provided, value, by)
    }

    pub fn deferred(reason: impl Into<String>, by: impl Into<String>) -> Self {
        Self::new(ResolutionKind::Deferred, reason, by)
    }

    pub fn waived(reason: impl Into<String>, by: impl Into<String>) -> Self {
        Self::new(ResolutionKind::Waived, reason, by)
    }

    pub fn rejected(reason: impl Into<String>, by: impl Into<String>) -> Self {
        Self::new(ResolutionKind::Rejected, reason, by)
    }

    fn new(kind: ResolutionKind, value: impl Into<String>, by: impl Into<String>) -> Self {
        Self {
            kind,
            value: truncate_string(value.into(), MAX_RESOLUTION_VALUE_BYTES),
            resolved_by: truncate_string(by.into(), MAX_RESOLUTION_BY_BYTES),
            resolved_at_unix: now_unix(),
            note: String::new(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = truncate_string(note.into(), MAX_REASON_BYTES);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.value.len() > MAX_RESOLUTION_VALUE_BYTES {
            return Err(anyhow!(
                "resolution value exceeds {MAX_RESOLUTION_VALUE_BYTES} bytes"
            ));
        }
        if self.resolved_by.trim().is_empty() {
            return Err(anyhow!("resolution resolved_by is empty"));
        }
        if self.resolved_by.len() > MAX_RESOLUTION_BY_BYTES {
            return Err(anyhow!(
                "resolution resolved_by exceeds {MAX_RESOLUTION_BY_BYTES} bytes"
            ));
        }
        if self.note.len() > MAX_REASON_BYTES {
            return Err(anyhow!("resolution note exceeds {MAX_REASON_BYTES} bytes"));
        }
        if self.resolved_at_unix <= 0 {
            return Err(anyhow!("resolution resolved_at_unix must be > 0"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let prefix = self.kind.label();
        if self.value.is_empty() {
            format!("[{prefix}] by {}", self.resolved_by)
        } else {
            format!("[{prefix}] {} — by {}", self.value, self.resolved_by)
        }
    }
}

// ============================================================================
// PENDING DECISION KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingDecisionKind {
    /// A free-form human decision declared by the mission.
    HumanDecision,
    /// A requirement whose epistemic status is
    /// `RequiresHumanDecision`.
    Requirement,
    /// An acceptance criterion whose epistemic status is
    /// `RequiresHumanDecision`.
    AcceptanceCriterion,
    /// An unknown that requires a human decision.
    Unknown,
    /// An assumption that requires a human decision.
    Assumption,
    /// A constraint that requires a human decision.
    Constraint,
    /// A dependency that requires a human decision.
    Dependency,
}

impl PendingDecisionKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::HumanDecision => "human_decision",
            Self::Requirement => "requirement",
            Self::AcceptanceCriterion => "acceptance_criterion",
            Self::Unknown => "unknown",
            Self::Assumption => "assumption",
            Self::Constraint => "constraint",
            Self::Dependency => "dependency",
        }
    }
}

// ============================================================================
// PENDING DECISION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingDecision {
    pub id: String,
    pub kind: PendingDecisionKind,
    pub statement: String,
    #[serde(default)]
    pub impact: String,
}

impl PendingDecision {
    pub fn render(&self) -> String {
        format!("[{}] {} — {}", self.kind.label(), self.id, self.statement)
    }
}

// ============================================================================
// PLANNING TICKET
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanningTicket {
    pub serial: u64,
    pub mission_hash: String,
    pub ticket_hash: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
}

impl PlanningTicket {
    pub fn is_expired_at(&self, now: i64) -> bool {
        now >= self.expires_at_unix
    }

    pub fn is_valid_at(&self, now: i64) -> bool {
        now >= self.issued_at_unix && now < self.expires_at_unix
    }

    pub fn lifetime_secs(&self) -> u64 {
        self.expires_at_unix
            .saturating_sub(self.issued_at_unix)
            .max(0)
            .cast_unsigned()
    }

    pub fn remaining_secs(&self, now: i64) -> u64 {
        if now >= self.expires_at_unix {
            0
        } else {
            self.expires_at_unix
                .saturating_sub(now)
                .max(0)
                .cast_unsigned()
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.serial == 0 {
            return Err(anyhow!("ticket serial must be >= 1"));
        }
        if self.mission_hash.trim().is_empty() {
            return Err(anyhow!("ticket mission_hash is empty"));
        }
        if self.mission_hash.len() > MAX_TICKET_HASH_BYTES {
            return Err(anyhow!(
                "ticket mission_hash exceeds {MAX_TICKET_HASH_BYTES} bytes"
            ));
        }
        if self.ticket_hash.trim().is_empty() {
            return Err(anyhow!("ticket hash is empty"));
        }
        if self.ticket_hash.len() > MAX_TICKET_HASH_BYTES {
            return Err(anyhow!("ticket hash exceeds {MAX_TICKET_HASH_BYTES} bytes"));
        }
        if self.issued_at_unix <= 0 {
            return Err(anyhow!("ticket issued_at_unix must be > 0"));
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(anyhow!(
                "ticket expires_at_unix must be strictly after issued_at_unix"
            ));
        }
        if self.ticket_hash.chars().any(char::is_control) {
            return Err(anyhow!("ticket hash contains control characters"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mh = safe_prefix(&self.mission_hash, 16);
        let th = safe_prefix(&self.ticket_hash, 16);
        format!(
            "planning ticket #{} (mission={}, hash={}, lifetime={}s)",
            self.serial,
            mh,
            th,
            self.lifetime_secs(),
        )
    }

    pub fn render_bounded(&self) -> String {
        let s = self.render();
        if s.len() <= MAX_TICKET_RENDER_BYTES {
            s
        } else {
            truncate_string(s, MAX_TICKET_RENDER_BYTES)
        }
    }
}

// ============================================================================
// MISSION GATE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionGate {
    schema: u32,
    mission: Mission,
    state: MissionGateState,
    resolutions: BTreeMap<String, Resolution>,
    next_ticket_serial: u64,
    created_at_unix: i64,
    ticket_lifetime_secs: u64,
}

impl MissionGate {
    // ------------------------------------------------------------------
    // CONSTRUCTION
    // ------------------------------------------------------------------

    /// Construct a gate from a mission.
    ///
    /// Always recomputes the mission's content hash, so the ticket
    /// binding is exact even if the caller mutated the mission after
    /// calling `recompute_hash` themselves.
    ///
    /// **Refuses a mission whose pending-decision count exceeds
    /// `MAX_RESOLVABLE_PENDING`.** Without this check, the gate
    /// could be constructed in a state that it could never leave
    /// `AwaitingDecisions`: every `resolve` past the resolution cap
    /// would fail, and `reject` would also fail because the
    /// reserved rejection key would have nowhere to go. Refusing
    /// the mission up front makes the gate's capacity invariant
    /// truthful.
    pub fn new(mut mission: Mission) -> Result<Self> {
        mission.validate()?;
        mission.content_hash = mission.recompute_hash();

        let mut gate = Self {
            schema: SCHEMA_VERSION,
            mission,
            // The initial value is overwritten by `refresh_state`
            // below. It is set to `Ready` so the `refresh_state`
            // guard (`if state.is_terminal()`) does not fire.
            state: MissionGateState::Ready,
            resolutions: BTreeMap::new(),
            next_ticket_serial: 1,
            created_at_unix: now_unix(),
            ticket_lifetime_secs: DEFAULT_TICKET_LIFETIME_SECS,
        };
        gate.check_pending_capacity()?;
        gate.refresh_state();
        Ok(gate)
    }

    pub fn with_ticket_lifetime(mut self, secs: u64) -> Self {
        self.ticket_lifetime_secs = secs.clamp(MIN_TICKET_LIFETIME_SECS, HARD_TICKET_LIFETIME_SECS);
        self
    }

    /// Refuse a mission whose total pending-decision count exceeds
    /// what the gate can accommodate.
    ///
    /// The bound is `MAX_RESOLVABLE_PENDING = MAX_RESOLUTIONS - 1`:
    /// one slot is reserved for the rejection key, so a caller who
    /// has resolved every pending decision can still reject the
    /// gate, and a caller who resolves all of them can issue a
    /// ticket.
    fn check_pending_capacity(&self) -> Result<()> {
        let n = self.pending_count();
        if n > MAX_RESOLVABLE_PENDING {
            return Err(anyhow!(
                "mission has {n} pending decision(s); at most \
                 {MAX_RESOLVABLE_PENDING} are resolvable \
                 (MAX_RESOLUTIONS - 1, reserving one slot for the \
                 rejection key); refusing to construct a gate that \
                 could never reach `Ready`"
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // ACCESSORS
    // ------------------------------------------------------------------

    pub fn state(&self) -> MissionGateState {
        self.state
    }

    pub fn is_ready(&self) -> bool {
        self.state.is_ready()
    }

    pub fn is_rejected(&self) -> bool {
        self.state.is_terminal()
    }

    pub fn mission(&self) -> &Mission {
        &self.mission
    }

    pub fn mission_hash(&self) -> &str {
        &self.mission.content_hash
    }

    pub fn resolutions(&self) -> &BTreeMap<String, Resolution> {
        &self.resolutions
    }

    pub fn created_at_unix(&self) -> i64 {
        self.created_at_unix
    }

    pub fn ticket_lifetime_secs(&self) -> u64 {
        self.ticket_lifetime_secs
    }

    pub fn next_ticket_serial(&self) -> u64 {
        self.next_ticket_serial
    }

    pub fn resolution_count(&self) -> usize {
        self.resolutions
            .keys()
            .filter(|k| k.as_str() != GATE_REJECTED_KEY)
            .count()
    }

    // ------------------------------------------------------------------
    // PENDING DECISIONS
    // ------------------------------------------------------------------

    /// Every decision that a human must resolve before the gate can
    /// transition to `Ready`. Computed on demand from the mission
    /// plus the current resolution map. Deterministic order.
    ///
    /// The output is truncated at `MAX_PENDING_DECISIONS`. On a
    /// gate constructed via `MissionGate::new`, the pending count is
    /// bounded by `MAX_RESOLVABLE_PENDING = MAX_PENDING_DECISIONS`,
    /// so the truncation never fires. On a hand-crafted deserialized
    /// gate, the truncation is the last line of defence.
    pub fn pending_decisions(&self) -> Vec<PendingDecision> {
        let mut out: Vec<PendingDecision> = Vec::new();

        // 1. Free-form human decisions.
        for (idx, statement) in self.mission.human_decisions.iter().enumerate() {
            let id = human_decision_id(idx);
            if self.resolutions.contains_key(&id) {
                continue;
            }
            out.push(PendingDecision {
                id,
                kind: PendingDecisionKind::HumanDecision,
                statement: truncate_string(statement.clone(), MAX_RESOLUTION_VALUE_BYTES),
                impact: "The mission cannot proceed without this decision.".to_string(),
            });
            if out.len() >= MAX_PENDING_DECISIONS {
                return out;
            }
        }

        // 2. Requirements with RequiresHumanDecision.
        for (idx, r) in self.mission.requirements.iter().enumerate() {
            if !r.epistemic.is_blocking() {
                continue;
            }
            let id = requirement_decision_id(idx);
            if self.resolutions.contains_key(&id) {
                continue;
            }
            out.push(PendingDecision {
                id,
                kind: PendingDecisionKind::Requirement,
                statement: r.statement.clone(),
                impact: if r.rationale.is_empty() {
                    format!("Requirement {} requires a human decision.", r.id)
                } else {
                    r.rationale.clone()
                },
            });
            if out.len() >= MAX_PENDING_DECISIONS {
                return out;
            }
        }

        // 3. Acceptance criteria with RequiresHumanDecision.
        for (idx, a) in self.mission.acceptance_criteria.iter().enumerate() {
            if !a.epistemic.is_blocking() {
                continue;
            }
            let id = acceptance_decision_id(idx);
            if self.resolutions.contains_key(&id) {
                continue;
            }
            out.push(PendingDecision {
                id,
                kind: PendingDecisionKind::AcceptanceCriterion,
                statement: a.statement.clone(),
                impact: format!(
                    "Acceptance criterion for requirement '{}'.",
                    a.requirement_id
                ),
            });
            if out.len() >= MAX_PENDING_DECISIONS {
                return out;
            }
        }

        // 4. Unknowns with RequiresHumanDecision.
        for (idx, u) in self.mission.unknowns.iter().enumerate() {
            if !u.epistemic.is_blocking() {
                continue;
            }
            let id = unknown_decision_id(idx);
            if self.resolutions.contains_key(&id) {
                continue;
            }
            out.push(PendingDecision {
                id,
                kind: PendingDecisionKind::Unknown,
                statement: u.question.clone(),
                impact: u.impact.clone(),
            });
            if out.len() >= MAX_PENDING_DECISIONS {
                return out;
            }
        }

        // 5. Assumptions with RequiresHumanDecision.
        for (idx, a) in self.mission.assumptions.iter().enumerate() {
            if !a.epistemic.is_blocking() {
                continue;
            }
            let id = assumption_decision_id(idx);
            if self.resolutions.contains_key(&id) {
                continue;
            }
            out.push(PendingDecision {
                id,
                kind: PendingDecisionKind::Assumption,
                statement: a.statement.clone(),
                impact: a.impact_if_wrong.clone(),
            });
            if out.len() >= MAX_PENDING_DECISIONS {
                return out;
            }
        }

        // 6. Constraints with RequiresHumanDecision.
        for (idx, c) in self.mission.constraints.iter().enumerate() {
            if !c.epistemic.is_blocking() {
                continue;
            }
            let id = constraint_decision_id(idx);
            if self.resolutions.contains_key(&id) {
                continue;
            }
            out.push(PendingDecision {
                id,
                kind: PendingDecisionKind::Constraint,
                statement: c.statement.clone(),
                impact: c.source.clone(),
            });
            if out.len() >= MAX_PENDING_DECISIONS {
                return out;
            }
        }

        // 7. Dependencies with RequiresHumanDecision.
        for (idx, d) in self.mission.dependencies.iter().enumerate() {
            if !d.epistemic.is_blocking() {
                continue;
            }
            let id = dependency_decision_id(idx);
            if self.resolutions.contains_key(&id) {
                continue;
            }
            out.push(PendingDecision {
                id,
                kind: PendingDecisionKind::Dependency,
                statement: d.statement.clone(),
                impact: format!("Dependency kind: {}.", d.kind.label()),
            });
            if out.len() >= MAX_PENDING_DECISIONS {
                return out;
            }
        }

        out
    }

    /// Whether any decision is still pending. O(1) allocation.
    pub fn has_pending(&self) -> bool {
        for idx in 0..self.mission.human_decisions.len() {
            if !self.resolutions.contains_key(&human_decision_id(idx)) {
                return true;
            }
        }
        for (idx, r) in self.mission.requirements.iter().enumerate() {
            if r.epistemic.is_blocking()
                && !self.resolutions.contains_key(&requirement_decision_id(idx))
            {
                return true;
            }
        }
        for (idx, a) in self.mission.acceptance_criteria.iter().enumerate() {
            if a.epistemic.is_blocking()
                && !self.resolutions.contains_key(&acceptance_decision_id(idx))
            {
                return true;
            }
        }
        for (idx, u) in self.mission.unknowns.iter().enumerate() {
            if u.epistemic.is_blocking()
                && !self.resolutions.contains_key(&unknown_decision_id(idx))
            {
                return true;
            }
        }
        for (idx, a) in self.mission.assumptions.iter().enumerate() {
            if a.epistemic.is_blocking()
                && !self.resolutions.contains_key(&assumption_decision_id(idx))
            {
                return true;
            }
        }
        for (idx, c) in self.mission.constraints.iter().enumerate() {
            if c.epistemic.is_blocking()
                && !self.resolutions.contains_key(&constraint_decision_id(idx))
            {
                return true;
            }
        }
        for (idx, d) in self.mission.dependencies.iter().enumerate() {
            if d.epistemic.is_blocking()
                && !self.resolutions.contains_key(&dependency_decision_id(idx))
            {
                return true;
            }
        }
        false
    }

    /// The true count of pending decisions.
    ///
    /// **This accessor is uncapped.** It is the honest count the
    /// caller needs for progress tracking; the `pending_decisions`
    /// accessor truncates its *output* for display, but the count
    /// must reflect the truth. `MissionGate::new` uses this count
    /// to refuse an oversized mission up front, so on any gate
    /// constructed via `new`, `pending_count()` never exceeds
    /// `MAX_RESOLVABLE_PENDING`.
    pub fn pending_count(&self) -> usize {
        let mut n = 0usize;
        for idx in 0..self.mission.human_decisions.len() {
            if !self.resolutions.contains_key(&human_decision_id(idx)) {
                n = n.saturating_add(1);
            }
        }
        for (idx, r) in self.mission.requirements.iter().enumerate() {
            if r.epistemic.is_blocking()
                && !self.resolutions.contains_key(&requirement_decision_id(idx))
            {
                n = n.saturating_add(1);
            }
        }
        for (idx, a) in self.mission.acceptance_criteria.iter().enumerate() {
            if a.epistemic.is_blocking()
                && !self.resolutions.contains_key(&acceptance_decision_id(idx))
            {
                n = n.saturating_add(1);
            }
        }
        for (idx, u) in self.mission.unknowns.iter().enumerate() {
            if u.epistemic.is_blocking()
                && !self.resolutions.contains_key(&unknown_decision_id(idx))
            {
                n = n.saturating_add(1);
            }
        }
        for (idx, a) in self.mission.assumptions.iter().enumerate() {
            if a.epistemic.is_blocking()
                && !self.resolutions.contains_key(&assumption_decision_id(idx))
            {
                n = n.saturating_add(1);
            }
        }
        for (idx, c) in self.mission.constraints.iter().enumerate() {
            if c.epistemic.is_blocking()
                && !self.resolutions.contains_key(&constraint_decision_id(idx))
            {
                n = n.saturating_add(1);
            }
        }
        for (idx, d) in self.mission.dependencies.iter().enumerate() {
            if d.epistemic.is_blocking()
                && !self.resolutions.contains_key(&dependency_decision_id(idx))
            {
                n = n.saturating_add(1);
            }
        }
        n
    }

    // ------------------------------------------------------------------
    // RESOLVE
    // ------------------------------------------------------------------

    /// Record a resolution for a pending decision.
    ///
    /// Errors:
    ///   * the gate is rejected (terminal);
    ///   * the id is the reserved rejected key;
    ///   * the id is not a valid decision id for this mission;
    ///   * the resolution fails validation;
    ///   * the resolution map would exceed `MAX_RESOLUTIONS` after
    ///     the insert.
    ///
    /// The method is idempotent on the id: re-resolving an
    /// already-resolved decision overwrites it. This lets a caller
    /// correct a mistake without rebuilding the gate.
    ///
    /// **Capacity semantics.** The check counts the number of entries
    /// this call will *insert*, not just one. A plain resolution
    /// (`Provided` / `Deferred` / `Waived`) inserts one entry — the
    /// decision's key. A rejection inserts two — the decision's key
    /// (if new) and the reserved `GATE_REJECTED_KEY`. The gate's
    /// resolutions map therefore never exceeds `MAX_RESOLUTIONS`.
    pub fn resolve(&mut self, id: &str, resolution: Resolution) -> Result<()> {
        if self.state.is_terminal() {
            return Err(anyhow!("gate is rejected; no further resolutions accepted"));
        }
        if id == GATE_REJECTED_KEY {
            return Err(anyhow!(
                "'{GATE_REJECTED_KEY}' is reserved for gate rejections"
            ));
        }
        if id.is_empty() {
            return Err(anyhow!("decision id is empty"));
        }
        if id.len() > MAX_DECISION_ID_BYTES {
            return Err(anyhow!("decision id exceeds {MAX_DECISION_ID_BYTES} bytes"));
        }

        // The id must be a valid decision id for this mission.
        let valid = self.all_decision_ids();
        if !valid.contains(id) {
            return Err(anyhow!(
                "unknown decision id: '{id}' (not a RequiresHumanDecision item in this mission)"
            ));
        }

        // Capacity check. The check accounts for the number of
        // entries this call will insert. A rejection inserts the
        // decision entry (if new) **and** the reserved rejection key
        // (if new). Treating the two as one slot — as an earlier
        // revision did — allowed the map to exceed the cap by one.
        let is_rejected_kind = matches!(resolution.kind, ResolutionKind::Rejected);
        let id_is_new = !self.resolutions.contains_key(id);
        let reject_key_is_new = !self.resolutions.contains_key(GATE_REJECTED_KEY);
        let new_entries =
            usize::from(id_is_new) + usize::from(is_rejected_kind && reject_key_is_new);
        let projected = self.resolutions.len().saturating_add(new_entries);
        if projected > MAX_RESOLUTIONS {
            return Err(anyhow!(
                "resolution capacity exceeded: {} present + {} new > cap {}",
                self.resolutions.len(),
                new_entries,
                MAX_RESOLUTIONS,
            ));
        }

        resolution.validate()?;

        // A Rejected resolution rejects the whole gate.
        if is_rejected_kind {
            let reason = if resolution.value.is_empty() {
                format!("Decision {id} was rejected.")
            } else {
                resolution.value.clone()
            };
            let by = if resolution.resolved_by.is_empty() {
                "unknown".to_string()
            } else {
                resolution.resolved_by.clone()
            };
            let at = resolution.resolved_at_unix.max(now_unix());

            self.resolutions.insert(id.to_string(), resolution);
            self.resolutions.insert(
                GATE_REJECTED_KEY.to_string(),
                Resolution {
                    kind: ResolutionKind::Rejected,
                    value: truncate_string(reason, MAX_REASON_BYTES),
                    resolved_by: truncate_string(by, MAX_RESOLUTION_BY_BYTES),
                    resolved_at_unix: at,
                    note: String::new(),
                },
            );
            self.state = MissionGateState::Rejected;
            debug!(
                "mission gate: rejected via decision {id} by {}",
                self.resolutions
                    .get(GATE_REJECTED_KEY)
                    .map(|r| r.resolved_by.as_str())
                    .unwrap_or("unknown")
            );
            return Ok(());
        }

        self.resolutions.insert(id.to_string(), resolution);
        self.refresh_state();
        Ok(())
    }

    /// Reject the entire gate. Once rejected, the gate never returns
    /// to a non-rejected state.
    ///
    /// The capacity check runs before the insert. A gate whose
    /// resolutions map is already at `MAX_RESOLUTIONS` refuses the
    /// rejection rather than overflowing the map. This is a
    /// fail-closed choice: refusing to record a rejection leaves the
    /// gate in its previous state rather than silently exceeding a
    /// declared bound.
    pub fn reject(&mut self, reason: impl Into<String>, by: impl Into<String>) -> Result<()> {
        if self.state.is_terminal() {
            return Ok(());
        }

        // Capacity check. In a well-formed gate, the rejection key is
        // absent whenever the state is not terminal, so this is a
        // single-slot insert. The check is written against the actual
        // map state rather than against the invariant, so a
        // deserialized gate that violates the invariant cannot
        // silently overflow the map.
        let reject_key_is_new = !self.resolutions.contains_key(GATE_REJECTED_KEY);
        if reject_key_is_new && self.resolutions.len().saturating_add(1) > MAX_RESOLUTIONS {
            return Err(anyhow!(
                "resolution capacity reached: {} + 1 > cap {}",
                self.resolutions.len(),
                MAX_RESOLUTIONS,
            ));
        }

        let reason = truncate_string(reason.into(), MAX_REASON_BYTES);
        let by = truncate_string(by.into(), MAX_RESOLUTION_BY_BYTES);
        let by = if by.trim().is_empty() {
            "unknown".to_string()
        } else {
            by
        };
        let at = now_unix();

        self.resolutions.insert(
            GATE_REJECTED_KEY.to_string(),
            Resolution {
                kind: ResolutionKind::Rejected,
                value: reason,
                resolved_by: by,
                resolved_at_unix: at,
                note: String::new(),
            },
        );
        self.state = MissionGateState::Rejected;
        debug!("mission gate: rejected");
        Ok(())
    }

    fn refresh_state(&mut self) {
        if self.state.is_terminal() {
            return;
        }
        self.state = if self.has_pending() {
            MissionGateState::AwaitingDecisions
        } else {
            MissionGateState::Ready
        };
    }

    // ------------------------------------------------------------------
    // TICKETS
    // ------------------------------------------------------------------

    /// Issue a fresh planning ticket. Only legal when the gate is
    /// `Ready`.
    ///
    /// Every issuance increments the serial. Old tickets remain
    /// valid until they expire, unless the resolutions change.
    ///
    /// **Refuses at serial exhaustion.** If `next_ticket_serial`
    /// has reached `u64::MAX`, the function returns an error rather
    /// than issuing a ticket whose serial would fail
    /// `verify_ticket`'s `serial < next_ticket_serial` bound. Every
    /// ticket this function returns verifies at its issue time.
    pub fn issue_ticket(&mut self) -> Result<PlanningTicket> {
        if !self.is_ready() {
            return Err(anyhow!(
                "cannot issue ticket: gate is {}",
                self.state.label()
            ));
        }
        if self.next_ticket_serial == u64::MAX {
            return Err(anyhow!(
                "ticket serial space exhausted: the next serial would \
                 saturate the u64 counter, and a ticket with that \
                 serial would fail verification"
            ));
        }

        let serial = self.next_ticket_serial;
        self.next_ticket_serial = self.next_ticket_serial.saturating_add(1);

        let now = now_unix();
        let lifetime = self
            .ticket_lifetime_secs
            .clamp(MIN_TICKET_LIFETIME_SECS, HARD_TICKET_LIFETIME_SECS);
        let expires = now.saturating_add(lifetime.cast_signed());
        let mission_hash = self.mission.content_hash.clone();
        let resolutions_hash = self.compute_resolutions_hash();

        let ticket_hash =
            compute_ticket_hash(&mission_hash, serial, now, expires, &resolutions_hash);

        Ok(PlanningTicket {
            serial,
            mission_hash,
            ticket_hash,
            issued_at_unix: now,
            expires_at_unix: expires,
        })
    }

    /// Verify a planning ticket against this gate at time `now`.
    ///
    /// Checks:
    ///   * the ticket was issued by this gate's mission;
    ///   * the serial is one this gate has issued (or will issue);
    ///   * the ticket has not expired;
    ///   * the ticket has been issued (`now >= issued_at_unix`);
    ///   * the content hash matches, which binds the ticket to the
    ///     current resolutions.
    pub fn verify_ticket(&self, ticket: &PlanningTicket, now: i64) -> Result<()> {
        if ticket.mission_hash != self.mission.content_hash {
            return Err(anyhow!(
                "ticket is bound to mission '{}', gate is '{}'",
                safe_prefix(&ticket.mission_hash, 16),
                safe_prefix(&self.mission.content_hash, 16),
            ));
        }
        if ticket.serial == 0 || ticket.serial >= self.next_ticket_serial {
            return Err(anyhow!(
                "ticket serial {} is not recognized (next would be {})",
                ticket.serial,
                self.next_ticket_serial,
            ));
        }
        if now < ticket.issued_at_unix {
            return Err(anyhow!(
                "ticket is not yet valid (issued at {}, now is {})",
                ticket.issued_at_unix,
                now,
            ));
        }
        if now >= ticket.expires_at_unix {
            return Err(anyhow!(
                "ticket expired at {} (now is {})",
                ticket.expires_at_unix,
                now,
            ));
        }

        let resolutions_hash = self.compute_resolutions_hash();
        let expected = compute_ticket_hash(
            &ticket.mission_hash,
            ticket.serial,
            ticket.issued_at_unix,
            ticket.expires_at_unix,
            &resolutions_hash,
        );
        if expected != ticket.ticket_hash {
            return Err(anyhow!(
                "ticket hash mismatch (ticket was issued against a different \
                 resolution set)"
            ));
        }

        Ok(())
    }

    // ------------------------------------------------------------------
    // CANONICAL HASHES
    // ------------------------------------------------------------------

    /// Hash over every resolution in the map, including the reserved
    /// rejection key. The hash is deterministic: iteration over
    /// `BTreeMap` is sorted by key.
    fn compute_resolutions_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-gate-resolutions-v1\x00");
        h.update(RESOLUTIONS_CANONICAL_VERSION.to_le_bytes());
        for (k, v) in &self.resolutions {
            // Length-prefixed key.
            let kb = k.as_bytes();
            h.update(u32::try_from(kb.len()).unwrap_or(u32::MAX).to_le_bytes());
            h.update(kb);
            // Length-prefixed kind label. The label is a closed-set
            // short string, but length-prefixing it costs nothing
            // and removes an entire class of theoretical collisions.
            let kl = v.kind.label().as_bytes();
            h.update(u32::try_from(kl.len()).unwrap_or(u32::MAX).to_le_bytes());
            h.update(kl);
            // Length-prefixed value.
            let vb = v.value.as_bytes();
            h.update(u32::try_from(vb.len()).unwrap_or(u32::MAX).to_le_bytes());
            h.update(vb);
            // Length-prefixed resolver.
            let rb = v.resolved_by.as_bytes();
            h.update(u32::try_from(rb.len()).unwrap_or(u32::MAX).to_le_bytes());
            h.update(rb);
            // Timestamp.
            h.update(v.resolved_at_unix.to_le_bytes());
            // Length-prefixed note.
            let nb = v.note.as_bytes();
            h.update(u32::try_from(nb.len()).unwrap_or(u32::MAX).to_le_bytes());
            h.update(nb);
            // Field separator.
            h.update(b"\x01");
        }
        hex::encode(h.finalize())
    }

    // ------------------------------------------------------------------
    // INTERNAL HELPERS
    // ------------------------------------------------------------------

    /// Every decision id that is valid for this mission. Does not
    /// include the reserved rejection key.
    pub fn all_decision_ids(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for idx in 0..self.mission.human_decisions.len() {
            out.insert(human_decision_id(idx));
        }
        for (idx, r) in self.mission.requirements.iter().enumerate() {
            if r.epistemic.is_blocking() {
                out.insert(requirement_decision_id(idx));
            }
        }
        for (idx, a) in self.mission.acceptance_criteria.iter().enumerate() {
            if a.epistemic.is_blocking() {
                out.insert(acceptance_decision_id(idx));
            }
        }
        for (idx, u) in self.mission.unknowns.iter().enumerate() {
            if u.epistemic.is_blocking() {
                out.insert(unknown_decision_id(idx));
            }
        }
        for (idx, a) in self.mission.assumptions.iter().enumerate() {
            if a.epistemic.is_blocking() {
                out.insert(assumption_decision_id(idx));
            }
        }
        for (idx, c) in self.mission.constraints.iter().enumerate() {
            if c.epistemic.is_blocking() {
                out.insert(constraint_decision_id(idx));
            }
        }
        for (idx, d) in self.mission.dependencies.iter().enumerate() {
            if d.epistemic.is_blocking() {
                out.insert(dependency_decision_id(idx));
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // RENDER
    // ------------------------------------------------------------------

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "mission gate: {} (mission={})\n",
            self.state.label(),
            self.mission.short_hash(),
        ));
        out.push_str(&format!(
            "  pending: {}\n  resolved: {}\n  tickets issued: {}\n",
            self.pending_count(),
            self.resolution_count(),
            self.next_ticket_serial.saturating_sub(1),
        ));
        if !self.resolutions.is_empty() {
            out.push_str("  resolutions:\n");
            for (id, r) in &self.resolutions {
                if id == GATE_REJECTED_KEY {
                    out.push_str(&format!("    [rejected] {}\n", r.value));
                    continue;
                }
                out.push_str(&format!("    {id}: {}\n", r.render()));
            }
        }
        let pending = self.pending_decisions();
        if !pending.is_empty() {
            out.push_str("  pending decisions:\n");
            for p in &pending {
                out.push_str(&format!("    {}\n", p.render()));
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // VALIDATION (for deserialized values)
    // ------------------------------------------------------------------

    /// Validate the gate's invariants. Call this after deserializing
    /// a gate from untrusted storage.
    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "mission gate schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        self.mission.validate()?;
        if self.next_ticket_serial == 0 {
            return Err(anyhow!("next_ticket_serial must be >= 1"));
        }
        if self.ticket_lifetime_secs < MIN_TICKET_LIFETIME_SECS
            || self.ticket_lifetime_secs > HARD_TICKET_LIFETIME_SECS
        {
            return Err(anyhow!(
                "ticket_lifetime_secs {} out of range [{}, {}]",
                self.ticket_lifetime_secs,
                MIN_TICKET_LIFETIME_SECS,
                HARD_TICKET_LIFETIME_SECS
            ));
        }
        if self.resolutions.len() > MAX_RESOLUTIONS {
            return Err(anyhow!(
                "resolution count {} exceeds cap {}",
                self.resolutions.len(),
                MAX_RESOLUTIONS
            ));
        }
        for (id, r) in &self.resolutions {
            if id.len() > MAX_DECISION_ID_BYTES && id != GATE_REJECTED_KEY {
                return Err(anyhow!(
                    "resolution key '{id}' exceeds {MAX_DECISION_ID_BYTES} bytes"
                ));
            }
            r.validate()?;
        }
        // The reserved rejection key must hold a `Rejected`
        // resolution. A hand-crafted serialized gate could place
        // any resolution at that key; the check refuses the
        // malformed gate.
        if let Some(rej) = self.resolutions.get(GATE_REJECTED_KEY) {
            if rej.kind != ResolutionKind::Rejected {
                return Err(anyhow!(
                    "the reserved rejection key '{GATE_REJECTED_KEY}' must \
                     hold a Rejected resolution, got kind '{}'",
                    rej.kind.label(),
                ));
            }
        }
        // State consistency: if the state is Rejected, the key must
        // be present. If the state is not Rejected, the key must be
        // absent.
        let has_reject_key = self.resolutions.contains_key(GATE_REJECTED_KEY);
        match self.state {
            MissionGateState::Rejected if !has_reject_key => {
                return Err(anyhow!(
                    "gate is Rejected but no rejection resolution present"
                ));
            }
            MissionGateState::AwaitingDecisions | MissionGateState::Ready if has_reject_key => {
                return Err(anyhow!(
                    "gate has a rejection resolution but is not Rejected"
                ));
            }
            MissionGateState::AwaitingDecisions
            | MissionGateState::Ready
            | MissionGateState::Rejected => {}
        }
        // State consistency for non-rejected states.
        if !self.state.is_terminal() {
            let expected = if self.has_pending() {
                MissionGateState::AwaitingDecisions
            } else {
                MissionGateState::Ready
            };
            if expected != self.state {
                return Err(anyhow!(
                    "gate state '{}' does not match pending set (expected '{}')",
                    self.state.label(),
                    expected.label(),
                ));
            }
        }
        // Defence-in-depth: a deserialized gate must obey the same
        // pending-capacity bound that `MissionGate::new` enforces,
        // otherwise the gate could be in a state where further
        // `resolve` calls fail permanently.
        let pending = self.pending_count();
        if pending > MAX_RESOLVABLE_PENDING {
            return Err(anyhow!(
                "gate has {pending} pending decision(s), exceeding the \
                 resolvable bound {MAX_RESOLVABLE_PENDING}"
            ));
        }
        Ok(())
    }
}

// ============================================================================
// DECISION IDS
// ============================================================================

/// Stable decision id for the Nth free-form human decision.
pub fn human_decision_id(idx: usize) -> String {
    format!("HD{idx}")
}

/// Stable decision id for the Nth requirement whose epistemic status
/// is `RequiresHumanDecision`.
pub fn requirement_decision_id(idx: usize) -> String {
    format!("RD{idx}")
}

/// Stable decision id for the Nth acceptance criterion whose
/// epistemic status is `RequiresHumanDecision`.
pub fn acceptance_decision_id(idx: usize) -> String {
    format!("AD{idx}")
}

/// Stable decision id for the Nth unknown whose epistemic status is
/// `RequiresHumanDecision`.
pub fn unknown_decision_id(idx: usize) -> String {
    format!("UD{idx}")
}

/// Stable decision id for the Nth assumption whose epistemic status
/// is `RequiresHumanDecision`.
pub fn assumption_decision_id(idx: usize) -> String {
    format!("AS{idx}")
}

/// Stable decision id for the Nth constraint whose epistemic status
/// is `RequiresHumanDecision`.
pub fn constraint_decision_id(idx: usize) -> String {
    format!("CD{idx}")
}

/// Stable decision id for the Nth dependency whose epistemic status
/// is `RequiresHumanDecision`.
pub fn dependency_decision_id(idx: usize) -> String {
    format!("DD{idx}")
}

// ============================================================================
// HELPERS
// ============================================================================

fn compute_ticket_hash(
    mission_hash: &str,
    serial: u64,
    issued_at_unix: i64,
    expires_at_unix: i64,
    resolutions_hash: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-planning-ticket-v1\x00");
    h.update(TICKET_CANONICAL_VERSION.to_le_bytes());
    // Length-prefixed mission hash.
    let mh = mission_hash.as_bytes();
    h.update(u32::try_from(mh.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(mh);
    h.update(serial.to_le_bytes());
    h.update(issued_at_unix.to_le_bytes());
    h.update(expires_at_unix.to_le_bytes());
    // Length-prefixed resolutions hash.
    let rh = resolutions_hash.as_bytes();
    h.update(u32::try_from(rh.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(rh);
    hex::encode(h.finalize())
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

fn safe_prefix(s: &str, max: usize) -> &str {
    let n = s.len().min(max);
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default()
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
    use crate::mission::Epistemic;
    use crate::mission::{
        AcceptanceCriterion, JsonParsing, MissionDomain, MissionRequirement, MissionTrace,
        MissionUnknown, RequirementCategory,
    };

    fn mk_ready_mission() -> Mission {
        let mut m = Mission {
            schema: crate::mission::SCHEMA_VERSION,
            content_hash: String::new(),
            title: "Test Mission".into(),
            summary: "A mission for tests.".into(),
            domain: MissionDomain::Backend,
            intent: "write a file".into(),
            requirements: vec![MissionRequirement {
                id: "R1".into(),
                category: RequirementCategory::Functional,
                statement: "Write hello.txt".into(),
                epistemic: Epistemic::Known,
                rationale: "core".into(),
                priority: 1,
                span: None,
            }],
            acceptance_criteria: vec![AcceptanceCriterion {
                id: "AC1".into(),
                statement: "hello.txt exists".into(),
                requirement_id: "R1".into(),
                epistemic: Epistemic::Known,
            }],
            risks: vec![],
            unknowns: vec![],
            assumptions: vec![],
            constraints: vec![],
            dependencies: vec![],
            success_conditions: vec![],
            failure_conditions: vec![],
            human_decisions: vec![],
            trace: MissionTrace {
                compiler_version: "test".into(),
                intent_bytes: 0,
                workspace_context_bytes: 0,
                raw_model_bytes: 0,
                elapsed_ms: 0,
                json_parsing: JsonParsing::Strict,
                truncations: vec![],
                dropped: vec![],
                warnings: vec![],
                model_label: None,
            },
        };
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_pending() -> Mission {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which cloud?".into());
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_unknown() -> Mission {
        let mut m = mk_ready_mission();
        m.unknowns.push(MissionUnknown {
            id: "U1".into(),
            question: "Which database?".into(),
            impact: "Changes persistence layer.".into(),
            epistemic: Epistemic::RequiresHumanDecision,
        });
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_requirement_pending() -> Mission {
        let mut m = mk_ready_mission();
        m.requirements[0].epistemic = Epistemic::RequiresHumanDecision;
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_assumption_pending() -> Mission {
        use crate::mission::MissionAssumption;
        let mut m = mk_ready_mission();
        m.assumptions.push(MissionAssumption {
            id: "A1".into(),
            statement: "Assume PostgreSQL.".into(),
            epistemic: Epistemic::RequiresHumanDecision,
            impact_if_wrong: "Migration would be needed.".into(),
        });
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_constraint_pending() -> Mission {
        use crate::mission::MissionConstraint;
        let mut m = mk_ready_mission();
        m.constraints.push(MissionConstraint {
            id: "C1".into(),
            statement: "Must run on ARM64.".into(),
            epistemic: Epistemic::RequiresHumanDecision,
            source: "Platform requirement".into(),
        });
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_dependency_pending() -> Mission {
        use crate::mission::{DependencyKind, MissionDependency};
        let mut m = mk_ready_mission();
        m.dependencies.push(MissionDependency {
            id: "D1".into(),
            statement: "Depends on vendor SDK.".into(),
            epistemic: Epistemic::RequiresHumanDecision,
            kind: DependencyKind::Provider,
        });
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_acceptance_pending() -> Mission {
        let mut m = mk_ready_mission();
        m.acceptance_criteria[0].epistemic = Epistemic::RequiresHumanDecision;
        m.content_hash = m.recompute_hash();
        m
    }

    /// A mission with exactly `n` blocking human decisions.
    fn mk_mission_with_n_human_decisions(n: usize) -> Mission {
        let mut m = mk_ready_mission();
        for i in 0..n {
            m.human_decisions.push(format!("decision #{i}"));
        }
        m.content_hash = m.recompute_hash();
        m
    }

    // ---------------------------------------------------------------
    // Construction
    // ---------------------------------------------------------------

    #[test]
    fn ready_mission_produces_ready_gate() {
        let g = MissionGate::new(mk_ready_mission()).unwrap();
        assert!(g.is_ready());
        assert_eq!(g.state(), MissionGateState::Ready);
        assert_eq!(g.pending_count(), 0);
        assert!(g.pending_decisions().is_empty());
    }

    #[test]
    fn mission_with_human_decision_is_awaiting() {
        let g = MissionGate::new(mk_mission_with_pending()).unwrap();
        assert!(!g.is_ready());
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
        assert_eq!(g.pending_count(), 1);
    }

    #[test]
    fn mission_with_unknown_is_awaiting() {
        let g = MissionGate::new(mk_mission_with_unknown()).unwrap();
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
        assert_eq!(g.pending_count(), 1);
    }

    #[test]
    fn mission_with_requirement_pending_is_awaiting() {
        let g = MissionGate::new(mk_mission_with_requirement_pending()).unwrap();
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
    }

    #[test]
    fn mission_with_assumption_pending_is_awaiting() {
        let g = MissionGate::new(mk_mission_with_assumption_pending()).unwrap();
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
    }

    #[test]
    fn mission_with_constraint_pending_is_awaiting() {
        let g = MissionGate::new(mk_mission_with_constraint_pending()).unwrap();
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
    }

    #[test]
    fn mission_with_dependency_pending_is_awaiting() {
        let g = MissionGate::new(mk_mission_with_dependency_pending()).unwrap();
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
    }

    #[test]
    fn mission_with_acceptance_pending_is_awaiting() {
        let g = MissionGate::new(mk_mission_with_acceptance_pending()).unwrap();
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
    }

    #[test]
    fn mission_hash_is_recomputed() {
        let mut m = mk_ready_mission();
        // Corrupt the hash on purpose.
        m.content_hash = "garbage".into();
        let g = MissionGate::new(m).unwrap();
        // The gate recomputes.
        assert_eq!(g.mission_hash().len(), 64);
        assert_ne!(g.mission_hash(), "garbage");
    }

    #[test]
    fn invalid_mission_is_rejected() {
        let mut m = mk_ready_mission();
        m.title = "".into();
        assert!(MissionGate::new(m).is_err());
    }

    // ---------------------------------------------------------------
    // Pending-capacity regression suite
    // ---------------------------------------------------------------

    #[test]
    fn max_resolvable_pending_is_max_resolutions_minus_one() {
        // The structural invariant: the resolvable bound is exactly
        // one below the capacity, reserving the last slot for the
        // rejection key.
        assert_eq!(MAX_RESOLVABLE_PENDING, MAX_RESOLUTIONS - 1);
        assert_eq!(MAX_RESOLVABLE_PENDING, MAX_PENDING_DECISIONS);
    }

    #[test]
    fn mission_at_pending_capacity_is_accepted() {
        // A mission with exactly `MAX_RESOLVABLE_PENDING` blocking
        // items must construct successfully. Every one of them is
        // resolvable, and the rejection key still has a slot.
        let m = mk_mission_with_n_human_decisions(MAX_RESOLVABLE_PENDING);
        let g = MissionGate::new(m).expect("a mission at the cap must be accepted");
        assert_eq!(g.pending_count(), MAX_RESOLVABLE_PENDING);
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
    }

    #[test]
    fn mission_with_too_many_pending_is_refused() {
        // THE regression test for the silent-deadlock defect. A
        // mission with one more blocking item than the gate can
        // resolve must be refused at construction time, not
        // accepted into a state where `resolve` and `reject` both
        // fail permanently.
        let m = mk_mission_with_n_human_decisions(MAX_RESOLVABLE_PENDING + 1);
        let r = MissionGate::new(m);
        assert!(
            r.is_err(),
            "a mission with {} blocking items must be refused (gate \
             can resolve at most {})",
            MAX_RESOLVABLE_PENDING + 1,
            MAX_RESOLVABLE_PENDING,
        );
        // The error message names the reason.
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("pending") && msg.contains("resolvable"),
            "error should explain the capacity bound: {msg}"
        );
    }

    #[test]
    fn mission_at_capacity_can_resolve_all_then_reject() {
        // Boundary exercise: a mission at the cap resolves every
        // decision, then successfully rejects (the reserved slot
        // absorbs the rejection key).
        let m = mk_mission_with_n_human_decisions(MAX_RESOLVABLE_PENDING);
        let mut g = MissionGate::new(m).unwrap();
        for i in 0..MAX_RESOLVABLE_PENDING {
            let id = human_decision_id(i);
            g.resolve(&id, Resolution::provided("ok", "test"))
                .unwrap_or_else(|e| panic!("resolve {i} failed: {e:#}"));
        }
        assert!(g.is_ready());
        assert_eq!(g.resolutions().len(), MAX_RESOLVABLE_PENDING);
        // The rejection must still succeed: the reserved slot is
        // free.
        g.reject("changed our mind", "test").unwrap();
        assert!(g.is_rejected());
        assert_eq!(g.resolutions().len(), MAX_RESOLUTIONS);
    }

    #[test]
    fn mission_at_capacity_can_issue_ticket_after_all_resolved() {
        let m = mk_mission_with_n_human_decisions(MAX_RESOLVABLE_PENDING);
        let mut g = MissionGate::new(m).unwrap();
        for i in 0..MAX_RESOLVABLE_PENDING {
            g.resolve(&human_decision_id(i), Resolution::provided("ok", "t"))
                .unwrap();
        }
        let t = g.issue_ticket().expect("a ready gate issues a ticket");
        assert_eq!(t.serial, 1);
    }

    // ---------------------------------------------------------------
    // Pending decisions
    // ---------------------------------------------------------------

    #[test]
    fn pending_decisions_has_stable_ids() {
        let g = MissionGate::new(mk_mission_with_pending()).unwrap();
        let p = g.pending_decisions();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].id, human_decision_id(0));
        assert_eq!(p[0].kind, PendingDecisionKind::HumanDecision);
    }

    #[test]
    fn pending_ids_are_unique_across_kinds() {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which cloud?".into());
        m.unknowns.push(MissionUnknown::requires_human(
            "U1",
            "Which database?",
            "Changes persistence.",
        ));
        m.requirements[0].epistemic = Epistemic::RequiresHumanDecision;
        m.content_hash = m.recompute_hash();

        let g = MissionGate::new(m).unwrap();
        let p = g.pending_decisions();
        let ids: BTreeSet<&str> = p.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids.len(), p.len(), "ids must be unique");
    }

    #[test]
    fn pending_count_matches_pending_decisions_len() {
        let g = MissionGate::new(mk_mission_with_unknown()).unwrap();
        assert_eq!(g.pending_count(), g.pending_decisions().len());
    }

    #[test]
    fn has_pending_matches_pending_count() {
        let g = MissionGate::new(mk_mission_with_pending()).unwrap();
        assert!(g.has_pending());
        assert_eq!(g.pending_count() > 0, g.has_pending());

        let g2 = MissionGate::new(mk_ready_mission()).unwrap();
        assert!(!g2.has_pending());
    }

    // ---------------------------------------------------------------
    // Resolve
    // ---------------------------------------------------------------

    #[test]
    fn resolve_transitions_to_ready() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        assert_eq!(g.state(), MissionGateState::AwaitingDecisions);
        g.resolve(&human_decision_id(0), Resolution::provided("AWS", "alice"))
            .unwrap();
        assert!(g.is_ready());
        assert_eq!(g.pending_count(), 0);
    }

    #[test]
    fn resolve_rejects_unknown_id() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let r = g.resolve("NOPE", Resolution::provided("x", "alice"));
        assert!(r.is_err());
    }

    #[test]
    fn resolve_rejects_reserved_key() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let r = g.resolve(GATE_REJECTED_KEY, Resolution::provided("x", "alice"));
        assert!(r.is_err());
    }

    #[test]
    fn resolve_rejects_empty_id() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let r = g.resolve("", Resolution::provided("x", "alice"));
        assert!(r.is_err());
    }

    #[test]
    fn resolve_rejects_empty_resolved_by() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        let r = g.resolve(
            &human_decision_id(0),
            Resolution {
                kind: ResolutionKind::Provided,
                value: "AWS".into(),
                resolved_by: "".into(),
                resolved_at_unix: now_unix(),
                note: String::new(),
            },
        );
        assert!(r.is_err());
    }

    #[test]
    fn resolve_is_idempotent_for_valid_id() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        g.resolve(&human_decision_id(0), Resolution::provided("AWS", "alice"))
            .unwrap();
        // Re-resolve with a different value.
        g.resolve(&human_decision_id(0), Resolution::provided("GCP", "bob"))
            .unwrap();
        assert!(g.is_ready());
        assert_eq!(
            g.resolutions()
                .get(&human_decision_id(0))
                .map(|r| r.value.as_str()),
            Some("GCP")
        );
    }

    #[test]
    fn resolve_with_rejected_kind_rejects_gate() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        g.resolve(
            &human_decision_id(0),
            Resolution::rejected("too risky", "alice"),
        )
        .unwrap();
        assert_eq!(g.state(), MissionGateState::Rejected);
        assert!(g.is_rejected());
        assert!(g.resolutions().contains_key(GATE_REJECTED_KEY));
    }

    #[test]
    fn rejected_gate_refuses_further_resolutions() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        g.resolve(&human_decision_id(0), Resolution::rejected("no", "alice"))
            .unwrap();
        let r = g.resolve(&human_decision_id(0), Resolution::provided("AWS", "bob"));
        assert!(r.is_err());
    }

    #[test]
    fn rejected_gate_refuses_ticket_issuance() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        g.resolve(&human_decision_id(0), Resolution::rejected("no", "alice"))
            .unwrap();
        assert!(g.issue_ticket().is_err());
    }

    #[test]
    fn multiple_pending_all_must_be_resolved() {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which cloud?".into());
        m.human_decisions.push("Which region?".into());
        m.unknowns.push(MissionUnknown::requires_human(
            "U1",
            "Which DB?",
            "Affects persistence.",
        ));
        m.content_hash = m.recompute_hash();

        let mut g = MissionGate::new(m).unwrap();
        assert_eq!(g.pending_count(), 3);
        g.resolve(&human_decision_id(0), Resolution::provided("AWS", "a"))
            .unwrap();
        assert_eq!(g.pending_count(), 2);
        assert!(!g.is_ready());
        g.resolve(&human_decision_id(1), Resolution::provided("eu-west", "a"))
            .unwrap();
        assert_eq!(g.pending_count(), 1);
        assert!(!g.is_ready());
        g.resolve(
            &unknown_decision_id(0),
            Resolution::provided("Postgres", "a"),
        )
        .unwrap();
        assert!(g.is_ready());
    }

    #[test]
    fn resolve_deferred_unblocks() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        g.resolve(
            &human_decision_id(0),
            Resolution::deferred("decide later", "alice"),
        )
        .unwrap();
        assert!(g.is_ready());
    }

    #[test]
    fn resolve_waived_unblocks() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        g.resolve(
            &human_decision_id(0),
            Resolution::waived("not needed", "alice"),
        )
        .unwrap();
        assert!(g.is_ready());
    }

    #[test]
    fn resolving_every_kind_works() {
        use crate::mission::{
            DependencyKind, MissionAssumption, MissionConstraint, MissionDependency,
        };
        let mut m = mk_ready_mission();
        m.human_decisions.push("decide".into());
        m.requirements[0].epistemic = Epistemic::RequiresHumanDecision;
        m.acceptance_criteria[0].epistemic = Epistemic::RequiresHumanDecision;
        m.unknowns
            .push(MissionUnknown::requires_human("U1", "q", "i"));
        m.assumptions.push(MissionAssumption {
            id: "A1".into(),
            statement: "assume".into(),
            epistemic: Epistemic::RequiresHumanDecision,
            impact_if_wrong: "bad".into(),
        });
        m.constraints.push(MissionConstraint {
            id: "C1".into(),
            statement: "constraint".into(),
            epistemic: Epistemic::RequiresHumanDecision,
            source: "src".into(),
        });
        m.dependencies.push(MissionDependency {
            id: "D1".into(),
            statement: "dep".into(),
            epistemic: Epistemic::RequiresHumanDecision,
            kind: DependencyKind::Service,
        });
        m.content_hash = m.recompute_hash();

        let mut g = MissionGate::new(m).unwrap();
        assert_eq!(g.pending_count(), 7);

        let ids = g.all_decision_ids();
        for id in &ids {
            g.resolve(id, Resolution::provided("ok", "tester")).unwrap();
        }
        assert!(g.is_ready());
        assert_eq!(g.pending_count(), 0);
    }

    // ---------------------------------------------------------------
    // Reject (gate-level)
    // ---------------------------------------------------------------

    #[test]
    fn reject_moves_to_terminal() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.reject("nope", "alice").unwrap();
        assert!(g.is_rejected());
        assert!(g.resolutions().contains_key(GATE_REJECTED_KEY));
    }

    #[test]
    fn reject_is_idempotent() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.reject("nope", "alice").unwrap();
        g.reject("different", "bob").unwrap();
        assert!(g.is_rejected());
        // First rejection wins.
        assert_eq!(
            g.resolutions()
                .get(GATE_REJECTED_KEY)
                .map(|r| r.value.as_str()),
            Some("nope")
        );
    }

    #[test]
    fn reject_uses_unknown_for_empty_by() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.reject("nope", "").unwrap();
        assert_eq!(
            g.resolutions()
                .get(GATE_REJECTED_KEY)
                .map(|r| r.resolved_by.as_str()),
            Some("unknown")
        );
    }

    // ---------------------------------------------------------------
    // Capacity boundary regression suite
    // ---------------------------------------------------------------

    #[test]
    fn resolve_rejected_refuses_at_capacity() {
        // Regression test for the two-insert capacity overflow.
        // The gate is pre-filled to one below the cap. A rejection
        // needs two slots; the resolve must refuse rather than push
        // the map past MAX_RESOLUTIONS.
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        for i in 0..(MAX_RESOLUTIONS - 1) {
            g.resolutions
                .insert(format!("fake-{i}"), Resolution::provided("x", "test"));
        }
        assert_eq!(g.resolutions.len(), MAX_RESOLUTIONS - 1);
        let r = g.resolve(&human_decision_id(0), Resolution::rejected("no", "test"));
        assert!(
            r.is_err(),
            "rejection at capacity-1 must be refused (would need 2 slots)"
        );
        assert!(!g.is_rejected(), "the gate must remain non-terminal");
        assert!(
            g.resolutions.len() <= MAX_RESOLUTIONS,
            "the resolutions map must not exceed the cap"
        );
    }

    #[test]
    fn resolve_rejected_at_boundary_succeeds() {
        // When the gate has room for two new entries, the rejection
        // succeeds and lands exactly at the cap.
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        for i in 0..(MAX_RESOLUTIONS - 2) {
            g.resolutions
                .insert(format!("fake-{i}"), Resolution::provided("x", "test"));
        }
        assert_eq!(g.resolutions.len(), MAX_RESOLUTIONS - 2);
        g.resolve(&human_decision_id(0), Resolution::rejected("no", "test"))
            .unwrap();
        assert!(g.is_rejected());
        assert_eq!(g.resolutions.len(), MAX_RESOLUTIONS);
        assert!(g.validate().is_ok());
    }

    #[test]
    fn reject_refuses_at_capacity() {
        // Regression test for the missing capacity check in
        // `reject`. The gate is pre-filled to the cap. A rejection
        // would exceed it; the reject must refuse.
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        for i in 0..MAX_RESOLUTIONS {
            g.resolutions
                .insert(format!("fake-{i}"), Resolution::provided("x", "test"));
        }
        assert_eq!(g.resolutions.len(), MAX_RESOLUTIONS);
        let r = g.reject("no", "test");
        assert!(r.is_err(), "reject at capacity must be refused");
        assert!(!g.is_rejected(), "the gate must remain non-terminal");
        assert!(
            g.resolutions.len() <= MAX_RESOLUTIONS,
            "the resolutions map must not exceed the cap"
        );
    }

    #[test]
    fn resolutions_never_exceed_cap_under_any_insert_sequence() {
        // Property: for any sequence of resolve/reject calls on a
        // gate whose resolutions map is pre-filled to various
        // starting sizes, the map size never exceeds MAX_RESOLUTIONS.
        for start_len in [
            0,
            MAX_RESOLUTIONS / 2,
            MAX_RESOLUTIONS - 2,
            MAX_RESOLUTIONS - 1,
            MAX_RESOLUTIONS,
        ] {
            let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
            for i in 0..start_len {
                g.resolutions
                    .insert(format!("fake-{i}"), Resolution::provided("x", "test"));
            }
            // Try both operations. One may succeed, one may not;
            // neither may overflow.
            let _ = g.resolve(&human_decision_id(0), Resolution::rejected("no", "test"));
            assert!(
                g.resolutions.len() <= MAX_RESOLUTIONS,
                "resolve overflowed at start_len={start_len}: {} > {}",
                g.resolutions.len(),
                MAX_RESOLUTIONS,
            );

            let mut g2 = MissionGate::new(mk_ready_mission()).unwrap();
            for i in 0..start_len {
                g2.resolutions
                    .insert(format!("fake-{i}"), Resolution::provided("x", "test"));
            }
            let _ = g2.reject("no", "test");
            assert!(
                g2.resolutions.len() <= MAX_RESOLUTIONS,
                "reject overflowed at start_len={start_len}: {} > {}",
                g2.resolutions.len(),
                MAX_RESOLUTIONS,
            );
        }
    }

    // ---------------------------------------------------------------
    // Tickets
    // ---------------------------------------------------------------

    #[test]
    fn issue_ticket_on_ready_gate() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let t = g.issue_ticket().unwrap();
        assert!(t.serial >= 1);
        assert_eq!(t.serial, 1);
        assert_eq!(t.mission_hash, g.mission_hash());
        assert!(t.expires_at_unix > t.issued_at_unix);
        assert!(t.validate().is_ok());
    }

    #[test]
    fn issue_ticket_serial_is_monotone() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let t1 = g.issue_ticket().unwrap();
        let t2 = g.issue_ticket().unwrap();
        let t3 = g.issue_ticket().unwrap();
        assert_eq!(t1.serial, 1);
        assert_eq!(t2.serial, 2);
        assert_eq!(t3.serial, 3);
        assert_eq!(g.next_ticket_serial(), 4);
    }

    #[test]
    fn issue_ticket_refuses_when_awaiting() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        assert!(g.issue_ticket().is_err());
    }

    /// **Regression test for the issue-then-invalid defect.**
    ///
    /// `issue_ticket` must refuse when `next_ticket_serial` has
    /// reached `u64::MAX`. If it emitted a ticket with
    /// `serial = u64::MAX`, `verify_ticket`'s
    /// `serial < next_ticket_serial` check would reject it
    /// immediately.
    #[test]
    fn issue_ticket_refuses_at_serial_overflow() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.next_ticket_serial = u64::MAX;
        let r = g.issue_ticket();
        assert!(r.is_err(), "issuance at serial exhaustion must be refused");
        // The error message names the reason.
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("serial") && msg.contains("exhaust"),
            "error should explain the serial bound: {msg}"
        );
        // The counter was not advanced by the refused call.
        assert_eq!(g.next_ticket_serial, u64::MAX);
    }

    #[test]
    fn issue_ticket_at_max_minus_one_succeeds_and_verifies() {
        // The last valid serial is `u64::MAX - 1`. After it is
        // issued, `next_ticket_serial` becomes `u64::MAX`, and
        // `verify_ticket` accepts the ticket because
        // `u64::MAX - 1 < u64::MAX`.
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.next_ticket_serial = u64::MAX - 1;
        let t = g.issue_ticket().unwrap();
        assert_eq!(t.serial, u64::MAX - 1);
        assert_eq!(g.next_ticket_serial, u64::MAX);
        let now = t.issued_at_unix;
        g.verify_ticket(&t, now)
            .expect("the last issued serial must verify");
    }

    #[test]
    fn ticket_hash_changes_per_serial() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let t1 = g.issue_ticket().unwrap();
        let t2 = g.issue_ticket().unwrap();
        assert_ne!(t1.ticket_hash, t2.ticket_hash);
    }

    #[test]
    fn ticket_hash_changes_with_resolutions() {
        // Issue a ticket, then re-resolve a different decision. The
        // resolutions hash changes, so a fresh ticket has a different
        // hash even with the same serial semantics.
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which cloud?".into());
        m.human_decisions.push("Which region?".into());
        m.content_hash = m.recompute_hash();

        let mut g = MissionGate::new(m).unwrap();
        g.resolve(&human_decision_id(0), Resolution::provided("AWS", "a"))
            .unwrap();
        // Still awaiting region.
        assert!(!g.is_ready());

        // Resolve region.
        g.resolve(&human_decision_id(1), Resolution::provided("eu-west", "a"))
            .unwrap();
        let t1 = g.issue_ticket().unwrap();

        // Now re-resolve region to something else. The resolutions
        // hash changes.
        g.resolve(&human_decision_id(1), Resolution::provided("us-east", "a"))
            .unwrap();
        let t2 = g.issue_ticket().unwrap();

        assert_ne!(t1.ticket_hash, t2.ticket_hash);
    }

    // ---------------------------------------------------------------
    // Verify
    // ---------------------------------------------------------------

    #[test]
    fn verify_valid_ticket() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let t = g.issue_ticket().unwrap();
        assert!(g.verify_ticket(&t, now_unix()).is_ok());
    }

    #[test]
    fn verify_rejects_wrong_mission() {
        let mut g1 = MissionGate::new(mk_ready_mission()).unwrap();
        let t = g1.issue_ticket().unwrap();

        // Different mission.
        let mut m2 = mk_ready_mission();
        m2.title = "Different".into();
        m2.content_hash = m2.recompute_hash();
        let g2 = MissionGate::new(m2).unwrap();
        assert!(g2.verify_ticket(&t, now_unix()).is_err());
    }

    #[test]
    fn verify_rejects_unknown_serial() {
        let g = MissionGate::new(mk_ready_mission()).unwrap();
        // No tickets issued yet. next_ticket_serial == 1.
        let fake = PlanningTicket {
            serial: 999,
            mission_hash: g.mission_hash().to_string(),
            ticket_hash: "whatever".into(),
            issued_at_unix: now_unix(),
            expires_at_unix: now_unix() + 100,
        };
        assert!(g.verify_ticket(&fake, now_unix()).is_err());
    }

    #[test]
    fn verify_rejects_zero_serial() {
        let g = MissionGate::new(mk_ready_mission()).unwrap();
        let fake = PlanningTicket {
            serial: 0,
            mission_hash: g.mission_hash().to_string(),
            ticket_hash: "x".into(),
            issued_at_unix: now_unix(),
            expires_at_unix: now_unix() + 100,
        };
        assert!(g.verify_ticket(&fake, now_unix()).is_err());
    }

    #[test]
    fn verify_rejects_expired_ticket() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let t = g.issue_ticket().unwrap();
        let future = t.expires_at_unix + 1;
        assert!(g.verify_ticket(&t, future).is_err());
    }

    #[test]
    fn verify_rejects_not_yet_valid_ticket() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let t = g.issue_ticket().unwrap();
        let past = t.issued_at_unix - 1;
        assert!(g.verify_ticket(&t, past).is_err());
    }

    #[test]
    fn verify_rejects_tampered_hash() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let mut t = g.issue_ticket().unwrap();
        t.ticket_hash = "0".repeat(64);
        assert!(g.verify_ticket(&t, now_unix()).is_err());
    }

    #[test]
    fn verify_rejects_ticket_after_resolution_change() {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which cloud?".into());
        m.human_decisions.push("Which region?".into());
        m.content_hash = m.recompute_hash();

        let mut g = MissionGate::new(m).unwrap();
        g.resolve(&human_decision_id(0), Resolution::provided("AWS", "a"))
            .unwrap();
        g.resolve(&human_decision_id(1), Resolution::provided("eu-west", "a"))
            .unwrap();

        let t = g.issue_ticket().unwrap();
        assert!(g.verify_ticket(&t, now_unix()).is_ok());

        // Change a resolution.
        g.resolve(&human_decision_id(1), Resolution::provided("us-east", "a"))
            .unwrap();

        // Ticket is now invalid because the resolutions hash changed.
        assert!(g.verify_ticket(&t, now_unix()).is_err());
    }

    #[test]
    fn is_expired_at_boundaries() {
        let t = PlanningTicket {
            serial: 1,
            mission_hash: "m".into(),
            ticket_hash: "h".into(),
            issued_at_unix: 100,
            expires_at_unix: 200,
        };
        assert!(!t.is_expired_at(100));
        assert!(!t.is_expired_at(199));
        assert!(t.is_expired_at(200));
        assert!(t.is_expired_at(201));
    }

    #[test]
    fn is_valid_at_boundaries() {
        let t = PlanningTicket {
            serial: 1,
            mission_hash: "m".into(),
            ticket_hash: "h".into(),
            issued_at_unix: 100,
            expires_at_unix: 200,
        };
        assert!(!t.is_valid_at(99));
        assert!(t.is_valid_at(100));
        assert!(t.is_valid_at(199));
        assert!(!t.is_valid_at(200));
    }

    #[test]
    fn remaining_secs_is_bounded() {
        let t = PlanningTicket {
            serial: 1,
            mission_hash: "m".into(),
            ticket_hash: "h".into(),
            issued_at_unix: 100,
            expires_at_unix: 200,
        };
        assert_eq!(t.remaining_secs(100), 100);
        assert_eq!(t.remaining_secs(150), 50);
        assert_eq!(t.remaining_secs(200), 0);
        assert_eq!(t.remaining_secs(300), 0);
    }

    // ---------------------------------------------------------------
    // Ticket lifetime bounds
    // ---------------------------------------------------------------

    #[test]
    fn ticket_lifetime_clamped_min() {
        let g = MissionGate::new(mk_ready_mission())
            .unwrap()
            .with_ticket_lifetime(0);
        assert_eq!(g.ticket_lifetime_secs(), MIN_TICKET_LIFETIME_SECS);
    }

    #[test]
    fn ticket_lifetime_clamped_max() {
        let g = MissionGate::new(mk_ready_mission())
            .unwrap()
            .with_ticket_lifetime(u64::MAX);
        assert_eq!(g.ticket_lifetime_secs(), HARD_TICKET_LIFETIME_SECS);
    }

    // ---------------------------------------------------------------
    // Validate (for deserialized values)
    // ---------------------------------------------------------------

    #[test]
    fn validate_accepts_freshly_built_gate() {
        let g = MissionGate::new(mk_ready_mission()).unwrap();
        assert!(g.validate().is_ok());
    }

    #[test]
    fn validate_accepts_awaiting_gate() {
        let g = MissionGate::new(mk_mission_with_pending()).unwrap();
        assert!(g.validate().is_ok());
    }

    #[test]
    fn validate_accepts_rejected_gate() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.reject("no", "alice").unwrap();
        assert!(g.validate().is_ok());
    }

    #[test]
    fn validate_rejects_missing_rejection_key() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.state = MissionGateState::Rejected;
        // No rejection resolution present.
        assert!(g.validate().is_err());
    }

    #[test]
    fn validate_rejects_extra_rejection_key() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        // Insert a rejection key without setting state.
        g.resolutions
            .insert(GATE_REJECTED_KEY.into(), Resolution::rejected("x", "a"));
        assert!(g.validate().is_err());
    }

    /// **Regression test for the deserialization tamper defect.**
    ///
    /// The reserved rejection key must hold a `Rejected` resolution.
    /// A hand-crafted serialized gate could place any resolution at
    /// that key; `validate` must refuse the malformed gate.
    #[test]
    fn validate_rejects_wrong_kind_at_rejection_key() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.state = MissionGateState::Rejected;
        // Put a `Provided` resolution at the reserved key.
        g.resolutions.insert(
            GATE_REJECTED_KEY.into(),
            Resolution::provided("not a rejection", "alice"),
        );
        let r = g.validate();
        assert!(
            r.is_err(),
            "a non-Rejected resolution at the reserved key must be refused"
        );
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("Rejected") && msg.contains("reserved"),
            "error should explain the reserved-key contract: {msg}"
        );
    }

    #[test]
    fn validate_rejects_schema_mismatch() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.schema = 99;
        assert!(g.validate().is_err());
    }

    #[test]
    fn validate_rejects_zero_serial_counter() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        g.next_ticket_serial = 0;
        assert!(g.validate().is_err());
    }

    #[test]
    fn validate_rejects_state_inconsistency() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        // State says Ready but there is a pending decision.
        g.state = MissionGateState::Ready;
        assert!(g.validate().is_err());
    }

    #[test]
    fn validate_rejects_oversized_resolutions() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        for i in 0..(MAX_RESOLUTIONS + 1) {
            g.resolutions
                .insert(format!("fake-{i}"), Resolution::provided("x", "test"));
        }
        // The gate's invariant is now violated; validate must
        // refuse it.
        assert!(g.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_essentials() {
        let g = MissionGate::new(mk_mission_with_pending()).unwrap();
        let s = g.render();
        assert!(s.contains("mission gate"));
        assert!(s.contains("awaiting_decisions"));
        assert!(s.contains("pending"));
    }

    #[test]
    fn render_shows_resolutions() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        g.resolve(&human_decision_id(0), Resolution::provided("AWS", "alice"))
            .unwrap();
        let s = g.render();
        assert!(s.contains("ready"));
        assert!(s.contains("AWS"));
        assert!(s.contains("alice"));
    }

    #[test]
    fn ticket_render_bounded() {
        let t = PlanningTicket {
            serial: 1,
            mission_hash: "x".repeat(64),
            ticket_hash: "y".repeat(64),
            issued_at_unix: 100,
            expires_at_unix: 200,
        };
        let s = t.render_bounded();
        assert!(s.len() <= MAX_TICKET_RENDER_BYTES + 4);
    }

    // ---------------------------------------------------------------
    // Serde round-trip
    // ---------------------------------------------------------------

    #[test]
    fn gate_serde_round_trip() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        g.resolve(&human_decision_id(0), Resolution::provided("AWS", "alice"))
            .unwrap();
        let _ = g.issue_ticket().unwrap();

        let json = serde_json::to_string(&g).unwrap();
        let back: MissionGate = serde_json::from_str(&json).unwrap();
        assert_eq!(back.state(), g.state());
        assert_eq!(back.mission_hash(), g.mission_hash());
        assert_eq!(back.next_ticket_serial(), g.next_ticket_serial());
        assert!(back.validate().is_ok());
    }

    #[test]
    fn ticket_serde_round_trip() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let t = g.issue_ticket().unwrap();
        let json = serde_json::to_string(&t).unwrap();
        let back: PlanningTicket = serde_json::from_str(&json).unwrap();
        assert_eq!(back.serial, t.serial);
        assert_eq!(back.ticket_hash, t.ticket_hash);
    }

    #[test]
    fn resolution_serde_round_trip() {
        let r = Resolution::provided("AWS", "alice").with_note("chose for latency");
        let json = serde_json::to_string(&r).unwrap();
        let back: Resolution = serde_json::from_str(&json).unwrap();
        assert_eq!(back.kind, r.kind);
        assert_eq!(back.value, r.value);
        assert_eq!(back.note, r.note);
    }

    #[test]
    fn gate_denies_unknown_fields() {
        let g = MissionGate::new(mk_ready_mission()).unwrap();
        let json = serde_json::to_string(&g).unwrap();
        // Splice in an unknown field.
        let mut v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("surprise".into(), serde_json::json!(true));
        let s = serde_json::to_string(&v).unwrap();
        assert!(serde_json::from_str::<MissionGate>(&s).is_err());
    }

    // ---------------------------------------------------------------
    // Decision id functions
    // ---------------------------------------------------------------

    #[test]
    fn decision_ids_are_stable() {
        assert_eq!(human_decision_id(0), "HD0");
        assert_eq!(human_decision_id(42), "HD42");
        assert_eq!(requirement_decision_id(0), "RD0");
        assert_eq!(acceptance_decision_id(0), "AD0");
        assert_eq!(unknown_decision_id(0), "UD0");
        assert_eq!(assumption_decision_id(0), "AS0");
        assert_eq!(constraint_decision_id(0), "CD0");
        assert_eq!(dependency_decision_id(0), "DD0");
    }

    #[test]
    fn decision_ids_are_unique_across_kinds() {
        let ids = [
            human_decision_id(0),
            requirement_decision_id(0),
            acceptance_decision_id(0),
            unknown_decision_id(0),
            assumption_decision_id(0),
            constraint_decision_id(0),
            dependency_decision_id(0),
        ];
        let set: BTreeSet<&String> = ids.iter().collect();
        assert_eq!(set.len(), ids.len());
    }

    // ---------------------------------------------------------------
    // Resolution kind
    // ---------------------------------------------------------------

    #[test]
    fn resolution_kind_labels() {
        assert_eq!(ResolutionKind::Provided.label(), "provided");
        assert_eq!(ResolutionKind::Deferred.label(), "deferred");
        assert_eq!(ResolutionKind::Waived.label(), "waived");
        assert_eq!(ResolutionKind::Rejected.label(), "rejected");
    }

    #[test]
    fn resolution_kind_unblocks() {
        assert!(ResolutionKind::Provided.unblocks());
        assert!(ResolutionKind::Deferred.unblocks());
        assert!(ResolutionKind::Waived.unblocks());
        assert!(!ResolutionKind::Rejected.unblocks());
    }

    // ---------------------------------------------------------------
    // State classification
    // ---------------------------------------------------------------

    #[test]
    fn state_classification() {
        assert!(MissionGateState::Ready.is_ready());
        assert!(!MissionGateState::AwaitingDecisions.is_ready());
        assert!(!MissionGateState::Rejected.is_ready());

        assert!(MissionGateState::Rejected.is_terminal());
        assert!(!MissionGateState::Ready.is_terminal());
        assert!(!MissionGateState::AwaitingDecisions.is_terminal());

        assert!(MissionGateState::AwaitingDecisions.is_blocked());
        assert!(!MissionGateState::Ready.is_blocked());
        assert!(!MissionGateState::Rejected.is_blocked());
    }

    #[test]
    fn state_labels() {
        assert_eq!(MissionGateState::Ready.label(), "ready");
        assert_eq!(
            MissionGateState::AwaitingDecisions.label(),
            "awaiting_decisions"
        );
        assert_eq!(MissionGateState::Rejected.label(), "rejected");
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[test]
    fn resolve_value_is_bounded() {
        let mut g = MissionGate::new(mk_mission_with_pending()).unwrap();
        let big = "x".repeat(MAX_RESOLUTION_VALUE_BYTES * 2);
        // Resolution::provided truncates internally.
        g.resolve(&human_decision_id(0), Resolution::provided(big, "alice"))
            .unwrap();
        let r = g.resolutions().get(&human_decision_id(0)).unwrap();
        assert!(r.value.len() <= MAX_RESOLUTION_VALUE_BYTES);
    }

    #[test]
    fn rejection_reason_is_bounded() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let big = "x".repeat(MAX_REASON_BYTES * 2);
        g.reject(big, "alice").unwrap();
        let r = g.resolutions().get(GATE_REJECTED_KEY).unwrap();
        assert!(r.value.len() <= MAX_REASON_BYTES);
    }

    #[test]
    fn decision_id_length_is_bounded() {
        let mut g = MissionGate::new(mk_ready_mission()).unwrap();
        let long_id = "x".repeat(MAX_DECISION_ID_BYTES * 2);
        let r = g.resolve(&long_id, Resolution::provided("v", "a"));
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn safe_prefix_respects_utf8() {
        let s = "日本語日本語日本語日本語";
        let p = safe_prefix(s, 7);
        assert!(p.is_char_boundary(p.len()));
        assert!(s.starts_with(p));
    }

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // ---------------------------------------------------------------
    // Determinism of resolutions hash
    // ---------------------------------------------------------------

    #[test]
    fn resolutions_hash_is_deterministic() {
        let mut g1 = MissionGate::new(mk_mission_with_pending()).unwrap();
        g1.resolve(&human_decision_id(0), Resolution::provided("AWS", "a"))
            .unwrap();
        let h1 = g1.compute_resolutions_hash();
        let h2 = g1.compute_resolutions_hash();
        assert_eq!(h1, h2);
    }

    #[test]
    fn resolutions_hash_changes_with_value() {
        let mut g1 = MissionGate::new(mk_mission_with_pending()).unwrap();
        g1.resolve(&human_decision_id(0), Resolution::provided("AWS", "a"))
            .unwrap();
        let h1 = g1.compute_resolutions_hash();

        let mut g2 = MissionGate::new(mk_mission_with_pending()).unwrap();
        g2.resolve(&human_decision_id(0), Resolution::provided("GCP", "a"))
            .unwrap();
        let h2 = g2.compute_resolutions_hash();

        assert_ne!(h1, h2);
    }

    #[test]
    fn resolutions_hash_changes_with_kind() {
        let mut g1 = MissionGate::new(mk_mission_with_pending()).unwrap();
        g1.resolve(&human_decision_id(0), Resolution::provided("v", "a"))
            .unwrap();
        let h1 = g1.compute_resolutions_hash();

        let mut g2 = MissionGate::new(mk_mission_with_pending()).unwrap();
        g2.resolve(&human_decision_id(0), Resolution::deferred("v", "a"))
            .unwrap();
        let h2 = g2.compute_resolutions_hash();

        assert_ne!(h1, h2);
    }

    // ---------------------------------------------------------------
    // ticket hash
    // ---------------------------------------------------------------

    #[test]
    fn ticket_hash_depends_on_every_input() {
        let base = compute_ticket_hash("m", 1, 100, 200, "r");

        assert_ne!(base, compute_ticket_hash("m2", 1, 100, 200, "r"));
        assert_ne!(base, compute_ticket_hash("m", 2, 100, 200, "r"));
        assert_ne!(base, compute_ticket_hash("m", 1, 101, 200, "r"));
        assert_ne!(base, compute_ticket_hash("m", 1, 100, 201, "r"));
        assert_ne!(base, compute_ticket_hash("m", 1, 100, 200, "r2"));
    }

    #[test]
    fn ticket_hash_is_deterministic() {
        let a = compute_ticket_hash("m", 1, 100, 200, "r");
        let b = compute_ticket_hash("m", 1, 100, 200, "r");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }
}
