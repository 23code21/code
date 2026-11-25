// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Council.
//
// The multi-model decision layer. Where the router picks one model,
// the council deliberates across several and aggregates their votes
// into a deterministic consensus.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: same config + same question + same votes ⇒
//      byte-identical outcome.
//   6. Mission-bound: a council bound to mission A refuses to
//      deliberate for mission B.
//   7. Ticket-aware: every deliberation is authorized.
//   8. The council never invents a member. It only runs the ones it
//      was given.
//   9. Every vote is parsed from a structured response. A malformed
//      response becomes a `Fail` vote, never a silent abstention.
//  10. Consensus is deterministic:
//        Unanimous > SuperMajority > Majority > Plurality > Tied
//      A tie is broken by (weight desc, member_id asc).
//  11. Quorum failure produces `QuorumFailed`, never a false
//      consensus.
//  12. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.
//  13. The council never blocks a member forever: every round has a
//      hard timeout.
//  14. The council never mutates a member. Members are immutable
//      specs.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::model_profiles::Role;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const COUNCIL_VERSION: &str = "milo-model-council-v1";

/// Default maximum number of members.
pub const DEFAULT_MAX_MEMBERS: usize = 8;

/// Hard cap on members.
pub const HARD_MAX_MEMBERS: usize = 32;

/// Minimum number of members for a meaningful council.
pub const MIN_MEMBERS: usize = 2;

/// Default maximum number of rounds.
pub const DEFAULT_MAX_ROUNDS: usize = 3;

/// Hard cap on rounds.
pub const HARD_MAX_ROUNDS: usize = 8;

/// Default per-round timeout.
pub const DEFAULT_ROUND_TIMEOUT_SECS: u64 = 180;

/// Hard cap on round timeout.
pub const HARD_ROUND_TIMEOUT_SECS: u64 = 3600;

/// Minimum round timeout.
pub const MIN_ROUND_TIMEOUT_SECS: u64 = 1;

/// Default per-member transport retries inside one round.
/// `0` preserves the historical behavior: one attempt per member.
pub const DEFAULT_MEMBER_MAX_RETRIES: u32 = 0;

/// Hard cap on per-member transport retries inside one round.
pub const HARD_MEMBER_MAX_RETRIES: u32 = 3;

/// Maximum bytes of a question.
pub const MAX_QUESTION_BYTES: usize = 8 * 1024;

/// Maximum bytes of a rationale.
pub const MAX_RATIONALE_BYTES: usize = 2 * 1024;

/// Maximum bytes of a member id.
pub const MAX_MEMBER_ID_BYTES: usize = 128;

/// Maximum bytes of an option label.
pub const MAX_OPTION_LABEL_BYTES: usize = 256;

/// Maximum number of options.
pub const MAX_OPTIONS: usize = 32;

/// Minimum number of options.
pub const MIN_OPTIONS: usize = 2;

/// Maximum number of votes retained in an outcome.
pub const MAX_VOTES: usize = 64;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum number of warnings.
pub const MAX_WARNINGS: usize = 16;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

/// Maximum bytes of a rendered outcome.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum number of ledger entries.
pub const DEFAULT_MAX_LEDGER: usize = 1_024;

/// Hard cap on ledger entries.
pub const HARD_MAX_LEDGER: usize = 100_000;

/// Maximum raw response bytes accepted from a member.
pub const MAX_MEMBER_RESPONSE_BYTES: usize = 64 * 1024;

/// Minimum confidence for a vote to be counted. Votes below this
/// threshold are recorded but treated as low-weight.
pub const MIN_CONFIDENCE: f32 = 0.05;

/// Threshold for super-majority (fraction of total weight).
pub const SUPER_MAJORITY_THRESHOLD: f32 = 2.0 / 3.0;

/// Threshold for majority (fraction of total weight).
pub const MAJORITY_THRESHOLD: f32 = 0.5;

// ============================================================================
// COUNCIL MEMBER
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouncilMember {
    /// Stable, unique id.
    pub id: String,
    /// The model id this member delegates to.
    pub model_id: String,
    /// The role this member plays.
    pub role: Role,
    /// Weight in [0, 1]. Higher = more influence.
    pub weight: f32,
    /// Whether the member must vote for the round to count.
    pub required: bool,
    /// Whether the member may abstain without penalty.
    pub may_abstain: bool,
    /// Free-form note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl CouncilMember {
    pub fn new(id: impl Into<String>, model_id: impl Into<String>, role: Role) -> Result<Self> {
        let id = truncate_string(id.into(), MAX_MEMBER_ID_BYTES);
        if id.trim().is_empty() {
            return Err(anyhow!("member id is empty"));
        }
        if !is_valid_id(&id) {
            return Err(anyhow!("member id '{id}' has invalid characters"));
        }
        let model_id = truncate_string(model_id.into(), MAX_MEMBER_ID_BYTES);
        if model_id.trim().is_empty() {
            return Err(anyhow!("member model_id is empty"));
        }
        if !is_valid_id(&model_id) {
            return Err(anyhow!(
                "member model_id '{model_id}' has invalid characters"
            ));
        }
        Ok(Self {
            id,
            model_id,
            role,
            weight: 1.0,
            required: false,
            may_abstain: true,
            note: None,
        })
    }

    pub fn with_weight(mut self, w: f32) -> Result<Self> {
        if !w.is_finite() || w < 0.0 || w > 1.0 {
            return Err(anyhow!("weight out of range [0, 1]: {w}"));
        }
        self.weight = w;
        Ok(self)
    }

    pub fn with_required(mut self, on: bool) -> Self {
        self.required = on;
        self
    }

    pub fn with_may_abstain(mut self, on: bool) -> Self {
        self.may_abstain = on;
        self
    }

    pub fn with_note(mut self, n: impl Into<String>) -> Self {
        self.note = Some(truncate_string(n.into(), MAX_RATIONALE_BYTES));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("member id is empty"));
        }
        if self.id.len() > MAX_MEMBER_ID_BYTES {
            return Err(anyhow!("member id too long"));
        }
        if !is_valid_id(&self.id) {
            return Err(anyhow!("member id has invalid characters"));
        }
        if self.model_id.trim().is_empty() {
            return Err(anyhow!("member model_id is empty"));
        }
        if self.model_id.len() > MAX_MEMBER_ID_BYTES {
            return Err(anyhow!("member model_id too long"));
        }
        if !is_valid_id(&self.model_id) {
            return Err(anyhow!("member model_id has invalid characters"));
        }
        if !self.weight.is_finite() || self.weight < 0.0 || self.weight > 1.0 {
            return Err(anyhow!("weight out of range"));
        }
        if let Some(n) = &self.note {
            if n.len() > MAX_RATIONALE_BYTES {
                return Err(anyhow!("member note too long"));
            }
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-council-member-v1\x00");
        h.update(self.id.as_bytes());
        h.update(b"\x00");
        h.update(self.model_id.as_bytes());
        h.update(b"\x00");
        h.update(self.role.label().as_bytes());
        h.update(b"\x00");
        h.update(self.weight.to_le_bytes());
        h.update([self.required as u8]);
        h.update([self.may_abstain as u8]);
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "{} ({}) role={} weight={:.2}{}{}",
            self.id,
            self.model_id,
            self.role.label(),
            self.weight,
            if self.required { " required" } else { "" },
            if self.may_abstain { "" } else { " no-abstain" },
        )
    }
}

// ============================================================================
// MEMBER RESPONSE
// ============================================================================

/// A raw response from a member. The runner produces this; the
/// council parses it into a `Vote`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouncilMemberResponse {
    /// The raw text the member produced.
    pub raw: String,
    /// Latency in milliseconds.
    pub latency_ms: u64,
    /// Whether the run succeeded at the transport level.
    pub transport_ok: bool,
    /// Optional transport error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_error: Option<String>,
}

impl CouncilMemberResponse {
    pub fn ok(raw: impl Into<String>, latency_ms: u64) -> Self {
        let mut raw = raw.into();
        if raw.len() > MAX_MEMBER_RESPONSE_BYTES {
            raw = truncate_string(raw, MAX_MEMBER_RESPONSE_BYTES);
        }
        Self {
            raw,
            latency_ms,
            transport_ok: true,
            transport_error: None,
        }
    }

    pub fn error(msg: impl Into<String>, latency_ms: u64) -> Self {
        Self {
            raw: String::new(),
            latency_ms,
            transport_ok: false,
            transport_error: Some(truncate_string(msg.into(), MAX_RATIONALE_BYTES)),
        }
    }
}

// ============================================================================
// RUNNER TRAIT
// ============================================================================

/// The abstraction the caller supplies. The runner is responsible for
/// invoking the underlying model and returning a raw response.
#[async_trait::async_trait]
pub trait CouncilMemberRunner: Send + Sync {
    async fn run(
        &self,
        member: &CouncilMember,
        question: &str,
        options: &[String],
    ) -> Result<CouncilMemberResponse>;

    fn name(&self) -> &'static str;
}

// ============================================================================
// VOTE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VoteOutcome {
    /// The member chose an option.
    Choose { option: String },
    /// The member abstained with a reason.
    Abstain { reason: String },
    /// The member failed (transport, parse, or model error).
    Fail { reason: String },
}

impl VoteOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Choose { .. } => "choose",
            Self::Abstain { .. } => "abstain",
            Self::Fail { .. } => "fail",
        }
    }

    pub fn is_choose(&self) -> bool {
        matches!(self, Self::Choose { .. })
    }

    pub fn is_abstain(&self) -> bool {
        matches!(self, Self::Abstain { .. })
    }

    pub fn is_fail(&self) -> bool {
        matches!(self, Self::Fail { .. })
    }

    pub fn chosen_option(&self) -> Option<&str> {
        match self {
            Self::Choose { option } => Some(option),
            Self::Abstain { .. } | Self::Fail { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vote {
    pub member_id: String,
    pub model_id: String,
    pub role: Role,
    pub weight: f32,
    pub confidence: f32,
    pub outcome: VoteOutcome,
    pub rationale: String,
    pub latency_ms: u64,
}

impl Vote {
    pub fn new(
        member: &CouncilMember,
        outcome: VoteOutcome,
        confidence: f32,
        rationale: impl Into<String>,
        latency_ms: u64,
    ) -> Result<Self> {
        let confidence = if confidence.is_nan() {
            0.0
        } else {
            confidence.clamp(0.0, 1.0)
        };
        let rationale = truncate_string(rationale.into(), MAX_RATIONALE_BYTES);
        Ok(Self {
            member_id: member.id.clone(),
            model_id: member.model_id.clone(),
            role: member.role,
            weight: member.weight,
            confidence,
            outcome,
            rationale,
            latency_ms,
        })
    }

    /// The effective vote weight: `member.weight * confidence`,
    /// clamped to `[0, 1]`.
    pub fn effective_weight(&self) -> f32 {
        (self.weight * self.confidence).clamp(0.0, 1.0)
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-council-vote-v1\x00");
        h.update(self.member_id.as_bytes());
        h.update(b"\x00");
        h.update(self.model_id.as_bytes());
        h.update(b"\x00");
        h.update(self.role.label().as_bytes());
        h.update(b"\x00");
        h.update(self.weight.to_le_bytes());
        h.update(self.confidence.to_le_bytes());
        h.update(b"\x00");
        match &self.outcome {
            VoteOutcome::Choose { option } => {
                h.update(b"choose\x00");
                h.update(option.as_bytes());
            }
            VoteOutcome::Abstain { reason } => {
                h.update(b"abstain\x00");
                h.update(reason.as_bytes());
            }
            VoteOutcome::Fail { reason } => {
                h.update(b"fail\x00");
                h.update(reason.as_bytes());
            }
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let body = match &self.outcome {
            VoteOutcome::Choose { option } => format!("choose '{option}'"),
            VoteOutcome::Abstain { reason } => {
                format!("abstain ({})", truncate_string(reason.clone(), 80))
            }
            VoteOutcome::Fail { reason } => {
                format!("fail ({})", truncate_string(reason.clone(), 80))
            }
        };
        format!(
            "{} [{}] {} conf={:.2} eff={:.2}{}",
            self.member_id,
            self.role.label(),
            body,
            self.confidence,
            self.effective_weight(),
            if self.rationale.is_empty() {
                String::new()
            } else {
                format!(" — {}", truncate_string(self.rationale.clone(), 120))
            },
        )
    }
}

// ============================================================================
// CONSENSUS KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsensusKind {
    /// Every non-abstaining member chose the same option, and no
    /// `required` member abstained or failed.
    Unanimous,
    /// The winning option holds ≥ 2/3 of total weight.
    SuperMajority,
    /// The winning option holds > 1/2 of total weight.
    Majority,
    /// The winning option holds the largest share, but < 1/2.
    Plurality,
    /// Two or more options are tied for the lead.
    Tied,
    /// No non-abstaining votes were cast.
    NoVotes,
    /// Fewer than `min_quorum` members voted.
    QuorumFailed,
}

impl ConsensusKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unanimous => "unanimous",
            Self::SuperMajority => "super_majority",
            Self::Majority => "majority",
            Self::Plurality => "plurality",
            Self::Tied => "tied",
            Self::NoVotes => "no_votes",
            Self::QuorumFailed => "quorum_failed",
        }
    }

    pub fn is_decisive(&self) -> bool {
        matches!(self, Self::Unanimous | Self::SuperMajority | Self::Majority)
    }

    pub fn is_failure(&self) -> bool {
        matches!(self, Self::Tied | Self::NoVotes | Self::QuorumFailed)
    }
}

// ============================================================================
// CONSENSUS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Consensus {
    pub kind: ConsensusKind,
    /// The winning option, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_option: Option<String>,
    /// Per-option effective weight.
    pub tally: BTreeMap<String, f32>,
    /// Per-option raw vote count.
    pub count: BTreeMap<String, u32>,
    pub abstentions: u32,
    pub failures: u32,
    /// Total effective weight that voted (excluding abstain and fail).
    pub total_weight: f32,
    /// Share held by the winning option.
    pub winning_share: f32,
}

impl Consensus {
    pub fn is_decisive(&self) -> bool {
        self.kind.is_decisive()
    }

    pub fn is_failure(&self) -> bool {
        self.kind.is_failure()
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "consensus: {} (winning={:?}, share={:.3}, total_weight={:.3})\n",
            self.kind.label(),
            self.winning_option,
            self.winning_share,
            self.total_weight,
        ));
        if !self.tally.is_empty() {
            out.push_str("  tally:\n");
            for (opt, w) in &self.tally {
                let count = self.count.get(opt).copied().unwrap_or(0);
                out.push_str(&format!("    {opt}: weight={w:.3} count={count}\n"));
            }
        }
        if self.abstentions > 0 {
            out.push_str(&format!("  abstentions: {}\n", self.abstentions));
        }
        if self.failures > 0 {
            out.push_str(&format!("  failures: {}\n", self.failures));
        }
        out
    }
}

// ============================================================================
// COUNCIL CONFIG
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouncilConfig {
    /// The members. Bounded by `max_members`.
    pub members: Vec<CouncilMember>,
    /// Maximum number of rounds to run.
    pub max_rounds: usize,
    /// Per-round timeout.
    pub round_timeout_secs: u64,
    /// When true, `required` members must vote for the round to
    /// produce a decisive consensus. Otherwise they are warnings.
    pub require_all_required: bool,
    /// The minimum number of votes (choose + abstain) for the round
    /// to produce a non-`QuorumFailed` consensus.
    pub min_quorum: u32,
    /// Whether to require unanimity for decisive consensus. When
    /// false (default), super-majority and majority are decisive.
    pub require_unanimous: bool,
    /// When true, a reviewer-role member (critic, adversary, verifier,
    /// security) must not share its model with any other member: an
    /// independent check cannot come from the same model that produced
    /// the work. Violations fail `deliberate()` before any round runs.
    /// When false (default), violations are recorded as warnings.
    /// Default is false because single-model deployments (one API key)
    /// cannot satisfy independence; operators with two or more models
    /// should enable this.
    pub require_critic_independence: bool,
    /// Per-member transport retries inside one round. `0` (default)
    /// means one attempt per member. A retry fires only when the
    /// runner returns `Err` or a response with
    /// `transport_ok == false`; parse/unparseable outcomes never
    /// retry. Bounded by `HARD_MEMBER_MAX_RETRIES`.
    pub member_max_retries: u32,
    /// The mission this council is bound to.
    pub mission_hash: Option<String>,
}

impl Default for CouncilConfig {
    fn default() -> Self {
        Self {
            members: Vec::new(),
            max_rounds: DEFAULT_MAX_ROUNDS,
            round_timeout_secs: DEFAULT_ROUND_TIMEOUT_SECS,
            require_all_required: false,
            min_quorum: 2,
            require_unanimous: false,
            require_critic_independence: false,
            member_max_retries: DEFAULT_MEMBER_MAX_RETRIES,
            mission_hash: None,
        }
    }
}

impl CouncilConfig {
    pub fn with_member(mut self, m: CouncilMember) -> Result<Self> {
        if self.members.len() >= DEFAULT_MAX_MEMBERS {
            return Err(anyhow!("council at member cap ({DEFAULT_MAX_MEMBERS})"));
        }
        m.validate()?;
        if self.members.iter().any(|e| e.id == m.id) {
            return Err(anyhow!("duplicate member id: {}", m.id));
        }
        self.members.push(m);
        Ok(self)
    }

    pub fn with_members(mut self, members: Vec<CouncilMember>) -> Result<Self> {
        if members.len() > HARD_MAX_MEMBERS {
            return Err(anyhow!(
                "too many members: {} > {HARD_MAX_MEMBERS}",
                members.len()
            ));
        }
        let mut ids: BTreeSet<&str> = BTreeSet::new();
        for m in &members {
            m.validate()?;
            if !ids.insert(m.id.as_str()) {
                return Err(anyhow!("duplicate member id: {}", m.id));
            }
        }
        self.members = members;
        Ok(self)
    }

    pub fn with_max_rounds(mut self, n: usize) -> Self {
        self.max_rounds = n.clamp(1, HARD_MAX_ROUNDS);
        self
    }

    pub fn with_round_timeout(mut self, secs: u64) -> Self {
        self.round_timeout_secs = secs.clamp(MIN_ROUND_TIMEOUT_SECS, HARD_ROUND_TIMEOUT_SECS);
        self
    }

    pub fn with_min_quorum(mut self, n: u32) -> Self {
        self.min_quorum = n;
        self
    }

    pub fn with_require_unanimous(mut self, on: bool) -> Self {
        self.require_unanimous = on;
        self
    }

    pub fn with_require_critic_independence(mut self, on: bool) -> Self {
        self.require_critic_independence = on;
        self
    }

    pub fn with_member_max_retries(mut self, n: u32) -> Self {
        self.member_max_retries = n.min(HARD_MEMBER_MAX_RETRIES);
        self
    }

    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.members.len() < MIN_MEMBERS {
            return Err(anyhow!(
                "council needs at least {MIN_MEMBERS} members, has {}",
                self.members.len()
            ));
        }
        if self.members.len() > HARD_MAX_MEMBERS {
            return Err(anyhow!(
                "council has {} members, cap is {HARD_MAX_MEMBERS}",
                self.members.len()
            ));
        }
        let mut ids: BTreeSet<&str> = BTreeSet::new();
        for m in &self.members {
            m.validate()?;
            if !ids.insert(m.id.as_str()) {
                return Err(anyhow!("duplicate member id: {}", m.id));
            }
        }
        if self.max_rounds == 0 || self.max_rounds > HARD_MAX_ROUNDS {
            return Err(anyhow!("max_rounds out of range: {}", self.max_rounds));
        }
        if self.round_timeout_secs < MIN_ROUND_TIMEOUT_SECS
            || self.round_timeout_secs > HARD_ROUND_TIMEOUT_SECS
        {
            return Err(anyhow!(
                "round_timeout_secs out of range: {}",
                self.round_timeout_secs
            ));
        }
        if self.min_quorum == 0 {
            return Err(anyhow!("min_quorum must be > 0"));
        }
        if self.member_max_retries > HARD_MEMBER_MAX_RETRIES {
            return Err(anyhow!(
                "member_max_retries {} exceeds cap {HARD_MEMBER_MAX_RETRIES}",
                self.member_max_retries
            ));
        }
        if self.min_quorum as usize > self.members.len() {
            return Err(anyhow!(
                "min_quorum {} exceeds member count {}",
                self.min_quorum,
                self.members.len()
            ));
        }
        if let Some(m) = &self.mission_hash {
            if m.trim().is_empty() {
                return Err(anyhow!("mission_hash must be non-empty if set"));
            }
            if m.len() > MAX_MISSION_HASH_BYTES {
                return Err(anyhow!("mission_hash too long"));
            }
            if m.chars().any(char::is_control) {
                return Err(anyhow!("mission_hash contains control characters"));
            }
        }
        Ok(())
    }

    /// Reviewer-role members (critic, adversary, verifier, security)
    /// that share their model with another member. Returns one
    /// human-readable description per offending reviewer member, in
    /// deterministic member-id order. Empty means independent.
    pub fn critic_independence_violations(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut members: Vec<&CouncilMember> = self.members.iter().collect();
        members.sort_by(|a, b| a.id.cmp(&b.id));
        for m in &members {
            if !m.role.is_reviewer() {
                continue;
            }
            let mut sharers: Vec<&str> = members
                .iter()
                .filter(|o| o.id != m.id && o.model_id == m.model_id)
                .map(|o| o.id.as_str())
                .collect();
            if sharers.is_empty() {
                continue;
            }
            sharers.sort_unstable();
            out.push(truncate_string(
                format!(
                    "reviewer '{}' (role {}) shares model '{}' with {}",
                    m.id,
                    m.role.label(),
                    m.model_id,
                    sharers.join(", ")
                ),
                MAX_WARNING_BYTES,
            ));
        }
        out
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-council-config-v1\x00");
        // Sort members by id for determinism.
        let mut members: Vec<&CouncilMember> = self.members.iter().collect();
        members.sort_by(|a, b| a.id.cmp(&b.id));
        for m in members {
            h.update(m.fingerprint().as_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x00");
        h.update(self.max_rounds.to_le_bytes());
        h.update(self.round_timeout_secs.to_le_bytes());
        h.update([self.require_all_required as u8]);
        h.update([self.require_unanimous as u8]);
        h.update([self.require_critic_independence as u8]);
        h.update(self.min_quorum.to_le_bytes());
        h.update(self.member_max_retries.to_le_bytes());
        h.update(b"\x00");
        if let Some(m) = &self.mission_hash {
            h.update(m.as_bytes());
        }
        hex::encode(h.finalize())
    }
}

// ============================================================================
// ROUND OUTCOME
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoundOutcome {
    pub round_index: usize,
    pub votes: Vec<Vote>,
    pub consensus: Consensus,
    pub elapsed_ms: u64,
    /// Whether the round was decisive (a final consensus was reached).
    pub decisive: bool,
    pub warnings: Vec<String>,
}

impl RoundOutcome {
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "round {}: {} vote(s), decisive={} ({})\n",
            self.round_index,
            self.votes.len(),
            self.decisive,
            self.consensus.kind.label(),
        ));
        out.push_str(&self.consensus.render());
        for v in &self.votes {
            out.push_str(&format!("  {}\n", v.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }
}

// ============================================================================
// COUNCIL OUTCOME
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouncilOutcome {
    pub schema: u32,
    pub council_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
    pub question_fingerprint: String,
    pub config_fingerprint: String,
    pub content_hash: String,
    pub started_at_unix: i64,
    pub elapsed_ms: u64,
    pub rounds: Vec<RoundOutcome>,
    pub final_consensus: Consensus,
    pub decisive: bool,
    pub warnings: Vec<String>,
}

impl CouncilOutcome {
    pub fn recompute_hash(&self) -> String {
        compute_outcome_hash(
            self.mission_hash.as_deref(),
            &self.question_fingerprint,
            &self.config_fingerprint,
            &self.rounds,
            &self.final_consensus,
        )
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "council outcome content hash mismatch: stored {} != computed {}",
                self.content_hash
                    .get(..16.min(self.content_hash.len()))
                    .unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(2_048);
        out.push_str(&format!(
            "council outcome: {} in {}ms ({} round(s), decisive={})\n",
            self.final_consensus.kind.label(),
            self.elapsed_ms,
            self.rounds.len(),
            self.decisive,
        ));
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        out.push_str(&format!(
            "  hash: {}\n",
            self.content_hash
                .get(..16.min(self.content_hash.len()))
                .unwrap_or_default()
        ));
        out.push_str(&self.final_consensus.render());
        for r in &self.rounds {
            out.push_str(&format!("\n{}", r.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// LEDGER
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub at_unix: i64,
    pub question_fingerprint: String,
    pub consensus_kind: ConsensusKind,
    pub winning_option: Option<String>,
    pub rounds: u32,
    pub total_votes: u32,
    pub elapsed_ms: u64,
}

impl LedgerEntry {
    pub fn render(&self) -> String {
        format!(
            "#{} [{}] question={} rounds={} votes={} winner={:?} in {}ms",
            self.seq,
            self.consensus_kind.label(),
            self.question_fingerprint
                .get(..16.min(self.question_fingerprint.len()))
                .unwrap_or_default(),
            self.rounds,
            self.total_votes,
            self.winning_option,
            self.elapsed_ms,
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CouncilLedger {
    entries: VecDeque<LedgerEntry>,
    next_seq: u64,
    max_entries: usize,
}

impl CouncilLedger {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(64),
            next_seq: 1,
            max_entries: max_entries.clamp(1, HARD_MAX_LEDGER),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &LedgerEntry> {
        self.entries.iter()
    }

    pub fn push(
        &mut self,
        question_fingerprint: String,
        consensus_kind: ConsensusKind,
        winning_option: Option<String>,
        rounds: u32,
        total_votes: u32,
        elapsed_ms: u64,
    ) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        while self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back(LedgerEntry {
            seq,
            at_unix: now_unix(),
            question_fingerprint,
            consensus_kind,
            winning_option,
            rounds,
            total_votes,
            elapsed_ms,
        });
        seq
    }

    pub fn render_tail(&self, n: usize) -> String {
        let mut out = String::new();
        let start = self.entries.len().saturating_sub(n);
        for e in self.entries.iter().skip(start) {
            out.push_str(&format!("  {}\n", e.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        out
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CouncilStats {
    pub deliberations: u64,
    pub unanimous: u64,
    pub super_majority: u64,
    pub majority: u64,
    pub plurality: u64,
    pub tied: u64,
    pub no_votes: u64,
    pub quorum_failed: u64,
    pub total_votes: u64,
    pub total_rounds: u64,
}

impl CouncilStats {
    pub fn record(&mut self, outcome: &CouncilOutcome) {
        self.deliberations = self.deliberations.saturating_add(1);
        match outcome.final_consensus.kind {
            ConsensusKind::Unanimous => self.unanimous = self.unanimous.saturating_add(1),
            ConsensusKind::SuperMajority => {
                self.super_majority = self.super_majority.saturating_add(1);
            }
            ConsensusKind::Majority => self.majority = self.majority.saturating_add(1),
            ConsensusKind::Plurality => self.plurality = self.plurality.saturating_add(1),
            ConsensusKind::Tied => self.tied = self.tied.saturating_add(1),
            ConsensusKind::NoVotes => self.no_votes = self.no_votes.saturating_add(1),
            ConsensusKind::QuorumFailed => {
                self.quorum_failed = self.quorum_failed.saturating_add(1);
            }
        }
        for r in &outcome.rounds {
            self.total_rounds = self.total_rounds.saturating_add(1);
            self.total_votes = self.total_votes.saturating_add(r.votes.len() as u64);
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "council: {} deliberation(s), {} round(s), {} vote(s)\n",
            self.deliberations, self.total_rounds, self.total_votes,
        ));
        out.push_str(&format!(
            "  unanimous={} super_majority={} majority={} plurality={}\n",
            self.unanimous, self.super_majority, self.majority, self.plurality,
        ));
        out.push_str(&format!(
            "  tied={} no_votes={} quorum_failed={}\n",
            self.tied, self.no_votes, self.quorum_failed,
        ));
        out
    }
}

// ============================================================================
// MODEL COUNCIL
// ============================================================================

pub struct ModelCouncil {
    config: CouncilConfig,
    consumer: Option<Arc<TicketConsumer>>,
    ledger: Mutex<CouncilLedger>,
    stats: Mutex<CouncilStats>,
    bound_mission: Option<String>,
}

impl std::fmt::Debug for ModelCouncil {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModelCouncil")
    }
}

impl ModelCouncil {
    pub fn new(config: CouncilConfig) -> Result<Self> {
        config.validate()?;
        let bound = config.mission_hash.clone();
        Ok(Self {
            config,
            consumer: None,
            ledger: Mutex::new(CouncilLedger::new(DEFAULT_MAX_LEDGER)),
            stats: Mutex::new(CouncilStats::default()),
            bound_mission: bound,
        })
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn with_ledger_size(mut self, n: usize) -> Result<Self> {
        self.ledger = Mutex::new(CouncilLedger::new(n));
        Ok(self)
    }

    pub fn config(&self) -> &CouncilConfig {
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

    async fn authorize(&self, question_fp: &str) -> Result<()> {
        let Some(c) = &self.consumer else {
            return Ok(());
        };
        let action = RequestedAction::RunCommand {
            cmd: "council".into(),
            args: vec!["deliberate".into(), question_fp.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize council: {e:#}"))?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // DELIBERATION
    // ------------------------------------------------------------------

    /// Run the council. `runner` is invoked once per member per round.
    pub async fn deliberate<R: CouncilMemberRunner>(
        &self,
        runner: &R,
        question: &str,
        options: &[String],
        mission_hash: Option<&str>,
    ) -> Result<CouncilOutcome> {
        // Validate.
        self.config.validate()?;
        let question = truncate_string(question.to_string(), MAX_QUESTION_BYTES);
        if question.trim().is_empty() {
            return Err(anyhow!("question is empty"));
        }
        if options.len() < MIN_OPTIONS {
            return Err(anyhow!("council needs at least {MIN_OPTIONS} options"));
        }
        if options.len() > MAX_OPTIONS {
            return Err(anyhow!(
                "too many options: {} > {MAX_OPTIONS}",
                options.len()
            ));
        }
        let mut option_set: BTreeSet<String> = BTreeSet::new();
        for o in options {
            let o = truncate_string(o.clone(), MAX_OPTION_LABEL_BYTES);
            if o.trim().is_empty() {
                return Err(anyhow!("option label is empty"));
            }
            if !option_set.insert(o) {
                return Err(anyhow!("duplicate option"));
            }
        }
        let options_vec: Vec<String> = option_set.into_iter().collect();

        // Mission check.
        if let Some(bound) = &self.bound_mission {
            match mission_hash {
                Some(m) if m == bound => {}
                Some(m) => {
                    return Err(anyhow!(
                        "council mission '{}' does not match caller mission '{}'",
                        bound.get(..16.min(bound.len())).unwrap_or_default(),
                        m.get(..16.min(m.len())).unwrap_or_default()
                    ));
                }
                None => {
                    return Err(anyhow!(
                        "council is bound to mission '{}' but no mission supplied",
                        bound.get(..16.min(bound.len())).unwrap_or_default()
                    ));
                }
            }
        }

        let question_fp = hash_question(&question);
        self.authorize(&question_fp).await?;

        let started = Instant::now();
        let started_at = now_unix();

        let config_fp = self.config.fingerprint();
        let round_timeout = Duration::from_secs(self.config.round_timeout_secs);

        let mut rounds: Vec<RoundOutcome> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();

        // Critic independence: a reviewer that shares its model with
        // another member is not an independent check. Hard-fail before
        // any round runs when required; otherwise warn honestly.
        let independence_violations = self.config.critic_independence_violations();
        if !independence_violations.is_empty() {
            if self.config.require_critic_independence {
                return Err(anyhow!(
                    "critic independence violated: {}",
                    independence_violations.join("; ")
                ));
            }
            warnings.push(truncate_string(
                format!(
                    "critic independence not enforced: {}",
                    independence_violations.join("; ")
                ),
                MAX_WARNING_BYTES,
            ));
        }
        let mut final_consensus = Consensus {
            kind: ConsensusKind::NoVotes,
            winning_option: None,
            tally: BTreeMap::new(),
            count: BTreeMap::new(),
            abstentions: 0,
            failures: 0,
            total_weight: 0.0,
            winning_share: 0.0,
        };

        for round_index in 0..self.config.max_rounds {
            let round_start = Instant::now();
            let round_result = tokio::time::timeout(
                round_timeout,
                self.run_round(runner, &question, &options_vec, round_index),
            )
            .await;

            let mut round_warnings: Vec<String> = Vec::new();

            let votes: Vec<Vote> = match round_result {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    round_warnings.push(truncate_string(
                        format!("round {round_index} failed: {e:#}"),
                        MAX_WARNING_BYTES,
                    ));
                    // Synthesize fail votes for every member.
                    self.synthesize_failures(&question, &format!("round error: {e:#}"))
                }
                Err(_) => {
                    round_warnings.push(format!(
                        "round {round_index} timed out after {}s",
                        self.config.round_timeout_secs
                    ));
                    self.synthesize_failures(
                        &question,
                        &format!("round timeout after {}s", self.config.round_timeout_secs),
                    )
                }
            };

            let consensus = compute_consensus(
                &votes,
                &options_vec,
                self.config.min_quorum,
                self.config.require_unanimous,
            );

            // Additional checks: required members must have voted if
            // `require_all_required`.
            if self.config.require_all_required {
                let missing = self.check_required_members(&votes);
                if !missing.is_empty() {
                    round_warnings.push(format!(
                        "required members did not vote: {}",
                        missing.join(", ")
                    ));
                }
            }

            let decisive = consensus.is_decisive()
                && (!self.config.require_all_required
                    || self.check_required_members(&votes).is_empty());

            rounds.push(RoundOutcome {
                round_index,
                votes: votes.clone(),
                consensus: consensus.clone(),
                elapsed_ms: u64::try_from(round_start.elapsed().as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX),
                decisive,
                warnings: round_warnings,
            });

            if decisive {
                final_consensus = consensus;
                break;
            }
            final_consensus = consensus;
        }

        if final_consensus.is_failure() {
            warnings.push(format!(
                "council did not reach decisive consensus: {}",
                final_consensus.kind.label()
            ));
        }
        warnings.truncate(MAX_WARNINGS);

        let elapsed_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        let content_hash = compute_outcome_hash(
            self.bound_mission.as_deref(),
            &question_fp,
            &config_fp,
            &rounds,
            &final_consensus,
        );

        let decisive = final_consensus.is_decisive();

        let outcome = CouncilOutcome {
            schema: SCHEMA_VERSION,
            council_version: COUNCIL_VERSION.to_string(),
            mission_hash: self.bound_mission.clone(),
            question_fingerprint: question_fp.clone(),
            config_fingerprint: config_fp,
            content_hash,
            started_at_unix: started_at,
            elapsed_ms,
            rounds: rounds.clone(),
            final_consensus: final_consensus.clone(),
            decisive,
            warnings,
        };

        // Record in ledger + stats.
        {
            let mut ledger = self.ledger.lock().await;
            let total_votes: u32 = rounds
                .iter()
                .map(|r| u32::try_from(r.votes.len()).unwrap_or(u32::MAX))
                .fold(0u32, u32::saturating_add);
            ledger.push(
                question_fp,
                final_consensus.kind,
                final_consensus.winning_option.clone(),
                u32::try_from(rounds.len()).unwrap_or(u32::MAX),
                total_votes,
                elapsed_ms,
            );
        }
        {
            let mut stats = self.stats.lock().await;
            stats.record(&outcome);
        }

        Ok(outcome)
    }

    async fn run_round<R: CouncilMemberRunner>(
        &self,
        runner: &R,
        question: &str,
        options: &[String],
        round_index: usize,
    ) -> Result<Vec<Vote>> {
        // Deterministic launch order.
        let mut members: Vec<CouncilMember> = self.config.members.clone();
        members.sort_by(|a, b| a.id.cmp(&b.id));

        // Keep the futures scoped to this method. This avoids the
        // `'static` requirement imposed by `tokio::spawn` while still
        // executing all council members concurrently.
        let _ = round_index;
        let max_retries = self.config.member_max_retries.min(HARD_MEMBER_MAX_RETRIES);
        let futures = members.into_iter().map(|m| {
            let question = question.to_string();
            let options = options.to_vec();
            async move {
                let member_id = m.id.clone();
                // Transport retry: re-run only when the runner
                // returns `Err` or `transport_ok == false`. A
                // successful transport with unparseable content is a
                // final answer, never retried. Deterministic: same
                // member order, same attempt cap, no sleeps, no
                // `select!` (round timeout stays the outer bound).
                let mut attempt: u32 = 0;
                let response = loop {
                    let r = runner.run(&m, &question, &options).await;
                    let transport_failed = match &r {
                        Err(_) => true,
                        Ok(resp) => !resp.transport_ok,
                    };
                    if !transport_failed || attempt >= max_retries {
                        break r;
                    }
                    attempt = attempt.saturating_add(1);
                };
                (member_id, response)
            }
        });

        let responses = futures::future::join_all(futures).await;

        // Wait for all, respecting deterministic member order.
        let mut votes: Vec<Vote> = Vec::with_capacity(responses.len());
        for (member_id, response) in responses {
            let Some(member) = self.config.members.iter().find(|m| m.id == member_id) else {
                continue;
            };
            let vote = self
                .parse_response(member, response)
                .unwrap_or_else(|_| Vote {
                    member_id: member.id.clone(),
                    model_id: member.model_id.clone(),
                    role: member.role,
                    weight: member.weight,
                    confidence: 0.0,
                    outcome: VoteOutcome::Fail {
                        reason: "unparseable response".into(),
                    },
                    rationale: String::new(),
                    latency_ms: 0,
                });
            if votes.len() < MAX_VOTES {
                votes.push(vote);
            }
        }
        Ok(votes)
    }

    fn synthesize_failures(&self, _question: &str, reason: &str) -> Vec<Vote> {
        let mut votes: Vec<Vote> = Vec::with_capacity(self.config.members.len());
        let mut members: Vec<&CouncilMember> = self.config.members.iter().collect();
        members.sort_by(|a, b| a.id.cmp(&b.id));
        for m in members {
            if votes.len() >= MAX_VOTES {
                break;
            }
            votes.push(Vote {
                member_id: m.id.clone(),
                model_id: m.model_id.clone(),
                role: m.role,
                weight: m.weight,
                confidence: 0.0,
                outcome: VoteOutcome::Fail {
                    reason: truncate_string(reason.to_string(), MAX_RATIONALE_BYTES),
                },
                rationale: String::new(),
                latency_ms: 0,
            });
        }
        votes
    }

    fn check_required_members(&self, votes: &[Vote]) -> Vec<String> {
        let voted: BTreeSet<&str> = votes.iter().map(|v| v.member_id.as_str()).collect();
        self.config
            .members
            .iter()
            .filter(|m| m.required && !voted.contains(m.id.as_str()))
            .map(|m| m.id.clone())
            .collect()
    }

    fn parse_response(
        &self,
        member: &CouncilMember,
        response: Result<CouncilMemberResponse>,
    ) -> Result<Vote> {
        let response = response?;
        if !response.transport_ok {
            let reason = response
                .transport_error
                .unwrap_or_else(|| "transport error".into());
            return Vote::new(
                member,
                VoteOutcome::Fail {
                    reason: truncate_string(reason, MAX_RATIONALE_BYTES),
                },
                0.0,
                "",
                response.latency_ms,
            );
        }
        parse_vote_from_raw(member, &response.raw, response.latency_ms)
    }

    // ------------------------------------------------------------------
    // LEDGER + STATS
    // ------------------------------------------------------------------

    pub async fn ledger_len(&self) -> usize {
        self.ledger.lock().await.len()
    }

    pub async fn ledger_tail(&self, n: usize) -> String {
        self.ledger.lock().await.render_tail(n)
    }

    pub async fn stats(&self) -> CouncilStats {
        self.stats.lock().await.clone()
    }

    pub async fn content_hash(&self) -> String {
        compute_config_hash(self.bound_mission.as_deref(), &self.config)
    }

    pub async fn verify(&self, expected: &str) -> Result<()> {
        let actual = self.content_hash().await;
        if actual != expected {
            return Err(anyhow!(
                "council content hash mismatch: expected {} != actual {}",
                expected.get(..16.min(expected.len())).unwrap_or_default(),
                actual.get(..16.min(actual.len())).unwrap_or_default()
            ));
        }
        Ok(())
    }

    pub async fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "council: {} member(s), max_rounds={}, quorum={}\n",
            self.config.members.len(),
            self.config.max_rounds,
            self.config.min_quorum,
        ));
        if let Some(m) = &self.bound_mission {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        for m in &self.config.members {
            out.push_str(&format!("  {}\n", m.render()));
        }
        let s = self.stats().await;
        out.push_str(&s.render());
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let state = PersistedCouncil {
            schema: SCHEMA_VERSION,
            version: COUNCIL_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_config_hash(self.bound_mission.as_deref(), &self.config),
            saved_at_unix: now_unix(),
            config: self.config.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize council")?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedCouncil =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "council schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.version != COUNCIL_VERSION {
            return Err(anyhow!(
                "council version mismatch: file={} expected={}",
                state.version,
                COUNCIL_VERSION
            ));
        }
        let cfg = CouncilConfig::default()
            .with_members(state.config.members)
            .map(|c| {
                let mut c = c;
                c.max_rounds = state.config.max_rounds;
                c.round_timeout_secs = state.config.round_timeout_secs;
                c.require_all_required = state.config.require_all_required;
                c.min_quorum = state.config.min_quorum;
                c.require_unanimous = state.config.require_unanimous;
                if let Some(m) = &state.bound_mission {
                    c.mission_hash = Some(m.clone());
                }
                c
            })?;
        let expected = compute_config_hash(cfg.mission_hash.as_deref(), &cfg);
        if expected != state.content_hash {
            return Err(anyhow!("council content hash mismatch"));
        }
        let council = Self::new(cfg)?;
        Ok(Some(council))
    }

    pub async fn export_json(&self) -> Result<String> {
        let state = PersistedCouncil {
            schema: SCHEMA_VERSION,
            version: COUNCIL_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_config_hash(self.bound_mission.as_deref(), &self.config),
            saved_at_unix: now_unix(),
            config: self.config.clone(),
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedCouncil {
    schema: u32,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    content_hash: String,
    saved_at_unix: i64,
    config: CouncilConfig,
}

// ============================================================================
// VOTE PARSING
// ============================================================================

/// Parse a raw response into a `Vote`.
///
/// The expected shape is a JSON object:
///
/// ```json
/// {
///   "choice": "<option label>",
///   "confidence": 0.85,
///   "rationale": "..."
/// }
/// ```
///
/// or, for an absent object, a clear failure vote.
fn parse_vote_from_raw(member: &CouncilMember, raw: &str, latency_ms: u64) -> Result<Vote> {
    let Some(json) = extract_json_object(raw) else {
        return Vote::new(
            member,
            VoteOutcome::Fail {
                reason: "no JSON object in response".into(),
            },
            0.0,
            "",
            latency_ms,
        );
    };
    let v: serde_json::Value = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => {
            return Vote::new(
                member,
                VoteOutcome::Fail {
                    reason: truncate_string(format!("JSON parse error: {e}"), MAX_RATIONALE_BYTES),
                },
                0.0,
                "",
                latency_ms,
            );
        }
    };
    // Abstain.
    let abstain = v
        .get("abstain")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if abstain {
        let reason = v
            .get("reason")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let confidence = v
            .get("confidence")
            .and_then(serde_json::Value::as_f64)
            .map(|c| c as f32)
            .unwrap_or(1.0);
        return Vote::new(
            member,
            VoteOutcome::Abstain {
                reason: truncate_string(reason, MAX_RATIONALE_BYTES),
            },
            confidence,
            "",
            latency_ms,
        );
    }
    // Choose.
    let choice = v
        .get("choice")
        .and_then(|x| x.as_str())
        .ok_or_else(|| anyhow!("vote has no choice and is not an abstention"))?;
    let choice = truncate_string(choice.to_string(), MAX_OPTION_LABEL_BYTES);
    let confidence = v
        .get("confidence")
        .and_then(serde_json::Value::as_f64)
        .map(|c| c as f32)
        .unwrap_or(0.5);
    let rationale = v
        .get("rationale")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    Vote::new(
        member,
        VoteOutcome::Choose { option: choice },
        confidence,
        rationale,
        latency_ms,
    )
}

/// Extract the first balanced JSON object from `raw`. Bounded.
pub fn extract_json_object(raw: &str) -> Option<String> {
    const MAX_RAW: usize = 128 * 1024;
    let hay = if raw.len() > MAX_RAW {
        raw.get(..floor_boundary(raw, MAX_RAW)).unwrap_or_default()
    } else {
        raw
    };
    let start = hay.find('{')?;
    let end = hay.rfind('}')?;
    if end <= start {
        return None;
    }
    Some(hay.get(start..=end).unwrap_or_default().to_string())
}

fn floor_boundary(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut i = target;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

// ============================================================================
// CONSENSUS COMPUTATION
// ============================================================================

/// Compute the consensus of a set of votes.
///
/// The computation is deterministic: given the same votes and options,
/// the same consensus is produced.
pub fn compute_consensus(
    votes: &[Vote],
    options: &[String],
    min_quorum: u32,
    require_unanimous: bool,
) -> Consensus {
    let mut tally: BTreeMap<String, f32> = options.iter().map(|o| (o.clone(), 0.0)).collect();
    let mut count: BTreeMap<String, u32> = options.iter().map(|o| (o.clone(), 0)).collect();
    let mut abstentions = 0u32;
    let mut failures = 0u32;
    let mut total_weight = 0.0f32;
    let mut voting_members: BTreeSet<&str> = BTreeSet::new();

    for v in votes {
        voting_members.insert(v.member_id.as_str());
        match &v.outcome {
            VoteOutcome::Choose { option } => {
                let w = v.effective_weight();
                if w < MIN_CONFIDENCE {
                    // Low-confidence vote: count as abstention.
                    abstentions = abstentions.saturating_add(1);
                    continue;
                }
                *tally.entry(option.clone()).or_insert(0.0) += w;
                *count.entry(option.clone()).or_insert(0) += 1;
                total_weight += w;
            }
            VoteOutcome::Abstain { .. } => {
                abstentions = abstentions.saturating_add(1);
            }
            VoteOutcome::Fail { .. } => {
                failures = failures.saturating_add(1);
            }
        }
    }

    // Quorum check.
    let quorum_voters = u32::try_from(votes.len())
        .unwrap_or(u32::MAX)
        .saturating_sub(failures);
    if quorum_voters < min_quorum {
        return Consensus {
            kind: ConsensusKind::QuorumFailed,
            winning_option: None,
            tally,
            count,
            abstentions,
            failures,
            total_weight,
            winning_share: 0.0,
        };
    }

    // No votes.
    if total_weight <= 0.0 {
        return Consensus {
            kind: ConsensusKind::NoVotes,
            winning_option: None,
            tally,
            count,
            abstentions,
            failures,
            total_weight: 0.0,
            winning_share: 0.0,
        };
    }

    // Find the maximum weight.
    let mut max_weight: f32 = 0.0;
    for w in tally.values() {
        if *w > max_weight {
            max_weight = *w;
        }
    }
    if max_weight <= 0.0 {
        return Consensus {
            kind: ConsensusKind::NoVotes,
            winning_option: None,
            tally,
            count,
            abstentions,
            failures,
            total_weight: 0.0,
            winning_share: 0.0,
        };
    }

    // Collect all options with max_weight (tie detection).
    let mut tied: Vec<String> = tally
        .iter()
        .filter(|(_, w)| (*w - max_weight).abs() < 1e-6)
        .map(|(o, _)| o.clone())
        .collect();
    tied.sort();

    if tied.len() > 1 {
        return Consensus {
            kind: ConsensusKind::Tied,
            winning_option: None,
            tally,
            count,
            abstentions,
            failures,
            total_weight,
            winning_share: max_weight / total_weight,
        };
    }

    let winning = tied.into_iter().next().unwrap_or_default();
    let share = max_weight / total_weight;

    // Unanimity check: every choose-vote went to the winner, and no
    // abstentions or failures.
    let mut all_choose_votes_agree = true;
    let mut choose_votes = 0u32;
    for v in votes {
        if let VoteOutcome::Choose { option } = &v.outcome {
            if v.effective_weight() >= MIN_CONFIDENCE {
                choose_votes = choose_votes.saturating_add(1);
                if option != &winning {
                    all_choose_votes_agree = false;
                }
            }
        }
    }
    let is_unanimous =
        all_choose_votes_agree && choose_votes >= min_quorum && abstentions == 0 && failures == 0;

    let kind = if is_unanimous {
        ConsensusKind::Unanimous
    } else if require_unanimous {
        // No decisive consensus unless unanimous.
        return Consensus {
            kind: ConsensusKind::Plurality,
            winning_option: Some(winning),
            tally,
            count,
            abstentions,
            failures,
            total_weight,
            winning_share: share,
        };
    } else if share >= SUPER_MAJORITY_THRESHOLD {
        ConsensusKind::SuperMajority
    } else if share > MAJORITY_THRESHOLD {
        ConsensusKind::Majority
    } else {
        ConsensusKind::Plurality
    };

    Consensus {
        kind,
        winning_option: Some(winning),
        tally,
        count,
        abstentions,
        failures,
        total_weight,
        winning_share: share,
    }
}

// ============================================================================
// HASHING
// ============================================================================

fn hash_question(question: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-council-question-v1\x00");
    h.update(question.as_bytes());
    hex::encode(h.finalize())
}

fn compute_config_hash(bound_mission: Option<&str>, config: &CouncilConfig) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-council-config-content-v1\x00");
    match bound_mission {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    h.update(config.fingerprint().as_bytes());
    hex::encode(h.finalize())
}

fn compute_outcome_hash(
    mission_hash: Option<&str>,
    question_fp: &str,
    config_fp: &str,
    rounds: &[RoundOutcome],
    final_consensus: &Consensus,
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-council-outcome-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    h.update(question_fp.as_bytes());
    h.update(b"\x00");
    h.update(config_fp.as_bytes());
    h.update(b"\x00");
    for r in rounds {
        h.update(r.round_index.to_le_bytes());
        h.update(b"\x00");
        let mut fps: Vec<String> = r.votes.iter().map(Vote::fingerprint).collect();
        fps.sort();
        for fp in fps {
            h.update(fp.as_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x02");
    }
    h.update(b"\x03");
    h.update(final_consensus.kind.label().as_bytes());
    h.update(b"\x00");
    if let Some(w) = &final_consensus.winning_option {
        h.update(w.as_bytes());
    }
    hex::encode(h.finalize())
}

// ============================================================================
// HELPERS
// ============================================================================

fn is_valid_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_MEMBER_ID_BYTES {
        return false;
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == '_') {
        return false;
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == ':') {
            return false;
        }
    }
    true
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
        Capability as TicketCapability, ExecutionLedger, TicketConsumerConfig, TicketIssuer,
        TicketIssuerConfig,
    };
    use tempfile::tempdir;
    use tokio::sync::Mutex as TokioMutex;

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<TicketCapability>,
    ) -> Arc<TicketConsumer> {
        // `TicketIssuer` requires 64-hex hashes. Tests pass short
        // labels (`"m"`); expand them deterministically so the
        // fixture stays readable while the issuer stays strict.
        let mission_full = short_to_hash(mission_hash);
        let planning_full = short_to_hash("planning");
        let ledger = Arc::new(TokioMutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_full.clone(),
            planning_full,
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(&mission_full),
                ledger,
                "council-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("council-step", "council", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    /// Expand a short test label into a deterministic 64-hex hash.
    fn short_to_hash(label: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"milo-council-test-mission-v1\x00");
        h.update(label.as_bytes());
        hex::encode(h.finalize())
    }

    fn mk_member(id: &str) -> CouncilMember {
        CouncilMember::new(id, "test-model", Role::Developer).unwrap()
    }

    fn mk_cfg() -> CouncilConfig {
        CouncilConfig::default()
            .with_member(mk_member("a"))
            .unwrap()
            .with_member(mk_member("b"))
            .unwrap()
            .with_member(mk_member("c"))
            .unwrap()
    }

    /// A runner that returns a fixed raw response for every member.
    struct FixedRunner {
        raw: String,
    }

    #[async_trait::async_trait]
    impl CouncilMemberRunner for FixedRunner {
        async fn run(
            &self,
            _member: &CouncilMember,
            _question: &str,
            _options: &[String],
        ) -> Result<CouncilMemberResponse> {
            Ok(CouncilMemberResponse::ok(self.raw.clone(), 100))
        }
        fn name(&self) -> &'static str {
            "fixed"
        }
    }

    // ---------------------------------------------------------------
    // Member
    // ---------------------------------------------------------------

    #[test]
    fn member_new_validates() {
        assert!(CouncilMember::new("a", "m", Role::Developer).is_ok());
    }

    #[test]
    fn member_rejects_empty_id() {
        assert!(CouncilMember::new("", "m", Role::Developer).is_err());
    }

    #[test]
    fn member_rejects_bad_id() {
        assert!(CouncilMember::new("/etc/passwd", "m", Role::Developer).is_err());
    }

    #[test]
    fn member_rejects_bad_model() {
        assert!(CouncilMember::new("a", "/etc/passwd", Role::Developer).is_err());
    }

    #[test]
    fn member_weight_clamped() {
        assert!(mk_member("a").with_weight(5.0).is_err());
        assert!(mk_member("a").with_weight(-0.1).is_err());
        assert!(mk_member("a").with_weight(0.5).is_ok());
    }

    #[test]
    fn member_fingerprint_is_deterministic() {
        let m1 = mk_member("a");
        let m2 = mk_member("a");
        assert_eq!(m1.fingerprint(), m2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Vote
    // ---------------------------------------------------------------

    #[test]
    fn vote_new_validates() {
        let m = mk_member("a");
        let v = Vote::new(&m, VoteOutcome::Choose { option: "x".into() }, 0.9, "", 100);
        assert!(v.is_ok());
    }

    #[test]
    fn vote_confidence_clamped() {
        let m = mk_member("a");
        let v = Vote::new(&m, VoteOutcome::Choose { option: "x".into() }, 5.0, "", 100).unwrap();
        assert_eq!(v.confidence, 1.0);
        let v = Vote::new(
            &m,
            VoteOutcome::Choose { option: "x".into() },
            -1.0,
            "",
            100,
        )
        .unwrap();
        assert_eq!(v.confidence, 0.0);
    }

    #[test]
    fn vote_effective_weight() {
        let m = mk_member("a").with_weight(0.8).unwrap();
        let v = Vote::new(&m, VoteOutcome::Choose { option: "x".into() }, 0.5, "", 100).unwrap();
        assert!((v.effective_weight() - 0.4).abs() < 1e-6);
    }

    // ---------------------------------------------------------------
    // Vote parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_choose() {
        let m = mk_member("a");
        let raw = r#"{"choice": "alpha", "confidence": 0.9, "rationale": "good"}"#;
        let v = parse_vote_from_raw(&m, raw, 100).unwrap();
        assert!(v.outcome.is_choose());
        assert_eq!(v.outcome.chosen_option(), Some("alpha"));
        assert!((v.confidence - 0.9).abs() < 1e-6);
    }

    #[test]
    fn parse_abstain() {
        let m = mk_member("a");
        let raw = r#"{"abstain": true, "reason": "insufficient info"}"#;
        let v = parse_vote_from_raw(&m, raw, 100).unwrap();
        assert!(v.outcome.is_abstain());
    }

    #[test]
    fn parse_no_json_is_fail() {
        let m = mk_member("a");
        let v = parse_vote_from_raw(&m, "no json here", 100).unwrap();
        assert!(v.outcome.is_fail());
    }

    #[test]
    fn parse_bad_json_is_fail() {
        let m = mk_member("a");
        let v = parse_vote_from_raw(&m, "{not valid}", 100).unwrap();
        assert!(v.outcome.is_fail());
    }

    #[test]
    fn parse_choose_in_prose() {
        let m = mk_member("a");
        let raw = r#"Here is my answer: {"choice": "alpha", "confidence": 0.8}"#;
        let v = parse_vote_from_raw(&m, raw, 100).unwrap();
        assert!(v.outcome.is_choose());
    }

    #[test]
    fn extract_json_object_handles_fences() {
        let raw = "```json\n{\"a\":1}\n```";
        assert_eq!(extract_json_object(raw).as_deref(), Some(r#"{"a":1}"#));
    }

    // ---------------------------------------------------------------
    // Consensus computation
    // ---------------------------------------------------------------

    fn mk_vote(member_id: &str, option: &str, confidence: f32) -> Vote {
        Vote {
            member_id: member_id.into(),
            model_id: "m".into(),
            role: Role::Developer,
            weight: 1.0,
            confidence,
            outcome: VoteOutcome::Choose {
                option: option.into(),
            },
            rationale: String::new(),
            latency_ms: 100,
        }
    }

    fn mk_abstain(member_id: &str) -> Vote {
        Vote {
            member_id: member_id.into(),
            model_id: "m".into(),
            role: Role::Developer,
            weight: 1.0,
            confidence: 1.0,
            outcome: VoteOutcome::Abstain { reason: "x".into() },
            rationale: String::new(),
            latency_ms: 100,
        }
    }

    fn opts() -> Vec<String> {
        vec!["alpha".into(), "beta".into(), "gamma".into()]
    }

    #[test]
    fn consensus_unanimous() {
        let votes = vec![
            mk_vote("a", "alpha", 1.0),
            mk_vote("b", "alpha", 1.0),
            mk_vote("c", "alpha", 1.0),
        ];
        let c = compute_consensus(&votes, &opts(), 2, false);
        assert_eq!(c.kind, ConsensusKind::Unanimous);
        assert_eq!(c.winning_option.as_deref(), Some("alpha"));
        assert!((c.winning_share - 1.0).abs() < 1e-6);
    }

    #[test]
    fn consensus_super_majority() {
        let votes = vec![
            mk_vote("a", "alpha", 1.0),
            mk_vote("b", "alpha", 1.0),
            mk_vote("c", "beta", 1.0),
        ];
        let c = compute_consensus(&votes, &opts(), 2, false);
        // 2/3 weight to alpha
        assert_eq!(c.kind, ConsensusKind::SuperMajority);
        assert_eq!(c.winning_option.as_deref(), Some("alpha"));
    }

    #[test]
    fn consensus_majority() {
        let votes = vec![
            mk_vote("a", "alpha", 1.0),
            mk_vote("b", "alpha", 1.0),
            mk_vote("c", "beta", 1.0),
            mk_vote("d", "beta", 1.0),
            mk_vote("e", "alpha", 0.5),
        ];
        // effective weights: alpha = 2.5, beta = 2 -> majority
        let c = compute_consensus(&votes, &opts(), 2, false);
        assert_eq!(c.kind, ConsensusKind::Majority);
    }

    #[test]
    fn consensus_plurality() {
        let votes = vec![
            mk_vote("a", "alpha", 1.0),
            mk_vote("b", "beta", 1.0),
            mk_vote("c", "gamma", 1.0),
            mk_vote("d", "alpha", 0.5),
        ];
        // alpha = 1.5, others = 1.0 -> plurality
        let c = compute_consensus(&votes, &opts(), 2, false);
        assert_eq!(c.kind, ConsensusKind::Plurality);
    }

    #[test]
    fn consensus_tied() {
        let votes = vec![mk_vote("a", "alpha", 1.0), mk_vote("b", "beta", 1.0)];
        let c = compute_consensus(&votes, &opts(), 2, false);
        assert_eq!(c.kind, ConsensusKind::Tied);
        assert!(c.winning_option.is_none());
    }

    #[test]
    fn consensus_no_votes() {
        let votes = vec![mk_abstain("a"), mk_abstain("b")];
        let c = compute_consensus(&votes, &opts(), 2, false);
        assert_eq!(c.kind, ConsensusKind::NoVotes);
    }

    #[test]
    fn consensus_quorum_failed() {
        let votes = vec![mk_vote("a", "alpha", 1.0)];
        let c = compute_consensus(&votes, &opts(), 3, false);
        assert_eq!(c.kind, ConsensusKind::QuorumFailed);
    }

    #[test]
    fn consensus_unanimous_with_require_unanimous() {
        let votes = vec![mk_vote("a", "alpha", 1.0), mk_vote("b", "alpha", 1.0)];
        let c = compute_consensus(&votes, &opts(), 2, true);
        assert_eq!(c.kind, ConsensusKind::Unanimous);
    }

    #[test]
    fn consensus_majority_downgraded_when_require_unanimous() {
        let votes = vec![
            mk_vote("a", "alpha", 1.0),
            mk_vote("b", "alpha", 1.0),
            mk_vote("c", "beta", 1.0),
        ];
        let c = compute_consensus(&votes, &opts(), 2, true);
        assert_eq!(c.kind, ConsensusKind::Plurality);
        assert_eq!(c.winning_option.as_deref(), Some("alpha"));
    }

    #[test]
    fn consensus_low_confidence_treated_as_abstention() {
        let votes = vec![mk_vote("a", "alpha", 0.001), mk_vote("b", "beta", 0.001)];
        let c = compute_consensus(&votes, &opts(), 1, false);
        assert_eq!(c.kind, ConsensusKind::NoVotes);
        assert_eq!(c.abstentions, 2);
    }

    #[test]
    fn consensus_is_deterministic() {
        let votes = vec![mk_vote("a", "alpha", 0.7), mk_vote("b", "beta", 0.7)];
        let c1 = compute_consensus(&votes, &opts(), 2, false);
        let c2 = compute_consensus(&votes, &opts(), 2, false);
        assert_eq!(c1.kind, c2.kind);
        assert_eq!(c1.winning_option, c2.winning_option);
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_needs_members() {
        let cfg = CouncilConfig::default();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn config_with_members_validates() {
        let cfg = mk_cfg();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn config_rejects_duplicate_member_ids() {
        let cfg = CouncilConfig::default().with_members(vec![mk_member("a"), mk_member("a")]);
        assert!(cfg.is_err());
    }

    #[test]
    fn config_quorum_exceeds_members_fails() {
        let cfg = mk_cfg().with_min_quorum(10);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn config_fingerprint_is_deterministic() {
        let c1 = mk_cfg();
        let c2 = mk_cfg();
        assert_eq!(c1.fingerprint(), c2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Council deliberation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn council_unanimous_round() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let outcome = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        assert!(outcome.decisive);
        assert_eq!(outcome.final_consensus.kind, ConsensusKind::Unanimous);
        assert_eq!(
            outcome.final_consensus.winning_option.as_deref(),
            Some("alpha")
        );
    }

    #[tokio::test]
    async fn council_abstain_produces_no_votes() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"abstain": true, "reason": "no info"}"#.into(),
        };
        let outcome = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        assert!(!outcome.decisive);
        assert_eq!(outcome.final_consensus.kind, ConsensusKind::NoVotes);
    }

    #[tokio::test]
    async fn council_empty_question_fails() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner { raw: "{}".into() };
        let r = council.deliberate(&runner, "", &opts(), None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn council_too_few_options_fails() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner { raw: "{}".into() };
        let r = council
            .deliberate(&runner, "q", &["only".into()], None)
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn council_outcome_verifies() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let outcome = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        assert!(outcome.verify().is_ok());
    }

    #[tokio::test]
    async fn council_outcome_is_deterministic() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let o1 = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        let o2 = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        assert_eq!(o1.content_hash, o2.content_hash);
    }

    // ---------------------------------------------------------------
    // Critic independence
    // ---------------------------------------------------------------

    fn mk_mixed_cfg() -> CouncilConfig {
        CouncilConfig::default()
            .with_member(CouncilMember::new("dev", "model-a", Role::Developer).unwrap())
            .unwrap()
            .with_member(CouncilMember::new("critic", "model-a", Role::Critic).unwrap())
            .unwrap()
    }

    #[test]
    fn critic_independence_detects_shared_model() {
        let v = mk_mixed_cfg().critic_independence_violations();
        assert_eq!(v.len(), 1);
        assert!(v[0].contains("critic"), "unexpected: {}", v[0]);
    }

    #[test]
    fn critic_independence_clean_when_models_differ() {
        let cfg = CouncilConfig::default()
            .with_member(CouncilMember::new("dev", "model-a", Role::Developer).unwrap())
            .unwrap()
            .with_member(CouncilMember::new("critic", "model-b", Role::Critic).unwrap())
            .unwrap();
        assert!(cfg.critic_independence_violations().is_empty());
    }

    #[test]
    fn critic_independence_ignores_non_reviewers() {
        // Two developers on the same model: no reviewer involved,
        // no violation.
        assert!(mk_cfg().critic_independence_violations().is_empty());
    }

    #[tokio::test]
    async fn critic_independence_required_fails_before_rounds() {
        let cfg = mk_mixed_cfg().with_require_critic_independence(true);
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let r = council.deliberate(&runner, "Which?", &opts(), None).await;
        let err = r.unwrap_err();
        assert!(format!("{err:#}").contains("critic independence violated"));
    }

    #[tokio::test]
    async fn critic_independence_unrequired_warns_and_runs() {
        let council = ModelCouncil::new(mk_mixed_cfg()).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let outcome = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("critic independence")),
            "warnings: {:?}",
            outcome.warnings
        );
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn council_bound_requires_mission() {
        let cfg = mk_cfg().with_mission("m1");
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let r = council.deliberate(&runner, "q", &opts(), None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn council_bound_rejects_mismatch() {
        let cfg = mk_cfg().with_mission("m1");
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let r = council.deliberate(&runner, "q", &opts(), Some("m2")).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn council_bound_accepts_match() {
        let cfg = mk_cfg().with_mission("m1");
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let r = council.deliberate(&runner, "q", &opts(), Some("m1")).await;
        assert!(r.is_ok());
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn council_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![TicketCapability::read_file("**")]).await;
        let cfg = mk_cfg().with_mission("m");
        let council = ModelCouncil::new(cfg).unwrap().with_consumer(consumer);
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let r = council.deliberate(&runner, "q", &opts(), Some("m")).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn council_allowed_with_capability() {
        let consumer = mk_consumer_with_caps(
            "m",
            vec![TicketCapability::run_command("council deliberate *")],
        )
        .await;
        let cfg = mk_cfg().with_mission("m");
        let council = ModelCouncil::new(cfg).unwrap().with_consumer(consumer);
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let r = council.deliberate(&runner, "q", &opts(), Some("m")).await;
        assert!(r.is_ok());
    }

    // ---------------------------------------------------------------
    // Ledger + stats
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn ledger_records_deliberations() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        council
            .deliberate(&runner, "q1", &opts(), None)
            .await
            .unwrap();
        council
            .deliberate(&runner, "q2", &opts(), None)
            .await
            .unwrap();
        assert_eq!(council.ledger_len().await, 2);
    }

    #[tokio::test]
    async fn ledger_is_bounded() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap().with_ledger_size(2).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        for _ in 0..5 {
            council
                .deliberate(&runner, "q", &opts(), None)
                .await
                .unwrap();
        }
        assert!(council.ledger_len().await <= 2);
    }

    #[tokio::test]
    async fn stats_track_deliberations() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        council
            .deliberate(&runner, "q", &opts(), None)
            .await
            .unwrap();
        let s = council.stats().await;
        assert_eq!(s.deliberations, 1);
        assert_eq!(s.unanimous, 1);
        assert_eq!(s.total_votes, 3);
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn council_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("council.json");
        let cfg = mk_cfg().with_mission("m");
        let council = ModelCouncil::new(cfg).unwrap();
        council.save_to(&path).await.unwrap();
        let loaded = ModelCouncil::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.config().members.len(), 3);
        assert_eq!(loaded.bound_mission(), Some("m"));
    }

    #[tokio::test]
    async fn council_load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(ModelCouncil::load(&path).await.unwrap().is_none());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn outcome_render_contains_essentials() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let outcome = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        let s = outcome.render();
        assert!(s.contains("council outcome"));
        assert!(s.contains("unanimous"));
    }

    #[tokio::test]
    async fn outcome_export_json_is_valid() {
        let cfg = mk_cfg();
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FixedRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
        };
        let outcome = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        let json = outcome.export_json().unwrap();
        let _: serde_json::Value = serde_json::from_str(&json).unwrap();
    }

    // ---------------------------------------------------------------
    // Member transport retry
    // ---------------------------------------------------------------

    /// A runner that fails the first call of *each member* with a
    /// transport error, then succeeds. Per-member (not global)
    /// flakiness: `join_all` polls member futures in order, so a
    /// global counter would let the first member exhaust every
    /// failure alone. Keying by member id makes each member fail
    /// exactly once regardless of interleaving.
    struct FlakyRunner {
        raw: String,
        /// Member ids that have already consumed their failure.
        failed: std::sync::Mutex<BTreeSet<String>>,
        /// When true, every call fails (no recovery).
        always_fail: bool,
    }

    #[async_trait::async_trait]
    impl CouncilMemberRunner for FlakyRunner {
        async fn run(
            &self,
            member: &CouncilMember,
            _question: &str,
            _options: &[String],
        ) -> Result<CouncilMemberResponse> {
            if self.always_fail {
                return Ok(CouncilMemberResponse::error("flaky transport", 5));
            }
            let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
            if failed.insert(member.id.clone()) {
                return Ok(CouncilMemberResponse::error("flaky transport", 5));
            }
            Ok(CouncilMemberResponse::ok(self.raw.clone(), 5))
        }
        fn name(&self) -> &'static str {
            "flaky"
        }
    }

    #[tokio::test]
    async fn council_retries_transport_failure() {
        let cfg = mk_cfg().with_member_max_retries(2);
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FlakyRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
            failed: std::sync::Mutex::new(BTreeSet::new()),
            always_fail: false,
        };
        let outcome = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        assert!(outcome.decisive);
        assert_eq!(outcome.final_consensus.kind, ConsensusKind::Unanimous);
    }

    #[tokio::test]
    async fn council_no_retry_by_default() {
        // Default `member_max_retries = 0`: a transport failure on
        // the first call is final.
        let cfg = mk_cfg();
        assert_eq!(cfg.member_max_retries, DEFAULT_MEMBER_MAX_RETRIES);
        let council = ModelCouncil::new(cfg).unwrap();
        let runner = FlakyRunner {
            raw: r#"{"choice": "alpha", "confidence": 0.9}"#.into(),
            failed: std::sync::Mutex::new(BTreeSet::new()),
            always_fail: true,
        };
        let outcome = council
            .deliberate(&runner, "Which?", &opts(), None)
            .await
            .unwrap();
        assert!(!outcome.decisive);
    }

    #[tokio::test]
    async fn council_retry_cap_is_enforced() {
        let cfg = mk_cfg().with_member_max_retries(10_000);
        assert_eq!(cfg.member_max_retries, HARD_MEMBER_MAX_RETRIES);
        assert!(cfg.validate().is_ok());
        let bad = CouncilConfig {
            member_max_retries: HARD_MEMBER_MAX_RETRIES.saturating_add(1),
            ..mk_cfg()
        };
        assert!(bad.validate().is_err());
    }

    #[tokio::test]
    async fn council_retry_changes_fingerprint() {
        let base = mk_cfg();
        let retry = mk_cfg().with_member_max_retries(1);
        assert_ne!(base.fingerprint(), retry.fingerprint());
    }

    // ---------------------------------------------------------------
    // Helper coverage
    // ---------------------------------------------------------------

    #[test]
    fn is_valid_id_works() {
        assert!(is_valid_id("a"));
        assert!(is_valid_id("member_1"));
        assert!(is_valid_id("a-b.c:d"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id("/etc/passwd"));
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn consensus_kind_labels() {
        assert_eq!(ConsensusKind::Unanimous.label(), "unanimous");
        assert_eq!(ConsensusKind::Tied.label(), "tied");
        assert_eq!(ConsensusKind::QuorumFailed.label(), "quorum_failed");
    }
}
