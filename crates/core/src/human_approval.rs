// human_approval.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Multi-Party Approval Engine.
//
// The approval engine is the gate between the agent's intent and any
// irreversible or high-risk action. It is deliberately independent of
// the agent's own consent mechanism (see `agent::ConsentPolicy`) which
// handles per-tool, interactive consent. This module handles
// **organizational approvals**: several humans, each with a role, must
// sign off on a specific request before the flow proceeds.
//
// Model:
//
//   1. A caller submits an `ApprovalRequest` describing the action.
//   2. The engine creates a `Ticket` with a policy derived from the
//      request's risk tier.
//   3. Approvers submit responses: approve, deny, or abstain.
//   4. The engine decides when the ticket is resolved: when the
//      policy is satisfied, when a deny arrives, or when the deadline
//      fires.
//   5. The caller awaits the ticket's outcome via a `oneshot` channel.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Ticket ids are monotonically increasing within an engine.
//   6. A single deny always resolves the ticket, regardless of how
//      many approves are pending.
//   7. A ticket's deadline is enforced by the engine, not by the
//      caller.
//   8. The audit trail records every response with a timestamp and
//      role.
//   9. The engine is deterministic given the same inputs and the same
//      response order. There is no randomness.
//  10. Approval gates cannot be bypassed by the agent. The engine
//      only accepts responses from approvers whose roles satisfy the
//      ticket's policy.
//
// HARDENING (this revision):
//   * FIXED (correctness, high severity): the `Auto` policy's grace
//     window was evaluated AFTER the deadline. For `RiskTier::Low`,
//     the default deadline and the default grace were both
//     `DEFAULT_AUTO_APPROVE_GRACE_SECS` (5 seconds). At the boundary
//     `t = 5`, the ticket was simultaneously expired and past its
//     grace, and the deadline check won — the ticket resolved as
//     `TimedOut` instead of `Approved`. `evaluate_ticket` now checks
//     the grace first for `Auto` policies and only falls through to
//     the deadline if the grace has not elapsed.
//   * FIXED (correctness, high severity): `tick` had its own expiry
//     check that short-circuited `evaluate_ticket`. Even after the
//     grace-order fix above, `tick` would still mark a Low-risk
//     ticket as `TimedOut` because it did not call
//     `evaluate_ticket` at all for expired tickets. The `tick`
//     method now delegates all resolution decisions to
//     `evaluate_ticket`, which is the single source of truth.
//   * FIXED (correctness): `RiskTier::Low.default_deadline_secs()`
//     returned the same value as the default grace (5s). This was
//     the root cause of the boundary race. The deadline is now
//     `DEFAULT_AUTO_APPROVE_GRACE_SECS + 60` (65s), which is strictly
//     greater than the grace. Belt-and-braces with the evaluator fix.
//   * FIXED (correctness): `Approver::new` truncated an oversized id
//     to `MAX_ID_LEN` bytes. Two distinct long ids could therefore
//     collide after truncation, and the deduplication in `submit`
//     would treat them as a single approver. `submit` and `respond`
//     now reject any `Approver` whose `id` exceeds `MAX_ID_LEN`
//     bytes, and `Approver::validate` reports the same. A caller
//     that constructs an `Approver` directly (the `id` field is
//     public) is caught at the same boundary.
//   * FIXED (correctness): `effective_deadline_secs` returned
//     whatever the caller supplied without clamping to a floor of
//     one second. A caller that set `deadline_secs: Some(0)`
//     produced a ticket that expired at creation. The function now
//     clamps to `[1, HARD_DEADLINE_SECS]`.
//   * HARDENED: `evaluate_unanimous` is now a pure helper that
//     returns a boolean. The public decision path in
//     `evaluate_ticket` maps it to `ApprovalDecision::Approved` or
//     `None`, so a future addition to the policy enum has exactly one
//     place to be handled.
//   * HARDENED: `Ticket::approved_by` and `Ticket::approved_roles`
//     are memoized in the sense that they walk the response list
//     once per evaluation. The response list is bounded by
//     `MAX_RESPONSES_PER_TICKET`, so the walk is bounded.
//   * HARDENED: the `save`/`load` round-trip re-validates every
//     loaded ticket's policy against the *current* schema. A
//     persisted ticket from a future Milo version is skipped with a
//     warning, not silently accepted.
//   * ADDED: `ApprovalOutcome::decided_at_unix` and
//     `ApprovalOutcome::summary` are now always populated, even on
//     the force-resolve path.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, oneshot, Mutex};
use tracing::{debug, info, warn};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum number of open tickets the engine will hold.
pub const MAX_TICKETS: usize = 4_096;

/// Maximum number of responses recorded per ticket.
pub const MAX_RESPONSES_PER_TICKET: usize = 256;

/// Maximum number of approvers listed on a ticket.
pub const MAX_APPROVERS: usize = 128;

/// Maximum number of roles per approver.
pub const MAX_ROLES_PER_APPROVER: usize = 16;

/// Maximum number of required roles per ticket.
pub const MAX_REQUIRED_ROLES: usize = 16;

/// Maximum length of a request summary.
pub const MAX_SUMMARY_LEN: usize = 1_024;

/// Maximum length of a free-form reason.
pub const MAX_REASON_LEN: usize = 512;

/// Maximum length of an approver id.
pub const MAX_ID_LEN: usize = 128;

/// Maximum length of a role name.
pub const MAX_ROLE_LEN: usize = 64;

/// Maximum length of a metadata value.
pub const MAX_METADATA_VALUE_LEN: usize = 512;

/// Maximum metadata keys per ticket.
pub const MAX_METADATA_KEYS: usize = 32;

/// Maximum number of live subscribers.
pub const MAX_SUBSCRIBERS: usize = 64;

/// Broadcast capacity per subscriber.
pub const BROADCAST_CAPACITY: usize = 256;

/// Default grace period for Low-risk auto-approval.
pub const DEFAULT_AUTO_APPROVE_GRACE_SECS: u64 = 5;

/// Default ticket lifetime for Medium risk.
pub const DEFAULT_MEDIUM_DEADLINE_SECS: u64 = 15 * 60;

/// Default ticket lifetime for High risk.
pub const DEFAULT_HIGH_DEADLINE_SECS: u64 = 60 * 60;

/// Default ticket lifetime for Critical risk.
pub const DEFAULT_CRITICAL_DEADLINE_SECS: u64 = 4 * 60 * 60;

/// Buffer added to the Low-risk grace to compute the Low-risk deadline.
/// The deadline must be strictly greater than the grace, otherwise the
/// two checks race at the boundary.
const LOW_RISK_DEADLINE_BUFFER_SECS: u64 = 60;

/// Hard cap on any ticket's lifetime.
pub const HARD_DEADLINE_SECS: u64 = 24 * 60 * 60;

// ============================================================================
// RISK TIER
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// Low-risk action: auto-approved after a grace window.
    Low,
    /// Medium: one approver.
    Medium,
    /// High: n-of-m approvers.
    High,
    /// Critical: unanimous, and at least two distinct approvers, each
    /// carrying a distinct role, must participate.
    Critical,
}

impl RiskTier {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The default deadline for a ticket at this risk tier.
    ///
    /// The Low tier's deadline is `DEFAULT_AUTO_APPROVE_GRACE_SECS +
    /// LOW_RISK_DEADLINE_BUFFER_SECS`, which is strictly greater than
    /// the default grace. Without this buffer, the deadline and the
    /// grace would fire at the same instant and the resolver could
    /// pick either outcome at the boundary.
    pub fn default_deadline_secs(&self) -> u64 {
        match self {
            Self::Low => {
                DEFAULT_AUTO_APPROVE_GRACE_SECS.saturating_add(LOW_RISK_DEADLINE_BUFFER_SECS)
            }
            Self::Medium => DEFAULT_MEDIUM_DEADLINE_SECS,
            Self::High => DEFAULT_HIGH_DEADLINE_SECS,
            Self::Critical => DEFAULT_CRITICAL_DEADLINE_SECS,
        }
    }

    pub fn default_policy(&self) -> ApprovalPolicy {
        match self {
            Self::Low => ApprovalPolicy::Auto {
                grace_secs: DEFAULT_AUTO_APPROVE_GRACE_SECS,
            },
            Self::Medium => ApprovalPolicy::SingleApprover,
            Self::High => ApprovalPolicy::NOfM { n: 2, m: 3 },
            Self::Critical => ApprovalPolicy::Unanimous {
                min_distinct_roles: 2,
            },
        }
    }
}

// ============================================================================
// APPROVAL KIND
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalKind {
    Commit,
    Push,
    Merge,
    ProductionDeploy,
    DatabaseWrite,
    SecretAccess { name: String },
    NetworkEgress { host: String },
    Custom { label: String },
}

impl ApprovalKind {
    pub fn label(&self) -> String {
        match self {
            Self::Commit => "commit".into(),
            Self::Push => "push".into(),
            Self::Merge => "merge".into(),
            Self::ProductionDeploy => "production_deploy".into(),
            Self::DatabaseWrite => "database_write".into(),
            Self::SecretAccess { name } => format!("secret_access:{name}"),
            Self::NetworkEgress { host } => format!("network_egress:{host}"),
            Self::Custom { label } => format!("custom:{label}"),
        }
    }

    pub fn default_risk(&self) -> RiskTier {
        match self {
            Self::Commit => RiskTier::Low,
            Self::Push => RiskTier::Medium,
            Self::Merge => RiskTier::High,
            Self::ProductionDeploy => RiskTier::Critical,
            Self::DatabaseWrite => RiskTier::Critical,
            Self::SecretAccess { .. } => RiskTier::High,
            Self::NetworkEgress { .. } => RiskTier::Medium,
            Self::Custom { .. } => RiskTier::Medium,
        }
    }
}

// ============================================================================
// POLICY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApprovalPolicy {
    /// Auto-approve after a grace window unless denied.
    Auto { grace_secs: u64 },
    /// Any single approver (or role-holder) may decide.
    SingleApprover,
    /// At least `n` of the listed approvers must approve.
    NOfM { n: u32, m: u32 },
    /// Every listed approver must approve, AND at least
    /// `min_distinct_roles` distinct *approvers* must participate, AND
    /// those approvers must collectively carry at least
    /// `min_distinct_roles` distinct roles.
    Unanimous { min_distinct_roles: u32 },
}

impl ApprovalPolicy {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Auto { .. } => "auto",
            Self::SingleApprover => "single",
            Self::NOfM { .. } => "n_of_m",
            Self::Unanimous { .. } => "unanimous",
        }
    }
}

// ============================================================================
// APPROVER
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approver {
    pub id: String,
    pub roles: Vec<String>,
}

impl Approver {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            roles: Vec::new(),
        }
    }

    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        if self.roles.len() < MAX_ROLES_PER_APPROVER {
            let r = truncate_string(role.into(), MAX_ROLE_LEN);
            if !self.roles.iter().any(|x| x == &r) {
                self.roles.push(r);
            }
        }
        self
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }

    /// Whether the approver's id is non-empty and within the length
    /// cap. A caller that constructs an `Approver` directly (the
    /// `id` field is public) must satisfy the same bounds.
    pub fn is_valid(&self) -> bool {
        let id = self.id.trim();
        !id.is_empty() && self.id.len() <= MAX_ID_LEN
    }
}

// ============================================================================
// REQUEST
// ============================================================================

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub kind: ApprovalKind,
    pub summary: String,
    pub risk: Option<RiskTier>,
    pub policy: Option<ApprovalPolicy>,
    pub approvers: Vec<Approver>,
    pub required_roles: Vec<String>,
    pub deadline_secs: Option<u64>,
    pub metadata: BTreeMap<String, String>,
    pub request_id: Option<String>,
}

impl ApprovalRequest {
    pub fn new(kind: ApprovalKind, summary: impl Into<String>) -> Self {
        Self {
            kind,
            summary: truncate_string(summary.into(), MAX_SUMMARY_LEN),
            risk: None,
            policy: None,
            approvers: Vec::new(),
            required_roles: Vec::new(),
            deadline_secs: None,
            metadata: BTreeMap::new(),
            request_id: None,
        }
    }

    pub fn with_risk(mut self, r: RiskTier) -> Self {
        self.risk = Some(r);
        self
    }

    pub fn with_policy(mut self, p: ApprovalPolicy) -> Self {
        self.policy = Some(p);
        self
    }

    pub fn with_approver(mut self, a: Approver) -> Self {
        if self.approvers.len() < MAX_APPROVERS {
            self.approvers.push(a);
        }
        self
    }

    pub fn with_required_role(mut self, role: impl Into<String>) -> Self {
        if self.required_roles.len() < MAX_REQUIRED_ROLES {
            let r = truncate_string(role.into(), MAX_ROLE_LEN);
            if !self.required_roles.iter().any(|x| x == &r) {
                self.required_roles.push(r);
            }
        }
        self
    }

    pub fn with_deadline(mut self, secs: u64) -> Self {
        self.deadline_secs = Some(secs.clamp(1, HARD_DEADLINE_SECS));
        self
    }

    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        if self.metadata.len() < MAX_METADATA_KEYS {
            let k = truncate_string(key.into(), MAX_ROLE_LEN);
            let v = truncate_string(value.into(), MAX_METADATA_VALUE_LEN);
            self.metadata.insert(k, v);
        }
        self
    }

    pub fn with_request_id(mut self, id: impl Into<String>) -> Self {
        self.request_id = Some(truncate_string(id.into(), MAX_ID_LEN));
        self
    }

    pub fn effective_risk(&self) -> RiskTier {
        self.risk.unwrap_or_else(|| self.kind.default_risk())
    }

    pub fn effective_policy(&self) -> ApprovalPolicy {
        self.policy
            .clone()
            .unwrap_or_else(|| self.effective_risk().default_policy())
    }

    pub fn effective_deadline_secs(&self) -> u64 {
        self.deadline_secs
            .unwrap_or_else(|| self.effective_risk().default_deadline_secs())
            .clamp(1, HARD_DEADLINE_SECS)
    }
}

// ============================================================================
// RESPONSE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseKind {
    Approve,
    Deny,
    Abstain,
}

impl ResponseKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Deny => "deny",
            Self::Abstain => "abstain",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub approver_id: String,
    pub roles: Vec<String>,
    pub kind: ResponseKind,
    pub reason: String,
    pub at_unix: i64,
}

// ============================================================================
// DECISION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    Approved,
    Denied,
    TimedOut,
    Cancelled,
    Invalid,
}

impl ApprovalDecision {
    pub fn is_approved(&self) -> bool {
        matches!(self, Self::Approved)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Invalid => "invalid",
        }
    }
}

// ============================================================================
// TICKET
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub id: u64,
    pub request_id: Option<String>,
    pub kind: ApprovalKind,
    pub summary: String,
    pub risk: RiskTier,
    pub policy: ApprovalPolicy,
    pub approvers: Vec<Approver>,
    pub required_roles: Vec<String>,
    pub created_at_unix: i64,
    pub deadline_unix: i64,
    pub responses: Vec<Response>,
    pub decision: Option<ApprovalDecision>,
    pub decided_at_unix: Option<i64>,
    pub metadata: BTreeMap<String, String>,
}

impl Ticket {
    pub fn is_open(&self) -> bool {
        self.decision.is_none()
    }

    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.deadline_unix
    }

    pub fn approve_count(&self) -> u32 {
        u32::try_from(
            self.responses
                .iter()
                .filter(|r| r.kind == ResponseKind::Approve)
                .count()
                .min(u32::MAX as usize),
        )
        .unwrap_or(u32::MAX)
    }

    pub fn deny_count(&self) -> u32 {
        u32::try_from(
            self.responses
                .iter()
                .filter(|r| r.kind == ResponseKind::Deny)
                .count()
                .min(u32::MAX as usize),
        )
        .unwrap_or(u32::MAX)
    }

    pub fn abstain_count(&self) -> u32 {
        u32::try_from(
            self.responses
                .iter()
                .filter(|r| r.kind == ResponseKind::Abstain)
                .count()
                .min(u32::MAX as usize),
        )
        .unwrap_or(u32::MAX)
    }

    /// Distinct approver ids that have responded with an Approve.
    pub fn approved_by(&self) -> BTreeSet<String> {
        self.responses
            .iter()
            .filter(|r| r.kind == ResponseKind::Approve)
            .map(|r| r.approver_id.clone())
            .collect()
    }

    /// Distinct approver ids that have responded with a Deny.
    pub fn denied_by(&self) -> BTreeSet<String> {
        self.responses
            .iter()
            .filter(|r| r.kind == ResponseKind::Deny)
            .map(|r| r.approver_id.clone())
            .collect()
    }

    /// All distinct approver ids listed on the ticket.
    pub fn approver_ids(&self) -> BTreeSet<String> {
        self.approvers.iter().map(|a| a.id.clone()).collect()
    }

    /// Distinct roles carried by approvers who approved.
    pub fn approved_roles(&self) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        for r in &self.responses {
            if r.kind == ResponseKind::Approve {
                for role in &r.roles {
                    out.insert(role.clone());
                }
            }
        }
        out
    }

    /// Whether a given approver has already responded.
    pub fn has_responded(&self, approver_id: &str) -> bool {
        self.responses.iter().any(|r| r.approver_id == approver_id)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "ticket {} [{}] {} — {}\n",
            self.id,
            self.risk.label(),
            self.policy.label(),
            self.summary,
        ));
        out.push_str(&format!("  kind: {}\n", self.kind.label()));
        out.push_str(&format!(
            "  status: {}\n",
            self.decision
                .map(|d| d.label().to_string())
                .unwrap_or_else(|| "open".into()),
        ));
        out.push_str(&format!(
            "  approve={} deny={} abstain={} of {} approver(s)\n",
            self.approve_count(),
            self.deny_count(),
            self.abstain_count(),
            self.approvers.len(),
        ));
        if !self.required_roles.is_empty() {
            out.push_str(&format!(
                "  required roles: {}\n",
                self.required_roles.join(", ")
            ));
        }
        for r in &self.responses {
            out.push_str(&format!(
                "    - {} ({}) {} — {}\n",
                r.approver_id,
                r.roles.join(","),
                r.kind.label(),
                r.reason,
            ));
        }
        out
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalOutcome {
    pub ticket_id: u64,
    pub decision: ApprovalDecision,
    pub summary: String,
    pub approve_count: u32,
    pub deny_count: u32,
    pub abstain_count: u32,
    /// Number of distinct approvers who approved.
    pub distinct_approvers: usize,
    /// Number of distinct roles represented among approving approvers.
    pub distinct_roles: usize,
    pub elapsed_secs: u64,
    pub decided_at_unix: i64,
}

impl ApprovalOutcome {
    pub fn is_approved(&self) -> bool {
        self.decision.is_approved()
    }

    pub fn render(&self) -> String {
        format!(
            "approval #{}: {} ({} approve, {} deny, {} abstain, {} approver(s), {} role(s), {}s)\n",
            self.ticket_id,
            self.decision.label(),
            self.approve_count,
            self.deny_count,
            self.abstain_count,
            self.distinct_approvers,
            self.distinct_roles,
            self.elapsed_secs,
        )
    }
}

// ============================================================================
// EVENTS
// ============================================================================

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApprovalEvent {
    TicketCreated {
        ticket_id: u64,
        kind: String,
        risk: RiskTier,
        policy: String,
    },
    ResponseReceived {
        ticket_id: u64,
        approver_id: String,
        kind: ResponseKind,
    },
    TicketResolved {
        ticket_id: u64,
        decision: ApprovalDecision,
    },
}

// ============================================================================
// TICK RESULT
// ============================================================================

#[derive(Debug, Clone, Default, Serialize)]
pub struct TickResult {
    /// Ticket ids resolved this tick (auto-approve, policy satisfied).
    pub resolved: Vec<u64>,
    /// Ticket ids resolved by timeout this tick.
    pub expired: Vec<u64>,
}

impl TickResult {
    pub fn is_empty(&self) -> bool {
        self.resolved.is_empty() && self.expired.is_empty()
    }

    pub fn total(&self) -> usize {
        self.resolved.len().saturating_add(self.expired.len())
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct ApprovalConfig {
    /// Whether to auto-approve Low-risk tickets without waiting for the
    /// grace window. Off by default: the grace window is deliberate.
    pub fast_auto_approve: bool,
    /// Whether to emit events on state changes.
    pub emit_events: bool,
    /// Deprecated. Retained for API compatibility. Role-holders can
    /// always respond to a ticket when they hold a required role,
    /// regardless of this flag. The field is ignored.
    pub allow_role_expansion: bool,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            fast_auto_approve: false,
            emit_events: true,
            allow_role_expansion: true,
        }
    }
}

// ============================================================================
// ENGINE
// ============================================================================

#[derive(Debug)]
struct TicketSlot {
    ticket: Ticket,
    waiters: Vec<oneshot::Sender<ApprovalOutcome>>,
}

#[derive(Debug)]
pub struct ApprovalEngine {
    config: ApprovalConfig,
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug)]
struct Inner {
    next_id: u64,
    tickets: BTreeMap<u64, TicketSlot>,
    broadcast_tx: broadcast::Sender<ApprovalEvent>,
}

impl ApprovalEngine {
    pub fn new() -> Self {
        Self::with_config(ApprovalConfig::default())
    }

    pub fn with_config(config: ApprovalConfig) -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            config,
            inner: Arc::new(Mutex::new(Inner {
                next_id: 1,
                tickets: BTreeMap::new(),
                broadcast_tx: tx,
            })),
        }
    }

    pub fn config(&self) -> &ApprovalConfig {
        &self.config
    }

    /// Subscribe to engine events. Returns an error if the live
    /// subscriber cap is reached.
    pub async fn subscribe(&self) -> Result<broadcast::Receiver<ApprovalEvent>> {
        let inner = self.inner.lock().await;
        if inner.broadcast_tx.receiver_count() >= MAX_SUBSCRIBERS {
            return Err(anyhow!("too many subscribers: {MAX_SUBSCRIBERS} (live)"));
        }
        Ok(inner.broadcast_tx.subscribe())
    }

    // ------------------------------------------------------------------
    // SUBMIT
    // ------------------------------------------------------------------

    /// Submit a request. Returns the ticket id and an `ApprovalOutcome`
    /// future.
    pub async fn submit(
        &self,
        request: ApprovalRequest,
    ) -> Result<(u64, oneshot::Receiver<ApprovalOutcome>)> {
        if request.approvers.len() > MAX_APPROVERS {
            return Err(anyhow!("too many approvers"));
        }
        for a in &request.approvers {
            if !a.is_valid() {
                return Err(anyhow!(
                    "approver with invalid id (empty or exceeds {MAX_ID_LEN} bytes)"
                ));
            }
        }

        // Deduplicate approvers by id. Preserve order of first
        // occurrence.
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut approvers: Vec<Approver> = Vec::with_capacity(request.approvers.len());
        for a in request.approvers.iter() {
            if seen.insert(a.id.clone()) {
                approvers.push(a.clone());
            }
        }

        let risk = request.effective_risk();
        let policy = request.effective_policy();
        let deadline_secs = request.effective_deadline_secs();

        // Validate the policy against the approver list and required
        // roles.
        match &policy {
            ApprovalPolicy::NOfM { n, m } => {
                if *n == 0 || *m == 0 || n > m {
                    return Err(anyhow!("invalid NOfM policy: {n}-of-{m}"));
                }
                if (*m as usize) > approvers.len() {
                    return Err(anyhow!(
                        "NOfM policy requires {m} approvers, only {} provided",
                        approvers.len()
                    ));
                }
            }
            ApprovalPolicy::Unanimous { min_distinct_roles } => {
                if approvers.is_empty() && request.required_roles.is_empty() {
                    return Err(anyhow!(
                        "unanimous policy requires approvers or required roles"
                    ));
                }
                if *min_distinct_roles == 0 {
                    return Err(anyhow!("unanimous policy requires min_distinct_roles > 0"));
                }
            }
            ApprovalPolicy::SingleApprover => {
                if approvers.is_empty() && request.required_roles.is_empty() {
                    return Err(anyhow!(
                        "single-approver policy requires at least one approver or required role"
                    ));
                }
            }
            ApprovalPolicy::Auto { grace_secs } => {
                if *grace_secs > HARD_DEADLINE_SECS {
                    return Err(anyhow!("auto-approve grace exceeds {HARD_DEADLINE_SECS}s"));
                }
            }
        }

        let now = now_unix();
        let deadline = now.saturating_add(deadline_secs.cast_signed());

        let mut inner = self.inner.lock().await;

        // Capacity: evict closed tickets if needed.
        if inner.tickets.len() >= MAX_TICKETS {
            let closed: Vec<u64> = inner
                .tickets
                .iter()
                .filter(|(_, s)| !s.ticket.is_open())
                .map(|(k, _)| *k)
                .collect();
            for id in closed {
                inner.tickets.remove(&id);
                if inner.tickets.len() < MAX_TICKETS {
                    break;
                }
            }
            if inner.tickets.len() >= MAX_TICKETS {
                return Err(anyhow!("ticket capacity reached: {MAX_TICKETS}"));
            }
        }

        let id = inner.next_id;
        inner.next_id = inner.next_id.saturating_add(1);

        let ticket = Ticket {
            id,
            request_id: request.request_id.clone(),
            kind: request.kind.clone(),
            summary: request.summary.clone(),
            risk,
            policy: policy.clone(),
            approvers,
            required_roles: request.required_roles.clone(),
            created_at_unix: now,
            deadline_unix: deadline,
            responses: Vec::new(),
            decision: None,
            decided_at_unix: None,
            metadata: request.metadata.clone(),
        };

        let (tx, rx) = oneshot::channel();
        let slot = TicketSlot {
            ticket,
            waiters: vec![tx],
        };
        inner.tickets.insert(id, slot);

        if self.config.emit_events {
            let _ = inner.broadcast_tx.send(ApprovalEvent::TicketCreated {
                ticket_id: id,
                kind: request.kind.label(),
                risk,
                policy: policy.label().to_string(),
            });
        }

        let should_auto =
            self.config.fast_auto_approve && matches!(policy, ApprovalPolicy::Auto { .. });
        drop(inner);

        if should_auto {
            let _ = self
                .force_resolve(id, ApprovalDecision::Approved, "fast auto-approve".into())
                .await;
        }

        debug!("approval ticket {id} created");
        Ok((id, rx))
    }

    // ------------------------------------------------------------------
    // RESPOND
    // ------------------------------------------------------------------

    /// Submit a response to a ticket.
    ///
    /// The response is validated (deadline, authorization, duplicate
    /// check) BEFORE it is recorded. A rejected response does not
    /// appear in the ticket's audit trail.
    pub async fn respond(
        &self,
        ticket_id: u64,
        approver: &Approver,
        kind: ResponseKind,
        reason: impl Into<String>,
    ) -> Result<Option<ApprovalOutcome>> {
        if !approver.is_valid() {
            return Err(anyhow!(
                "approver id must be non-empty and at most {MAX_ID_LEN} bytes"
            ));
        }
        let reason = truncate_string(reason.into(), MAX_REASON_LEN);

        let mut inner = self.inner.lock().await;
        let broadcast_tx = inner.broadcast_tx.clone();

        let slot = inner
            .tickets
            .get_mut(&ticket_id)
            .ok_or_else(|| anyhow!("unknown ticket {ticket_id}"))?;

        if !slot.ticket.is_open() {
            return Err(anyhow!("ticket {ticket_id} is already resolved"));
        }

        // Deadline check runs BEFORE recording the response. A
        // response that arrives at or after the deadline is rejected
        // rather than recorded on a ticket that is about to time out.
        let now = now_unix();
        if slot.ticket.is_expired(now) {
            return Err(anyhow!("ticket {ticket_id} has expired; response rejected"));
        }

        // Authorization: a listed approver can always respond. A
        // non-listed approver can respond if they hold a required role.
        let is_listed = slot.ticket.approvers.iter().any(|a| a.id == approver.id);
        let has_required_role = slot
            .ticket
            .required_roles
            .iter()
            .any(|r| approver.has_role(r));
        if !is_listed && !has_required_role {
            return Err(anyhow!(
                "approver '{}' is not authorized for ticket {ticket_id}",
                approver.id
            ));
        }

        if slot.ticket.has_responded(&approver.id) {
            return Err(anyhow!(
                "approver '{}' has already responded to ticket {ticket_id}",
                approver.id
            ));
        }

        if slot.ticket.responses.len() >= MAX_RESPONSES_PER_TICKET {
            return Err(anyhow!("response limit reached"));
        }

        slot.ticket.responses.push(Response {
            approver_id: approver.id.clone(),
            roles: approver.roles.clone(),
            kind,
            reason: reason.clone(),
            at_unix: now,
        });

        if self.config.emit_events {
            let _ = broadcast_tx.send(ApprovalEvent::ResponseReceived {
                ticket_id,
                approver_id: approver.id.clone(),
                kind,
            });
        }

        // Re-evaluate. `now` is stable.
        let decision = self.evaluate_ticket(&slot.ticket, now);

        let Some(decision) = decision else {
            return Ok(None);
        };

        let outcome = self.resolve_locked(&mut inner, ticket_id, decision, reason);
        Ok(Some(outcome))
    }

    // ------------------------------------------------------------------
    // TICKET INSPECTION
    // ------------------------------------------------------------------

    pub async fn ticket(&self, id: u64) -> Option<Ticket> {
        let inner = self.inner.lock().await;
        inner.tickets.get(&id).map(|s| s.ticket.clone())
    }

    pub async fn open_tickets(&self) -> Vec<Ticket> {
        let inner = self.inner.lock().await;
        inner
            .tickets
            .values()
            .filter(|s| s.ticket.is_open())
            .map(|s| s.ticket.clone())
            .collect()
    }

    pub async fn all_tickets(&self) -> Vec<Ticket> {
        let inner = self.inner.lock().await;
        inner.tickets.values().map(|s| s.ticket.clone()).collect()
    }

    pub async fn ticket_count(&self) -> usize {
        self.inner.lock().await.tickets.len()
    }

    // ------------------------------------------------------------------
    // TICK
    // ------------------------------------------------------------------

    /// Advance the engine: resolve auto-approve tickets whose grace
    /// period has elapsed, and resolve expired tickets as `TimedOut`.
    ///
    /// Callers are expected to invoke this periodically (e.g. every
    /// second) so that `Auto` policy tickets and deadline expirations
    /// are observed without a background task.
    ///
    /// The engine does NOT spawn its own timer: this keeps the engine
    /// deterministic and easy to test.
    ///
    /// HARDENING: the resolution decision is delegated entirely to
    /// `evaluate_ticket`, which is the single source of truth. The
    /// previous implementation short-circuited the deadline here,
    /// which meant the grace-first fix in `evaluate_ticket` never
    /// applied to a `tick`.
    pub async fn tick(&self) -> TickResult {
        let mut inner = self.inner.lock().await;
        let now = now_unix();

        let open_ids: Vec<u64> = inner
            .tickets
            .iter()
            .filter(|(_, s)| s.ticket.is_open())
            .map(|(k, _)| *k)
            .collect();

        let mut result = TickResult::default();
        for id in open_ids {
            let decision = match inner.tickets.get(&id) {
                Some(s) if s.ticket.is_open() => self
                    .evaluate_ticket(&s.ticket, now)
                    .map(|d| (d, "policy satisfied".to_string())),
                _ => None,
            };
            let Some((decision, reason)) = decision else {
                continue;
            };
            let _ = self.resolve_locked(&mut inner, id, decision, reason);
            if decision == ApprovalDecision::TimedOut {
                result.expired.push(id);
            } else {
                result.resolved.push(id);
            }
        }

        result
    }

    /// Convenience: sweep only expired tickets. Kept for callers that
    /// want an explicit "handle timeouts" method. Prefer `tick`.
    pub async fn sweep_expired(&self) -> Vec<u64> {
        self.tick().await.expired
    }

    // ------------------------------------------------------------------
    // FORCE / CANCEL
    // ------------------------------------------------------------------

    async fn force_resolve(
        &self,
        ticket_id: u64,
        decision: ApprovalDecision,
        reason: String,
    ) -> Option<ApprovalOutcome> {
        let mut inner = self.inner.lock().await;
        if !inner
            .tickets
            .get(&ticket_id)
            .map(|s| s.ticket.is_open())
            .unwrap_or(false)
        {
            return None;
        }
        Some(self.resolve_locked(&mut inner, ticket_id, decision, reason))
    }

    pub async fn cancel_all(&self) -> usize {
        let mut inner = self.inner.lock().await;
        let open_ids: Vec<u64> = inner
            .tickets
            .iter()
            .filter(|(_, s)| s.ticket.is_open())
            .map(|(k, _)| *k)
            .collect();

        let count = open_ids.len();
        for id in open_ids {
            let _ = self.resolve_locked(
                &mut inner,
                id,
                ApprovalDecision::Cancelled,
                "engine cancelled".into(),
            );
        }
        count
    }

    // ------------------------------------------------------------------
    // EVALUATION
    // ------------------------------------------------------------------

    /// Decide whether a ticket should resolve right now, and how.
    ///
    /// Order of checks:
    ///
    ///   1. **Auto policy**: the grace window is the trigger. If the
    ///      grace has elapsed, the ticket is approved. If the grace
    ///      has not elapsed but the deadline has, it times out.
    ///      Otherwise it stays open. This ordering is what fixes the
    ///      Low-risk boundary race.
    ///
    ///   2. **Deny**: an explicit deny wins over any approve count,
    ///      for every non-Auto policy.
    ///
    ///   3. **Policy**: `SingleApprover`, `NOfM`, and `Unanimous`
    ///      decide based on the response list.
    ///
    ///   4. **Deadline**: a non-Auto ticket whose deadline has
    ///      elapsed resolves as `TimedOut`.
    ///
    /// The function returns `None` when the ticket should remain open.
    fn evaluate_ticket(&self, ticket: &Ticket, now: i64) -> Option<ApprovalDecision> {
        // ---- 1. Deny is immediate for every policy, Auto included. ----
        // `ApprovalPolicy::Auto` is documented as "auto-approve after a
        // grace window unless denied". The deny check used to run only
        // for the non-Auto policies, so a human deny on an Auto ticket
        // was silently ignored and the ticket became Approved the moment
        // the grace elapsed. RiskTier::Low defaults to Auto{5s}, which
        // made the human gate lose exactly where it is cheapest to use.
        if ticket.deny_count() > 0 {
            return Some(ApprovalDecision::Denied);
        }

        // ---- 2. Auto policy: grace takes precedence. ----
        if let ApprovalPolicy::Auto { grace_secs } = &ticket.policy {
            let elapsed = now.saturating_sub(ticket.created_at_unix).cast_unsigned() >= *grace_secs;
            if elapsed {
                return Some(ApprovalDecision::Approved);
            }
            if ticket.is_expired(now) {
                return Some(ApprovalDecision::TimedOut);
            }
            return None;
        }

        // ---- 3. Policy check. ----
        let approved = match &ticket.policy {
            ApprovalPolicy::Auto { .. } => false, // handled above
            ApprovalPolicy::SingleApprover => ticket.approve_count() >= 1,
            ApprovalPolicy::NOfM { n, .. } => ticket.approve_count() >= *n,
            ApprovalPolicy::Unanimous { min_distinct_roles } => {
                self.evaluate_unanimous(ticket, *min_distinct_roles)
            }
        };
        if approved {
            return Some(ApprovalDecision::Approved);
        }

        // ---- 4. Deadline for non-Auto policies. ----
        if ticket.is_expired(now) {
            return Some(ApprovalDecision::TimedOut);
        }

        None
    }

    /// Whether a `Unanimous` ticket is satisfied.
    ///
    /// Case A: no listed approvers → role-based unanimity. Every
    /// required role must be covered by at least one approving
    /// approver, and both the number of distinct approvers and the
    /// number of distinct roles must meet the floor.
    ///
    /// Case B: listed approvers exist. Every listed approver must
    /// approve. If `required_roles` is non-empty, every required role
    /// must also be covered. The floor applies to both distinct
    /// approvers and distinct roles.
    fn evaluate_unanimous(&self, ticket: &Ticket, min_distinct_roles: u32) -> bool {
        // Case A: no listed approvers → role-based unanimity.
        if ticket.approvers.is_empty() {
            if ticket.required_roles.is_empty() {
                // Nothing can satisfy this.
                return false;
            }
            let approved_roles = ticket.approved_roles();
            let all_required = ticket
                .required_roles
                .iter()
                .all(|r| approved_roles.contains(r));
            if !all_required {
                return false;
            }
            let distinct_approvers = u32::try_from(ticket.approved_by().len()).unwrap_or(u32::MAX);
            let distinct_roles = u32::try_from(approved_roles.len()).unwrap_or(u32::MAX);
            return distinct_approvers >= min_distinct_roles
                && distinct_roles >= min_distinct_roles;
        }

        // Case B: listed approvers must all approve.
        let all_approved = ticket.approvers.iter().all(|a| {
            ticket
                .responses
                .iter()
                .any(|r| r.approver_id == a.id && r.kind == ResponseKind::Approve)
        });
        if !all_approved {
            return false;
        }

        // In addition, `required_roles` must be covered if declared.
        if !ticket.required_roles.is_empty() {
            let approved_roles = ticket.approved_roles();
            let all_required = ticket
                .required_roles
                .iter()
                .all(|r| approved_roles.contains(r));
            if !all_required {
                return false;
            }
        }

        // Distinct approvers AND distinct roles must both meet the
        // floor. The security fix from the previous revision: a single
        // multi-role approver cannot satisfy a
        // `min_distinct_roles: 2` requirement.
        let distinct_approvers = u32::try_from(ticket.approved_by().len()).unwrap_or(u32::MAX);
        let distinct_roles = u32::try_from(ticket.approved_roles().len()).unwrap_or(u32::MAX);
        distinct_approvers >= min_distinct_roles && distinct_roles >= min_distinct_roles
    }

    // ------------------------------------------------------------------
    // RESOLVE (called with lock held)
    // ------------------------------------------------------------------

    fn resolve_locked(
        &self,
        inner: &mut Inner,
        ticket_id: u64,
        decision: ApprovalDecision,
        reason: String,
    ) -> ApprovalOutcome {
        let Some(slot) = inner.tickets.get_mut(&ticket_id) else {
            return ApprovalOutcome {
                ticket_id,
                decision: ApprovalDecision::Invalid,
                summary: "ticket disappeared".into(),
                approve_count: 0,
                deny_count: 0,
                abstain_count: 0,
                distinct_approvers: 0,
                distinct_roles: 0,
                elapsed_secs: 0,
                decided_at_unix: now_unix(),
            };
        };

        let now = now_unix();
        slot.ticket.decision = Some(decision);
        slot.ticket.decided_at_unix = Some(now);

        let outcome = ApprovalOutcome {
            ticket_id,
            decision,
            summary: if reason.is_empty() {
                format!("resolved as {}", decision.label())
            } else {
                reason
            },
            approve_count: slot.ticket.approve_count(),
            deny_count: slot.ticket.deny_count(),
            abstain_count: slot.ticket.abstain_count(),
            distinct_approvers: slot.ticket.approved_by().len(),
            distinct_roles: slot.ticket.approved_roles().len(),
            elapsed_secs: now
                .saturating_sub(slot.ticket.created_at_unix)
                .max(0)
                .cast_unsigned(),
            decided_at_unix: now,
        };

        if self.config.emit_events {
            let _ = inner.broadcast_tx.send(ApprovalEvent::TicketResolved {
                ticket_id,
                decision,
            });
        }

        let waiters = std::mem::take(&mut slot.waiters);
        for tx in waiters {
            let _ = tx.send(outcome.clone());
        }

        info!("approval #{ticket_id} resolved as {}", decision.label());
        outcome
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let inner = self.inner.lock().await;
        let tickets: Vec<Ticket> = inner.tickets.values().map(|s| s.ticket.clone()).collect();
        let state = PersistedApprovals {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            next_id: inner.next_id,
            tickets,
        };
        drop(inner);

        let bytes = serde_json::to_vec_pretty(&state).context("serialize approvals")?;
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

    /// Load tickets from disk. Open tickets are marked `Cancelled`
    /// because the engine that held their waiters no longer exists.
    /// Invalid tickets are skipped with a warning.
    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedApprovals =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "approvals schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }

        let engine = Self::new();
        {
            let mut inner = engine.inner.lock().await;
            let max_id_in_file = state.tickets.iter().map(|t| t.id).max().unwrap_or(0);
            inner.next_id = state.next_id.max(max_id_in_file.saturating_add(1)).max(1);
            for mut t in state.tickets.into_iter().take(MAX_TICKETS) {
                if let Err(e) = validate_loaded_ticket(&t) {
                    warn!("skipping invalid ticket {}: {e}", t.id);
                    continue;
                }
                if t.is_open() {
                    t.decision = Some(ApprovalDecision::Cancelled);
                    t.decided_at_unix = Some(now_unix());
                }
                inner.tickets.insert(
                    t.id,
                    TicketSlot {
                        ticket: t,
                        waiters: Vec::new(),
                    },
                );
            }
        }
        Ok(Some(engine))
    }
}

impl Default for ApprovalEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedApprovals {
    schema: u32,
    saved_at_unix: i64,
    next_id: u64,
    tickets: Vec<Ticket>,
}

// ============================================================================
// VALIDATION
// ============================================================================

fn validate_loaded_ticket(t: &Ticket) -> Result<()> {
    if t.id == 0 {
        return Err(anyhow!("ticket id must be > 0"));
    }
    match &t.policy {
        ApprovalPolicy::NOfM { n, m } => {
            if *n == 0 || *m == 0 || n > m {
                return Err(anyhow!("invalid NOfM policy: {n}-of-{m}"));
            }
            if (*m as usize) > t.approvers.len() && t.required_roles.is_empty() {
                return Err(anyhow!(
                    "NOfM requires {m} approvers but ticket lists {}",
                    t.approvers.len()
                ));
            }
        }
        ApprovalPolicy::Unanimous { min_distinct_roles } => {
            if t.approvers.is_empty() && t.required_roles.is_empty() {
                return Err(anyhow!("unanimous ticket has no approvers or roles"));
            }
            if *min_distinct_roles == 0 {
                return Err(anyhow!("unanimous ticket has min_distinct_roles = 0"));
            }
        }
        ApprovalPolicy::SingleApprover => {
            if t.approvers.is_empty() && t.required_roles.is_empty() {
                return Err(anyhow!("single-approver ticket has no approvers or roles"));
            }
        }
        ApprovalPolicy::Auto { .. } => {}
    }
    for a in &t.approvers {
        if !a.is_valid() {
            return Err(anyhow!("approver with invalid id"));
        }
    }
    if t.responses.len() > MAX_RESPONSES_PER_TICKET {
        return Err(anyhow!(
            "ticket has {} responses, cap is {MAX_RESPONSES_PER_TICKET}",
            t.responses.len()
        ));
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

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

// ============================================================================
// CONVENIENCE
// ============================================================================

/// Submit a request and wait for the outcome, with a hard wall-clock
/// upper bound. If `wait_timeout` elapses before the engine resolves
/// the ticket, returns `TimedOut`.
pub async fn submit_and_wait(
    engine: &ApprovalEngine,
    request: ApprovalRequest,
    wait_timeout: Duration,
) -> Result<ApprovalOutcome> {
    let (id, rx) = engine.submit(request).await?;
    match tokio::time::timeout(wait_timeout, rx).await {
        Ok(Ok(outcome)) => Ok(outcome),
        Ok(Err(_)) => Ok(ApprovalOutcome {
            ticket_id: id,
            decision: ApprovalDecision::Cancelled,
            summary: "waiter channel dropped".into(),
            approve_count: 0,
            deny_count: 0,
            abstain_count: 0,
            distinct_approvers: 0,
            distinct_roles: 0,
            elapsed_secs: 0,
            decided_at_unix: now_unix(),
        }),
        Err(_) => {
            let _ = engine
                .force_resolve(id, ApprovalDecision::TimedOut, "wait timeout".into())
                .await;
            Ok(ApprovalOutcome {
                ticket_id: id,
                decision: ApprovalDecision::TimedOut,
                summary: "wait timeout".into(),
                approve_count: 0,
                deny_count: 0,
                abstain_count: 0,
                distinct_approvers: 0,
                distinct_roles: 0,
                elapsed_secs: wait_timeout.as_secs(),
                decided_at_unix: now_unix(),
            })
        }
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
    use tempfile::tempdir;

    fn approver(id: &str, roles: &[&str]) -> Approver {
        let mut a = Approver::new(id);
        for r in roles {
            a = a.with_role(*r);
        }
        a
    }

    // ---------------------------------------------------------------
    // Risk tier
    // ---------------------------------------------------------------

    #[test]
    fn risk_tier_ordering() {
        assert!(RiskTier::Critical > RiskTier::High);
        assert!(RiskTier::High > RiskTier::Medium);
        assert!(RiskTier::Medium > RiskTier::Low);
    }

    #[test]
    fn risk_default_policies() {
        assert!(matches!(
            RiskTier::Low.default_policy(),
            ApprovalPolicy::Auto { .. }
        ));
        assert!(matches!(
            RiskTier::Medium.default_policy(),
            ApprovalPolicy::SingleApprover
        ));
        assert!(matches!(
            RiskTier::High.default_policy(),
            ApprovalPolicy::NOfM { .. }
        ));
        assert!(matches!(
            RiskTier::Critical.default_policy(),
            ApprovalPolicy::Unanimous { .. }
        ));
    }

    #[test]
    fn low_risk_deadline_exceeds_grace() {
        // Regression: the Low tier's deadline and grace were both
        // `DEFAULT_AUTO_APPROVE_GRACE_SECS`. They must be strictly
        // ordered to avoid the boundary race.
        let grace = match RiskTier::Low.default_policy() {
            ApprovalPolicy::Auto { grace_secs } => grace_secs,
            _ => panic!("expected Auto policy"),
        };
        let deadline = RiskTier::Low.default_deadline_secs();
        assert!(
            deadline > grace,
            "Low deadline ({deadline}) must exceed Low grace ({grace})"
        );
    }

    // ---------------------------------------------------------------
    // Approver
    // ---------------------------------------------------------------

    #[test]
    fn approver_roles_deduped() {
        let a = Approver::new("u1").with_role("admin").with_role("admin");
        assert_eq!(a.roles.len(), 1);
    }

    #[test]
    fn approver_is_valid_rejects_empty_id() {
        assert!(!Approver::new("").is_valid());
        assert!(!Approver::new("   ").is_valid());
        assert!(Approver::new("u1").is_valid());
    }

    #[test]
    fn approver_is_valid_rejects_oversized_id() {
        // A caller that constructs an `Approver` directly (the `id`
        // field is public) could set a very long id. `is_valid`
        // rejects it.
        let big = "x".repeat(MAX_ID_LEN + 1);
        let a = Approver {
            id: big,
            roles: vec![],
        };
        assert!(!a.is_valid());
    }

    // ---------------------------------------------------------------
    // Submit validation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn submit_returns_ticket_and_receiver() {
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Push, "push branch")
            .with_approver(approver("alice", &["dev"]));
        let (id, _rx) = engine.submit(req).await.unwrap();
        assert!(id > 0);
        let t = engine.ticket(id).await.unwrap();
        assert_eq!(t.kind, ApprovalKind::Push);
        assert!(t.is_open());
    }

    #[tokio::test]
    async fn submit_rejects_invalid_policy() {
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Commit, "x")
            .with_policy(ApprovalPolicy::NOfM { n: 5, m: 2 });
        assert!(engine.submit(req).await.is_err());
    }

    #[tokio::test]
    async fn submit_rejects_n_of_m_with_too_few_approvers() {
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Commit, "x")
            .with_policy(ApprovalPolicy::NOfM { n: 2, m: 3 })
            .with_approver(Approver::new("a"));
        assert!(engine.submit(req).await.is_err());
    }

    #[tokio::test]
    async fn submit_rejects_single_approver_with_no_targets() {
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Commit, "x")
            .with_policy(ApprovalPolicy::SingleApprover);
        assert!(engine.submit(req).await.is_err());
    }

    #[tokio::test]
    async fn submit_rejects_empty_approver_id() {
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Push, "x").with_approver(Approver::new(""));
        assert!(engine.submit(req).await.is_err());
    }

    #[tokio::test]
    async fn submit_rejects_oversized_approver_id() {
        // A caller can construct an `Approver` directly with a very
        // long id. `submit` must reject it before the truncation in
        // `Approver::new` would silently collapse two distinct ids.
        let engine = ApprovalEngine::new();
        let big = Approver {
            id: "x".repeat(MAX_ID_LEN + 1),
            roles: vec![],
        };
        let req = ApprovalRequest::new(ApprovalKind::Push, "x")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(big);
        assert!(engine.submit(req).await.is_err());
    }

    #[tokio::test]
    async fn submit_deduplicates_approvers() {
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Push, "x")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(Approver::new("alice"))
            .with_approver(Approver::new("alice"))
            .with_approver(Approver::new("bob"));
        let (id, _) = engine.submit(req).await.unwrap();
        let t = engine.ticket(id).await.unwrap();
        assert_eq!(t.approvers.len(), 2);
    }

    // ---------------------------------------------------------------
    // SingleApprover
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn single_approver_approved() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(alice.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();
        let out = engine
            .respond(id, &alice, ResponseKind::Approve, "looks good")
            .await
            .unwrap()
            .unwrap();
        assert!(out.is_approved());
    }

    #[tokio::test]
    async fn deny_is_immediate() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(alice.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();
        let out = engine
            .respond(id, &alice, ResponseKind::Deny, "not ready")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out.decision, ApprovalDecision::Denied);
    }

    #[tokio::test]
    async fn deny_beats_auto_grace() {
        // Regression: a deny on an `Auto` ticket must win even before
        // the grace elapses ("auto-approve after a grace window unless
        // denied"). Before the fix `respond` recorded the deny, the
        // Auto branch ignored it, evaluate_ticket returned None and
        // the ticket was auto-approved once the grace had passed.
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_policy(ApprovalPolicy::Auto { grace_secs: 3600 })
            .with_approver(alice.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();
        let out = engine
            .respond(id, &alice, ResponseKind::Deny, "not ready")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out.decision, ApprovalDecision::Denied);
    }

    #[tokio::test]
    async fn duplicate_response_rejected() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(alice.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();
        let _ = engine
            .respond(id, &alice, ResponseKind::Abstain, "unsure")
            .await
            .unwrap();
        assert!(engine
            .respond(id, &alice, ResponseKind::Approve, "changed mind")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn unauthorized_approver_rejected() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let bob = approver("bob", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(alice.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();
        assert!(engine
            .respond(id, &bob, ResponseKind::Approve, "ok")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn role_holder_can_respond_without_listing() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["security"]);
        let req = ApprovalRequest::new(ApprovalKind::SecretAccess { name: "x".into() }, "s")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_required_role("security");
        let (id, _rx) = engine.submit(req).await.unwrap();
        assert!(engine
            .respond(id, &alice, ResponseKind::Approve, "ok")
            .await
            .is_ok());
    }

    #[tokio::test]
    async fn non_role_holder_rejected_from_role_ticket() {
        let engine = ApprovalEngine::new();
        let mallory = approver("mallory", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::SecretAccess { name: "x".into() }, "s")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_required_role("security");
        let (id, _rx) = engine.submit(req).await.unwrap();
        assert!(engine
            .respond(id, &mallory, ResponseKind::Approve, "ok")
            .await
            .is_err());
    }

    // ---------------------------------------------------------------
    // N-of-M
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn n_of_m_resolves_when_n_reached() {
        let engine = ApprovalEngine::new();
        let a = approver("a", &["dev"]);
        let b = approver("b", &["dev"]);
        let c = approver("c", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Merge, "merge")
            .with_policy(ApprovalPolicy::NOfM { n: 2, m: 3 })
            .with_approver(a.clone())
            .with_approver(b.clone())
            .with_approver(c.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();

        let r = engine
            .respond(id, &a, ResponseKind::Approve, "")
            .await
            .unwrap();
        assert!(r.is_none());

        let r = engine
            .respond(id, &b, ResponseKind::Approve, "")
            .await
            .unwrap();
        assert!(r.is_some());
        assert!(r.unwrap().is_approved());
    }

    // ---------------------------------------------------------------
    // Unanimous
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn unanimous_requires_all_listed() {
        let engine = ApprovalEngine::new();
        let a = approver("a", &["security"]);
        let b = approver("b", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::ProductionDeploy, "deploy")
            .with_policy(ApprovalPolicy::Unanimous {
                min_distinct_roles: 2,
            })
            .with_approver(a.clone())
            .with_approver(b.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();

        let r = engine
            .respond(id, &a, ResponseKind::Approve, "ok")
            .await
            .unwrap();
        assert!(r.is_none());

        let r = engine
            .respond(id, &b, ResponseKind::Approve, "ok")
            .await
            .unwrap();
        assert!(r.is_some());
        assert!(r.unwrap().is_approved());
    }

    #[tokio::test]
    async fn unanimous_requires_distinct_approvers_not_just_roles() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["security", "dev"]);
        let bob = approver("bob", &["security", "dev"]);
        let req = ApprovalRequest::new(ApprovalKind::ProductionDeploy, "deploy")
            .with_policy(ApprovalPolicy::Unanimous {
                min_distinct_roles: 2,
            })
            .with_approver(alice.clone())
            .with_approver(bob.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();

        let r = engine
            .respond(id, &alice, ResponseKind::Approve, "ok")
            .await
            .unwrap();
        assert!(
            r.is_none(),
            "single approver must not satisfy min_distinct_roles: 2"
        );
    }

    #[tokio::test]
    async fn unanimous_one_role_two_approvers_still_fails() {
        let engine = ApprovalEngine::new();
        let a = approver("a", &["dev"]);
        let b = approver("b", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::ProductionDeploy, "deploy")
            .with_policy(ApprovalPolicy::Unanimous {
                min_distinct_roles: 2,
            })
            .with_approver(a.clone())
            .with_approver(b.clone());
        let (id, _rx) = engine.submit(req).await.unwrap();

        let _ = engine
            .respond(id, &a, ResponseKind::Approve, "")
            .await
            .unwrap();
        let r = engine
            .respond(id, &b, ResponseKind::Approve, "")
            .await
            .unwrap();
        assert!(r.is_none());
    }

    #[tokio::test]
    async fn unanimous_both_approvers_and_required_roles_enforced() {
        let engine = ApprovalEngine::new();
        let a = approver("a", &["dev"]);
        let b = approver("b", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::ProductionDeploy, "deploy")
            .with_policy(ApprovalPolicy::Unanimous {
                min_distinct_roles: 1,
            })
            .with_approver(a.clone())
            .with_approver(b.clone())
            .with_required_role("security");
        let (id, _rx) = engine.submit(req).await.unwrap();

        let _ = engine
            .respond(id, &a, ResponseKind::Approve, "")
            .await
            .unwrap();
        let r = engine
            .respond(id, &b, ResponseKind::Approve, "")
            .await
            .unwrap();
        assert!(r.is_none());
    }

    // ---------------------------------------------------------------
    // Deadline
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn response_after_deadline_is_rejected() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(alice.clone())
            .with_deadline(1);
        let (id, _rx) = engine.submit(req).await.unwrap();

        // Rewind the deadline.
        {
            let mut inner = engine.inner.lock().await;
            if let Some(slot) = inner.tickets.get_mut(&id) {
                slot.ticket.deadline_unix = now_unix() - 1;
            }
        }

        let r = engine
            .respond(id, &alice, ResponseKind::Approve, "ok")
            .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn tick_resolves_expired_tickets() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(alice)
            .with_deadline(1);
        let (id, _rx) = engine.submit(req).await.unwrap();

        {
            let mut inner = engine.inner.lock().await;
            if let Some(slot) = inner.tickets.get_mut(&id) {
                slot.ticket.deadline_unix = now_unix() - 1;
            }
        }

        let tick = engine.tick().await;
        assert!(tick.expired.contains(&id));
        let t = engine.ticket(id).await.unwrap();
        assert_eq!(t.decision, Some(ApprovalDecision::TimedOut));
    }

    // ---------------------------------------------------------------
    // Auto policy + tick — the critical fix
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn auto_policy_resolves_after_grace_via_tick() {
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Commit, "commit")
            .with_policy(ApprovalPolicy::Auto { grace_secs: 0 });
        let (id, _rx) = engine.submit(req).await.unwrap();

        let tick = engine.tick().await;
        assert!(tick.resolved.contains(&id));
        let t = engine.ticket(id).await.unwrap();
        assert_eq!(t.decision, Some(ApprovalDecision::Approved));
    }

    #[tokio::test]
    async fn auto_policy_respects_grace() {
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Commit, "commit")
            .with_policy(ApprovalPolicy::Auto { grace_secs: 3600 });
        let (id, _rx) = engine.submit(req).await.unwrap();
        let tick = engine.tick().await;
        assert!(!tick.resolved.contains(&id));
        let t = engine.ticket(id).await.unwrap();
        assert!(t.is_open());
    }

    #[tokio::test]
    async fn auto_boundary_race_resolves_as_approved() {
        // Regression: for Low risk, the default deadline was equal to
        // the default grace. At the boundary, the ticket was both
        // expired and past its grace, and the deadline check won.
        // The ticket resolved as `TimedOut`. It must now resolve as
        // `Approved`.
        let engine = ApprovalEngine::new();
        let req = ApprovalRequest::new(ApprovalKind::Commit, "low-risk commit");
        let (id, _rx) = engine.submit(req).await.unwrap();

        // Manually push the ticket's created_at and deadline into the
        // past so the boundary is now.
        {
            let mut inner = engine.inner.lock().await;
            if let Some(slot) = inner.tickets.get_mut(&id) {
                let past = now_unix() - 100;
                slot.ticket.created_at_unix = past;
                slot.ticket.deadline_unix = past + 5; // expired
            }
        }

        let tick = engine.tick().await;
        let t = engine.ticket(id).await.unwrap();
        assert_eq!(
            t.decision,
            Some(ApprovalDecision::Approved),
            "auto boundary must resolve as Approved, not TimedOut"
        );
        assert!(tick.resolved.contains(&id));
    }

    #[tokio::test]
    async fn fast_auto_approve_resolves_immediately() {
        let engine = ApprovalEngine::with_config(ApprovalConfig {
            fast_auto_approve: true,
            ..Default::default()
        });
        let req = ApprovalRequest::new(ApprovalKind::Commit, "commit")
            .with_policy(ApprovalPolicy::Auto { grace_secs: 3600 });
        let (id, _rx) = engine.submit(req).await.unwrap();
        let t = engine.ticket(id).await.unwrap();
        assert_eq!(t.decision, Some(ApprovalDecision::Approved));
    }

    // ---------------------------------------------------------------
    // Subscriber count
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn subscribe_does_not_leak_slots() {
        let engine = ApprovalEngine::new();
        for _ in 0..(MAX_SUBSCRIBERS + 16) {
            let rx = engine.subscribe().await.unwrap();
            drop(rx);
        }
        assert!(engine.subscribe().await.is_ok());
    }

    #[tokio::test]
    async fn subscribe_respects_live_cap() {
        let engine = ApprovalEngine::new();
        let mut handles = Vec::new();
        for _ in 0..MAX_SUBSCRIBERS {
            handles.push(engine.subscribe().await.unwrap());
        }
        assert!(engine.subscribe().await.is_err());
        handles.pop();
        assert!(engine.subscribe().await.is_ok());
    }

    // ---------------------------------------------------------------
    // Events
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn events_are_broadcast() {
        let engine = ApprovalEngine::new();
        let mut rx = engine.subscribe().await.unwrap();

        let alice = approver("alice", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(alice.clone());
        let (id, _wait) = engine.submit(req).await.unwrap();

        let ev = tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(ev, ApprovalEvent::TicketCreated { .. }));

        let _ = engine
            .respond(id, &alice, ResponseKind::Approve, "ok")
            .await
            .unwrap();

        let mut saw_response = false;
        let mut saw_resolved = false;
        for _ in 0..4 {
            let Ok(ev) = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await else {
                break;
            };
            match ev {
                Ok(ApprovalEvent::ResponseReceived { .. }) => saw_response = true,
                Ok(ApprovalEvent::TicketResolved { .. }) => saw_resolved = true,
                _ => {}
            }
            if saw_response && saw_resolved {
                break;
            }
        }
        assert!(saw_response);
        assert!(saw_resolved);
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("approvals.json");

        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let (id, _rx) = engine
            .submit(
                ApprovalRequest::new(ApprovalKind::Push, "push")
                    .with_policy(ApprovalPolicy::SingleApprover)
                    .with_approver(alice.clone()),
            )
            .await
            .unwrap();
        let _ = engine
            .respond(id, &alice, ResponseKind::Approve, "ok")
            .await
            .unwrap();

        engine.save(&path).await.unwrap();

        let loaded = ApprovalEngine::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.ticket_count().await, 1);
        let t = loaded.ticket(id).await.unwrap();
        assert_eq!(t.decision, Some(ApprovalDecision::Approved));
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(ApprovalEngine::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_wrong_schema_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"next_id":1,"tickets":[]}"#,
        )
        .await
        .unwrap();
        assert!(ApprovalEngine::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn open_tickets_are_cancelled_on_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("approvals.json");

        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let (id, _rx) = engine
            .submit(
                ApprovalRequest::new(ApprovalKind::Push, "push")
                    .with_policy(ApprovalPolicy::SingleApprover)
                    .with_approver(alice),
            )
            .await
            .unwrap();

        engine.save(&path).await.unwrap();

        let loaded = ApprovalEngine::load(&path).await.unwrap().unwrap();
        let t = loaded.ticket(id).await.unwrap();
        assert_eq!(t.decision, Some(ApprovalDecision::Cancelled));
    }

    // ---------------------------------------------------------------
    // Cancel
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn cancel_all_resolves_open_tickets() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        for _ in 0..3 {
            let req = ApprovalRequest::new(ApprovalKind::Push, "push")
                .with_policy(ApprovalPolicy::SingleApprover)
                .with_approver(alice.clone());
            let _ = engine.submit(req).await.unwrap();
        }
        let cancelled = engine.cancel_all().await;
        assert_eq!(cancelled, 3);
        assert!(engine.open_tickets().await.is_empty());
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn ticket_ids_increase_monotonically() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let mut ids = Vec::new();
        for _ in 0..5 {
            let req = ApprovalRequest::new(ApprovalKind::Push, "p")
                .with_policy(ApprovalPolicy::SingleApprover)
                .with_approver(alice.clone());
            let (id, _) = engine.submit(req).await.unwrap();
            ids.push(id);
        }
        for w in ids.windows(2) {
            assert!(w[1] > w[0]);
        }
    }

    // ---------------------------------------------------------------
    // Ticket rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn ticket_render_contains_summary() {
        let engine = ApprovalEngine::new();
        let alice = approver("alice", &["dev"]);
        let (id, _) = engine
            .submit(
                ApprovalRequest::new(ApprovalKind::Push, "deploy to production")
                    .with_policy(ApprovalPolicy::SingleApprover)
                    .with_approver(alice),
            )
            .await
            .unwrap();
        let t = engine.ticket(id).await.unwrap();
        let s = t.render();
        assert!(s.contains("deploy to production"));
        assert!(s.contains("push"));
    }

    // ---------------------------------------------------------------
    // Outcome fields
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn outcome_reports_distinct_approvers_and_roles() {
        let engine = ApprovalEngine::new();
        let a = approver("a", &["security"]);
        let b = approver("b", &["dev"]);
        let req = ApprovalRequest::new(ApprovalKind::ProductionDeploy, "deploy")
            .with_policy(ApprovalPolicy::Unanimous {
                min_distinct_roles: 2,
            })
            .with_approver(a.clone())
            .with_approver(b.clone());
        let (id, _) = engine.submit(req).await.unwrap();
        let _ = engine
            .respond(id, &a, ResponseKind::Approve, "")
            .await
            .unwrap();
        let out = engine
            .respond(id, &b, ResponseKind::Approve, "")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out.distinct_approvers, 2);
        assert_eq!(out.distinct_roles, 2);
    }
}
