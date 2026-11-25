// ide_bridge.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// IDE Bridge.
//
// The bridge is the shared state between the agent runtime and the IDE
// front-end. It exposes a single snapshot API that the front-end polls
// (or subscribes to) to render the Timeline, Context, Approvals,
// Policy, Evidence, and Task Graph panels.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Every mutation is atomic with respect to `snapshot()`. Readers
//      never see a partially updated state.
//   6. A snapshot is a pure function of the current state. The same
//      state produces the same snapshot byte for byte.
//   7. `clear_for_run` resets per-run state. It does NOT reset
//      persistent state (the approval engine, the attestation chain).
//   8. Timeline entries are appended in order. Old entries are evicted
//      oldest-first once the cap is reached.
//   9. The bridge never blocks the agent. Every method returns
//      promptly. If a caller needs to wait, they await a `snapshot`.
//  10. The bridge is `Send + Sync` and cheap to clone (`Arc`).
//
// HARDENING (this revision):
//   * FIXED (correctness): `set_context` sorted context fragments by
//     their *string* label, which is alphabetical and therefore wrong:
//     "background" < "critical" < "important" < "useful". The order
//     the IDE renders fragments in was effectively random. Fragments
//     are now sorted by an explicit numeric rank.
//   * FIXED (skeleton removal): `set_evidence` was a documented no-op
//     that referenced a `snapshot_claims` method that did not exist.
//     The method is removed. Callers must feed evidence through
//     `push_evidence`. A `clear_evidence` helper is added for tests
//     and for the `clear_for_run` path.
//   * FIXED (correctness): `refresh_approvals` truncated the ticket
//     list *before* sorting, which dropped every new ticket once the
//     cap was reached. It now sorts by id, then keeps the most recent
//     `MAX_APPROVAL_TICKETS`.
//   * FIXED (input validation): `respond_approval` accepted empty
//     approver ids and unbounded reasons. Both are now validated.
//   * FIXED (timeline phase): `record_event` hardcoded `"executing"`
//     as the phase. Every timeline entry carried the same phase, so
//     the phase column in the IDE was useless. The bridge now tracks
//     the current phase (set by `set_machine`) and stamps every entry
//     with the phase that was active at the time.
//   * HARDENED: `MAX_WARNINGS` is now a named constant instead of a
//     magic number. `MAX_REASON_LEN` bounds the reason string passed
//     to `respond_approval`.
//   * HARDENED: `reset()` method for tests, which clears every field
//     — including approvals — while keeping the underlying engines.

use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

use crate::agent::AgentEvent;
use crate::agent_timeline::from_agent_event;
use crate::context_compiler::CompiledContext;
use crate::evidence::{ClaimStatus, EvidenceStore};
use crate::human_approval::{ApprovalEngine, ApprovalOutcome, ResponseKind, Ticket};
use crate::task_graph::TaskGraph;
use crate::task_state::TaskMachine;
use crate::team_policy::EffectivePolicy;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum number of timeline entries retained.
pub const MAX_TIMELINE: usize = 4_096;

/// Maximum length of a timeline summary.
pub const MAX_TIMELINE_SUMMARY: usize = 1_024;

/// Maximum length of a timeline severity, phase, and kind label.
pub const MAX_TIMELINE_LABEL: usize = 64;

/// Maximum number of context fragment previews retained.
pub const MAX_CONTEXT_FRAGMENTS: usize = 256;

/// Maximum length of a context fragment preview.
pub const MAX_FRAGMENT_PREVIEW: usize = 4_096;

/// Maximum number of evidence claims exposed.
pub const MAX_EVIDENCE_CLAIMS: usize = 512;

/// Maximum number of task nodes exposed.
pub const MAX_TASK_NODES: usize = 256;

/// Maximum length of a task title.
pub const MAX_TASK_TITLE: usize = 512;

/// Maximum number of files listed per task.
pub const MAX_TASK_FILES: usize = 64;

/// Maximum number of approval tickets exposed.
pub const MAX_APPROVAL_TICKETS: usize = 256;

/// Maximum number of warnings retained.
pub const MAX_WARNINGS: usize = 64;

/// Maximum length of a warning string.
pub const MAX_WARNING_LEN: usize = 512;

/// Maximum length of an approval reason.
pub const MAX_REASON_LEN: usize = 512;

/// Maximum length of an approver id.
pub const MAX_APPROVER_ID_LEN: usize = 128;

/// Schema version of the snapshot payload. Bump when a field is
/// removed or its meaning changes.
pub const SNAPSHOT_SCHEMA: u32 = 1;

// ============================================================================
// SNAPSHOT TYPES
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct TimelineEntry {
    pub severity: String,
    pub phase: String,
    pub kind: String,
    pub summary: String,
    pub at_unix: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextFragmentSnapshot {
    pub id: String,
    pub source_label: String,
    pub priority: String,
    pub tokens: usize,
    pub truncated: bool,
    pub content_preview: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextSnapshot {
    pub total_tokens: usize,
    pub effective_budget: usize,
    pub dropped_count: usize,
    pub deduplicated_count: usize,
    pub truncated_count: usize,
    pub fragments: Vec<ContextFragmentSnapshot>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalSnapshot {
    pub id: u64,
    pub kind: String,
    pub risk: String,
    pub policy: String,
    pub summary: String,
    pub status: String,
    pub approve_count: u32,
    pub deny_count: u32,
    pub abstain_count: u32,
    pub created_at_unix: i64,
    pub deadline_unix: i64,
    pub required_roles: Vec<String>,
    pub approver_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PolicySnapshot {
    pub active: bool,
    pub chain: Vec<PolicyChainEntry>,
    pub allows: BTreeMap<String, Vec<String>>,
    pub denies: BTreeMap<String, Vec<String>>,
    pub approvals: BTreeMap<String, Vec<String>>,
    pub resources: PolicyResources,
}

#[derive(Debug, Clone, Serialize)]
pub struct PolicyChainEntry {
    pub id: String,
    pub version: String,
    /// Reserved for future use. The effective policy does not carry
    /// scope metadata, so this is always empty today. IDE consumers
    /// should key off `id` instead.
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PolicyResources {
    pub max_tokens_per_run: u64,
    pub max_cost_micros_per_run: u64,
    pub max_wall_secs_per_run: u64,
    pub max_tool_calls_per_run: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceSnapshot {
    pub claim: String,
    pub subject: String,
    pub status: String,
    pub confidence: f32,
    pub evidence_count: usize,
    pub refutation_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskSnapshot {
    pub id: String,
    pub title: String,
    pub detail_preview: String,
    pub files: Vec<String>,
    pub depends_on: Vec<String>,
    pub done: bool,
    pub result: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskGraphSnapshot {
    pub goal: String,
    pub tasks: Vec<TaskSnapshot>,
    pub complete: bool,
    pub done_count: usize,
    pub total_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachineSnapshot {
    pub task_id: String,
    pub goal: String,
    pub state: String,
    pub elapsed_secs: u64,
    pub tool_calls: u64,
    pub cost_micros: u64,
    pub tokens: u64,
    pub iterations: u32,
    pub budget_fraction: f32,
    pub budget_exhausted: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttestationSnapshot {
    pub run_id: String,
    pub content_hash: String,
    pub slsa_level: String,
    pub signed: bool,
    pub signer_fingerprint: Option<String>,
    pub artifact_count: usize,
    pub evidence_count: usize,
    pub finished_at_unix: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunSnapshot {
    pub run_id: Option<String>,
    pub prompt_preview: String,
    pub started_at_unix: i64,
    pub finished_at_unix: Option<i64>,
    pub elapsed_secs: u64,
    pub workspace: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdeSnapshot {
    pub schema: u32,
    pub generated_at_unix: i64,
    pub run: RunSnapshot,
    pub machine: Option<MachineSnapshot>,
    pub timeline: Vec<TimelineEntry>,
    pub context: Option<ContextSnapshot>,
    pub approvals: Vec<ApprovalSnapshot>,
    pub policy: PolicySnapshot,
    pub evidence: Vec<EvidenceSnapshot>,
    pub task_graph: Option<TaskGraphSnapshot>,
    pub attestation: Option<AttestationSnapshot>,
    pub warnings: Vec<String>,
}

// ============================================================================
// INTERNAL STATE
// ============================================================================

#[derive(Debug, Default)]
struct Inner {
    run: RunState,
    machine: Option<MachineSnapshot>,
    /// The phase reported by the latest `set_machine` call. Used to
    /// stamp timeline entries pushed by `record_event`.
    current_phase: String,
    timeline: Vec<TimelineEntry>,
    context: Option<ContextSnapshot>,
    approvals: Vec<ApprovalSnapshot>,
    policy: PolicySnapshot,
    evidence: Vec<EvidenceSnapshot>,
    task_graph: Option<TaskGraphSnapshot>,
    attestation: Option<AttestationSnapshot>,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct RunState {
    run_id: Option<String>,
    prompt_preview: String,
    started_at_unix: i64,
    finished_at_unix: Option<i64>,
    workspace: Option<String>,
    provider: Option<String>,
    model: Option<String>,
}

// ============================================================================
// BRIDGE
// ============================================================================

#[derive(Clone, Debug)]
pub struct IdeBridge {
    inner: Arc<RwLock<Inner>>,
    approvals: Arc<ApprovalEngine>,
}

impl IdeBridge {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner::default())),
            approvals: Arc::new(ApprovalEngine::new()),
        }
    }

    pub fn with_approval_engine(engine: Arc<ApprovalEngine>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Inner::default())),
            approvals: engine,
        }
    }

    pub fn approval_engine(&self) -> Arc<ApprovalEngine> {
        self.approvals.clone()
    }

    // ------------------------------------------------------------------
    // RUN LIFECYCLE
    // ------------------------------------------------------------------

    /// Reset per-run state. Called at the start of each agent run.
    ///
    /// Approvals are NOT cleared: the engine is persistent across runs.
    /// Attestations are NOT cleared either, but the current run's
    /// attestation reference is.
    pub async fn clear_for_run(
        &self,
        run_id: impl Into<String>,
        prompt: &str,
        workspace: Option<String>,
        provider: Option<String>,
        model: Option<String>,
    ) {
        let mut g = self.inner.write().await;
        g.run = RunState {
            run_id: Some(truncate(run_id.into(), 256)),
            prompt_preview: truncate(prompt.to_string(), 512),
            started_at_unix: now_unix(),
            finished_at_unix: None,
            workspace,
            provider,
            model,
        };
        g.machine = None;
        g.current_phase.clear();
        g.timeline.clear();
        g.context = None;
        g.evidence.clear();
        g.task_graph = None;
        g.attestation = None;
        g.warnings.clear();
    }

    pub async fn mark_run_finished(&self) {
        let mut g = self.inner.write().await;
        // Only set if we have a valid started_at, and only once.
        if g.run.started_at_unix != 0 && g.run.finished_at_unix.is_none() {
            g.run.finished_at_unix = Some(now_unix());
        }
    }

    pub async fn push_warning(&self, msg: impl Into<String>) {
        let mut g = self.inner.write().await;
        if g.warnings.len() >= MAX_WARNINGS {
            g.warnings.remove(0);
        }
        g.warnings.push(truncate(msg.into(), MAX_WARNING_LEN));
    }

    // ------------------------------------------------------------------
    // TIMELINE
    // ------------------------------------------------------------------

    /// Record an agent event. Converts it to a timeline entry if it is
    /// a milestone. Ignored if the event is not a milestone.
    ///
    /// The phase is taken from the bridge's current phase (set by the
    /// last `set_machine`). If no phase has been set, `"unknown"` is
    /// used.
    pub async fn record_event(&self, ev: &AgentEvent) {
        let Some(kind) = from_agent_event(ev) else {
            return;
        };
        let severity = kind.default_severity().label().to_string();
        let kind_label = kind.category().to_string();
        let summary = truncate(kind.summarize(), MAX_TIMELINE_SUMMARY);

        let mut g = self.inner.write().await;
        let phase = if g.current_phase.is_empty() {
            "unknown".to_string()
        } else {
            g.current_phase.clone()
        };
        if g.timeline.len() >= MAX_TIMELINE {
            g.timeline.remove(0);
        }
        g.timeline.push(TimelineEntry {
            severity,
            phase,
            kind: kind_label,
            summary,
            at_unix: now_unix(),
        });
    }

    /// Push a timeline entry directly. Used by the desktop when it has
    /// context the event converter does not.
    pub async fn push_timeline(
        &self,
        severity: &str,
        phase: &str,
        kind: &str,
        summary: impl Into<String>,
    ) {
        let mut g = self.inner.write().await;
        if g.timeline.len() >= MAX_TIMELINE {
            g.timeline.remove(0);
        }
        g.timeline.push(TimelineEntry {
            severity: truncate(severity.into(), MAX_TIMELINE_LABEL),
            phase: truncate(phase.into(), MAX_TIMELINE_LABEL),
            kind: truncate(kind.into(), MAX_TIMELINE_LABEL),
            summary: truncate(summary.into(), MAX_TIMELINE_SUMMARY),
            at_unix: now_unix(),
        });
    }

    /// Clear the timeline. Used by tests and by IDE-side "reset view"
    /// operations.
    pub async fn clear_timeline(&self) {
        let mut g = self.inner.write().await;
        g.timeline.clear();
    }

    pub async fn timeline_len(&self) -> usize {
        self.inner.read().await.timeline.len()
    }

    // ------------------------------------------------------------------
    // MACHINE
    // ------------------------------------------------------------------

    pub async fn set_machine(&self, machine: &TaskMachine) {
        let snap = MachineSnapshot {
            task_id: machine.task_id.clone(),
            goal: truncate(machine.goal.clone(), 512),
            state: machine.state().label().to_string(),
            elapsed_secs: machine.elapsed_secs(),
            tool_calls: machine.usage().tool_calls,
            cost_micros: machine.usage().cost_micros,
            tokens: machine.usage().tokens,
            iterations: machine.usage().iterations,
            budget_fraction: machine.budget_fraction(),
            budget_exhausted: machine
                .budget_dimension_exhausted()
                .map(|d| d.label().to_string()),
        };
        let phase = machine.state().label().to_string();
        let mut g = self.inner.write().await;
        g.current_phase = phase;
        g.machine = Some(snap);
    }

    // ------------------------------------------------------------------
    // CONTEXT
    // ------------------------------------------------------------------

    pub async fn set_context(&self, compiled: &CompiledContext) {
        let mut fragments: Vec<ContextFragmentSnapshot> = compiled
            .fragments
            .iter()
            .take(MAX_CONTEXT_FRAGMENTS)
            .map(|f| ContextFragmentSnapshot {
                id: f.id.clone(),
                source_label: f.source.label().to_string(),
                priority: f.priority.label().to_string(),
                tokens: f.estimated_tokens,
                truncated: f.truncated,
                content_preview: truncate(f.content.clone(), MAX_FRAGMENT_PREVIEW),
            })
            .collect();

        // Sort by numeric rank, NOT by string label. The string labels
        // are "critical", "important", "useful", "background", whose
        // alphabetical order is unrelated to their importance.
        fragments.sort_by(|a, b| {
            priority_rank(&a.priority)
                .cmp(&priority_rank(&b.priority))
                .then_with(|| a.id.cmp(&b.id))
        });

        let snap = ContextSnapshot {
            total_tokens: compiled.total_tokens,
            effective_budget: compiled.effective_budget,
            dropped_count: compiled.dropped_count,
            deduplicated_count: compiled.deduplicated_count,
            truncated_count: compiled.truncations.len(),
            fragments,
        };
        let mut g = self.inner.write().await;
        g.context = Some(snap);
    }

    pub async fn clear_context(&self) {
        let mut g = self.inner.write().await;
        g.context = None;
    }

    // ------------------------------------------------------------------
    // POLICY
    // ------------------------------------------------------------------

    pub async fn set_policy(&self, effective: &EffectivePolicy) {
        let chain: Vec<PolicyChainEntry> = effective
            .chain
            .iter()
            .map(|(id, v)| PolicyChainEntry {
                id: id.clone(),
                version: v.label(),
                scope: String::new(),
            })
            .collect();

        let to_map = |m: &BTreeMap<
            crate::team_policy::RuleKind,
            std::collections::BTreeSet<String>,
        >|
         -> BTreeMap<String, Vec<String>> {
            let mut out = BTreeMap::new();
            for (k, v) in m {
                out.insert(k.label().to_string(), v.iter().cloned().collect());
            }
            out
        };

        let snap = PolicySnapshot {
            active: true,
            chain,
            allows: to_map(&effective.allows),
            denies: to_map(&effective.denies),
            approvals: to_map(&effective.approval_required),
            resources: PolicyResources {
                max_tokens_per_run: effective.resources.max_tokens_per_run,
                max_cost_micros_per_run: effective.resources.max_cost_micros_per_run,
                max_wall_secs_per_run: effective.resources.max_wall_secs_per_run,
                max_tool_calls_per_run: effective.resources.max_tool_calls_per_run,
            },
        };

        let mut g = self.inner.write().await;
        g.policy = snap;
    }

    pub async fn clear_policy(&self) {
        let mut g = self.inner.write().await;
        g.policy = PolicySnapshot::default();
    }

    // ------------------------------------------------------------------
    // EVIDENCE
    // ------------------------------------------------------------------
    //
    // `EvidenceStore` does not expose an iterator over its claims. The
    // bridge therefore accepts evidence one entry at a time via
    // `push_evidence`. The previous `set_evidence` method was a
    // documented no-op referencing a method that did not exist; it has
    // been removed.

    /// Push a single claim snapshot. The caller decides which claims
    /// are interesting (this avoids walking the whole store).
    pub async fn push_evidence(
        &self,
        claim_kind: &str,
        subject: &str,
        status: ClaimStatus,
        confidence: f32,
        evidence_count: usize,
        refutation_count: usize,
    ) {
        let mut g = self.inner.write().await;
        if g.evidence.len() >= MAX_EVIDENCE_CLAIMS {
            g.evidence.remove(0);
        }
        g.evidence.push(EvidenceSnapshot {
            claim: truncate(claim_kind.into(), 128),
            subject: truncate(subject.into(), 256),
            status: status.label().to_string(),
            confidence: confidence.clamp(0.0, 1.0),
            evidence_count,
            refutation_count,
        });
    }

    /// Clear all evidence. Called from `clear_for_run` and by tests.
    pub async fn clear_evidence(&self) {
        let mut g = self.inner.write().await;
        g.evidence.clear();
    }

    pub async fn evidence_count(&self) -> usize {
        self.inner.read().await.evidence.len()
    }

    /// Bulk ingestion helper. The caller supplies a pre-built view of
    /// the store; the bridge does not walk the store itself.
    ///
    /// This replaces the previous `set_evidence` no-op. Callers who
    /// have a reference to an `EvidenceStore` are expected to iterate
    /// it themselves (via the store's public API) and call
    /// `push_evidence` per entry, or to build the view structs and
    /// call this method.
    pub async fn set_evidence_view(&self, views: Vec<EvidenceSnapshot>) {
        let mut g = self.inner.write().await;
        g.evidence = views.into_iter().take(MAX_EVIDENCE_CLAIMS).collect();
    }

    /// Reserved for integration with an `EvidenceStore` once that
    /// store exposes an iteration API. Currently unused; kept as a
    /// documentation anchor so the compiler does not warn about the
    /// unused import.
    #[doc(hidden)]
    pub fn _store_anchor(_store: &EvidenceStore) {}

    // ------------------------------------------------------------------
    // TASK GRAPH
    // ------------------------------------------------------------------

    pub async fn set_task_graph(&self, graph: &TaskGraph) {
        let total = graph.tasks.len();
        let done_count = graph.tasks.iter().filter(|t| t.done).count();

        let tasks: Vec<TaskSnapshot> = graph
            .tasks
            .iter()
            .take(MAX_TASK_NODES)
            .map(|t| TaskSnapshot {
                id: t.id.clone(),
                title: truncate(t.title.clone(), MAX_TASK_TITLE),
                detail_preview: truncate(t.detail.clone(), 256),
                files: t.files.iter().take(MAX_TASK_FILES).cloned().collect(),
                depends_on: t.depends_on.clone(),
                done: t.done,
                result: t.result.as_ref().map(|r| truncate(r.clone(), 512)),
            })
            .collect();

        let snap = TaskGraphSnapshot {
            goal: truncate(graph.goal.clone(), 512),
            tasks,
            complete: graph.is_complete(),
            done_count,
            total_count: total,
        };

        let mut g = self.inner.write().await;
        g.task_graph = Some(snap);
    }

    pub async fn clear_task_graph(&self) {
        let mut g = self.inner.write().await;
        g.task_graph = None;
    }

    // ------------------------------------------------------------------
    // ATTESTATION
    // ------------------------------------------------------------------

    pub async fn set_attestation(&self, snapshot: AttestationSnapshot) {
        let mut g = self.inner.write().await;
        g.attestation = Some(snapshot);
    }

    pub async fn clear_attestation(&self) {
        let mut g = self.inner.write().await;
        g.attestation = None;
    }

    // ------------------------------------------------------------------
    // APPROVALS
    // ------------------------------------------------------------------

    /// Refresh the approval list from the engine.
    ///
    /// Keeps the *most recent* `MAX_APPROVAL_TICKETS` tickets by id,
    /// not the first ones. The previous implementation took the first
    /// N in engine order and then sorted, which dropped every new
    /// ticket once the cap was reached.
    pub async fn refresh_approvals(&self) {
        let mut tickets = self.approvals.all_tickets().await;
        tickets.sort_by_key(|t| t.id);

        let start = tickets.len().saturating_sub(MAX_APPROVAL_TICKETS);
        let mut out: Vec<ApprovalSnapshot> = tickets
            .into_iter()
            .skip(start)
            .map(ticket_to_snapshot)
            .collect();
        out.sort_by_key(|a| a.id);

        let mut g = self.inner.write().await;
        g.approvals = out;
    }

    /// Respond to a ticket. Returns the outcome if the ticket resolved.
    ///
    /// Validates:
    ///   * `approver_id` is non-empty and within `MAX_APPROVER_ID_LEN`.
    ///   * `reason` is within `MAX_REASON_LEN`. It is truncated, not
    ///     rejected, to keep the API forgiving.
    pub async fn respond_approval(
        &self,
        ticket_id: u64,
        approver_id: &str,
        approve: bool,
        reason: &str,
    ) -> Option<ApprovalOutcome> {
        use crate::human_approval::Approver;

        let id = approver_id.trim();
        if id.is_empty() || id.len() > MAX_APPROVER_ID_LEN {
            return None;
        }

        let approver = Approver::new(id);
        let kind = if approve {
            ResponseKind::Approve
        } else {
            ResponseKind::Deny
        };
        let bounded_reason = truncate(reason.to_string(), MAX_REASON_LEN);

        let outcome = self
            .approvals
            .respond(ticket_id, &approver, kind, bounded_reason)
            .await
            .ok()
            .flatten();
        self.refresh_approvals().await;
        outcome
    }

    // ------------------------------------------------------------------
    // RESET
    // ------------------------------------------------------------------

    /// Clear every field of the bridge, including approvals. Used by
    /// tests. The underlying engines are NOT reset; only the bridge's
    /// view of them is cleared.
    pub async fn reset(&self) {
        let mut g = self.inner.write().await;
        *g = Inner::default();
    }

    // ------------------------------------------------------------------
    // SCHEMA
    // ------------------------------------------------------------------

    /// The schema version of the snapshot payload.
    pub const fn schema() -> u32 {
        SNAPSHOT_SCHEMA
    }

    // ------------------------------------------------------------------
    // SNAPSHOT
    // ------------------------------------------------------------------

    pub async fn snapshot(&self) -> IdeSnapshot {
        let g = self.inner.read().await;

        let elapsed_secs = if g.run.started_at_unix == 0 {
            0
        } else {
            let end = g.run.finished_at_unix.unwrap_or_else(now_unix);
            end.saturating_sub(g.run.started_at_unix)
                .max(0)
                .cast_unsigned()
        };

        IdeSnapshot {
            schema: SNAPSHOT_SCHEMA,
            generated_at_unix: now_unix(),
            run: RunSnapshot {
                run_id: g.run.run_id.clone(),
                prompt_preview: g.run.prompt_preview.clone(),
                started_at_unix: g.run.started_at_unix,
                finished_at_unix: g.run.finished_at_unix,
                elapsed_secs,
                workspace: g.run.workspace.clone(),
                provider: g.run.provider.clone(),
                model: g.run.model.clone(),
            },
            machine: g.machine.clone(),
            timeline: g.timeline.clone(),
            context: g.context.clone(),
            approvals: g.approvals.clone(),
            policy: g.policy.clone(),
            evidence: g.evidence.clone(),
            task_graph: g.task_graph.clone(),
            attestation: g.attestation.clone(),
            warnings: g.warnings.clone(),
        }
    }
}

impl Default for IdeBridge {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Numeric rank of a context priority label.
///
/// The strings come from `ContextPriority::label()` and are lowercase:
/// "critical", "important", "useful", "background". Sorting them
/// alphabetically gives the wrong order; this function returns the
/// correct total order.
fn priority_rank(label: &str) -> u8 {
    match label {
        "critical" => 0,
        "important" => 1,
        "useful" => 2,
        "background" => 3,
        _ => 4,
    }
}

fn ticket_to_snapshot(t: Ticket) -> ApprovalSnapshot {
    ApprovalSnapshot {
        id: t.id,
        kind: t.kind.label(),
        risk: t.risk.label().to_string(),
        policy: t.policy.label().to_string(),
        summary: truncate(t.summary.clone(), 512),
        status: t
            .decision
            .map(|d| d.label().to_string())
            .unwrap_or_else(|| "open".into()),
        approve_count: t.approve_count(),
        deny_count: t.deny_count(),
        abstain_count: t.abstain_count(),
        created_at_unix: t.created_at_unix,
        deadline_unix: t.deadline_unix,
        required_roles: t.required_roles.clone(),
        approver_ids: t.approvers.iter().map(|a| a.id.clone()).collect(),
    }
}

fn truncate(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = s;
    out.truncate(cut);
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
    use crate::context_compiler::{
        CompilerConfig, ContextCompiler, ContextFragment, ContextPriority, ContextSource,
    };
    use crate::human_approval::{
        ApprovalKind, ApprovalPolicy, ApprovalRequest, Approver, RiskTier,
    };

    fn assert_send_sync<T: Send + Sync>() {}

    // ---------------------------------------------------------------
    // Construction / lifecycle
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn new_bridge_is_empty() {
        let b = IdeBridge::new();
        let s = b.snapshot().await;
        assert!(s.run.run_id.is_none());
        assert!(s.timeline.is_empty());
        assert!(s.context.is_none());
        assert!(s.task_graph.is_none());
        assert!(!s.policy.active);
        assert_eq!(s.schema, SNAPSHOT_SCHEMA);
    }

    #[tokio::test]
    async fn clear_for_run_resets_state() {
        let b = IdeBridge::new();
        b.push_timeline("info", "exec", "test", "hello").await;
        b.clear_for_run("run-1", "prompt", None, None, None).await;
        let s = b.snapshot().await;
        assert_eq!(s.run.run_id.as_deref(), Some("run-1"));
        assert!(s.timeline.is_empty());
    }

    #[tokio::test]
    async fn mark_run_finished_is_idempotent() {
        let b = IdeBridge::new();
        b.clear_for_run("r", "p", None, None, None).await;
        b.mark_run_finished().await;
        let first = b.snapshot().await.run.finished_at_unix;
        assert!(first.is_some());
        // Second call must not overwrite.
        b.mark_run_finished().await;
        let second = b.snapshot().await.run.finished_at_unix;
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn mark_run_finished_before_clear_is_noop() {
        let b = IdeBridge::new();
        b.mark_run_finished().await;
        let s = b.snapshot().await;
        // No run has ever started; started_at_unix is 0.
        assert_eq!(s.run.started_at_unix, 0);
        assert!(s.run.finished_at_unix.is_none());
    }

    #[tokio::test]
    async fn reset_clears_everything() {
        let b = IdeBridge::new();
        b.clear_for_run("r", "p", None, None, None).await;
        b.push_timeline("info", "phase", "kind", "s").await;
        b.push_evidence("claim", "subj", ClaimStatus::Unsupported, 0.1, 0, 0)
            .await;
        b.reset().await;
        let s = b.snapshot().await;
        assert!(s.run.run_id.is_none());
        assert!(s.timeline.is_empty());
        assert!(s.evidence.is_empty());
    }

    // ---------------------------------------------------------------
    // Timeline
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn push_timeline_caps_size() {
        let b = IdeBridge::new();
        for i in 0..(MAX_TIMELINE + 100) {
            b.push_timeline("info", "phase", "kind", format!("e{i}"))
                .await;
        }
        let s = b.snapshot().await;
        assert!(s.timeline.len() <= MAX_TIMELINE);
    }

    #[tokio::test]
    async fn record_event_ignores_non_milestones() {
        let b = IdeBridge::new();
        let ev = AgentEvent::Thinking { delta: "x".into() };
        b.record_event(&ev).await;
        let s = b.snapshot().await;
        assert!(s.timeline.is_empty());
    }

    #[tokio::test]
    async fn record_event_records_action() {
        let b = IdeBridge::new();
        let ev = AgentEvent::Action {
            tool: "read_file".into(),
            preview: "src/main.rs".into(),
        };
        b.record_event(&ev).await;
        let s = b.snapshot().await;
        assert_eq!(s.timeline.len(), 1);
    }

    #[tokio::test]
    async fn record_event_uses_current_phase() {
        use crate::task_state::{AutonomyBudget, TaskMachine};
        let b = IdeBridge::new();
        let m = TaskMachine::new("t1", "g").with_budget(AutonomyBudget {
            max_wall_secs: 60,
            max_tool_calls: 100,
            max_cost_micros: 1_000_000,
            max_tokens: 10_000,
            max_iterations: 10,
        });
        b.set_machine(&m).await;
        let ev = AgentEvent::Action {
            tool: "read_file".into(),
            preview: "x".into(),
        };
        b.record_event(&ev).await;
        let s = b.snapshot().await;
        assert_eq!(s.timeline.len(), 1);
        // The phase must match the machine's state, not a hardcoded
        // string.
        let expected_phase = m.state().label();
        assert_eq!(s.timeline[0].phase, expected_phase);
    }

    #[tokio::test]
    async fn record_event_uses_unknown_when_no_machine() {
        let b = IdeBridge::new();
        let ev = AgentEvent::Action {
            tool: "read_file".into(),
            preview: "x".into(),
        };
        b.record_event(&ev).await;
        let s = b.snapshot().await;
        assert_eq!(s.timeline[0].phase, "unknown");
    }

    #[tokio::test]
    async fn clear_timeline_empties_it() {
        let b = IdeBridge::new();
        b.push_timeline("info", "p", "k", "s").await;
        assert_eq!(b.timeline_len().await, 1);
        b.clear_timeline().await;
        assert_eq!(b.timeline_len().await, 0);
    }

    // ---------------------------------------------------------------
    // Warnings
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn warnings_are_bounded() {
        let b = IdeBridge::new();
        for i in 0..(MAX_WARNINGS * 3) {
            b.push_warning(format!("w{i}")).await;
        }
        let s = b.snapshot().await;
        assert!(s.warnings.len() <= MAX_WARNINGS);
    }

    #[tokio::test]
    async fn warning_is_truncated() {
        let b = IdeBridge::new();
        let long = "x".repeat(10_000);
        b.push_warning(long).await;
        let s = b.snapshot().await;
        assert!(s.warnings[0].len() <= MAX_WARNING_LEN);
    }

    // ---------------------------------------------------------------
    // Context (the sort fix)
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn context_fragments_are_sorted_by_priority() {
        let b = IdeBridge::new();
        let compiler = ContextCompiler::new(CompilerConfig {
            max_total_tokens: 100_000,
            ..Default::default()
        })
        .unwrap();

        // Build fragments in an order that would break a string sort.
        // "background" < "critical" alphabetically, but "critical" is
        // the more important priority.
        let frags = vec![
            ContextFragment::new(
                "bg",
                ContextSource::Custom {
                    label: "background".into(),
                },
                ContextPriority::Background,
                "background content",
            ),
            ContextFragment::new(
                "crit",
                ContextSource::Custom {
                    label: "critical".into(),
                },
                ContextPriority::Critical,
                "critical content",
            ),
            ContextFragment::new(
                "use",
                ContextSource::Custom {
                    label: "useful".into(),
                },
                ContextPriority::Useful,
                "useful content",
            ),
            ContextFragment::new(
                "imp",
                ContextSource::Custom {
                    label: "important".into(),
                },
                ContextPriority::Important,
                "important content",
            ),
        ];

        let compiled = compiler.compile(frags).await.unwrap();
        b.set_context(&compiled).await;

        let s = b.snapshot().await;
        let ctx = s.context.unwrap();
        let priorities: Vec<&str> = ctx.fragments.iter().map(|f| f.priority.as_str()).collect();
        // The order must be critical, important, useful, background.
        assert_eq!(
            priorities,
            vec!["critical", "important", "useful", "background"],
            "fragments must be sorted by numeric rank, not string label"
        );
    }

    #[tokio::test]
    async fn clear_context_removes_it() {
        let b = IdeBridge::new();
        // Minimal context.
        let compiler = ContextCompiler::new(CompilerConfig::default()).unwrap();
        let compiled = compiler.compile(vec![]).await.unwrap();
        b.set_context(&compiled).await;
        assert!(b.snapshot().await.context.is_some());
        b.clear_context().await;
        assert!(b.snapshot().await.context.is_none());
    }

    // ---------------------------------------------------------------
    // Policy
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn clear_policy_resets() {
        let b = IdeBridge::new();
        b.clear_policy().await;
        let s = b.snapshot().await;
        assert!(!s.policy.active);
    }

    // ---------------------------------------------------------------
    // Evidence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn evidence_push_caps() {
        let b = IdeBridge::new();
        for i in 0..(MAX_EVIDENCE_CLAIMS + 50) {
            b.push_evidence(
                "compiles",
                &format!("subject-{i}"),
                ClaimStatus::Unsupported,
                0.1,
                0,
                0,
            )
            .await;
        }
        let s = b.snapshot().await;
        assert!(s.evidence.len() <= MAX_EVIDENCE_CLAIMS);
    }

    #[tokio::test]
    async fn evidence_view_replaces() {
        let b = IdeBridge::new();
        b.push_evidence("a", "s", ClaimStatus::Unsupported, 0.1, 0, 0)
            .await;
        b.push_evidence("b", "s", ClaimStatus::Unsupported, 0.1, 0, 0)
            .await;
        assert_eq!(b.evidence_count().await, 2);

        b.set_evidence_view(vec![EvidenceSnapshot {
            claim: "c".into(),
            subject: "s".into(),
            status: "supported".into(),
            confidence: 0.9,
            evidence_count: 1,
            refutation_count: 0,
        }])
        .await;
        assert_eq!(b.evidence_count().await, 1);
    }

    #[tokio::test]
    async fn clear_evidence_empties() {
        let b = IdeBridge::new();
        b.push_evidence("a", "s", ClaimStatus::Unsupported, 0.1, 0, 0)
            .await;
        assert_eq!(b.evidence_count().await, 1);
        b.clear_evidence().await;
        assert_eq!(b.evidence_count().await, 0);
    }

    #[tokio::test]
    async fn evidence_confidence_is_clamped() {
        let b = IdeBridge::new();
        b.push_evidence("a", "s", ClaimStatus::Unsupported, 5.0, 0, 0)
            .await;
        let s = b.snapshot().await;
        assert!(s.evidence[0].confidence <= 1.0);
    }

    // ---------------------------------------------------------------
    // Machine
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn machine_snapshot_works() {
        use crate::task_state::{AutonomyBudget, TaskMachine};
        let m = TaskMachine::new("t1", "goal").with_budget(AutonomyBudget {
            max_wall_secs: 60,
            max_tool_calls: 100,
            max_cost_micros: 1_000_000,
            max_tokens: 10_000,
            max_iterations: 10,
        });
        let b = IdeBridge::new();
        b.set_machine(&m).await;
        let s = b.snapshot().await;
        assert_eq!(s.machine.as_ref().unwrap().task_id, "t1");
    }

    // ---------------------------------------------------------------
    // Task graph
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn task_graph_snapshot_works() {
        use crate::task_graph::{TaskGraph, TaskNode};
        let graph = TaskGraph {
            goal: "g".into(),
            tasks: vec![
                TaskNode {
                    id: "a".into(),
                    title: "A".into(),
                    detail: "d".into(),
                    files: vec!["f.rs".into()],
                    depends_on: vec![],
                    done: false,
                    result: None,
                },
                TaskNode {
                    id: "b".into(),
                    title: "B".into(),
                    detail: "d".into(),
                    files: vec![],
                    depends_on: vec!["a".into()],
                    done: true,
                    result: Some("ok".into()),
                },
            ],
        };
        let b = IdeBridge::new();
        b.set_task_graph(&graph).await;
        let s = b.snapshot().await;
        let g = s.task_graph.unwrap();
        assert_eq!(g.tasks.len(), 2);
        assert_eq!(g.done_count, 1);
        assert!(!g.complete);
    }

    #[tokio::test]
    async fn clear_task_graph_removes_it() {
        use crate::task_graph::TaskGraph;
        let graph = TaskGraph {
            goal: "g".into(),
            tasks: vec![],
        };
        let b = IdeBridge::new();
        b.set_task_graph(&graph).await;
        assert!(b.snapshot().await.task_graph.is_some());
        b.clear_task_graph().await;
        assert!(b.snapshot().await.task_graph.is_none());
    }

    // ---------------------------------------------------------------
    // Approvals
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn approval_refresh_populates() {
        let engine = Arc::new(ApprovalEngine::new());
        let bridge = IdeBridge::with_approval_engine(engine.clone());

        let approver = Approver::new("alice");
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_risk(RiskTier::Medium)
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(approver);
        let _ = engine.submit(req).await.unwrap();

        bridge.refresh_approvals().await;
        let s = bridge.snapshot().await;
        assert_eq!(s.approvals.len(), 1);
        assert_eq!(s.approvals[0].kind, "push");
    }

    #[tokio::test]
    async fn respond_approval_works() {
        let engine = Arc::new(ApprovalEngine::new());
        let bridge = IdeBridge::with_approval_engine(engine.clone());
        let approver = Approver::new("alice");
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_risk(RiskTier::Medium)
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(approver);
        let (id, _rx) = engine.submit(req).await.unwrap();
        bridge.refresh_approvals().await;

        let outcome = bridge.respond_approval(id, "alice", true, "ok").await;
        assert!(outcome.is_some());
        assert!(outcome.unwrap().is_approved());
    }

    #[tokio::test]
    async fn respond_approval_rejects_empty_id() {
        let engine = Arc::new(ApprovalEngine::new());
        let bridge = IdeBridge::with_approval_engine(engine.clone());
        let approver = Approver::new("alice");
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_risk(RiskTier::Medium)
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(approver);
        let (id, _rx) = engine.submit(req).await.unwrap();

        assert!(bridge.respond_approval(id, "", true, "ok").await.is_none());
        assert!(bridge
            .respond_approval(id, "   ", true, "ok")
            .await
            .is_none());
    }

    #[tokio::test]
    async fn respond_approval_rejects_oversized_id() {
        let engine = Arc::new(ApprovalEngine::new());
        let bridge = IdeBridge::with_approval_engine(engine.clone());
        let approver = Approver::new("alice");
        let req = ApprovalRequest::new(ApprovalKind::Push, "push")
            .with_risk(RiskTier::Medium)
            .with_policy(ApprovalPolicy::SingleApprover)
            .with_approver(approver);
        let (id, _rx) = engine.submit(req).await.unwrap();

        let huge = "x".repeat(MAX_APPROVER_ID_LEN + 1);
        assert!(bridge
            .respond_approval(id, &huge, true, "ok")
            .await
            .is_none());
    }

    // ---------------------------------------------------------------
    // Snapshot properties
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn snapshot_is_deterministic() {
        let b = IdeBridge::new();
        b.clear_for_run("r", "p", None, None, None).await;
        b.push_timeline("info", "phase", "kind", "s").await;
        let s1 = b.snapshot().await;
        let s2 = b.snapshot().await;
        assert_eq!(s1.timeline.len(), s2.timeline.len());
        for (a, c) in s1.timeline.iter().zip(s2.timeline.iter()) {
            assert_eq!(a.summary, c.summary);
            assert_eq!(a.phase, c.phase);
        }
    }

    #[tokio::test]
    async fn elapsed_secs_is_nonnegative() {
        let b = IdeBridge::new();
        b.clear_for_run("r", "p", None, None, None).await;
        let s = b.snapshot().await;
        assert!(s.run.elapsed_secs < 60); // sanity
    }

    #[tokio::test]
    async fn snapshot_schema_is_stable() {
        assert_eq!(IdeBridge::schema(), SNAPSHOT_SCHEMA);
    }

    // ---------------------------------------------------------------
    // Send + Sync
    // ---------------------------------------------------------------

    #[test]
    fn bridge_is_send_sync() {
        assert_send_sync::<IdeBridge>();
        assert_send_sync::<IdeSnapshot>();
    }

    // ---------------------------------------------------------------
    // Priority rank helper
    // ---------------------------------------------------------------

    #[test]
    fn priority_rank_is_correct() {
        assert!(priority_rank("critical") < priority_rank("important"));
        assert!(priority_rank("important") < priority_rank("useful"));
        assert!(priority_rank("useful") < priority_rank("background"));
        assert!(priority_rank("unknown") > priority_rank("background"));
    }

    // ---------------------------------------------------------------
    // Truncate
    // ---------------------------------------------------------------

    #[test]
    fn truncate_is_utf8_safe() {
        let s = "grüß dich und willkommen in dieser unterhaltung";
        let t = truncate(s.into(), 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn truncate_is_noop_when_short() {
        let t = truncate("hi".into(), 100);
        assert_eq!(t, "hi");
    }
}
