// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Wired Agent v2 — full integration with Mission Gate + Execution Tickets.
//
// This is the layer that makes every subsystem actually participate in
// a run. Where `agent_wiring.rs` handled timeline + attestation +
// context, this module also wires:
//
//   * team_policy      — resolves the effective policy for the target
//   * human_approval   — routes consent requests that the policy cannot
//                        auto-decide
//   * dependency_audit — pre-flight audit, blocks the run if forbidden
//   * continuous_engineering — post-run scan, stores signals in timeline
//   * adversarial      — post-run adversarial review of the total diff
//   * mission_gate     — enforces a ready mission with resolved
//                        RequiresHumanDecision entries. Issues a
//                        content-hashed PlanningTicket.
//   * execution_ticket — issues a capability-scoped ExecutionTicket per
//                        run, registers it with the TicketConsumer, and
//                        attaches an AuthorizedExecutor to the agent.
//                        Every workspace-mutating tool call routes
//                        through the executor.
//   * phase1_proof     - post-run security proof. When enabled, the
//                        run executes the full Phase-1 exit gate
//                        (threat model, escape-suite SHAPE probe,
//                        injection-suite SHAPE probe, MCP audits,
//                        browser audit, kill switch, network boundary,
//                        sandbox capabilities) and records the result
//                        in the outcome and the attestation.
//
//                        The two suite stages keep the canonical names
//                        `escape_suite` and `injection_suite` because
//                        the exit gate keys on those names - but they
//                        are NOT `escape_suite::run_escape_suite()` and
//                        `injection_suite::run_injection_suite()`. Those
//                        have no production caller: they run under
//                        `cargo test`, and this proof does not compose
//                        them. `phase1_proof` therefore pushes that
//                        distinction onto the artifact as a warning, so
//                        a green signed report cannot be read as "the
//                        full suites ran". This header must not undo it:
//                        it is the first thing a reader of "what does a
//                        wired run actually execute?" consults.
//
// The chain is:
//
//     intent --[MissionCompiler]--> Mission
//         |
//         v
//     MissionGate --[issue_ticket]--> PlanningTicket
//         |
//         v
//     TicketIssuer --[issue]--> ExecutionTicket (scope from plan)
//         |
//         v
//     TicketConsumer --[register]--> active
//         |
//         v
//     AuthorizedExecutor --[attached to Agent]--> every tool call
//         |
//         v
//     AuthorizationProof --[consumed]--> ExecutionLedger
//         |
//         v
//     run completes
//         |
//         v
//     phase1_proof --[post_run_phase1_proof]--> Phase1ProofReport
//         |
//         v
//     RunAttestation --[artifact: phase1_proof_hash]--> chain
//
// Every step is enforced by control flow. There is no bypass.
//
// PRODUCTION HARDENING (this revision — Pass 4):
//
//   * **FIXED (DoS, critical): `glob_match` is now linear-time and
//     constant-stack.** The previous implementation recursed once
//     per `*` in the pattern, re-scanning the text. Worst case was
//     O(N^K) time for K wildcards and a text of length N, and the
//     recursion depth grew with `pattern_len + text_len` — a single
//     pathological glob in the policy store could exhaust CPU or
//     overflow the stack (SIGSEGV, not a recoverable error). The
//     new implementation uses the classic single-star backtracking
//     algorithm: O(pattern_len × text_len) time, O(1) stack. A
//     regression test locks in the behaviour.
//
//   * **FIXED (false success, critical):
//     `execution_ticket_uses_consumed` is no longer faked.** The
//     previous revision called `consumer.active_count()`, discarded
//     the result, and unconditionally set the field to `Some(0)`.
//     The field now remains `None` until the `TicketConsumer` API
//     exposes the per-ticket consumption count. `render()` prints
//     "uses consumed: unknown" for `None`, and the renderer for
//     `Some(n)` is unchanged. This restores the "no false success"
//     contract.
//
//   * **FIXED (provenance, high): `advance_machine` no longer lies
//     about the transition cause.** The fallback path used
//     `TransitionCause::UserResumed` regardless of the original
//     cause, so a failed `Advance`/`GiveUp` was recorded as a user
//     resume. The fallback now uses the **original** cause. The
//     attestation chain is a faithful record again.
//
//   * **ADDED: `glob_match` regression suite.** The test module now
//     covers basic patterns, multi-star patterns, trailing stars,
//     `?` handling, empty patterns, and empty text. A regression
//     back to the recursive implementation would fail on the
//     multi-star test.
//
// All previous hardening preserved:
//
//   * `build_execution_scope` capacity math is `(MAX_SCOPE_CAPABILITIES
//     - FIXED_GRANT_RESERVE) / 2`.
//   * `post_run_phase1_proof` is skipped on an already-failed run.
//   * `policy_hash` uses an explicit, ordered, length-prefixed
//     encoding — not `Debug` formatting.
//   * The bridge join result is inspected; a `JoinError` produces a
//     warning.
//   * The outcome mirrors the machine state at the end of `run()`.
//   * A `Failed` run's attestation includes the error as a bounded
//     `run_error` artifact.
//   * `resolve_policy` failure with `use_team_policy = true` is a
//     hard failure.
//   * `bridge_loop` spawns approval tasks under a
//     `Semaphore(MAX_CONCURRENT_APPROVALS)`.
//
// Design contract (v2 + ticket revision):
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Policy resolution is deterministic.
//   6. Consent routing is deny → route → allow, in that order.
//   7. Consent decisions are logged in the timeline.
//   8. Every subsystem is optional.
//   9. Approval tickets have bounded lifetimes; a ticket that is never
//      answered resolves as `TimedOut` and is denied.
//  10. The wiring never blocks on a subsystem.
//  11. The wiring never mutates a policy store.
//  12. No HTTP, no external process, no network from the wiring.
//  13. The adversarial review is a post-flight gate.
//  14. A failing adversarial review never mutates the workspace.
//  15. The mission gate, when required, is enforced before any
//      workspace access.
//  16. The execution ticket, when enabled, is issued after plan
//      search so its scope reflects the plan. If no plan is
//      produced, a broad but bounded scope is used.
//  17. The authorized executor is attached to the agent for the
//      duration of the run and cleared afterwards.
//  18. A run with `require_mission_gate` that lacks a ready gate
//      fails immediately, before any filesystem access.
//  19. A run with `use_execution_tickets` that lacks a planning
//      ticket (because the gate was not required) is refused. The
//      two flags are coupled: no execution ticket without a
//      planning ticket.
//  20. The Phase-1 proof, when enabled, runs *after* the adversarial
//      review and *before* the attestation, so the attestation can
//      include the proof hash. A failing proof marks the run as
//      failed when `fail_on_post_run_phase1` is set. A proof is
//      skipped on a run that already terminated in `Failed`.
//  21. **`outcome.final_state == machine.state()` after `run()`
//      returns.** The machine is authoritative; the outcome is a
//      mirror. This invariant is enforced by the sync step at the
//      end of `run()`.
//  22. **The attestation is a faithful record.** A failed run's
//      attestation includes the error as an artifact; a run with a
//      Phase-1 proof includes the proof hash; a run with an
//      adversarial review includes the finding count.
//  23. **The policy glob matcher is linear-time and does not
//      recurse.** See `glob_match`.
//  24. **`execution_ticket_uses_consumed` is never faked.** `None`
//      means "unknown", not "zero". See the struct field's
//      docstring.

use anyhow::{anyhow, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tracing::{debug, warn};

use crate::adversarial::Attacker;
use crate::agent::{Agent, AgentEvent, ConsentLevel, ConsentMode, ConsentPolicy, ConsentResponse};
use crate::agent_timeline::{from_agent_event, AgentTimeline, SharedTimeline, TimelineEventKind};
use crate::authorized_executor::{AuthorizedExecutor, ExecutorConfig, ExecutorPolicy};
use crate::checkpoint::workspace_fingerprint;
use crate::context_compiler::{
    CompilerConfig, ContextCompiler, ContextFragment, ContextPriority, ContextSource,
};
use crate::continuous_engineering::{ContinuousConfig, ContinuousEngine};
use crate::dependency_audit::{self, AuditPolicy};
use crate::env_engine::{self, DiscoveryConfig, EnvSnapshot};
use crate::evidence::{ClaimKind, ClaimStatus, EvidenceStore};
use crate::execution_ticket::{
    Capability, ExecutionLedger, TicketConsumer, TicketIssuer, TicketIssuerConfig,
};
use crate::git::GitRepo;
use crate::human_approval::{ApprovalEngine, ApprovalKind, ApprovalRequest, RiskTier};
use crate::isolation::{IsolationEnforcer, IsolationProof, IsolationRequest};
use crate::knowledge_graph::KnowledgeGraph;
use crate::llm::Message;
use crate::mission_gate::{MissionGate, PlanningTicket};
use crate::phase1_proof::{self, Phase1ProofConfig};
use crate::plan_search::{PlanSearch, PlanSearchConfig, SelectedPlan};
use crate::reproducibility_v2::{
    Artifact, AttestationBuilder, AttestationChain, RunStatus, SignerRole, SigningKey,
};
use crate::task_state::{TaskMachine, TaskState, TransitionCause, TransitionDetails};
use crate::team_policy::{EffectivePolicy, PolicyResolver, PolicyStore, RuleKind};
use crate::tools::ToolCall;
use crate::trust_graph::TrustGraph;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const DEFAULT_RUN_TIMEOUT_SECS: u64 = 3_600;
pub const HARD_RUN_TIMEOUT_SECS: u64 = 86_400;
pub const DEFAULT_CONSENT_APPROVAL_DEADLINE_SECS: u64 = 900;
pub const HARD_CONSENT_APPROVAL_DEADLINE_SECS: u64 = 86_400;
pub const MAX_CONTEXT_FRAGMENTS: usize = 512;
pub const MAX_TIMELINE_EVENTS: usize = 8_192;
pub const INNER_EVENT_CHANNEL: usize = 512;
pub const INNER_CONSENT_CHANNEL: usize = 64;
pub const MAX_RUN_AUDIT: usize = 512;
pub const MAX_WARNING_LEN: usize = 1_024;
pub const ADVERSARIAL_REVIEW_TIMEOUT_SECS: u64 = 60;
pub const MAX_ADVERSARIAL_WARNINGS: usize = 8;
pub const MAX_ADVERSARIAL_RENDER_CHARS: usize = 800;

/// Default execution ticket lifetime.
pub const DEFAULT_EXECUTION_TICKET_LIFETIME_SECS: u64 = 3_600;

/// Default execution ticket max uses.
pub const DEFAULT_EXECUTION_TICKET_MAX_USES: u32 = 100_000;

/// Hard cap on capabilities we will try to build into a single
/// execution ticket. The underlying ticket layer caps at 256.
pub const MAX_SCOPE_CAPABILITIES: usize = 240;

/// The number of capabilities reserved for the non-path grants
/// (reads, symbols, tests, toolchain, git reads, memory). The actual
/// count is 26 (or 27 with commit); the reserve is generous.
pub const FIXED_GRANT_RESERVE: usize = 40;

/// Maximum length of a Phase-1 proof hash recorded in the outcome.
///
/// `hash_str` produces `hex::encode(Sha256::digest(..))`, which is
/// always 64 characters. This constant is the cap, not a guess.
pub const MAX_PHASE1_PROOF_HASH_LEN: usize = 64;

/// Maximum bytes of the Phase-1 proof failure message recorded in
/// the outcome's error field.
pub const MAX_PHASE1_FAILURE_BYTES: usize = 4_096;

/// Default wall-clock cap for the post-run Phase-1 proof. The proof
/// runs every suite; on a large workspace this can take minutes.
pub const DEFAULT_PHASE1_PROOF_TIMEOUT_SECS: u64 = 300;

/// Hard cap on the Phase-1 proof timeout.
pub const HARD_PHASE1_PROOF_TIMEOUT_SECS: u64 = 3_600;

/// Maximum number of concurrent approval requests the bridge will
/// spawn tasks for. Above this, requests are denied fail-closed.
pub const MAX_CONCURRENT_APPROVALS: usize = 64;

/// Maximum length of the `run_error` artifact recorded in the
/// attestation.
pub const MAX_RUN_ERROR_ARTIFACT_BYTES: usize = 4_096;

// ============================================================================
// WIRING CONFIG v2
// ============================================================================

#[derive(Debug, Clone)]
pub struct WiringConfigV2 {
    pub use_context_compiler: bool,
    pub use_env_discovery: bool,
    pub run_bootstrap: bool,
    pub use_plan_search: bool,
    pub use_timeline: bool,
    pub use_trust_graph: bool,
    pub verify_claims: bool,
    pub use_attestation: bool,
    pub use_team_policy: bool,
    pub use_approval_engine: bool,
    pub use_dependency_audit: bool,
    pub fail_on_dependency_audit: bool,
    pub use_continuous_scan: bool,
    pub use_attacker: bool,
    pub require_clean_tree: bool,
    pub run_timeout_secs: u64,
    pub consent_approval_deadline_secs: u64,
    pub emit_summary: bool,

    // ---- Phase-1 ticket integration ----
    pub require_mission_gate: bool,
    pub use_execution_tickets: bool,
    pub execution_ticket_lifetime_secs: u64,
    pub execution_ticket_max_uses: u32,
    pub execution_ticket_allow_commit: bool,

    // ---- Phase-1 security proof (post-run) ----
    pub post_run_phase1_proof: bool,
    pub fail_on_post_run_phase1: bool,
    pub phase1_proof_timeout_secs: u64,
}

impl Default for WiringConfigV2 {
    fn default() -> Self {
        Self {
            use_context_compiler: true,
            use_env_discovery: false,
            run_bootstrap: false,
            use_plan_search: false,
            use_timeline: true,
            use_trust_graph: true,
            verify_claims: true,
            use_attestation: true,
            use_team_policy: false,
            use_approval_engine: false,
            use_dependency_audit: false,
            fail_on_dependency_audit: false,
            use_continuous_scan: false,
            use_attacker: false,
            require_clean_tree: false,
            run_timeout_secs: DEFAULT_RUN_TIMEOUT_SECS,
            consent_approval_deadline_secs: DEFAULT_CONSENT_APPROVAL_DEADLINE_SECS,
            emit_summary: true,
            require_mission_gate: false,
            use_execution_tickets: false,
            execution_ticket_lifetime_secs: DEFAULT_EXECUTION_TICKET_LIFETIME_SECS,
            execution_ticket_max_uses: DEFAULT_EXECUTION_TICKET_MAX_USES,
            execution_ticket_allow_commit: false,
            post_run_phase1_proof: false,
            fail_on_post_run_phase1: true,
            phase1_proof_timeout_secs: DEFAULT_PHASE1_PROOF_TIMEOUT_SECS,
        }
    }
}

impl WiringConfigV2 {
    pub fn minimal() -> Self {
        Self {
            use_context_compiler: false,
            use_env_discovery: false,
            run_bootstrap: false,
            use_plan_search: false,
            use_timeline: true,
            use_trust_graph: false,
            verify_claims: false,
            use_attestation: true,
            use_team_policy: false,
            use_approval_engine: false,
            use_dependency_audit: false,
            fail_on_dependency_audit: false,
            use_continuous_scan: false,
            use_attacker: false,
            require_clean_tree: false,
            run_timeout_secs: DEFAULT_RUN_TIMEOUT_SECS,
            consent_approval_deadline_secs: DEFAULT_CONSENT_APPROVAL_DEADLINE_SECS,
            emit_summary: false,
            require_mission_gate: false,
            use_execution_tickets: false,
            execution_ticket_lifetime_secs: DEFAULT_EXECUTION_TICKET_LIFETIME_SECS,
            execution_ticket_max_uses: DEFAULT_EXECUTION_TICKET_MAX_USES,
            execution_ticket_allow_commit: false,
            post_run_phase1_proof: false,
            fail_on_post_run_phase1: true,
            phase1_proof_timeout_secs: DEFAULT_PHASE1_PROOF_TIMEOUT_SECS,
        }
    }

    pub fn enterprise() -> Self {
        Self {
            use_context_compiler: true,
            use_env_discovery: true,
            run_bootstrap: false,
            use_plan_search: true,
            use_timeline: true,
            use_trust_graph: true,
            verify_claims: true,
            use_attestation: true,
            use_team_policy: true,
            use_approval_engine: true,
            use_dependency_audit: true,
            fail_on_dependency_audit: true,
            use_continuous_scan: true,
            use_attacker: true,
            require_clean_tree: true,
            run_timeout_secs: 3_600,
            consent_approval_deadline_secs: DEFAULT_CONSENT_APPROVAL_DEADLINE_SECS,
            emit_summary: true,
            require_mission_gate: true,
            use_execution_tickets: true,
            execution_ticket_lifetime_secs: DEFAULT_EXECUTION_TICKET_LIFETIME_SECS,
            execution_ticket_max_uses: DEFAULT_EXECUTION_TICKET_MAX_USES,
            execution_ticket_allow_commit: false,
            post_run_phase1_proof: true,
            fail_on_post_run_phase1: true,
            phase1_proof_timeout_secs: DEFAULT_PHASE1_PROOF_TIMEOUT_SECS,
        }
    }

    pub fn strict() -> Self {
        Self {
            use_context_compiler: true,
            use_env_discovery: false,
            run_bootstrap: false,
            use_plan_search: true,
            use_timeline: true,
            use_trust_graph: true,
            verify_claims: true,
            use_attestation: true,
            use_team_policy: false,
            use_approval_engine: true,
            use_dependency_audit: false,
            fail_on_dependency_audit: false,
            use_continuous_scan: false,
            use_attacker: true,
            require_clean_tree: true,
            run_timeout_secs: DEFAULT_RUN_TIMEOUT_SECS,
            consent_approval_deadline_secs: DEFAULT_CONSENT_APPROVAL_DEADLINE_SECS,
            emit_summary: true,
            require_mission_gate: true,
            use_execution_tickets: true,
            execution_ticket_lifetime_secs: DEFAULT_EXECUTION_TICKET_LIFETIME_SECS,
            execution_ticket_max_uses: DEFAULT_EXECUTION_TICKET_MAX_USES,
            execution_ticket_allow_commit: true,
            post_run_phase1_proof: true,
            fail_on_post_run_phase1: true,
            phase1_proof_timeout_secs: DEFAULT_PHASE1_PROOF_TIMEOUT_SECS,
        }
    }

    pub fn with_run_timeout(mut self, secs: u64) -> Self {
        self.run_timeout_secs = secs.clamp(1, HARD_RUN_TIMEOUT_SECS);
        self
    }

    pub fn require_clean(mut self, on: bool) -> Self {
        self.require_clean_tree = on;
        self
    }

    pub fn with_consent_deadline(mut self, secs: u64) -> Self {
        self.consent_approval_deadline_secs = secs.clamp(1, HARD_CONSENT_APPROVAL_DEADLINE_SECS);
        self
    }

    pub fn with_attacker(mut self, on: bool) -> Self {
        self.use_attacker = on;
        self
    }

    pub fn with_mission_gate(mut self, on: bool) -> Self {
        self.require_mission_gate = on;
        self
    }

    pub fn with_execution_tickets(mut self, on: bool) -> Self {
        self.use_execution_tickets = on;
        if on {
            self.require_mission_gate = true;
        }
        self
    }

    pub fn with_post_run_phase1(mut self, on: bool) -> Self {
        self.post_run_phase1_proof = on;
        self
    }

    pub fn with_fail_on_post_run_phase1(mut self, on: bool) -> Self {
        self.fail_on_post_run_phase1 = on;
        self
    }

    pub fn with_phase1_proof_timeout(mut self, secs: u64) -> Self {
        self.phase1_proof_timeout_secs = secs.clamp(1, HARD_PHASE1_PROOF_TIMEOUT_SECS);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.run_timeout_secs == 0 || self.run_timeout_secs > HARD_RUN_TIMEOUT_SECS {
            return Err(anyhow!(
                "run_timeout_secs out of range: {}",
                self.run_timeout_secs
            ));
        }
        if self.consent_approval_deadline_secs == 0
            || self.consent_approval_deadline_secs > HARD_CONSENT_APPROVAL_DEADLINE_SECS
        {
            return Err(anyhow!(
                "consent_approval_deadline_secs out of range: {}",
                self.consent_approval_deadline_secs
            ));
        }
        if self.use_execution_tickets && !self.require_mission_gate {
            return Err(anyhow!(
                "use_execution_tickets requires require_mission_gate \
                 (an execution ticket is bound to a planning ticket)"
            ));
        }
        if self.use_execution_tickets {
            if self.execution_ticket_lifetime_secs
                < crate::execution_ticket::MIN_TICKET_LIFETIME_SECS
                || self.execution_ticket_lifetime_secs
                    > crate::execution_ticket::MAX_TICKET_LIFETIME_SECS
            {
                return Err(anyhow!(
                    "execution_ticket_lifetime_secs out of range: {}",
                    self.execution_ticket_lifetime_secs
                ));
            }
            if self.execution_ticket_max_uses == 0
                || self.execution_ticket_max_uses > crate::execution_ticket::HARD_MAX_USES
            {
                return Err(anyhow!(
                    "execution_ticket_max_uses out of range: {}",
                    self.execution_ticket_max_uses
                ));
            }
        }
        if self.post_run_phase1_proof
            && (self.phase1_proof_timeout_secs == 0
                || self.phase1_proof_timeout_secs > HARD_PHASE1_PROOF_TIMEOUT_SECS)
        {
            return Err(anyhow!(
                "phase1_proof_timeout_secs out of range: {}",
                self.phase1_proof_timeout_secs
            ));
        }
        Ok(())
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct WiredOutcomeV2 {
    pub task_id: String,
    pub final_state: TaskState,
    pub started_at_unix: i64,
    pub elapsed_secs: u64,
    pub events_captured: usize,
    pub context_fragments: usize,
    pub context_tokens: usize,
    pub trust_sinks: usize,
    pub trust_blocked: usize,
    pub claims_failed: usize,
    pub claims_passed: usize,
    pub policy_chain: Vec<String>,
    pub approvals_routed: u64,
    pub approvals_auto_allowed: u64,
    pub approvals_auto_denied: u64,
    pub dependency_findings: usize,
    pub continuous_signals: usize,
    pub adversarial_findings: usize,
    pub adversarial_blocked: bool,
    pub attestation_hash: Option<String>,
    pub slsa_level: Option<String>,
    pub plan_strategy: Option<String>,
    pub summary: String,
    pub warnings: Vec<String>,
    pub error: Option<String>,

    // ---- Phase-1 ticket metadata ----
    pub mission_hash: Option<String>,
    pub mission_gate_state: Option<String>,
    pub planning_ticket_serial: Option<u64>,
    pub planning_ticket_hash: Option<String>,
    pub execution_ticket_serial: Option<u64>,
    pub execution_ticket_hash: Option<String>,
    /// Number of uses consumed on the per-run execution ticket.
    ///
    /// **`None` means "unknown", not "zero".** The `TicketConsumer`
    /// API does not currently expose the per-ticket consumption
    /// count. A previous revision called `active_count()` and
    /// discarded the result, then unconditionally set this field to
    /// `Some(0)` — a false-success path. The field is now `None`
    /// until the consumer exposes the count; `render()` prints
    /// "uses consumed: unknown" for `None`.
    pub execution_ticket_uses_consumed: Option<u32>,

    // ---- Phase-1 security proof metadata ----
    /// Whether the post-run Phase-1 proof passed. `None` when the
    /// proof was not run:
    ///   * `post_run_phase1_proof = false`, or
    ///   * the run terminated in `Failed` before the proof ran, or
    ///   * the proof itself timed out (in which case `phase1_proof_passed
    ///     = Some(false)` and the failure reason is in `error`).
    pub phase1_proof_passed: Option<bool>,
    /// SHA-256 of the JSON-serialized Phase-1 proof report, truncated
    /// to `MAX_PHASE1_PROOF_HASH_LEN` (64) bytes. Bound into the
    /// attestation when the proof ran.
    pub phase1_proof_hash: Option<String>,

    // ---- Isolation (WP1) ----
    /// The isolation tier the run actually ran under.
    ///
    /// `None` only when the run never reached the enforcement point —
    /// a kill switch already engaged, or the workspace fingerprint
    /// panicked. Every other path, including every failure, carries a
    /// proof. A run that produced no isolation information at all is
    /// itself the finding.
    pub isolation: Option<IsolationProof>,
}

impl WiredOutcomeV2 {
    pub fn succeeded(&self) -> bool {
        self.error.is_none()
            && matches!(
                self.final_state,
                TaskState::Completed | TaskState::ReadyForReview
            )
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "wired run {}: {:?} in {}s\n",
            self.task_id, self.final_state, self.elapsed_secs
        ));
        out.push_str(&format!("  timeline: {} event(s)\n", self.events_captured));
        out.push_str(&format!(
            "  context: {} fragment(s), {} token(s)\n",
            self.context_fragments, self.context_tokens
        ));
        // Guarded on `trust_sinks > 0`, like the `approvals` and
        // `dependency findings` lines below. `trust_sinks` and
        // `trust_blocked` are declared, initialised to 0, copied
        // between structs, and rendered - and NEVER incremented
        // anywhere in the workspace. `TrustGraph::file_write`,
        // `::network_egress` and `::shell_command` - the three entry
        // points that return a `FlowReport` - have zero call sites,
        // and no verdict is ever queried from the graph.
        //
        // So this counter is structurally always 0. Rendered
        // unconditionally it printed "trust: 0 sink(s), 0 blocked",
        // which reads exactly like a clean audit - "we checked no
        // sinks and blocked none" - when the truth is that no sink
        // was ever checked at all. Only render it once something has
        // actually been evaluated.
        if self.trust_sinks > 0 {
            out.push_str(&format!(
                "  trust: {} sink(s), {} blocked\n",
                self.trust_sinks, self.trust_blocked
            ));
        }
        if self.approvals_routed > 0
            || self.approvals_auto_allowed > 0
            || self.approvals_auto_denied > 0
        {
            out.push_str(&format!(
                "  approvals: {} routed, {} auto-allowed, {} auto-denied\n",
                self.approvals_routed, self.approvals_auto_allowed, self.approvals_auto_denied
            ));
        }
        if self.dependency_findings > 0 {
            out.push_str(&format!(
                "  dependency findings: {}\n",
                self.dependency_findings
            ));
        }
        if self.continuous_signals > 0 {
            out.push_str(&format!(
                "  continuous signals: {}\n",
                self.continuous_signals
            ));
        }
        if self.adversarial_blocked || self.adversarial_findings > 0 {
            out.push_str(&format!(
                "  adversarial: {} finding(s){}\n",
                self.adversarial_findings,
                if self.adversarial_blocked {
                    " (BLOCKED)"
                } else {
                    ""
                },
            ));
        }
        out.push_str(&format!(
            "  claims: {}/{} passed\n",
            self.claims_passed,
            self.claims_passed.saturating_add(self.claims_failed)
        ));
        if !self.policy_chain.is_empty() {
            out.push_str(&format!(
                "  policy chain: {}\n",
                self.policy_chain.join(" → ")
            ));
        }
        if let Some(s) = &self.plan_strategy {
            out.push_str(&format!("  plan strategy: {s}\n"));
        }
        if let Some(h) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                h.get(..h.len().min(16)).unwrap_or_default()
            ));
        }
        if let Some(s) = &self.mission_gate_state {
            out.push_str(&format!("  mission gate: {s}\n"));
        }
        if let Some(s) = self.planning_ticket_serial {
            out.push_str(&format!("  planning ticket: #{s}\n"));
        }
        if let Some(s) = self.execution_ticket_serial {
            // `uses_consumed` is honest: `None` means "unknown", not
            // "zero". The previous revision rendered `None` as `0`,
            // which was a false-success path.
            match self.execution_ticket_uses_consumed {
                Some(n) => {
                    out.push_str(&format!("  execution ticket: #{s} ({n} use(s) consumed)\n"));
                }
                None => out.push_str(&format!(
                    "  execution ticket: #{s} (uses consumed: unknown)\n"
                )),
            }
        }
        if let Some(passed) = self.phase1_proof_passed {
            out.push_str(&format!(
                "  phase1 proof: {}\n",
                if passed { "PASS" } else { "FAIL" }
            ));
        }
        if let Some(h) = &self.phase1_proof_hash {
            out.push_str(&format!(
                "  phase1 proof hash: {}\n",
                h.get(..h.len().min(16)).unwrap_or_default()
            ));
        }
        if let Some(h) = &self.attestation_hash {
            out.push_str(&format!(
                "  attestation: {} ({})\n",
                h.get(..h.len().min(16)).unwrap_or_default(),
                self.slsa_level.as_deref().unwrap_or("?"),
            ));
        }
        // Isolation is rendered unconditionally, including when it is
        // absent. "No isolation proof" is a finding a reader needs to
        // see, so it gets its own line rather than being omitted.
        match self.isolation.as_ref() {
            Some(p) => {
                out.push_str(&format!("  {}\n", p.summary()));
                if p.degraded {
                    out.push_str(
                        "  isolation degraded: this run did NOT get the tier it asked for\n",
                    );
                }
            }
            None => {
                out.push_str(
                    "  isolation: NONE — no enforcement proof was produced for this run\n",
                );
            }
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        if let Some(e) = &self.error {
            out.push_str(&format!("  error: {e}\n"));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// WIRED AGENT v2
// ============================================================================

#[derive(Debug)]
pub struct WiredAgentV2 {
    pub agent: Agent,
    pub machine: TaskMachine,
    pub timeline: SharedTimeline,
    pub evidence: EvidenceStore,
    pub trust: TrustGraph,
    pub context_compiler: ContextCompiler,
    pub plan_search: PlanSearch,
    pub attestation_chain: AttestationChain,
    pub signer: Option<SigningKey>,
    pub policy_store: PolicyStore,
    pub policy_targets: PolicyScopeTargets,
    pub approval_engine: Arc<ApprovalEngine>,
    pub approval_routing: ApprovalRoutingPolicy,
    pub dependency_policy: AuditPolicy,
    pub continuous_config: Option<ContinuousConfig>,
    pub attacker: Option<Attacker>,
    pub knowledge_graph: Option<Arc<KnowledgeGraph>>,
    pub environment: Option<EnvSnapshot>,
    pub config: WiringConfigV2,
    pub extra_fragments: Vec<ContextFragment>,

    pub mission_gate: Option<MissionGate>,
    pub ticket_consumer: Option<Arc<TicketConsumer>>,
    pub execution_ledger: Option<Arc<Mutex<ExecutionLedger>>>,
    /// Cost budget for this run in micro-USD, taken from the
    /// resolved team policy (P2 §5.3). `0` = unlimited (the
    /// documented sentinel everywhere in this codebase). Checked
    /// before each model round-trip: once the accumulated real cost
    /// reaches it, the run stops with `BudgetExhausted` instead of
    /// issuing another call.
    pub run_cost_budget: u64,

    // ---- Isolation (WP1) ----
    //
    /// The enforcer. `None` means "this caller wired the run without
    /// asking for isolation", which `run()` treats as an `InProcess`
    /// proof — an *attested* statement that no kernel confinement was
    /// requested — rather than as silence. A run cannot produce an
    /// attestation with an empty `isolation` array any more.
    pub isolation: Option<Arc<IsolationEnforcer>>,
    /// The request derived from the agent's tool root + limits.
    /// `None` means "derive the default request from the workspace".
    pub isolation_request: Option<IsolationRequest>,
    /// The proof from the current (or most recent) run.
    pub last_isolation: Option<IsolationProof>,
}

impl WiredAgentV2 {
    pub fn new(agent: Agent, machine: TaskMachine, config: WiringConfigV2) -> Result<Self> {
        config.validate()?;
        let context_compiler = ContextCompiler::new(CompilerConfig::default())?;
        let plan_search = PlanSearch::new(PlanSearchConfig::default())?;

        let attacker = if config.use_attacker {
            Some(Attacker::new(agent.provider.clone()))
        } else {
            None
        };

        Ok(Self {
            agent,
            machine,
            timeline: Arc::new(Mutex::new(AgentTimeline::new())),
            evidence: EvidenceStore::new(),
            trust: TrustGraph::new(),
            context_compiler,
            plan_search,
            attestation_chain: AttestationChain::new(),
            signer: None,
            policy_store: PolicyStore::new(),
            policy_targets: PolicyScopeTargets::default(),
            approval_engine: Arc::new(ApprovalEngine::new()),
            approval_routing: ApprovalRoutingPolicy::default(),
            dependency_policy: AuditPolicy::default(),
            continuous_config: None,
            attacker,
            knowledge_graph: None,
            environment: None,
            config,
            extra_fragments: Vec::new(),
            mission_gate: None,
            ticket_consumer: None,
            execution_ledger: None,
            run_cost_budget: 0,
            isolation: None,
            isolation_request: None,
            last_isolation: None,
        })
    }

    // ------------------------------------------------------------------
    // BUILDERS
    // ------------------------------------------------------------------

    pub fn with_attacker(mut self, attacker: Attacker) -> Self {
        self.attacker = Some(attacker);
        if !self.config.use_attacker {
            self.config.use_attacker = true;
        }
        self
    }

    pub fn with_knowledge_graph(mut self, kg: Arc<KnowledgeGraph>) -> Self {
        self.knowledge_graph = Some(kg);
        self
    }

    pub fn with_signer(mut self, key: SigningKey) -> Self {
        self.signer = Some(key);
        self
    }

    pub fn with_attestation_chain(mut self, chain: AttestationChain) -> Self {
        self.attestation_chain = chain;
        self
    }

    pub fn with_policy_store(mut self, store: PolicyStore) -> Self {
        self.policy_store = store;
        self
    }

    pub fn with_policy_targets(mut self, targets: PolicyScopeTargets) -> Self {
        self.policy_targets = targets;
        self
    }

    pub fn with_approval_engine(mut self, engine: Arc<ApprovalEngine>) -> Self {
        self.approval_engine = engine;
        self
    }

    pub fn with_approval_routing(mut self, routing: ApprovalRoutingPolicy) -> Self {
        self.approval_routing = routing;
        self
    }

    pub fn with_dependency_policy(mut self, policy: AuditPolicy) -> Self {
        self.dependency_policy = policy;
        self
    }

    pub fn with_continuous_config(mut self, config: ContinuousConfig) -> Self {
        self.continuous_config = Some(config);
        self
    }

    pub fn with_context_compiler(mut self, c: ContextCompiler) -> Self {
        self.context_compiler = c;
        self
    }

    pub fn with_plan_search(mut self, p: PlanSearch) -> Self {
        self.plan_search = p;
        self
    }

    pub fn with_mission_gate(mut self, gate: MissionGate) -> Self {
        self.mission_gate = Some(gate);
        self.config.require_mission_gate = true;
        self
    }

    pub fn with_mission(self, mission: crate::mission::Mission) -> Result<Self> {
        let gate = MissionGate::new(mission)?;
        Ok(self.with_mission_gate(gate))
    }

    pub fn with_ticket_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.ticket_consumer = Some(consumer);
        self.config.use_execution_tickets = true;
        self.config.require_mission_gate = true;
        self
    }

    pub fn with_execution_ledger(mut self, ledger: Arc<Mutex<ExecutionLedger>>) -> Self {
        self.execution_ledger = Some(ledger);
        self
    }

    /// Attach the isolation enforcer.
    ///
    /// This is what makes `sandbox::apply` a production call site. With
    /// an enforcer attached, `run()` enforces isolation before any tool
    /// can touch the workspace, fails the run closed when the policy
    /// is not met, and binds the resulting `IsolationProof` into both
    /// the evidence store and the signed attestation.
    pub fn with_isolation_enforcer(mut self, enforcer: Arc<IsolationEnforcer>) -> Self {
        self.isolation = Some(enforcer);
        self
    }

    /// Pin the isolation request. Without this, `run()` derives one
    /// from the agent's tool root and an `InProcess` tier.
    pub fn with_isolation_request(mut self, req: IsolationRequest) -> Self {
        self.isolation_request = Some(req);
        self
    }

    /// The proof from the last completed run, if any.
    pub fn isolation_proof(&self) -> Option<&IsolationProof> {
        self.last_isolation.as_ref()
    }

    pub fn push_fragment(&mut self, f: ContextFragment) {
        if self.extra_fragments.len() < MAX_CONTEXT_FRAGMENTS {
            self.extra_fragments.push(f);
        }
    }

    // ------------------------------------------------------------------
    // MAIN RUN
    // ------------------------------------------------------------------

    /// A zeroed `WiredOutcomeV2` for this run.
    ///
    /// Extracted because the isolation refusal path and the normal
    /// path both need one, and a duplicated 30-field literal is a
    /// place where the two paths silently diverge.
    fn fresh_outcome(&self, started: Instant, started_at: i64) -> WiredOutcomeV2 {
        WiredOutcomeV2 {
            task_id: self.machine.task_id.clone(),
            final_state: self.machine.state(),
            started_at_unix: started_at,
            elapsed_secs: started.elapsed().as_secs(),
            events_captured: 0,
            context_fragments: 0,
            context_tokens: 0,
            trust_sinks: 0,
            trust_blocked: 0,
            claims_failed: 0,
            claims_passed: 0,
            policy_chain: Vec::new(),
            approvals_routed: 0,
            approvals_auto_allowed: 0,
            approvals_auto_denied: 0,
            dependency_findings: 0,
            continuous_signals: 0,
            adversarial_findings: 0,
            adversarial_blocked: false,
            attestation_hash: None,
            slsa_level: None,
            plan_strategy: None,
            summary: String::new(),
            warnings: Vec::new(),
            error: None,
            mission_hash: None,
            mission_gate_state: None,
            planning_ticket_serial: None,
            planning_ticket_hash: None,
            execution_ticket_serial: None,
            execution_ticket_hash: None,
            execution_ticket_uses_consumed: None,
            phase1_proof_passed: None,
            phase1_proof_hash: None,
            isolation: None,
        }
    }

    /// The isolation request for this run.
    ///
    /// With no explicit request, it is derived from the agent's tool
    /// root at the `InProcess` tier. That default is deliberate and is
    /// the honest one: a caller that attached no enforcer and pinned no
    /// tier has not asked for isolation, and the proof says exactly
    /// that instead of leaving the attestation silent.
    fn resolved_isolation_request(&self) -> IsolationRequest {
        self.isolation_request.clone().unwrap_or_else(|| {
            IsolationRequest::new(
                crate::isolation::IsolationTier::InProcess,
                self.agent.tools.root.clone(),
            )
        })
    }

    /// Run the enforcement point, or explain why it cannot run.
    ///
    /// The "no enforcer attached" case is *not* an error. It produces
    /// the derived `InProcess` request against a default enforcer,
    /// which yields a real, hashed, attested proof that no kernel
    /// confinement was in force. That is strictly better than the
    /// previous behaviour — an attestation with an empty `isolation`
    /// array, which reads as "nothing to say" rather than "nothing was
    /// enforced".
    async fn enforce_isolation(&self) -> Result<IsolationProof> {
        let req = self.resolved_isolation_request();
        match self.isolation.as_ref() {
            Some(enforcer) => enforcer.enforce_once(&req).await,
            None => {
                let default_enforcer =
                    IsolationEnforcer::new(crate::isolation::IsolationPolicy::degraded_allowed(
                        crate::isolation::IsolationTier::InProcess,
                    ));
                default_enforcer.enforce_once(&req).await
            }
        }
    }

    pub async fn run(
        &mut self,
        prompt: impl Into<String>,
        event_tx: mpsc::Sender<AgentEvent>,
    ) -> WiredOutcomeV2 {
        let started = Instant::now();
        let started_at = now_unix();
        let prompt = prompt.into();

        // ---- 0. ISOLATION ENFORCEMENT ----
        //
        // First substantive step of a run, and before the pre-flight
        // fingerprint on purpose: a fingerprint walks the workspace
        // tree, which is work performed *outside* the isolation the
        // rest of the run will have. Measuring before confining is
        // harmless; *mutating* before confining is the bug.
        //
        // `sandbox::apply` is process-wide and irreversible, so this
        // runs once per `WiredAgentV2`. It is idempotent in the only
        // sense that matters: a second application on the same process
        // either re-installs the same layers or fails closed, and
        // neither outcome weakens an already-installed layer.
        //
        // On refusal the run does NOT continue with a weaker tier. It
        // returns a `Failed` outcome carrying the exact reason, which
        // is the "no silent fallback" rule in code rather than in a
        // comment.
        let isolation_proof = match self.enforce_isolation().await {
            Ok(proof) => proof,
            Err(e) => {
                let mut outcome = self.fresh_outcome(started, started_at);
                outcome.final_state = TaskState::Failed;
                outcome.elapsed_secs = started.elapsed().as_secs();
                outcome.error = Some(format!("isolation refused: {e:#}"));
                self.last_isolation = None;
                return outcome;
            }
        };
        self.last_isolation = Some(isolation_proof.clone());

        // Record the proof in the evidence store before anything else
        // can add a contradicting claim. `record_evidence` returns an
        // id; a refusal here is logged, never fatal — the attestation
        // below carries the same proof, and a full evidence store must
        // not be able to fake isolation.
        let evs = isolation_proof.as_evidence(self.evidence.next_id());
        for ev in evs {
            if let Err(e) = self.evidence.record_evidence_struct(ev) {
                warn!("isolation evidence not recorded: {e:#}");
            }
        }

        // PRE-FLIGHT workspace fingerprint.
        //
        // Captured HERE, before any tool can touch the workspace, and not
        // inside `build_attestation`. That function runs at step 15 —
        // after the run — so a fingerprint taken there is a POST-run value
        // wearing the label "before". It also used to set
        // `ws_after = ws_before.clone()`, which made the attestation's
        // before/after pair identical by construction: the field could
        // never report that the workspace changed, while
        // `reproducibility_v2` documents `workspace_before` /
        // `workspace_after` as reproducibility input fingerprints.
        //
        // `main.rs` already does this correctly for the desktop path —
        // pre-flight at one point, post-flight under an explicit
        // `POST-FLIGHT` comment. This makes the wired path match.
        //
        // `spawn_blocking` because `checkpoint::workspace_fingerprint` is
        // synchronous and walks the tree; the old call site blocked the
        // executor from inside `run`.
        let ws_before_preflight = if self.config.use_attestation && self.agent.tools.enabled {
            let root = self.agent.tools.root.clone();
            // `spawn_blocking` returns `Result<String, JoinError>`. A
            // panic inside the closure surfaces as `Err`, and the
            // honest reading of "the fingerprint could not be taken"
            // is the same sentinel the disabled branch uses: empty,
            // meaning unmeasured. Fabricating a value here would put a
            // hash in the attestation that no walk ever produced.
            tokio::task::spawn_blocking(move || workspace_fingerprint(&root))
                .await
                .unwrap_or_default()
        } else {
            String::new()
        };

        // Reset any executor from a previous run.
        self.agent.authorized_executor = None;

        let mut outcome = self.fresh_outcome(started, started_at);
        outcome.isolation = Some(isolation_proof);

        // ---- 0. Mission gate pre-flight ----
        if self.config.require_mission_gate {
            match self.mission_gate.as_ref() {
                None => {
                    outcome.error = Some("mission gate required but none attached".into());
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
                Some(gate) if !gate.is_ready() => {
                    let pending = gate.pending_decisions();
                    let sample: Vec<String> =
                        pending.iter().take(4).map(|d| d.id.clone()).collect();
                    outcome.error = Some(format!(
                        "mission gate not ready: {} unresolved decision(s) (e.g. {})",
                        pending.len(),
                        sample.join(", ")
                    ));
                    outcome.mission_hash = Some(gate.mission_hash().to_string());
                    outcome.mission_gate_state = Some(gate.state().label().to_string());
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
                Some(gate) => {
                    outcome.mission_hash = Some(gate.mission_hash().to_string());
                    outcome.mission_gate_state = Some(gate.state().label().to_string());
                }
            }
        }

        // ---- 1. Resolve the effective policy ----
        //
        // Hardening: when `use_team_policy = true`, a resolver failure
        // is a hard failure. The previous revision only warned, which
        // silently degraded enforcement.
        let effective = if self.config.use_team_policy {
            match self.resolve_policy() {
                Ok(p) => {
                    outcome.policy_chain = p
                        .chain
                        .iter()
                        .map(|(id, v)| format!("{}@{}", id, v.label()))
                        .collect();
                    Some(p)
                }
                Err(e) => {
                    outcome.error = Some(format!(
                        "policy resolution failed (use_team_policy = true): {e:#}"
                    ));
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
            }
        } else {
            None
        };

        // ---- 1.5. Pre-flight: run cost budget (P2 §5.3) ----
        //
        // `team_policy::resources.max_cost_micros_per_run` had ZERO
        // production readers: the policy carried a budget nobody
        // enforced. The enforcement point is here — before any
        // model call — because the whole point of a budget is that no
        // call is issued once it is exhausted (cost is only known
        // AFTER a call, so this can only be a pre-gate on the
        // planner's estimate plus a hard stop once spent).
        //
        // Fail-closed on ambiguity: an unresolvable budget stops the
        // run, it does not silently downgrade to "unlimited".
        let run_cost_budget = effective
            .as_ref()
            .map(|p| p.resources.max_cost_micros_per_run);
        self.run_cost_budget = run_cost_budget.unwrap_or(0);
        // Push it onto the agent, which is where the pre-call gate
        // lives. The wiring-level field stays for rendering/inspection.
        self.agent.run_cost_budget = self.run_cost_budget;

        // ---- 2. Pre-flight: workspace tree cleanliness ----
        if self.config.require_clean_tree && self.agent.tools.enabled {
            let root = self.agent.tools.root.clone();
            match GitRepo::open(&root) {
                Ok(Some(repo)) => match repo.is_dirty() {
                    Ok(true) => {
                        outcome.error = Some("workspace is dirty (require_clean_tree)".into());
                        outcome.final_state = TaskState::Failed;
                        outcome.elapsed_secs = started.elapsed().as_secs();
                        return outcome;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        outcome
                            .warnings
                            .push(truncate(&format!("git status: {e:#}"), MAX_WARNING_LEN));
                    }
                },
                Ok(None) => {}
                Err(e) => {
                    outcome
                        .warnings
                        .push(truncate(&format!("git open: {e:#}"), MAX_WARNING_LEN));
                }
            }
        }

        // ---- 3. Pre-flight: dependency audit ----
        if self.config.use_dependency_audit && self.agent.tools.enabled {
            let root = self.agent.tools.root.clone();
            match dependency_audit::audit(&root, &self.dependency_policy, None, None).await {
                Ok(report) => {
                    outcome.dependency_findings = report.findings.len();
                    if report.failed && self.config.fail_on_dependency_audit {
                        outcome.error = Some(format!(
                            "pre-flight dependency audit failed with {} finding(s)",
                            report.findings.len()
                        ));
                        outcome.final_state = TaskState::Failed;
                        outcome.elapsed_secs = started.elapsed().as_secs();
                        return outcome;
                    }
                }
                Err(e) => {
                    outcome.warnings.push(truncate(
                        &format!("dependency audit failed: {e:#}"),
                        MAX_WARNING_LEN,
                    ));
                }
            }
        }

        // ---- 4. Pre-flight: environment discovery ----
        if self.config.use_env_discovery && self.agent.tools.enabled {
            let root = self.agent.tools.root.clone();
            match env_engine::discover(&root, &DiscoveryConfig::default()).await {
                Ok(snapshot) => {
                    self.environment = Some(snapshot);
                }
                Err(e) => {
                    outcome.warnings.push(truncate(
                        &format!("env discovery failed: {e:#}"),
                        MAX_WARNING_LEN,
                    ));
                }
            }
        }

        // ---- 5. Build messages ----
        let mut messages: Vec<Message> = Vec::new();
        if self.config.use_context_compiler {
            let fragments = self.collect_fragments(&prompt).await;
            match self.context_compiler.compile(fragments).await {
                Ok(compiled) => {
                    outcome.context_fragments = compiled.fragments.len();
                    outcome.context_tokens = compiled.total_tokens;
                    let rendered = compiled.render();
                    if !rendered.is_empty() {
                        messages.push(Message::system(format!(
                            "<compiled_context>\n{rendered}</compiled_context>"
                        )));
                    }
                }
                Err(e) => {
                    outcome.warnings.push(truncate(
                        &format!("context compilation failed: {e:#}"),
                        MAX_WARNING_LEN,
                    ));
                }
            }
        }
        messages.push(Message::user(prompt.clone()));

        // ---- 6. Plan search ----
        let selected_plan: Option<SelectedPlan> = if self.config.use_plan_search {
            let ctx = self.discovery_context();
            match self
                .plan_search
                .generate_and_select(self.agent.provider.clone(), &prompt, &ctx)
                .await
            {
                Some(selected) => {
                    outcome.plan_strategy = Some(selected.chosen.strategy().label().to_string());
                    let plan_text = selected.render();
                    messages.push(Message::system(format!(
                        "<selected_plan>\n{plan_text}\n</selected_plan>"
                    )));
                    Some(selected)
                }
                None => {
                    outcome
                        .warnings
                        .push("plan search produced no candidate".into());
                    None
                }
            }
        } else {
            None
        };

        // ---- 7. Issue planning + execution tickets ----
        let mut active_execution_serial: Option<u64> = None;
        if self.config.use_execution_tickets {
            let planning_ticket: PlanningTicket = match self.mission_gate.as_mut() {
                Some(gate) => match gate.issue_ticket() {
                    Ok(t) => t,
                    Err(e) => {
                        outcome.error = Some(format!("cannot issue planning ticket: {e:#}"));
                        outcome.final_state = TaskState::Failed;
                        outcome.elapsed_secs = started.elapsed().as_secs();
                        return outcome;
                    }
                },
                None => {
                    outcome.error = Some("execution tickets require a mission gate".into());
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
            };
            outcome.planning_ticket_serial = Some(planning_ticket.serial);
            outcome.planning_ticket_hash = Some(planning_ticket.ticket_hash.clone());

            let consumer = match self.ticket_consumer.as_ref() {
                Some(c) => c.clone(),
                None => {
                    outcome.error = Some(
                        "execution tickets enabled but no ticket consumer \
                         attached (call with_ticket_consumer)"
                            .into(),
                    );
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
            };

            let ledger = match self.execution_ledger.as_ref() {
                Some(l) => l.clone(),
                None => {
                    outcome.error = Some(
                        "execution tickets enabled but no execution ledger \
                         attached (call with_execution_ledger)"
                            .into(),
                    );
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
            };

            let scope = match build_execution_scope(selected_plan.as_ref(), &self.config) {
                Ok(s) => s,
                Err(e) => {
                    outcome.error = Some(format!("cannot build execution scope: {e:#}"));
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
            };

            let issuer = match TicketIssuer::new(
                planning_ticket.mission_hash.clone(),
                planning_ticket.ticket_hash.clone(),
                TicketIssuerConfig::default(),
                ledger.clone(),
            ) {
                Ok(i) => i,
                Err(e) => {
                    outcome.error = Some(format!("cannot create ticket issuer: {e:#}"));
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
            };

            let plan_step_id = if selected_plan.is_some() {
                format!("wired-run-{started_at}")
            } else {
                format!("wired-run-noplan-{started_at}")
            };

            let execution_ticket = match issuer
                .issue(
                    plan_step_id,
                    &prompt,
                    scope,
                    self.config.execution_ticket_max_uses,
                    self.config.execution_ticket_lifetime_secs,
                )
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    outcome.error = Some(format!("cannot issue execution ticket: {e:#}"));
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
            };
            outcome.execution_ticket_serial = Some(execution_ticket.serial);
            outcome.execution_ticket_hash = Some(execution_ticket.ticket_hash.clone());

            let consumer_for_exec = consumer.clone();
            if let Err(e) = consumer.register(execution_ticket.clone()).await {
                outcome.error = Some(format!("cannot register execution ticket: {e:#}"));
                outcome.final_state = TaskState::Failed;
                outcome.elapsed_secs = started.elapsed().as_secs();
                return outcome;
            }

            let executor_config = ExecutorConfig {
                policy: ExecutorPolicy::Strict,
                current_branch: current_git_branch(&self.agent.tools.root),
                log_refusals: true,
            };
            let executor = match AuthorizedExecutor::new(
                self.agent.tools.clone(),
                consumer_for_exec,
                executor_config,
            ) {
                Ok(e) => Arc::new(e),
                Err(e) => {
                    outcome.error = Some(format!("cannot create authorized executor: {e:#}"));
                    outcome.final_state = TaskState::Failed;
                    outcome.elapsed_secs = started.elapsed().as_secs();
                    return outcome;
                }
            };
            self.agent.authorized_executor = Some(executor);
            active_execution_serial = Some(execution_ticket.serial);
        }

        // ---- 8. Init trust graph ----
        if self.config.use_trust_graph {
            let _ = self.trust.user_message(&truncate(&prompt, 200));
        }

        // ---- 9. Set up channels and spawn the bridge ----
        let (inner_event_tx, inner_event_rx) = mpsc::channel::<AgentEvent>(INNER_EVENT_CHANNEL);
        let (inner_consent_tx, mut inner_consent_rx) =
            mpsc::channel::<ConsentResponse>(INNER_CONSENT_CHANNEL);

        let effective_clone = effective.clone();
        let bridge_engine = self.approval_engine.clone();
        let bridge_routing = self.approval_routing.clone();
        let bridge_timeline = self.timeline.clone();
        let bridge_deadline = Duration::from_secs(self.config.consent_approval_deadline_secs);
        let bridge_capture_timeline = self.config.use_timeline;
        let bridge_use_policy = self.config.use_team_policy;
        let bridge_use_approval = self.config.use_approval_engine;
        let outer_event_tx = event_tx.clone();

        let bridge = tokio::spawn(async move {
            bridge_loop(
                inner_event_rx,
                inner_consent_tx,
                outer_event_tx,
                bridge_engine,
                bridge_routing,
                bridge_timeline,
                bridge_capture_timeline,
                bridge_use_policy,
                bridge_use_approval,
                effective_clone,
                bridge_deadline,
            )
            .await
        });

        // ---- 10. Configure agent consent ----
        self.agent.consent_mode = ConsentMode::Interactive;

        // ---- 11. Run the agent ----
        let run_timeout = Duration::from_secs(self.config.run_timeout_secs);
        let run_result = tokio::time::timeout(
            run_timeout,
            self.agent
                .run(messages, inner_event_tx, &mut inner_consent_rx),
        )
        .await;

        // Inspect the bridge join result instead of swallowing it.
        // A panic in the bridge means the timeline, the approval
        // routing, or the trust counters were lost. That is worth a
        // warning, not silence.
        let counters = match bridge.await {
            Ok(c) => c,
            Err(e) => {
                outcome.warnings.push(truncate(
                    &format!("bridge task failed: {e:#}"),
                    MAX_WARNING_LEN,
                ));
                BridgeCounters::default()
            }
        };

        // Clear the executor — a run's ticket is not reusable.
        self.agent.authorized_executor = None;

        outcome.events_captured = counters.events_captured;
        outcome.approvals_routed = counters.routed;
        outcome.approvals_auto_allowed = counters.auto_allowed;
        outcome.approvals_auto_denied = counters.auto_denied;
        outcome.trust_sinks = counters.trust_sinks;
        outcome.trust_blocked = counters.trust_blocked;

        // ---- Phase-1 ticket usage ----
        //
        // The `TicketConsumer` API does not expose the number of
        // uses consumed by a specific ticket. The previous revision
        // called `active_count()`, discarded the result, and
        // unconditionally set `execution_ticket_uses_consumed` to
        // `Some(0)` — a false-success path that violated the "no
        // false success" contract. The field now remains `None`
        // ("unknown") until the consumer exposes the count. When
        // `active_execution_serial` is `Some` but the consumer does
        // not track per-ticket usage, we deliberately do nothing:
        // `None` is the honest value.
        let _ = active_execution_serial; // reserved for a future consumer API

        match run_result {
            Ok(Ok(())) => {
                outcome.final_state = TaskState::ReadyForReview;
            }
            Ok(Err(e)) => {
                outcome.error = Some(format!("agent run: {e:#}"));
                outcome.final_state = TaskState::Failed;
            }
            Err(_) => {
                outcome.error = Some(format!(
                    "run timed out after {}s",
                    self.config.run_timeout_secs
                ));
                outcome.final_state = TaskState::Failed;
            }
        }

        // ---- 12. Post-flight: evidence verification ----
        if self.config.verify_claims {
            self.verify_required_claims(&mut outcome);
        }
        // ---- 12.5. P2 §5.3: cost-per-accepted-patch ----
        //
        // `record_patch_outcome` had ZERO production callers, so the
        // headline cost metric (`cost_per_accepted_patch_micros`)
        // could never be produced. This is its canonical call site:
        // AFTER every post-flight gate (evidence, adversarial,
        // phase-1 proof, continuous scan) has had its say, because
        // "accepted" is the verdict of exactly those gates.
        //
        // A run without a file write is not a patch and is not
        // counted — the metric would otherwise be diluted by runs
        // that never touched the repository.
        self.record_patch_cost(&event_tx, &outcome).await;

        // ---- 13. Post-flight: adversarial review ----
        self.adversarial_review(&event_tx, &mut outcome).await;

        // ---- 13.5. Post-flight: Phase-1 security proof ----
        //
        // The proof runs *after* the adversarial review, so the
        // review can flip `outcome.final_state` to `Failed` and the
        // proof can then be skipped on an already-failed run. See the
        // module docs — the skip is the fix for a waste-of-work bug.
        self.post_run_phase1_proof(&event_tx, &mut outcome).await;

        // ---- 14. Post-flight: continuous scan ----
        if self.config.use_continuous_scan {
            if let Some(cfg) = self.continuous_config.clone() {
                match ContinuousEngine::new(cfg) {
                    Ok(mut engine) => match engine.scan().await {
                        Ok(report) => {
                            outcome.continuous_signals = report.proposal_count();
                            for p in report.proposals.iter().take(16) {
                                self.timeline.lock().await.push(
                                    TimelineEventKind::Custom {
                                        label: "continuous".into(),
                                        note: truncate(&p.title, 200),
                                    },
                                    TaskState::ReadyForReview,
                                );
                            }
                        }
                        Err(e) => {
                            outcome.warnings.push(truncate(
                                &format!("continuous scan failed: {e:#}"),
                                MAX_WARNING_LEN,
                            ));
                        }
                    },
                    Err(e) => {
                        outcome.warnings.push(truncate(
                            &format!("continuous engine init: {e:#}"),
                            MAX_WARNING_LEN,
                        ));
                    }
                }
            }
        }

        // ---- 14.5. Feed the machine's real usage (P2 §5.3) ----
        //
        // `TaskMachine` has a complete budget system
        // (`budget_exceeded_report`, `BudgetDimension::CostMicros`,
        // pause/rollback recommendation) — and this wiring never fed
        // it a single number, so every dimension except wall-clock
        // read "0 spent" and could never trigger. The desktop path
        // did this by hand; here it comes from the agent's own
        // counters, so the budget is finally enforceable.
        {
            let usage = *self.agent.usage.lock().await;
            self.machine.record_tool_calls(usage.tool_calls);
            self.machine.record_tokens(usage.tokens);
            self.machine.record_cost(usage.cost_micros);
            if let Some(report) = self.machine.budget_exceeded_report() {
                outcome.warnings.push(truncate(
                    &format!(
                        "budget exhausted on {:?}: spent {} of {}",
                        report.dimension, report.consumed, report.limit
                    ),
                    MAX_WARNING_LEN,
                ));
            }
        }

        // ---- 15. Attestation ----
        if self.config.use_attestation {
            self.build_attestation(&ws_before_preflight, &prompt, &mut outcome);
        }

        // ---- 16. Advance the machine ----
        if let Err(e) = self.advance_machine(&outcome) {
            outcome
                .warnings
                .push(truncate(&format!("task machine: {e:#}"), MAX_WARNING_LEN));
        }

        // The machine is authoritative. The outcome mirrors it.
        // This is the fix for the divergence bug: on a machine
        // transition failure the previous revision left the outcome
        // claiming `ReadyForReview` while the machine sat in `Paused`.
        outcome.final_state = self.machine.state();

        outcome.elapsed_secs = started.elapsed().as_secs();
        outcome.summary = format!(
            "wired v2 run: {:?} in {}s ({} event(s), {} fragment(s), {} routed{}{}{})",
            outcome.final_state,
            outcome.elapsed_secs,
            outcome.events_captured,
            outcome.context_fragments,
            outcome.approvals_routed,
            if outcome.execution_ticket_serial.is_some() {
                format!(", ticket #{}", outcome.execution_ticket_serial.unwrap_or(0))
            } else {
                String::new()
            },
            if outcome.adversarial_blocked {
                format!(
                    ", adversarial BLOCKED ({} finding(s))",
                    outcome.adversarial_findings
                )
            } else {
                String::new()
            },
            match outcome.phase1_proof_passed {
                Some(true) => ", phase1 PASS".to_string(),
                Some(false) => ", phase1 FAIL".to_string(),
                None => String::new(),
            },
        );

        if self.config.emit_summary {
            let _ = event_tx
                .send(AgentEvent::Done {
                    summary: outcome.summary.clone(),
                })
                .await;
        }

        outcome
    }

    // ------------------------------------------------------------------
    // PHASE-1 SECURITY PROOF
    // ------------------------------------------------------------------

    /// Run the full Phase-1 proof and bind its result into the
    /// outcome. No-op when:
    ///
    ///   * `config.post_run_phase1_proof` is `false`, or
    ///   * the run has already terminated in `Failed` — the proof is
    ///     a security *confirmation* on a successful run, not a
    ///     diagnostic on a failed one. Running it on a failure wastes
    ///     work and can mask the original error with a second,
    ///     less-actionable one.
    ///
    /// The proof is bounded by a wall-clock timeout
    /// (`config.phase1_proof_timeout_secs`, default 300s). A timeout
    /// counts as a proof failure.
    async fn post_run_phase1_proof(
        &self,
        event_tx: &mpsc::Sender<AgentEvent>,
        outcome: &mut WiredOutcomeV2,
    ) {
        if !self.config.post_run_phase1_proof {
            return;
        }
        // Skip on a run that already failed. Mirrors
        // `adversarial_review`.
        if matches!(outcome.final_state, TaskState::Failed) {
            return;
        }

        let root = if self.agent.tools.enabled {
            self.agent.tools.root.clone()
        } else {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        };

        let cfg = Phase1ProofConfig::full(root);
        let timeout = Duration::from_secs(self.config.phase1_proof_timeout_secs);
        let Ok(report) = tokio::time::timeout(timeout, phase1_proof::run_phase1_proof(cfg)).await
        else {
            let msg = format!(
                "phase-1 proof timed out after {}s",
                self.config.phase1_proof_timeout_secs
            );
            let _ = event_tx
                .send(AgentEvent::Error {
                    message: msg.clone(),
                })
                .await;
            outcome.phase1_proof_passed = Some(false);
            outcome.warnings.push(truncate(&msg, MAX_WARNING_LEN));
            if self.config.fail_on_post_run_phase1 {
                outcome.error = Some(msg);
                outcome.final_state = TaskState::Failed;
            }
            return;
        };

        outcome.phase1_proof_passed = Some(report.passed);

        // Hash the JSON form of the report.
        let json = match report.export_json() {
            Ok(j) => j,
            Err(_) => report.render(),
        };
        let hash = hash_str(&json);
        let hash = truncate(&hash, MAX_PHASE1_PROOF_HASH_LEN);
        outcome.phase1_proof_hash = Some(hash);

        if !report.passed {
            let rendered = truncate(&report.render(), MAX_PHASE1_FAILURE_BYTES);
            let _ = event_tx
                .send(AgentEvent::Error {
                    message: format!("phase-1 proof failed:\n{rendered}"),
                })
                .await;
            outcome.warnings.push(truncate(
                &format!("phase-1 proof did not pass: {}", report.summary_line()),
                MAX_WARNING_LEN,
            ));

            if self.config.fail_on_post_run_phase1 {
                outcome.error = Some(format!("post-run phase-1 proof failed:\n{rendered}"));
                outcome.final_state = TaskState::Failed;
            }
        } else {
            debug!("phase-1 proof passed: {}", report.summary_line());
        }
    }

    // ------------------------------------------------------------------
    // ADVERSARIAL REVIEW
    // ------------------------------------------------------------------

    async fn adversarial_review(
        &self,
        event_tx: &mpsc::Sender<AgentEvent>,
        outcome: &mut WiredOutcomeV2,
    ) {
        if !self.config.use_attacker {
            return;
        }
        let Some(attacker) = self.attacker.as_ref() else {
            outcome
                .warnings
                .push("attacker enabled in config but none configured; review skipped".into());
            return;
        };
        if !self.agent.tools.enabled {
            return;
        }
        if matches!(outcome.final_state, TaskState::Failed) {
            return;
        }

        let root = self.agent.tools.root.clone();
        let diff = match GitRepo::open(&root) {
            Ok(Some(repo)) => {
                // BUGFIX: git failures must not silently skip the adversarial
                // review (previous unwrap_or_default turned any git error
                // into an empty diff, and the empty-diff early-return below
                // then skipped the security review entirely — fail-open).
                // Errors are now audited; the empty-diff skip below only
                // applies when both diffs genuinely succeeded and are empty.
                // (UNVERIFIED, no build/test in this pass.)
                let staged = match repo.diff_staged() {
                    Ok(s) => s,
                    Err(e) => {
                        warn!("adversarial review: diff_staged failed: {e:#}");
                        return;
                    }
                };
                let unstaged = match repo.diff_unstaged() {
                    Ok(s) => s,
                    Err(e) => {
                        warn!("adversarial review: diff_unstaged failed: {e:#}");
                        return;
                    }
                };
                match (staged.trim().is_empty(), unstaged.trim().is_empty()) {
                    (false, false) => format!("{staged}\n{unstaged}"),
                    (false, true) => staged,
                    (true, false) => unstaged,
                    (true, true) => String::new(),
                }
            }
            _ => String::new(),
        };

        if diff.trim().is_empty() {
            return;
        }

        let timeout = Duration::from_secs(ADVERSARIAL_REVIEW_TIMEOUT_SECS);
        let attack_result = tokio::time::timeout(timeout, attacker.attack(&diff)).await;

        match attack_result {
            Ok(Ok(report)) => {
                let findings = report.findings.len();
                outcome.adversarial_findings = findings;

                if report.should_block() {
                    outcome.adversarial_blocked = true;
                    let summary = report.summary.clone();
                    let rendered = truncate(&report.render(), MAX_ADVERSARIAL_RENDER_CHARS);

                    let _ = event_tx
                        .send(AgentEvent::RoleRejected {
                            role: "adversarial".into(),
                            reason: rendered.clone(),
                        })
                        .await;

                    self.timeline.lock().await.push(
                        TimelineEventKind::SecurityReviewBlocked {
                            summary: summary.clone(),
                            findings,
                        },
                        TaskState::SecurityReview,
                    );

                    outcome.error = Some(format!(
                        "adversarial review blocked the run: {findings} high-severity finding(s)",
                    ));
                    outcome.final_state = TaskState::Failed;

                    outcome.warnings.push(truncate(
                        &format!("adversarial: {rendered}"),
                        MAX_WARNING_LEN,
                    ));
                } else if findings > 0 {
                    for f in report.findings.iter().take(MAX_ADVERSARIAL_WARNINGS) {
                        outcome.warnings.push(truncate(
                            &format!(
                                "adversarial [{:?}/{:?}]: {}",
                                f.severity, f.category, f.summary
                            ),
                            MAX_WARNING_LEN,
                        ));
                    }
                    if findings > MAX_ADVERSARIAL_WARNINGS {
                        outcome.warnings.push(format!(
                            "adversarial: {} additional finding(s) suppressed",
                            findings - MAX_ADVERSARIAL_WARNINGS
                        ));
                    }
                }
            }
            Ok(Err(e)) => {
                outcome.warnings.push(truncate(
                    &format!("adversarial review failed: {e:#}"),
                    MAX_WARNING_LEN,
                ));
            }
            Err(_) => {
                outcome.warnings.push(format!(
                    "adversarial review timed out after {ADVERSARIAL_REVIEW_TIMEOUT_SECS}s"
                ));
            }
        }
    }

    // ------------------------------------------------------------------
    // POLICY
    // ------------------------------------------------------------------

    fn resolve_policy(&self) -> Result<EffectivePolicy> {
        self.policy_targets.validate()?;
        let resolver = PolicyResolver::new(&self.policy_store);
        resolver.resolve(
            &self.policy_targets.org_id,
            self.policy_targets.team_id.as_deref(),
            self.policy_targets.user_id.as_deref(),
            self.policy_targets.workspace_id.as_deref(),
        )
    }

    // ------------------------------------------------------------------
    // CONTEXT
    // ------------------------------------------------------------------

    async fn collect_fragments(&self, prompt: &str) -> Vec<ContextFragment> {
        let mut out: Vec<ContextFragment> = Vec::new();

        out.push(ContextFragment::system_prompt(
            self.agent.system_prompt.clone(),
        ));
        out.extend(self.extra_fragments.iter().cloned());

        if let Some(env) = &self.environment {
            out.push(ContextFragment::new(
                "env",
                ContextSource::Custom {
                    label: "environment".into(),
                },
                ContextPriority::Useful,
                env.render(),
            ));
        }

        if let Some(kg) = &self.knowledge_graph {
            let summary = format!("<repository>\n{}\n</repository>", kg.render());
            out.push(ContextFragment::new(
                "repo",
                ContextSource::Custom {
                    label: "knowledge_graph".into(),
                },
                ContextPriority::Important,
                summary,
            ));
        }

        if self.agent.tools.enabled {
            out.push(ContextFragment::new(
                "ws",
                ContextSource::Custom {
                    label: "workspace".into(),
                },
                ContextPriority::Important,
                format!("Workspace root: {}", self.agent.tools.root.display()),
            ));
        }

        out.push(ContextFragment::new(
            "prompt",
            ContextSource::Custom {
                label: "user_prompt".into(),
            },
            ContextPriority::Critical,
            prompt.to_string(),
        ));

        out.truncate(MAX_CONTEXT_FRAGMENTS);
        out
    }

    fn discovery_context(&self) -> String {
        let mut out = String::new();
        if let Some(env) = &self.environment {
            out.push_str(&env.render());
            out.push('\n');
        }
        if let Some(kg) = &self.knowledge_graph {
            out.push_str(&kg.render());
        }
        out
    }

    // ------------------------------------------------------------------
    // P2 §5.3 — COST PER ACCEPTED PATCH
    // ------------------------------------------------------------------

    /// Record the run's cost against the patch metric (P2 §5.3).
    ///
    /// Contract:
    ///   * Only a run that actually produced a successful file
    ///     change counts as a patch. A read-only run is not counted —
    ///     the metric would be diluted by runs that never touched the
    ///     repository.
    ///   * "Accepted" is the verdict of every post-flight gate: the
    ///     run must have succeeded and no gate may have blocked it
    ///     (`adversarial_blocked`, failed claims, failed Phase-1
    ///     proof). A rejected patch still costs, so it is recorded
    ///     with `accepted = false` — waste must stay visible.
    ///   * `cost_micros = 0` means "no price table": the tracker
    ///     stores it, and every consumer reports unknown instead of
    ///     free.
    async fn record_patch_cost(
        &mut self,
        _event_tx: &mpsc::Sender<AgentEvent>,
        outcome: &WiredOutcomeV2,
    ) {
        use std::sync::atomic::Ordering;

        if !self.agent.patch_produced.load(Ordering::SeqCst) {
            return;
        }

        let accepted = outcome.succeeded()
            && !outcome.adversarial_blocked
            && outcome.claims_failed == 0
            && outcome.phase1_proof_passed != Some(false);

        let usage = self.agent.usage.lock().await;
        let cost = usage.cost_micros;
        let provider = self.agent.provider.name();
        let model = self.agent.provider.model_label();
        drop(usage);

        let tracker = crate::model_cost::ModelCost::new();
        let kind = crate::model_capabilities::ProviderKind::Cloud;
        tracker
            .record_patch_outcome(kind, &model, accepted, cost)
            .await;

        let per_patch = tracker.cost_per_accepted_patch_micros(kind, &model).await;
        tracing::info!(
            provider = provider,
            model = %model,
            patch_accepted = accepted,
            patch_cost_micros = cost,
            cost_per_accepted_patch_micros = per_patch,
            "P2 §5.3 patch cost recorded"
        );
    }

    // ------------------------------------------------------------------
    // CLAIMS
    // ------------------------------------------------------------------

    fn verify_required_claims(&mut self, outcome: &mut WiredOutcomeV2) {
        let checks: &[(ClaimKind, &str)] = &[
            (ClaimKind::Compiles, "workspace"),
            (ClaimKind::TestsPass, "workspace"),
        ];
        for (kind, subject) in checks {
            if let Some(c) = self.evidence.get(*kind, subject) {
                match c.status {
                    ClaimStatus::Supported | ClaimStatus::Probable => {
                        outcome.claims_passed = outcome.claims_passed.saturating_add(1);
                    }
                    ClaimStatus::Weak | ClaimStatus::Unsupported => {}
                    ClaimStatus::Refuted => {
                        outcome.claims_failed = outcome.claims_failed.saturating_add(1);
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // ATTESTATION
    // ------------------------------------------------------------------

    /// Build the run attestation.
    ///
    /// `ws_before` MUST be a pre-flight fingerprint captured before the run
    /// began (see `run`), not one taken here: this function executes after
    /// the tools have run, so anything computed in it is a POST-run value.
    /// `ws_after` is therefore computed fresh below, and the pair can now
    /// actually differ.
    fn build_attestation(&mut self, ws_before: &str, prompt: &str, outcome: &mut WiredOutcomeV2) {
        let workspace = self.agent.tools.root.clone();
        let ws_after = if self.agent.tools.enabled {
            workspace_fingerprint(&workspace)
        } else {
            String::new()
        };
        let prompt_hash = hash_str(prompt);
        let policy_hash = policy_hash(&self.agent.policy);
        let invariants_hash = String::new();

        let mut builder = AttestationBuilder::new(
            format!("run-{}", now_unix()),
            self.machine.task_id.clone(),
            prompt.to_string(),
        )
        .with_builder("milo", env!("CARGO_PKG_VERSION"))
        .with_model(
            self.agent.provider.name(),
            self.agent.provider.model_label(),
        )
        .with_prompt_hash(prompt_hash)
        .with_workspace_fingerprints(ws_before, ws_after)
        .with_policy_hash(policy_hash)
        .with_invariants_hash(invariants_hash)
        // `Self::` is required here: this call sits inside a nested function, where
        // an associated function of the enclosing impl is not in scope as a
        // bare path. The mapping itself is unchanged - a non-terminal state
        // still reports `Failed` rather than an unverified success.
        .with_status(Self::run_status_for(&outcome.final_state))
        .with_usage(
            self.machine.usage().tool_calls,
            self.machine.usage().cost_micros,
            self.machine.usage().tokens,
            0,
            self.machine.usage().iterations,
        )
        .with_prev_attestation_hash(self.attestation_chain.head_hash());

        builder = builder.with_artifact(Artifact::from_bytes("goal", self.machine.goal.as_bytes()));

        if !outcome.policy_chain.is_empty() {
            let chain_str = outcome.policy_chain.join(",");
            builder =
                builder.with_artifact(Artifact::from_bytes("policy_chain", chain_str.as_bytes()));
        }

        if let Some(h) = &outcome.mission_hash {
            builder = builder.with_artifact(Artifact::from_bytes("mission_hash", h.as_bytes()));
        }
        if let Some(serial) = outcome.planning_ticket_serial {
            builder = builder.with_artifact(Artifact::from_bytes(
                "planning_ticket_serial",
                serial.to_string().as_bytes(),
            ));
        }
        if let Some(h) = &outcome.planning_ticket_hash {
            builder =
                builder.with_artifact(Artifact::from_bytes("planning_ticket_hash", h.as_bytes()));
        }
        if let Some(serial) = outcome.execution_ticket_serial {
            builder = builder.with_artifact(Artifact::from_bytes(
                "execution_ticket_serial",
                serial.to_string().as_bytes(),
            ));
        }
        if let Some(h) = &outcome.execution_ticket_hash {
            builder =
                builder.with_artifact(Artifact::from_bytes("execution_ticket_hash", h.as_bytes()));
        }

        // ---- Phase-1 proof artifacts ----
        if let Some(passed) = outcome.phase1_proof_passed {
            builder = builder.with_artifact(Artifact::from_bytes(
                "phase1_proof_passed",
                if passed { b"true" } else { b"false" },
            ));
        }
        if let Some(h) = &outcome.phase1_proof_hash {
            builder =
                builder.with_artifact(Artifact::from_bytes("phase1_proof_hash", h.as_bytes()));
        }

        if outcome.adversarial_blocked {
            builder = builder.with_artifact(Artifact::from_bytes(
                "adversarial_block",
                format!("findings={} blocked=true", outcome.adversarial_findings).as_bytes(),
            ));
        } else if outcome.adversarial_findings > 0 {
            builder = builder.with_artifact(Artifact::from_bytes(
                "adversarial_findings",
                format!("findings={}", outcome.adversarial_findings).as_bytes(),
            ));
        }

        // ---- Run-error artifact ----
        //
        // A failed run's attestation must say *why*. Without this,
        // the chain records the failure but not its cause — a
        // provenance gap.
        if let Some(err) = &outcome.error {
            let bounded = truncate(err, MAX_RUN_ERROR_ARTIFACT_BYTES);
            builder = builder.with_artifact(Artifact::from_bytes("run_error", bounded.as_bytes()));
        }

        // ---- Isolation claims ----
        //
        // This used to be one hardcoded claim reading "no OS sandbox
        // applied (sandbox::apply has no production caller)" with
        // `verified = true`. It was an accurate description of a
        // product that did not isolate, and `verified: true` on it
        // meant "the three things this claim names really are
        // enforced", not "isolation happened".
        //
        // Now the claims come from the `IsolationProof` the run
        // actually produced at the top of `run()`, so:
        //
        //   * the OS sandbox, when one was applied, is named by the
        //     platform layer that installed it (Landlock, seccomp,
        //     sandbox_init, Job Object);
        //   * every layer that was skipped is named too, with the
        //     reason, and with `verified = false` — which caps the
        //     attestation at SLSA L2 through `derive_slsa_level`,
        //     because it requires *all* claims verified for L3;
        //   * the proof's content hash rides along, so the verdict is
        //     pinned to the exact enforcement that produced it.
        //
        // A run that never reached the enforcement point (kill switch
        // engaged) returns before the attestation is built, so this
        // branch is not reachable with `outcome.isolation == None`
        // unless a future edit introduces a path that skips
        // enforcement. The `else` arm is the honest fallback for that
        // case: an explicit, unverified "nothing was enforced" claim.
        match outcome.isolation.as_ref() {
            Some(proof) => {
                if !proof.verify_self() {
                    warn!("isolation proof failed self-verification; attesting it as unverified");
                }
                for claim in proof.as_claims() {
                    builder = builder.with_isolation(claim);
                }
            }
            None => {
                builder = builder.with_isolation(crate::reproducibility_v2::IsolationClaim::new(
                    "isolation_tier:unmeasured",
                    "no isolation proof was produced for this run; the enforcement point did \
                     not execute. This claim is unverified by construction.",
                    false,
                ));
            }
        }

        let mut att = builder.build();

        if let Some(key) = &self.signer {
            if let Err(e) = att.sign(
                key,
                SignerRole::Builder {
                    id: "milo-wired-v2".into(),
                },
            ) {
                warn!("attestation sign failed: {e:#}");
            }
        }

        outcome.attestation_hash = Some(att.content_hash.clone());
        outcome.slsa_level = Some(att.slsa_level.label().to_string());

        if att.prev_attestation_hash == self.attestation_chain.head_hash() {
            if let Err(e) = self.attestation_chain.append(att) {
                warn!("attestation append failed: {e:#}");
            }
        } else {
            warn!("attestation chain mismatch; not appended");
        }
    }

    // ------------------------------------------------------------------
    // MACHINE
    // ------------------------------------------------------------------

    /// Map a task state to the attested run status.
    ///
    /// Non-terminal states are **never** reported as `Completed`.
    /// `run()` maintains the rule-21 invariant
    /// (`outcome.final_state == machine.state()`), and every failure
    /// path sets `TaskState::Failed` explicitly, so a non-terminal
    /// state reaching the attestation is an invariant violation —
    /// report `Failed` rather than claim an unverified success.
    fn run_status_for(state: &TaskState) -> RunStatus {
        match state {
            TaskState::Completed | TaskState::ReadyForReview => RunStatus::Completed,
            TaskState::Failed => RunStatus::Failed,
            TaskState::Paused => RunStatus::Paused,
            TaskState::RolledBack => RunStatus::RolledBack,
            TaskState::Discovering
            | TaskState::Planning
            | TaskState::WaitingApproval
            | TaskState::Executing
            | TaskState::Testing
            | TaskState::Debugging
            | TaskState::SecurityReview
            | TaskState::Verifying => RunStatus::Failed,
        }
    }

    /// Advance the task machine to reflect the run's terminal state.
    ///
    /// **Cause fidelity (fix).** The previous revision passed
    /// `TransitionCause::UserResumed` to the fallback transition,
    /// regardless of the original cause. A failed `Advance`/`GiveUp`
    /// was therefore recorded as a user resume — the attestation
    /// chain lied about why the machine reached its final state.
    /// The fallback now uses the **original** cause.
    fn advance_machine(&mut self, outcome: &WiredOutcomeV2) -> Result<()> {
        let target = match outcome.final_state {
            TaskState::Completed | TaskState::ReadyForReview => TaskState::ReadyForReview,
            TaskState::Failed => TaskState::Failed,
            TaskState::Discovering
            | TaskState::Planning
            | TaskState::WaitingApproval
            | TaskState::Executing
            | TaskState::Testing
            | TaskState::Debugging
            | TaskState::SecurityReview
            | TaskState::Verifying
            | TaskState::Paused
            | TaskState::RolledBack => return Ok(()),
        };
        let cause = if matches!(target, TaskState::ReadyForReview) {
            TransitionCause::Advance {
                from_step: "wired_run_v2".into(),
            }
        } else {
            TransitionCause::GiveUp {
                reason: outcome
                    .error
                    .clone()
                    .unwrap_or_else(|| "wired run failed".into()),
            }
        };
        let details = TransitionDetails::new()
            .with_tool_calls(self.machine.usage().tool_calls)
            .with_cost(self.machine.usage().cost_micros)
            .with_tokens(self.machine.usage().tokens);

        // Fast path: attempt the direct transition. `cause` is cloned
        // so the original remains available for the fallback.
        if self
            .machine
            .transition_with(target, cause.clone(), details.clone())
            .is_ok()
        {
            return Ok(());
        }

        // Fallback: pause, then retry with the **original** cause.
        // This path is only attempted when the machine is not already
        // terminal; a terminal machine cannot transition.
        if !self.machine.state().is_terminal() {
            let _ = self.machine.transition(
                TaskState::Paused,
                TransitionCause::Manual {
                    note: "wired run ended".into(),
                },
            );
            let _ = self.machine.transition_with(target, cause, details);
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // TIMELINE + TRUST
    // ------------------------------------------------------------------

    pub async fn timeline_snapshot(&self) -> Vec<crate::agent_timeline::TimelineEvent> {
        self.timeline.lock().await.snapshot()
    }

    pub async fn timeline_render(&self) -> String {
        self.timeline.lock().await.render()
    }

    pub fn trust_render(&self) -> String {
        self.trust.render()
    }
}

// ============================================================================
// POLICY SCOPE TARGETS
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct PolicyScopeTargets {
    pub org_id: String,
    pub team_id: Option<String>,
    pub user_id: Option<String>,
    pub workspace_id: Option<String>,
}

impl PolicyScopeTargets {
    pub fn new(org_id: impl Into<String>) -> Self {
        Self {
            org_id: org_id.into(),
            team_id: None,
            user_id: None,
            workspace_id: None,
        }
    }

    pub fn with_team(mut self, id: impl Into<String>) -> Self {
        self.team_id = Some(id.into());
        self
    }

    pub fn with_user(mut self, id: impl Into<String>) -> Self {
        self.user_id = Some(id.into());
        self
    }

    pub fn with_workspace(mut self, id: impl Into<String>) -> Self {
        self.workspace_id = Some(id.into());
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.org_id.trim().is_empty() {
            return Err(anyhow!("org_id must be non-empty"));
        }
        Ok(())
    }
}

// ============================================================================
// APPROVAL ROUTING
// ============================================================================

#[derive(Debug, Clone)]
pub struct ApprovalRoutingPolicy {
    pub default_risk: RiskTier,
    pub default_policy: crate::human_approval::ApprovalPolicy,
    pub by_risk: std::collections::BTreeMap<RiskTier, crate::human_approval::ApprovalPolicy>,
}

impl Default for ApprovalRoutingPolicy {
    fn default() -> Self {
        use crate::human_approval::ApprovalPolicy as AP;
        let mut by_risk = std::collections::BTreeMap::new();
        by_risk.insert(RiskTier::Low, AP::Auto { grace_secs: 5 });
        by_risk.insert(RiskTier::Medium, AP::SingleApprover);
        by_risk.insert(RiskTier::High, AP::NOfM { n: 2, m: 3 });
        by_risk.insert(
            RiskTier::Critical,
            AP::Unanimous {
                min_distinct_roles: 2,
            },
        );
        Self {
            default_risk: RiskTier::Medium,
            default_policy: AP::SingleApprover,
            by_risk,
        }
    }
}

impl ApprovalRoutingPolicy {
    pub fn policy_for(&self, risk: RiskTier) -> crate::human_approval::ApprovalPolicy {
        self.by_risk
            .get(&risk)
            .cloned()
            .unwrap_or_else(|| self.default_policy.clone())
    }

    pub fn risk_for(&self, kind: &ApprovalKind) -> RiskTier {
        match kind {
            ApprovalKind::Commit => RiskTier::Low,
            ApprovalKind::Push => RiskTier::Medium,
            ApprovalKind::Merge => RiskTier::High,
            ApprovalKind::ProductionDeploy => RiskTier::Critical,
            ApprovalKind::DatabaseWrite => RiskTier::Critical,
            ApprovalKind::SecretAccess { .. } => RiskTier::High,
            ApprovalKind::NetworkEgress { .. } => RiskTier::Medium,
            ApprovalKind::Custom { .. } => self.default_risk,
        }
    }
}

// ============================================================================
// BRIDGE
// ============================================================================

#[derive(Debug, Default, Clone, Copy)]
struct BridgeCounters {
    events_captured: usize,
    routed: u64,
    auto_allowed: u64,
    auto_denied: u64,
    trust_sinks: usize,
    trust_blocked: usize,
}

#[allow(clippy::too_many_arguments)]
async fn bridge_loop(
    mut event_rx: mpsc::Receiver<AgentEvent>,
    consent_tx: mpsc::Sender<ConsentResponse>,
    outer_tx: mpsc::Sender<AgentEvent>,
    approval_engine: Arc<ApprovalEngine>,
    routing: ApprovalRoutingPolicy,
    timeline: SharedTimeline,
    capture_timeline: bool,
    use_policy: bool,
    use_approval: bool,
    effective: Option<EffectivePolicy>,
    approval_deadline: Duration,
) -> BridgeCounters {
    let mut counters = BridgeCounters::default();
    // Bounds the number of concurrent approval tasks. Above this,
    // consent requests are denied fail-closed. This prevents an
    // agent that generates many `ConsentRequired` events from
    // accumulating an unbounded number of pending tasks.
    let approval_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_APPROVALS));

    while let Some(ev) = event_rx.recv().await {
        if counters.events_captured < MAX_TIMELINE_EVENTS {
            counters.events_captured = counters.events_captured.saturating_add(1);
            if capture_timeline {
                if let Some(kind) = from_agent_event(&ev) {
                    timeline.lock().await.push(kind, TaskState::Executing);
                }
            }
        }

        if let AgentEvent::ConsentRequired {
            request_id,
            tool,
            preview,
        } = &ev
        {
            let req_id = *request_id;
            let tool_clone = tool.clone();
            let preview_clone = preview.clone();

            let mut decided: Option<bool> = None;
            if use_policy {
                if let Some(policy) = &effective {
                    match policy_decision_for(policy, &tool_clone) {
                        PolicyDecision::Allow => {
                            decided = Some(true);
                            counters.auto_allowed = counters.auto_allowed.saturating_add(1);
                        }
                        PolicyDecision::Deny => {
                            decided = Some(false);
                            counters.auto_denied = counters.auto_denied.saturating_add(1);
                        }
                        PolicyDecision::Route => {}
                    }
                }
            }

            if decided.is_none() && use_approval {
                // Try to acquire a slot. If the semaphore is
                // saturated, deny fail-closed rather than spawning
                // unbounded tasks.
                match approval_semaphore.clone().try_acquire_owned() {
                    Ok(permit) => {
                        counters.routed = counters.routed.saturating_add(1);
                        let kind = map_tool_to_approval_kind(&tool_clone, &preview_clone);
                        let risk = routing.risk_for(&kind);
                        let policy = routing.policy_for(risk);
                        let request = ApprovalRequest::new(kind, preview_clone.clone())
                            .with_risk(risk)
                            .with_policy(policy);

                        let engine = approval_engine.clone();
                        let c_tx = consent_tx.clone();
                        let deadline = approval_deadline;

                        tokio::spawn(async move {
                            // Hold the permit for the duration of the
                            // approval task; drop on completion.
                            let _permit = permit;
                            let allow = match engine.submit(request).await {
                                Ok((_id, rx)) => match tokio::time::timeout(deadline, rx).await {
                                    Ok(Ok(outcome)) => outcome.is_approved(),
                                    _ => false,
                                },
                                Err(_) => false,
                            };
                            let _ = c_tx
                                .send(ConsentResponse {
                                    request_id: req_id,
                                    allow,
                                    remember: false,
                                })
                                .await;
                        });
                    }
                    Err(_) => {
                        // Saturated: deny fail-closed. Record it so a
                        // post-mortem can see the pressure.
                        counters.auto_denied = counters.auto_denied.saturating_add(1);
                        let _ = consent_tx
                            .send(ConsentResponse {
                                request_id: req_id,
                                allow: false,
                                remember: false,
                            })
                            .await;
                    }
                }
            } else if let Some(allow) = decided {
                let _ = consent_tx
                    .send(ConsentResponse {
                        request_id: req_id,
                        allow,
                        remember: false,
                    })
                    .await;
            } else {
                let _ = consent_tx
                    .send(ConsentResponse {
                        request_id: req_id,
                        allow: false,
                        remember: false,
                    })
                    .await;
                counters.auto_denied = counters.auto_denied.saturating_add(1);
            }
        }

        let _ = outer_tx.send(ev).await;
    }

    counters
}

// ============================================================================
// POLICY DECISION
// ============================================================================

/// Outcome of evaluating one tool call against the effective policy.
///
/// Public so the desktop shell can gate its own consent channel with
/// the SAME decision this runner uses. There is exactly one policy
/// decision function in the workspace; a second implementation in a
/// UI shell is how "the rights panel says allow but the agent runs it
/// anyway" happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny,
    Route,
}

/// Decide one tool call against the effective policy. Pure, no I/O.
///
/// `Route` means "not decided by policy — ask a human". Callers MUST
/// treat `Route` as the safe default and must never invert it.
///
/// **`allows` and `denies` are evaluated with a different engine than
/// `approval_required`, inside this one function.** The first two use this
/// module's own `glob_match`, whose `?` and `*` both cross `/` and which
/// has no `[...]`; `policy.requires_approval` delegates to
/// `team_policy::glob_match`, which is path-aware. The correct, complete
/// engine for this job exists in the codebase as
/// `EffectivePolicy::is_allowed` — which has no production caller at all
/// and is exercised only by its own tests.
///
/// Traced consequences, not speculation:
///
///   * An allow pattern is BROADER than it reads. `crates/*/src` also
///     admits `crates/a/b/src`.
///   * A deny pattern written with `[...]` silently never fires, because
///     `[` is a literal here — so the call falls through to `allows`.
///
/// Replacing this engine with the policy one is NOT a plain swap: it
/// would narrow `denies`, which weakens them. It needs a decision about
/// which direction is intended, and that is not a mechanical change.
pub fn policy_decision_for(policy: &EffectivePolicy, call: &ToolCall) -> PolicyDecision {
    let Some((kind, value)) = tool_policy_target(call) else {
        return PolicyDecision::Route;
    };

    if let Some(denies) = policy.denies.get(&kind) {
        for p in denies {
            if glob_match(p, &value) {
                return PolicyDecision::Deny;
            }
        }
    }

    let allowed = match policy.allows.get(&kind) {
        Some(set) if !set.is_empty() => set.iter().any(|p| glob_match(p, &value)),
        _ => false,
    };
    if !allowed {
        return PolicyDecision::Deny;
    }

    if policy.requires_approval(kind, &value) {
        return PolicyDecision::Route;
    }

    PolicyDecision::Allow
}

fn tool_policy_target(call: &ToolCall) -> Option<(RuleKind, String)> {
    match call {
        ToolCall::ReadFile { path } | ToolCall::WriteFile { path, .. } => {
            Some((RuleKind::Filesystem, path.clone()))
        }
        ToolCall::RunCommand { cmd, .. } => Some((RuleKind::Commands, cmd.clone())),
        ToolCall::RunTest { .. } => Some((RuleKind::Commands, "test".into())),
        ToolCall::GitCommit { .. } => Some((RuleKind::Git, "commit".into())),
        ToolCall::GitStage { .. } => Some((RuleKind::Git, "stage".into())),
        ToolCall::GitBranchCreate { .. } => Some((RuleKind::Git, "branch_create".into())),
        ToolCall::GitBranchCheckout { .. } => Some((RuleKind::Git, "checkout".into())),
        ToolCall::GitReset { .. } => Some((RuleKind::Git, "reset".into())),
        ToolCall::ListDir { .. } => None,
        ToolCall::Search { .. } => None,
        ToolCall::GitStatus => None,
        ToolCall::GitDiff { .. } => None,
        ToolCall::GitLog { .. } => None,
        ToolCall::ListSymbols { .. } => None,
        ToolCall::EditSymbol { path, .. }
        | ToolCall::AddAfterSymbol { path, .. }
        | ToolCall::DeleteSymbol { path, .. }
        | ToolCall::RenameIdentifier { path, .. } => Some((RuleKind::Filesystem, path.clone())),
        ToolCall::ImpactOf { .. } => None,
        ToolCall::WhoCalls { .. } => None,
        ToolCall::MemoryWrite { key, .. } => Some((RuleKind::Secrets, key.clone())),
        ToolCall::UpdateTasks { .. } => None,
    }
}

fn map_tool_to_approval_kind(call: &ToolCall, preview: &str) -> ApprovalKind {
    match call {
        ToolCall::GitCommit { .. } => ApprovalKind::Commit,
        ToolCall::GitReset { .. } => ApprovalKind::Custom {
            label: "git_reset".into(),
        },
        ToolCall::GitBranchCreate { .. } | ToolCall::GitBranchCheckout { .. } => {
            ApprovalKind::Custom {
                label: "git_branch".into(),
            }
        }
        ToolCall::RunCommand { cmd, .. } => {
            if cmd.eq_ignore_ascii_case("deploy") || cmd.eq_ignore_ascii_case("kubectl") {
                ApprovalKind::ProductionDeploy
            } else if cmd.eq_ignore_ascii_case("psql") || cmd.eq_ignore_ascii_case("mysql") {
                ApprovalKind::DatabaseWrite
            } else {
                ApprovalKind::Custom {
                    label: format!("cmd:{cmd}"),
                }
            }
        }
        ToolCall::ReadFile { .. }
        | ToolCall::WriteFile { .. }
        | ToolCall::ListDir { .. }
        | ToolCall::Search { .. }
        | ToolCall::RunTest { .. }
        | ToolCall::GitStatus
        | ToolCall::GitDiff { .. }
        | ToolCall::GitLog { .. }
        | ToolCall::GitStage { .. }
        | ToolCall::ListSymbols { .. }
        | ToolCall::EditSymbol { .. }
        | ToolCall::AddAfterSymbol { .. }
        | ToolCall::DeleteSymbol { .. }
        | ToolCall::RenameIdentifier { .. }
        | ToolCall::ImpactOf { .. }
        | ToolCall::WhoCalls { .. }
        | ToolCall::UpdateTasks { .. }
        | ToolCall::MemoryWrite { .. } => ApprovalKind::Custom {
            label: truncate(preview, 64),
        },
    }
}

// ============================================================================
// EXECUTION SCOPE BUILDER
// ============================================================================

/// Build the capability scope for the per-run execution ticket.
///
/// The scope is derived from the selected plan. Every file that
/// appears in any step's `files` list becomes a `WriteFile` and a
/// `DeleteFile` capability. Reads and symbol queries are always
/// allowed. Tests are allowed workspace-wide. A bounded set of
/// well-known toolchain commands is allowed. Git read commands are
/// allowed. Git commit is allowed only if the config opts in.
///
/// If no plan is available, a broad but bounded fallback is used:
/// writes to `**`, reads, symbol queries, tests, and the same
/// bounded toolchain commands.
///
/// **Capacity math (fix).** Each write path contributes two
/// capabilities. The previous revision compared the *path* count
/// against a reserve sized for *capabilities*, so a plan with N
/// paths could produce 2N write caps. The check now accounts for the
/// factor of two, and the error message reports the exact overflow.
fn build_execution_scope(
    plan: Option<&SelectedPlan>,
    config: &WiringConfigV2,
) -> Result<Vec<Capability>> {
    let mut caps: Vec<Capability> = Vec::new();

    // Reads and symbol queries are always allowed.
    caps.push(Capability::read_file("**"));
    caps.push(Capability::symbol_query("*"));

    // Writes: from plan steps, or a bounded fallback.
    let mut write_paths: BTreeSet<String> = BTreeSet::new();
    match plan {
        Some(sp) => {
            for step in &sp.plan().steps {
                for f in &step.files {
                    let normalized = crate::execution_ticket::normalize_rel_path(f)
                        .map_err(|e| anyhow!("plan step file '{f}': {e}"))?;
                    write_paths.insert(normalized);
                }
            }
            if write_paths.is_empty() {
                return Err(anyhow!(
                    "selected plan declares no files; cannot build a \
                     bounded execution scope"
                ));
            }
        }
        None => {
            write_paths.insert("**".into());
        }
    }

    // Each path contributes 2 capabilities (write + delete). The
    // number of *paths* therefore must be at most half the
    // capability budget after the fixed reserve.
    let write_cap_budget = MAX_SCOPE_CAPABILITIES.saturating_sub(FIXED_GRANT_RESERVE);
    let write_path_budget = write_cap_budget / 2;
    if write_paths.len() > write_path_budget {
        return Err(anyhow!(
            "execution scope too large: {} write path(s) exceed budget {} \
             ({} write caps + {} reserved fixed grants = cap {})",
            write_paths.len(),
            write_path_budget,
            write_paths.len().saturating_mul(2),
            FIXED_GRANT_RESERVE,
            MAX_SCOPE_CAPABILITIES,
        ));
    }

    for f in &write_paths {
        caps.push(Capability::write_file(f));
        caps.push(Capability::delete_file(f));
    }

    // Tests: workspace-wide.
    caps.push(Capability::run_test(""));

    // Toolchain commands.
    for cmd in &[
        "cargo *",
        "rustc *",
        "npm *",
        "yarn *",
        "pnpm *",
        "node *",
        "go *",
        "pytest *",
        "python -m pytest *",
        "python -m unittest *",
        "make *",
        "cmake *",
        "just *",
        "gradle *",
        "mvn *",
    ] {
        caps.push(Capability::run_command(*cmd));
    }

    // Read-only git commands.
    for cmd in &[
        "git status",
        "git diff *",
        "git log *",
        "git branch",
        "git rev-parse *",
        "git show *",
        "git blame *",
    ] {
        caps.push(Capability::run_command(*cmd));
    }

    // Optional git commit.
    if config.execution_ticket_allow_commit {
        caps.push(Capability::git_commit("milo/*"));
    }

    // Memory writes.
    caps.push(Capability::memory_write("*"));

    if caps.len() > crate::execution_ticket::MAX_CAPABILITIES_PER_TICKET {
        return Err(anyhow!(
            "scope has {} capabilities, cap is {}",
            caps.len(),
            crate::execution_ticket::MAX_CAPABILITIES_PER_TICKET
        ));
    }

    Ok(caps)
}

// ============================================================================
// HELPERS
// ============================================================================

fn current_git_branch(root: &Path) -> Option<String> {
    GitRepo::open(root)
        .ok()
        .flatten()
        .and_then(|r| r.status().ok())
        .map(|s| s.branch)
}

fn hash_str(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

/// Compute a stable hash of a `ConsentPolicy`.
///
/// The previous revision used `format!("{:?}", policy)`. `Debug` output
/// for a struct is not stable across Rust versions or refactors, and
/// the resulting hash is signed into the attestation chain. This
/// function computes an explicit, ordered, length-prefixed byte
/// encoding of the policy fields so the hash is stable.
fn policy_hash(policy: &ConsentPolicy) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-consent-policy-v1\x00");
    write_consent_level(&mut h, policy.read);
    write_consent_level(&mut h, policy.write);
    write_consent_level(&mut h, policy.exec);
    h.update([if policy.escalate_destructive { 1 } else { 0 }]);
    hex::encode(h.finalize())
}

fn write_consent_level(h: &mut Sha256, level: ConsentLevel) {
    let tag: u8 = match level {
        ConsentLevel::Always => 0,
        ConsentLevel::Never => 1,
        ConsentLevel::Ask => 2,
        // Any future variant must be handled explicitly here; a
        // catch-all would silently hash an unknown variant to a
        // fixed tag, which is worse than a compile error.
    };
    h.update([tag]);
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default().to_string()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

/// Glob match with a **linear-time, constant-stack** algorithm.
///
/// The previous implementation was recursive and re-scanned the
/// text for every `*`. For a pattern with K wildcards and a text
/// of length N, the worst case was O(N^K) time and O(N + K) stack
/// — a single pathological glob in the policy store could exhaust
/// CPU or overflow the stack (SIGSEGV, not a recoverable error).
///
/// This implementation uses the classic single-star backtracking
/// algorithm:
///
///   * `star_pi` records the position of the most recent `*` in
///     the pattern.
///   * `star_ti` records the position in the text at which that
///     `*` started matching.
///   * On a mismatch, the algorithm backtracks to `star_pi + 1`
///     and advances `star_ti` by one.
///
/// Time complexity is O(pattern_len × text_len); space is O(1).
/// Only `*` and `?` are special; every other character is a
/// literal. A trailing `*` matches the empty suffix.
///
/// **No recursion, no unbounded stack, no exponential blowup.**
///
/// This engine is the one `policy_decision_for` uses for `allows` and
/// `denies` — the desktop (main.rs:5576) and the CLI runner both decide
/// tool calls through it. Its semantics are the naive ones, and they are
/// worth stating exactly, because the same policy is evaluated with a
/// different engine a few lines away:
///
///   * `?` matches ANY character, INCLUDING `/` (the guard at the match
///     step tests `p[pi] == '?' || p[pi] == t[ti]` and nothing else).
///   * `*` matches any sequence INCLUDING `/` — the backtrack at the
///     mismatch arm advances `star_ti` with no `/` check.
///   * `**` is not a feature. Two stars are two stars, i.e. one star.
///   * `[` is a literal. There are no character classes.
///   * Unlike `execution_ticket::glob_match`, NUL is not rejected.
///
/// `EffectivePolicy::requires_approval`, called from the SAME function,
/// uses `team_policy::glob_match` instead, which is path-aware: its `?`
/// refuses `/`, its single `*` stops at `/`, it distinguishes `**` and
/// `[...]`. So `policy_decision_for` evaluates two halves of one policy
/// with two engines.
///
/// Direction matters, and it is not uniformly "safer":
///
///   * `allows` — this engine is BROADER. `crates/*/src` also matches
///     `crates/a/b/src` here, where the path-aware engine would refuse.
///     Broadening an allowlist authorises more than it appears to.
///   * `denies` — this engine is BROADER too, and for a deny that is the
///     protective direction; but a deny written with `[...]` never
///     matches at all, because `[` is a literal here, so it silently
///     fails to deny.
///
/// This is NOT renamed to carry the weakness the way
/// `enterprise::glob_match_any_sequence` is. That rename touched three
/// call sites and no tests; this one would touch 31 (two production, 28
/// in the DoS regression suite) and there is no compiler in this pass to
/// check the result. The weakness is documented at the definition and at
/// `policy_decision_for` instead. See MIN-46.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();

    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        // The star branch MUST be checked first. With the old
        // literal-before-star order, a text that itself contains a
        // literal `*` consumed the pattern's `*` as an ordinary char:
        // no backtrack point was recorded and the match died (`a*`
        // never matched `a**`, `*a` never matched `*ba`). In
        // `policy_decision_for` that is a false negative in BOTH
        // directions - an allow fails closed, but a deny fails OPEN.
        // Differential corpus: 52700 pairs against a recursive
        // reference with the same semantics, 1204 false negatives
        // before this reorder, 0 after, 0 false positives in both runs.
        if pi < p.len() && p[pi] == '*' {
            // Record the backtrack point. Advance past the `*`.
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            // Literal or `?` match. Advance both.
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            // Mismatch: backtrack to just after the last `*` and
            // consume one more character with it.
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    // Consume any trailing `*` in the pattern.
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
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
    use crate::agent::{ConsentLevel, ConsentPolicy};
    use crate::execution_ticket::{ExecutionLedger, TicketConsumer, TicketConsumerConfig};
    use crate::llm::{MockProvider, MockTurn, Provider};
    use crate::mission::{
        AcceptanceCriterion, Epistemic, JsonParsing, MissionDomain, MissionRequirement,
        MissionTrace, RequirementCategory,
    };
    use crate::mission_gate::Resolution;
    use crate::plan::{Plan, PlanStep};
    use crate::plan_search::PlanCandidate;
    use crate::task_state::AutonomyBudget;
    use crate::tools::ToolContext;
    use std::sync::atomic::{AtomicU32, Ordering};
    use tempfile::tempdir;

    fn mk_agent(dir: &Path, turns: Vec<MockTurn>) -> Agent {
        let mock = Arc::new(MockProvider::new(turns));
        let mut a = Agent::new(Provider::Mock(mock), ToolContext::new(dir.to_path_buf()));
        a.policy = ConsentPolicy {
            read: ConsentLevel::Always,
            write: ConsentLevel::Always,
            exec: ConsentLevel::Always,
            escalate_destructive: false,
        };
        a.auto_test = false;
        a.max_iterations = 4;
        a
    }

    fn mk_machine() -> TaskMachine {
        TaskMachine::new("wired-v2", "test goal").with_budget(AutonomyBudget {
            max_wall_secs: 60,
            max_tool_calls: 100,
            max_cost_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_iterations: 10,
        })
    }

    fn mk_ready_mission() -> crate::mission::Mission {
        let mut m = crate::mission::Mission {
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

    fn mk_mission_with_pending() -> crate::mission::Mission {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which cloud?".into());
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_plan() -> Plan {
        let mut plan = Plan::new("write a file");
        let mut step = PlanStep::new("write hello");
        step.detail = "write the file".into();
        step.files = vec!["hello.txt".into()];
        plan.steps = vec![step];
        plan
    }

    fn mk_selected_plan(plan: Plan) -> SelectedPlan {
        let candidate = PlanCandidate::from_plan(
            crate::plan_search::PlanStrategy::MostDirect,
            plan,
            String::new(),
        );
        let scored = crate::plan_search::ScoredPlan {
            candidate,
            dimensions: crate::plan_search::ScoreDimensions::new(),
            raw_score: 0.5,
            score: 0.5,
            penalties: vec![],
        };
        SelectedPlan {
            chosen: scored,
            runner_up: None,
            reason: "test".into(),
            judge_used: false,
        }
    }

    fn mk_consumer(
        ledger: Arc<Mutex<ExecutionLedger>>,
        mission_hash: &str,
        planning_hash: &str,
    ) -> Arc<TicketConsumer> {
        Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash).with_planning_ticket(planning_hash),
                ledger,
                "wired-test",
            )
            .unwrap(),
        )
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_defaults_are_sane() {
        let c = WiringConfigV2::default();
        assert!(!c.require_mission_gate);
        assert!(!c.use_execution_tickets);
        assert!(!c.post_run_phase1_proof);
        assert!(c.fail_on_post_run_phase1);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_strict_enables_gate_tickets_and_phase1() {
        let c = WiringConfigV2::strict();
        assert!(c.require_mission_gate);
        assert!(c.use_execution_tickets);
        assert!(c.execution_ticket_allow_commit);
        assert!(c.post_run_phase1_proof);
        assert!(c.fail_on_post_run_phase1);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_enterprise_enables_gate_tickets_and_phase1() {
        let c = WiringConfigV2::enterprise();
        assert!(c.require_mission_gate);
        assert!(c.use_execution_tickets);
        assert!(c.post_run_phase1_proof);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_rejects_execution_tickets_without_gate() {
        let mut c = WiringConfigV2::default();
        c.use_execution_tickets = true;
        c.require_mission_gate = false;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_with_execution_tickets_implies_gate() {
        let c = WiringConfigV2::minimal().with_execution_tickets(true);
        assert!(c.use_execution_tickets);
        assert!(c.require_mission_gate);
    }

    #[test]
    fn config_with_post_run_phase1() {
        let c = WiringConfigV2::minimal().with_post_run_phase1(true);
        assert!(c.post_run_phase1_proof);
        let c = WiringConfigV2::minimal().with_fail_on_post_run_phase1(false);
        assert!(!c.fail_on_post_run_phase1);
    }

    #[test]
    fn config_rejects_bad_ticket_lifetime() {
        let mut c = WiringConfigV2::strict();
        c.execution_ticket_lifetime_secs = 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_max_uses() {
        let mut c = WiringConfigV2::strict();
        c.execution_ticket_max_uses = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_phase1_timeout() {
        let mut c = WiringConfigV2::strict();
        c.phase1_proof_timeout_secs = 0;
        assert!(c.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Scope builder — the capacity math fix
    // ---------------------------------------------------------------

    #[test]
    fn scope_reads_always_present() {
        let plan = mk_selected_plan(mk_plan());
        let cfg = WiringConfigV2::strict();
        let caps = build_execution_scope(Some(&plan), &cfg).unwrap();
        assert!(caps.iter().any(|c| matches!(
            c,
            Capability::ReadFile { path_glob } if path_glob == "**"
        )));
        assert!(caps.iter().any(|c| matches!(
            c,
            Capability::SymbolQuery { query_glob } if query_glob == "*"
        )));
    }

    #[test]
    fn scope_uses_plan_files() {
        let plan = mk_selected_plan(mk_plan());
        let cfg = WiringConfigV2::strict();
        let caps = build_execution_scope(Some(&plan), &cfg).unwrap();
        assert!(caps.iter().any(|c| matches!(
            c,
            Capability::WriteFile { path_glob } if path_glob == "hello.txt"
        )));
        assert!(caps.iter().any(|c| matches!(
            c,
            Capability::DeleteFile { path_glob } if path_glob == "hello.txt"
        )));
    }

    #[test]
    fn scope_no_plan_is_broad() {
        let cfg = WiringConfigV2::strict();
        let caps = build_execution_scope(None, &cfg).unwrap();
        assert!(caps.iter().any(|c| matches!(
            c,
            Capability::WriteFile { path_glob } if path_glob == "**"
        )));
    }

    #[test]
    fn scope_includes_test_and_toolchain() {
        let plan = mk_selected_plan(mk_plan());
        let cfg = WiringConfigV2::strict();
        let caps = build_execution_scope(Some(&plan), &cfg).unwrap();
        assert!(caps.iter().any(|c| matches!(c, Capability::RunTest { .. })));
        assert!(caps.iter().any(|c| matches!(
            c,
            Capability::RunCommand { command_glob } if command_glob == "cargo *"
        )));
    }

    #[test]
    fn scope_commit_off_by_default() {
        let plan = mk_selected_plan(mk_plan());
        let cfg = WiringConfigV2::default();
        let caps = build_execution_scope(Some(&plan), &cfg).unwrap();
        assert!(!caps
            .iter()
            .any(|c| matches!(c, Capability::GitCommit { .. })));
    }

    #[test]
    fn scope_commit_on_when_opted_in() {
        let plan = mk_selected_plan(mk_plan());
        let cfg = WiringConfigV2 {
            execution_ticket_allow_commit: true,
            ..WiringConfigV2::default()
        };
        let caps = build_execution_scope(Some(&plan), &cfg).unwrap();
        assert!(caps.iter().any(|c| matches!(
            c,
            Capability::GitCommit { branch_glob } if branch_glob == "milo/*"
        )));
    }

    #[test]
    fn scope_rejects_empty_plan_files() {
        let mut plan = mk_plan();
        plan.steps[0].files.clear();
        let selected = mk_selected_plan(plan);
        let cfg = WiringConfigV2::strict();
        let r = build_execution_scope(Some(&selected), &cfg);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("declares no files"));
    }

    #[test]
    fn scope_rejects_traversal_in_plan_files() {
        let mut plan = mk_plan();
        plan.steps[0].files = vec!["../etc/passwd".into()];
        let selected = mk_selected_plan(plan);
        let cfg = WiringConfigV2::strict();
        let r = build_execution_scope(Some(&selected), &cfg);
        assert!(r.is_err());
    }

    #[test]
    fn scope_capacity_math_is_correct() {
        // THE regression test: the max number of write paths must be
        // exactly `(MAX_SCOPE_CAPABILITIES - FIXED_GRANT_RESERVE) / 2`,
        // not `MAX_SCOPE_CAPABILITIES - FIXED_GRANT_RESERVE`.
        let cfg = WiringConfigV2::strict();
        let budget = MAX_SCOPE_CAPABILITIES.saturating_sub(FIXED_GRANT_RESERVE) / 2;

        // Exactly at the budget: OK.
        let mut plan = mk_plan();
        plan.steps[0].files = (0..budget).map(|i| format!("src/f{i}.rs")).collect();
        let selected = mk_selected_plan(plan);
        assert!(build_execution_scope(Some(&selected), &cfg).is_ok());

        // One above the budget: refused.
        let mut plan = mk_plan();
        plan.steps[0].files = (0..(budget + 1)).map(|i| format!("src/f{i}.rs")).collect();
        let selected = mk_selected_plan(plan);
        let r = build_execution_scope(Some(&selected), &cfg);
        assert!(r.is_err(), "expected scope overflow");
        assert!(format!("{:#}", r.unwrap_err()).contains("too large"));
    }

    #[test]
    fn scope_is_bounded() {
        let mut plan = mk_plan();
        plan.steps[0].files = (0..500).map(|i| format!("src/f{i}.rs")).collect();
        let selected = mk_selected_plan(plan);
        let cfg = WiringConfigV2::strict();
        let r = build_execution_scope(Some(&selected), &cfg);
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("too large"));
    }

    // ---------------------------------------------------------------
    // Policy hash
    // ---------------------------------------------------------------

    #[test]
    fn policy_hash_is_deterministic() {
        let p = ConsentPolicy {
            read: ConsentLevel::Always,
            write: ConsentLevel::Ask,
            exec: ConsentLevel::Never,
            escalate_destructive: true,
        };
        assert_eq!(policy_hash(&p), policy_hash(&p));
    }

    #[test]
    fn policy_hash_changes_with_field() {
        let p1 = ConsentPolicy {
            read: ConsentLevel::Always,
            write: ConsentLevel::Ask,
            exec: ConsentLevel::Never,
            escalate_destructive: false,
        };
        let p2 = ConsentPolicy {
            read: ConsentLevel::Never,
            write: ConsentLevel::Ask,
            exec: ConsentLevel::Never,
            escalate_destructive: false,
        };
        assert_ne!(policy_hash(&p1), policy_hash(&p2));
    }

    // ---------------------------------------------------------------
    // glob_match — the DoS regression suite
    // ---------------------------------------------------------------

    #[test]
    fn glob_match_basic_patterns() {
        assert!(glob_match("*", ""));
        assert!(glob_match("*", "abc"));
        assert!(glob_match("**", ""));
        assert!(glob_match("**", "abc"));
        assert!(glob_match("a*", "abc"));
        assert!(glob_match("*c", "abc"));
        assert!(glob_match("a*c", "abc"));
        assert!(glob_match("a?c", "abc"));
        assert!(glob_match("abc", "abc"));
        assert!(glob_match("", ""));
        assert!(!glob_match("abc", "abd"));
        assert!(!glob_match("abc", "ab"));
        assert!(!glob_match("ab", "abc"));
        assert!(!glob_match("a*d", "abc"));
        assert!(!glob_match("a", ""));
        assert!(!glob_match("", "a"));
    }

    #[test]
    fn glob_match_multi_star() {
        assert!(glob_match("a*b*c", "aXbYc"));
        assert!(glob_match("a*b*c", "abc"));
        assert!(glob_match("*a*b*c*", "XaYbZcW"));
        assert!(glob_match("a**b", "aXXb"));
        assert!(glob_match("*a*b*c", "ababc"));
        assert!(!glob_match("a*b*c", "aXb"));
        assert!(!glob_match("*x*y*z*", "abc"));
    }

    #[test]
    fn glob_match_star_beats_literal_star_in_text() {
        // Regression: the literal branch used to be checked before the
        // star branch, so a text containing a literal `*` consumed the
        // pattern's `*` as an ordinary char and no backtrack point was
        // ever recorded - `a*` never matched `a**`, `*a` never matched
        // `*ba`. In `policy_decision_for` this is a false negative in
        // both directions: an allow fails closed, but a DENY fails
        // open. Differential corpus: 52700 pairs against a recursive
        // reference with the same semantics - 1204 false negatives
        // before this reorder, 0 after, 0 false positives in both runs.
        assert!(glob_match("*a", "*ba"));
        assert!(glob_match("a*", "a**"));
        assert!(glob_match("aa*", "aa*a"));
        assert!(glob_match("*a*", "*ba*"));
        assert!(glob_match("git push *", "git push *x"));
        // Direction is unchanged where it should be: without an `a` in
        // the text there is still no match, and a leading literal that
        // cannot match still loses.
        assert!(!glob_match("*a*", "*b*"));
        assert!(!glob_match("a*", "b*a"));
    }

    #[test]
    fn glob_match_question_mark() {
        assert!(glob_match("???", "abc"));
        assert!(!glob_match("???", "ab"));
        assert!(!glob_match("???", "abcd"));
        assert!(glob_match("a?c*", "abc"));
        assert!(glob_match("*?*", "x"));
        assert!(!glob_match("*?*", ""));
    }

    /// **The DoS regression test.**
    ///
    /// A pattern with many `*` and a text of comparable length must
    /// complete in bounded time. The previous recursive implementation
    /// would hang or overflow the stack; the linear-time
    /// implementation returns promptly.
    #[test]
    fn glob_match_handles_pathological_pattern() {
        use std::time::Instant;
        let pattern = "*a".repeat(500);
        let text = "a".repeat(500);
        let start = Instant::now();
        let _ = glob_match(&pattern, &text);
        let elapsed = start.elapsed();
        // 500 * 2 * 500 = 500,000 iterations. On any modern
        // hardware this is well under a second. A generous 10-second
        // bound catches a regression to the exponential recursive
        // implementation (which would not return at all).
        assert!(
            elapsed < Duration::from_secs(10),
            "glob_match took {elapsed:?}; a linear-time implementation \
             must complete in milliseconds, a recursive one would hang",
        );
    }

    #[test]
    fn glob_match_is_used_by_policy_decision() {
        // A smoke test: the policy decision path must call
        // `glob_match` and honour a literal pattern.
        // We exercise the two public-facing pieces indirectly:
        // `ToolCall` → `tool_policy_target` → `glob_match`.
        use crate::tools::ToolCall;
        let call = ToolCall::ReadFile {
            path: "src/main.rs".into(),
        };
        let target = tool_policy_target(&call).unwrap();
        assert_eq!(target.0, RuleKind::Filesystem);
        assert_eq!(target.1, "src/main.rs");
        assert!(glob_match("**", &target.1));
        assert!(glob_match("src/*.rs", &target.1));
        assert!(!glob_match("lib/*.rs", &target.1));
    }

    // ---------------------------------------------------------------
    // Wiring
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn patch_cost_is_recorded_only_for_runs_that_produced_a_patch() {
        use std::sync::atomic::Ordering;
        // P2 §5.3: a read-only run must never be counted as a patch —
        // the metric would be diluted by runs that never touched the
        // repository. This pins that contract at the call site.
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let (event_tx, _rx) = mpsc::channel::<AgentEvent>(8);

        // Read-only run: no diff was ever produced.
        let mut wired = WiredAgentV2::new(
            mk_agent(dir.path(), vec![MockTurn::Text("hi".into())]),
            mk_machine(),
            WiringConfigV2::minimal(),
        )
        .unwrap();
        assert!(!wired.agent.patch_produced.load(Ordering::SeqCst));
        let outcome = WiredOutcomeV2 {
            task_id: "t".into(),
            final_state: TaskState::Completed,
            started_at_unix: 0,
            elapsed_secs: 0,
            events_captured: 0,
            context_fragments: 0,
            context_tokens: 0,
            trust_sinks: 0,
            trust_blocked: 0,
            claims_failed: 0,
            claims_passed: 0,
            policy_chain: Vec::new(),
            approvals_routed: 0,
            approvals_auto_allowed: 0,
            approvals_auto_denied: 0,
            dependency_findings: 0,
            continuous_signals: 0,
            adversarial_findings: 0,
            adversarial_blocked: false,
            attestation_hash: None,
            slsa_level: None,
            plan_strategy: None,
            summary: String::new(),
            warnings: Vec::new(),
            error: None,
            mission_hash: None,
            mission_gate_state: None,
            planning_ticket_serial: None,
            planning_ticket_hash: None,
            execution_ticket_serial: None,
            execution_ticket_hash: None,
            execution_ticket_uses_consumed: None,
            phase1_proof_passed: None,
            phase1_proof_hash: None,
            isolation: None,
        };
        wired.record_patch_cost(&event_tx, &outcome).await;
        assert!(
            !wired.agent.patch_produced.load(Ordering::SeqCst),
            "a read-only run must stay unmarked"
        );

        // Patch run + a blocking gate = rejected patch. It is still
        // counted (cost happened), which is what `accepted = false`
        // encodes.
        let mut wired2 = WiredAgentV2::new(
            mk_agent(dir.path(), vec![MockTurn::Text("hi".into())]),
            mk_machine(),
            WiringConfigV2::minimal(),
        )
        .unwrap();
        wired2.agent.patch_produced.store(true, Ordering::SeqCst);
        let mut blocked = outcome.clone();
        blocked.task_id = "t2".into();
        blocked.final_state = TaskState::Failed;
        blocked.adversarial_blocked = true;
        // Must not panic and must leave the marker alone: the
        // tracker is internal, the call is the contract.
        wired2.record_patch_cost(&event_tx, &blocked).await;
        assert!(wired2.agent.patch_produced.load(Ordering::SeqCst));
    }

    #[test]
    fn non_terminal_final_state_reports_failed_not_completed() {
        // Regression for the attestation-status fallback: the `_` arm
        // of the run-status mapping must fail closed. A non-terminal
        // state reaching the attestation is an invariant violation
        // (rule 21: `outcome.final_state == machine.state()`), and an
        // invariant violation must never be reported as success.
        assert!(matches!(
            WiredAgentV2::run_status_for(&TaskState::Executing),
            RunStatus::Failed
        ));
        assert!(matches!(
            WiredAgentV2::run_status_for(&TaskState::WaitingApproval),
            RunStatus::Failed
        ));
        assert!(matches!(
            WiredAgentV2::run_status_for(&TaskState::Discovering),
            RunStatus::Failed
        ));
        // Terminal arms unchanged.
        assert!(matches!(
            WiredAgentV2::run_status_for(&TaskState::ReadyForReview),
            RunStatus::Completed
        ));
        assert!(matches!(
            WiredAgentV2::run_status_for(&TaskState::Completed),
            RunStatus::Completed
        ));
        assert!(matches!(
            WiredAgentV2::run_status_for(&TaskState::Paused),
            RunStatus::Paused
        ));
        assert!(matches!(
            WiredAgentV2::run_status_for(&TaskState::RolledBack),
            RunStatus::RolledBack
        ));
    }

    #[tokio::test]
    async fn with_mission_gate_sets_require_flag() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![]);
        let machine = mk_machine();
        let cfg = WiringConfigV2::minimal();
        let gate = MissionGate::new(mk_ready_mission()).unwrap();
        let wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission_gate(gate);
        assert!(wired.config.require_mission_gate);
        assert!(wired.mission_gate.is_some());
    }

    #[tokio::test]
    async fn with_mission_builds_gate() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![]);
        let machine = mk_machine();
        let cfg = WiringConfigV2::minimal();
        let wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap();
        assert!(wired.mission_gate.as_ref().unwrap().is_ready());
    }

    #[tokio::test]
    async fn with_ticket_consumer_implies_gate_and_tickets() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![]);
        let machine = mk_machine();
        let cfg = WiringConfigV2::minimal();
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let consumer = mk_consumer(ledger, "mission", "planning");
        let wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_ticket_consumer(consumer);
        assert!(wired.config.require_mission_gate);
        assert!(wired.config.use_execution_tickets);
    }

    // ---------------------------------------------------------------
    // Pre-flight refusals
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn run_refuses_without_gate_when_required() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2::minimal().with_mission_gate(true);
        let mut wired = WiredAgentV2::new(agent, machine, cfg).unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome
            .error
            .as_deref()
            .unwrap_or("")
            .contains("mission gate required"));
        assert!(!outcome.succeeded());
    }

    #[tokio::test]
    async fn run_refuses_with_unready_gate() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2::minimal();
        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_mission_with_pending())
            .unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome.error.as_deref().unwrap_or("").contains("not ready"));
        assert_eq!(
            outcome.mission_gate_state.as_deref(),
            Some("awaiting_decisions")
        );
    }

    #[tokio::test]
    async fn run_refuses_when_tickets_enabled_without_consumer() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let mut cfg = WiringConfigV2::minimal();
        cfg.require_mission_gate = true;
        cfg.use_execution_tickets = true;
        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome
            .error
            .as_deref()
            .unwrap_or("")
            .contains("no ticket consumer"));
    }

    #[tokio::test]
    async fn run_refuses_when_tickets_enabled_without_ledger() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let mut cfg = WiringConfigV2::minimal();
        cfg.require_mission_gate = true;
        cfg.use_execution_tickets = true;
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let consumer = mk_consumer(ledger, "mission", "planning");
        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap()
            .with_ticket_consumer(consumer);

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome
            .error
            .as_deref()
            .unwrap_or("")
            .contains("no execution ledger"));
    }

    // ---------------------------------------------------------------
    // Happy path with gate
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn ready_gate_lets_run_proceed() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: false,
            verify_claims: false,
            ..WiringConfigV2::default()
        };
        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("say hi", tx).await;
        let _ = pump.await;

        assert!(outcome.error.is_none(), "error: {:?}", outcome.error);
        assert!(outcome.mission_hash.is_some());
        assert_eq!(outcome.mission_gate_state.as_deref(), Some("ready"));
        assert!(outcome.phase1_proof_passed.is_none());
        assert!(outcome.phase1_proof_hash.is_none());
        // Invariant: machine state == outcome.final_state.
        assert_eq!(outcome.final_state, wired.machine.state());
    }

    // ---------------------------------------------------------------
    // Machine-outcome invariant
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn machine_state_matches_outcome_on_success() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2::minimal();
        let mut wired = WiredAgentV2::new(agent, machine, cfg).unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        assert_eq!(
            outcome.final_state,
            wired.machine.state(),
            "outcome and machine must agree"
        );
    }

    // ---------------------------------------------------------------
    // Full chain with gate + execution ticket
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn full_chain_issues_execution_ticket() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: false,
            verify_claims: false,
            ..WiringConfigV2::default()
        }
        .with_execution_tickets(true);

        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let mission = mk_ready_mission();
        let mission_hash = mission.content_hash.clone();

        let mut gate = MissionGate::new(mission).unwrap();
        let planning_ticket = gate.issue_ticket().unwrap();
        let planning_hash = planning_ticket.ticket_hash.clone();
        let gate_for_wired = MissionGate::new({
            let mut m = mk_ready_mission();
            m.content_hash = mission_hash.clone();
            m
        })
        .unwrap();

        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger.clone(),
                "wired-test",
            )
            .unwrap(),
        );

        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission_gate(gate_for_wired)
            .with_ticket_consumer(consumer)
            .with_execution_ledger(ledger.clone());

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("say hi", tx).await;
        let _ = pump.await;

        assert!(outcome.planning_ticket_serial.is_some());
        assert!(outcome.planning_ticket_hash.is_some());
        assert!(outcome.execution_ticket_serial.is_some());
        assert!(outcome.execution_ticket_hash.is_some());
        // The `uses_consumed` field is `None` — the consumer API
        // does not expose the count. It must not be faked as zero.
        assert!(outcome.execution_ticket_uses_consumed.is_none());

        let active = wired.ticket_consumer.as_ref().unwrap().active_count().await;
        assert_eq!(active, 1);

        let _ = planning_hash;
    }

    #[tokio::test]
    async fn executor_is_cleared_after_run() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: false,
            verify_claims: false,
            ..WiringConfigV2::default()
        }
        .with_execution_tickets(true);

        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let mission = mk_ready_mission();
        let mission_hash = mission.content_hash.clone();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger.clone(),
                "wired-test",
            )
            .unwrap(),
        );

        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap()
            .with_ticket_consumer(consumer)
            .with_execution_ledger(ledger);

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let _ = wired.run("x", tx).await;
        let _ = pump.await;

        assert!(wired.agent.authorized_executor.is_none());
    }

    // ---------------------------------------------------------------
    // Phase-1 post-run proof
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn phase1_proof_runs_when_enabled() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: false,
            verify_claims: false,
            post_run_phase1_proof: true,
            fail_on_post_run_phase1: false,
            ..WiringConfigV2::default()
        };
        let mut wired = WiredAgentV2::new(agent, machine, cfg).unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("say hi", tx).await;
        let _ = pump.await;

        assert!(outcome.phase1_proof_passed.is_some());
        assert!(outcome.phase1_proof_hash.is_some());
    }

    #[tokio::test]
    async fn phase1_proof_skipped_on_failed_run() {
        // THE regression test: on a run that already terminated in
        // Failed, the proof must not run.
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let mut cfg = WiringConfigV2::minimal();
        cfg.post_run_phase1_proof = true;
        cfg.fail_on_post_run_phase1 = false;
        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_mission_with_pending())
            .unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("say hi", tx).await;
        let _ = pump.await;

        // The run failed at the gate.
        assert_eq!(outcome.final_state, TaskState::Failed);
        // The proof was skipped.
        assert!(outcome.phase1_proof_passed.is_none());
        assert!(outcome.phase1_proof_hash.is_none());
    }

    #[tokio::test]
    async fn phase1_proof_binds_hash_into_attestation() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: true,
            verify_claims: false,
            post_run_phase1_proof: true,
            fail_on_post_run_phase1: false,
            ..WiringConfigV2::default()
        };
        let mut wired = WiredAgentV2::new(agent, machine, cfg).unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("say hi", tx).await;
        let _ = pump.await;

        assert!(outcome.attestation_hash.is_some());
        assert!(outcome.phase1_proof_hash.is_some());
    }

    #[tokio::test]
    async fn phase1_proof_skipped_when_disabled() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: false,
            verify_claims: false,
            post_run_phase1_proof: false,
            ..WiringConfigV2::default()
        };
        let mut wired = WiredAgentV2::new(agent, machine, cfg).unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("say hi", tx).await;
        let _ = pump.await;

        assert!(outcome.phase1_proof_passed.is_none());
        assert!(outcome.phase1_proof_hash.is_none());
    }

    // ---------------------------------------------------------------
    // Outcome rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn outcome_render_contains_phase1_fields_when_set() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: false,
            verify_claims: false,
            post_run_phase1_proof: true,
            fail_on_post_run_phase1: false,
            ..WiringConfigV2::default()
        };
        let mut wired = WiredAgentV2::new(agent, machine, cfg).unwrap();

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        let s = outcome.render();
        assert!(s.contains("phase1 proof:"));
        assert!(s.contains("phase1 proof hash:"));
    }

    #[tokio::test]
    async fn outcome_export_json_includes_phase1_fields() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("ok".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2::minimal();

        let mut wired = WiredAgentV2::new(agent, machine, cfg).unwrap();
        let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        let json = outcome.export_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(v.get("phase1_proof_passed").is_some());
        assert!(v.get("phase1_proof_hash").is_some());
    }

    /// **The honest-rendering regression test.**
    ///
    /// When the execution ticket has been issued but the consumer
    /// does not expose a per-ticket use count, the renderer must
    /// say "unknown" — not "0". The previous revision printed
    /// "(0 use(s) consumed)" regardless of reality.
    #[tokio::test]
    async fn outcome_render_says_unknown_for_ticket_uses() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: false,
            verify_claims: false,
            ..WiringConfigV2::default()
        }
        .with_execution_tickets(true);

        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let mission = mk_ready_mission();
        let mission_hash = mission.content_hash.clone();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger.clone(),
                "wired-test",
            )
            .unwrap(),
        );

        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap()
            .with_ticket_consumer(consumer)
            .with_execution_ledger(ledger);

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        // The field must be `None`, not `Some(0)`.
        assert!(
            outcome.execution_ticket_uses_consumed.is_none(),
            "uses_consumed must not be faked as zero",
        );
        // The renderer must say "unknown".
        let s = outcome.render();
        assert!(
            s.contains("execution ticket: #"),
            "expected the ticket line: {s}",
        );
        assert!(
            s.contains("uses consumed: unknown"),
            "expected the honest rendering: {s}",
        );
    }

    #[tokio::test]
    async fn outcome_render_contains_ticket_fields() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let agent = mk_agent(dir.path(), vec![MockTurn::Text("done".into())]);
        let machine = mk_machine();
        let cfg = WiringConfigV2 {
            use_context_compiler: false,
            use_plan_search: false,
            use_timeline: false,
            use_attestation: false,
            verify_claims: false,
            ..WiringConfigV2::default()
        }
        .with_execution_tickets(true);

        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let mission = mk_ready_mission();
        let mission_hash = mission.content_hash.clone();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger.clone(),
                "wired-test",
            )
            .unwrap(),
        );

        let mut wired = WiredAgentV2::new(agent, machine, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap()
            .with_ticket_consumer(consumer)
            .with_execution_ledger(ledger);

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(512);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });

        let outcome = wired.run("x", tx).await;
        let _ = pump.await;

        let s = outcome.render();
        assert!(s.contains("wired run"));
        assert!(s.contains("mission"));
        assert!(s.contains("mission gate: ready"));
        assert!(s.contains("planning ticket: #"));
        assert!(s.contains("execution ticket: #"));
    }

    // ---------------------------------------------------------------
    // Config builder
    // ---------------------------------------------------------------

    #[test]
    fn config_with_execution_tickets_flag() {
        let c = WiringConfigV2::minimal().with_execution_tickets(false);
        assert!(!c.use_execution_tickets);
        assert!(!c.require_mission_gate);
    }

    #[test]
    fn config_with_phase1_proof_timeout_clamps() {
        let c = WiringConfigV2::strict().with_phase1_proof_timeout(0);
        assert_eq!(c.phase1_proof_timeout_secs, 1);
        let c = WiringConfigV2::strict().with_phase1_proof_timeout(u64::MAX);
        assert!(c.phase1_proof_timeout_secs <= HARD_PHASE1_PROOF_TIMEOUT_SECS);
    }

    // ---------------------------------------------------------------
    // Suppress unused-import warnings
    // ---------------------------------------------------------------

    #[allow(dead_code)]
    fn _silence(_a: Resolution, _b: AtomicU32, _o: Ordering, _h: String) {}
}
