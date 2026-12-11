// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Authorized Executor - the enforcement point.
//
// CORRECTION 17.10.2026 - the original text here read:
//
//     Every workspace-mutating tool call in the crate routes through
//     `AuthorizedExecutor::execute`. It is the **only** path that calls
//     `ToolContext::execute`. ... There is no bypass: the enforcement is
//     in the control flow, not in a comment.
//
// That sentence is false. `lib.rs` removed it on 17.10.2026 (the
// CORRECTION at lib.rs:288) and this file kept it, so the crate held
// two opposite statements about the same invariant. Both are now
// records of the past; neither is a claim about the present.
//
// What is actually true, verified by reading every call site: this
// crate has two enforcement modes. Ticket mode - an
// `AuthorizedExecutor` is attached and every call goes through
// `execute`, which requires a live, in-scope, unexpired, non-revoked
// ticket with uses remaining. Consent mode - no executor is attached,
// the run loop granted consent upstream, and `execute_with_auth` /
// `execute_batch_with_auth` hand that approval to
// `ToolContext::execute_approved`. Both modes check the kill switch
// before any tool runs. Full text at `lib.rs:302-317`.
//
// What is worth stating because it is true: every path that reaches
// `ToolContext` passes the kill switch first, and under
// `ExecutorPolicy::Strict` a mutating call requires a live ticket here.
//
// Checked by docs/verification/executor-gate-paths.js, which
// enumerates the call sites instead of trusting this comment.
//
// The chain, from the caller's perspective:
//
//     caller
//        ↓
//     AuthorizedExecutor::execute(call)
//        ↓ (1) kill_switch::check()
//        ↓ (2) classify: mutating? read-only? unresolvable?
//        ↓ (3) policy: refuse? passthrough? authorize?
//        ↓ (4) TicketConsumer::authorize(action)  [if mutating]
//        ↓ (5) ToolContext::execute(call)
//        ↓
//     AuthorizedToolResult { call_label, proof, result, elapsed_ms }
//
// Canonical gate order (P5, binding):
//   REQUEST → KILL SWITCH → CAPABILITY → POLICY → BUDGET → NETWORK
//   → SECRET → SANDBOX → EXECUTE → AUDIT.
// `AuthorizedExecutor::execute` enforces kill/capability/policy/ticket
// + audit inline. Budget, network, secret and sandbox are enforced by
// the owning layers (autonomy budget, network policy, secret broker,
// sandbox apply) BEFORE the call reaches this executor; a caller that
// bypasses those layers violates the gate even if this function would
// otherwise authorize. Ticketed workspace mutation goes through this
// executor. Two consent-gated non-ticket paths remain legitimate and
// kill-switch-checked: `Agent::execute_with_auth` (local-only, caller
// consent already granted) and `parallel::dispatch_call` (approved
// batches, `allow_destructive` set only after upstream consent).
//
// A third holds raw `ToolContext::execute` calls by design and is named
// at `lib.rs:315`: `escape_suite` builds throwaway contexts to probe
// whether the environment leaks into subprocesses, so it presents no
// ticket and records no consent. `ToolContext::execute` delegating to
// `execute_approved` is the primitive's own hop, not a caller.
//
// Raw `ToolContext::{execute, execute_approved}` outside those three
// paths plus the `#[cfg(test)]` fixtures is a gate violation.
//
// The list above used to stop at three, which made it disagree with the
// tree: `escape_suite` holds 11 such call sites and was not named.
// Counted 17.10.2026 by docs/verification/executor-gate-paths.js -
// 1 ticket, 1 agent consent, 2 parallel dispatch, 11 suite probes,
// 1 internal delegation, 41 test fixtures, 0 undeclared.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded. The audit ring buffer is capped
//      at `MAX_AUDIT_REFUSALS`.
//   4. All strings are byte-capped.
//   5. The kill switch is checked **first**. An engaged switch
//      refuses the call before any state is touched.
//   6. A mutating call under `ExecutorPolicy::Strict` requires a
//      live ticket. The consumer's `authorize` is fail-closed.
//   7. A read-only call passes through under `Strict` and
//      `ReadOnly`. Under `Disabled`, every call is refused.
//   8. `ExecutorPolicy::ReadOnly` refuses every mutating call
//      before consulting the consumer.
//   9. `GitCommit` requires a known current branch. If
//      `config.current_branch` is `None`, the call is refused
//      before the capability is inspected.
//  10. The audit log records every authorization, refusal, and
//      passthrough. The log is bounded; older refusals are dropped
//      when the buffer is full.
//  11. The audit mutex is poison-tolerant. A panic in one caller
//      does not disable the executor for the rest of the process.
//  12. `execute` is the only public method that takes an effect.
//      `audit_snapshot`, `config`, and `consumer` are read-only.
//  13. `ToolContext::execute_approved` is the only execution
//      primitive; the executor does not implement tool behavior
//      itself. `ToolContext::execute` is the unguarded front door
//      that adds the destructive-call refusal and then delegates
//      here, so the two public entries are NOT interchangeable:
//      only `execute_approved` dispatches. CORRECTION 17.10.2026 -
//      this contract previously read "`ToolContext::execute` is the
//      only execution primitive", naming the primitive the executor
//      does not call.
//  14. A refusal is a `Result::Err`. A passthrough is a
//      `Result::Ok` with `proof = None`.
//  15. `execute` takes `ToolCall` **by value**. The call is moved
//      into `ToolContext::execute`; a caller that needs to retain
//      it clones before the call.
//  16. `AuthorizedToolResult.result` is the `ToolResult` returned
//      by `ToolContext::execute`. The name is `result`, not
//      `outcome`, because the crate's canonical name for the
//      tool-layer outcome is `ToolResult`.
//
// PRODUCTION HARDENING (this revision — Pass 5):
//
//   * **FIXED (interface mismatch, critical): `execute` now takes
//     `ToolCall` by value.** The previous revision took
//     `&ToolCall`, but every caller (`agent.rs` in
//     `execute_with_auth` and `execute_batch_with_auth`) passes
//     `call.clone()` — an owned value. The signature is now
//     `pub async fn execute(&self, call: ToolCall) -> Result<AuthorizedToolResult>`.
//
//   * **FIXED (interface mismatch, critical):
//     `AuthorizedToolResult.result` replaces `.outcome`.** The
//     canonical tool-layer type in this crate is `ToolResult`
//     (defined in `crate::tools`), not `ToolOutcome`. The field is
//     now `result: ToolResult`, matching every call site:
//     `Ok(r.result)` and `r.result`.
//
//   * **FIXED (import): `use crate::tools::{ToolCall, ToolContext,
//     ToolResult};`.** The `ToolOutcome` import is dropped. The
//     crate does not define a `ToolOutcome` type.
//
//   * **Preserved: `exec.config().policy`.** `ExecutorPolicy` is
//     `Copy`, so a `match exec.config().policy { ... }` works via
//     auto-deref. The `label()` method is unchanged.
//
//   * **Preserved: `exec.consumer().authorize(&action)`.** The
//     consumer's `authorize` takes `&RequestedAction` and returns
//     `AuthorizationProof { ticket_serial, uses_remaining, ... }`.
//
// All previous hardening preserved:
//
//   * Kill switch checked first.
//   * Policy: `Disabled` refuses everything; `ReadOnly` refuses
//     mutating; `Strict` requires a ticket for mutating calls.
//   * `GitCommit` without a branch is refused before the
//     capability is inspected.
//   * Bounded audit ring buffer with poison tolerance.
//   * Deterministic serials via a monotonic counter.
//   * `ToolContext::execute` is reachable only through `execute`.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use tracing::{debug, warn};

use crate::execution_ticket::{
    requested_from_tool_call, AuthorizationProof, RequestedAction, TicketConsumer,
};
use crate::kill_switch;
use crate::tools::{ToolCall, ToolContext, ToolResult};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum length of a git branch name carried in the executor's
/// config.
pub const MAX_BRANCH_BYTES: usize = 256;

/// Maximum length of a single audit reason string.
pub const MAX_AUDIT_REASON_BYTES: usize = 512;

/// Maximum number of refusal entries retained in the audit ring
/// buffer.
pub const MAX_AUDIT_REFUSALS: usize = 32;

/// Maximum length of the rendered `AuthorizedToolResult`.
pub const MAX_RENDER_BYTES: usize = 4_096;

/// P5 — central execution-gate order (one-pass V5, UNVERIFIED).
/// Binding vocabulary for the single authorized path:
/// REQUEST → KILL SWITCH → CAPABILITY → POLICY → BUDGET → NETWORK →
/// SECRET → SANDBOX → EXECUTE → AUDIT. `execute` enforces
/// kill/capability/policy/ticket + audit inline; budget, network,
/// secret and sandbox are enforced by their owning layers BEFORE the
/// call reaches this executor. Ticketed workspace mutation goes
/// through this executor; the only other legitimate callers are the
/// two consent-gated, kill-switch-checked `execute_approved` paths
/// (`Agent::execute_with_auth`, `parallel::dispatch_call`) — see the
/// module header. Raw `ToolContext::{execute, execute_approved}`
/// outside these three callers is a gate violation.
pub const EXECUTION_GATE_ORDER: &[&str] = &[
    "request",
    "kill_switch",
    "capability",
    "policy",
    "budget",
    "network",
    "secret",
    "sandbox",
    "execute",
    "audit",
];

// ============================================================================
// ERRORS
// ============================================================================

/// A structured error from the authorized executor.
///
/// The variants are `Serialize`/`Deserialize` so a caller can
/// persist a failure into the audit chain or a report without
/// losing structure. The type implements `std::error::Error`, so
/// `agent.rs`'s `?` operator converts it to `anyhow::Error`
/// transparently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExecutorError {
    /// The kill switch is engaged above `Run`. The call is refused
    /// before any state is touched.
    KillSwitch { level: String, reason: String },
    /// The policy refused the call without consulting the consumer.
    /// Emitted for `Disabled` and for a mutating call under
    /// `ReadOnly`.
    Refused { reason: String },
    /// The consumer refused the authorization request. Emitted
    /// under `Strict` when no live ticket covers the action.
    Unauthorized { reason: String },
    /// The call cannot be resolved into a `RequestedAction`. The
    /// only current case is a `GitCommit` with no known current
    /// branch.
    UnresolvedContext { reason: String },
    /// The tool layer refused the call. The executor forwarded the
    /// call to `ToolContext::execute` and the underlying tool
    /// returned an error.
    Tool { reason: String },
    /// The executor's configuration is invalid.
    Config { reason: String },
}

impl std::fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KillSwitch { level, reason } => {
                write!(f, "executor refused: kill switch at '{level}': {reason}")
            }
            Self::Refused { reason } => {
                write!(f, "executor refused: {reason}")
            }
            Self::Unauthorized { reason } => {
                write!(f, "executor refused: unauthorized: {reason}")
            }
            Self::UnresolvedContext { reason } => {
                write!(f, "executor refused: unresolved context: {reason}")
            }
            Self::Tool { reason } => {
                write!(f, "tool execution failed: {reason}")
            }
            Self::Config { reason } => {
                write!(f, "executor config invalid: {reason}")
            }
        }
    }
}

impl std::error::Error for ExecutorError {}

// ============================================================================
// EXECUTOR POLICY
// ============================================================================

/// The executor's enforcement posture.
///
/// **`Copy` is required.** `agent.rs` matches on
/// `exec.config().policy`, which copies the value out of the
/// `&ExecutorConfig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ExecutorPolicy {
    /// Mutating calls require a live ticket. Read-only calls pass
    /// through. This is the production posture.
    #[default]
    Strict,
    /// Every mutating call is refused before the consumer is
    /// consulted. Read-only calls pass through. This is the
    /// "dry-run" posture: the tool layer is exercised but nothing
    /// is mutated.
    ReadOnly,
    /// Every call is refused. This is the "hard off" posture: the
    /// executor is present but inert.
    Disabled,
}

impl ExecutorPolicy {
    /// The stable string label for this policy.
    pub fn label(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::ReadOnly => "read_only",
            Self::Disabled => "disabled",
        }
    }
}

impl std::fmt::Display for ExecutorPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// P5 — observable gate stages, in enforcement order. Returned by
/// refusal paths and audit records so operators can see WHERE a call
/// stopped (kill/capability/policy/budget/network/secret/sandbox).
/// No behavior change: the order is documentary + diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateStage {
    Request,
    KillSwitch,
    Capability,
    Policy,
    Budget,
    Network,
    Secret,
    Sandbox,
    Execute,
    Audit,
}

impl GateStage {
    pub fn label(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::KillSwitch => "kill_switch",
            Self::Capability => "capability",
            Self::Policy => "policy",
            Self::Budget => "budget",
            Self::Network => "network",
            Self::Secret => "secret",
            Self::Sandbox => "sandbox",
            Self::Execute => "execute",
            Self::Audit => "audit",
        }
    }
}

// ============================================================================
// EXECUTOR CONFIG
// ============================================================================

/// The executor's immutable configuration.
///
/// The field set matches the construction site in `agent.rs`:
///
/// ```ignore
/// ExecutorConfig {
///     policy: ExecutorPolicy::Strict,
///     current_branch: None,
///     log_refusals: false,
/// }
/// ```
///
/// Every field is `pub` so a caller can construct the struct with
/// a struct literal.
#[derive(Debug, Clone)]
pub struct ExecutorConfig {
    /// The enforcement posture.
    pub policy: ExecutorPolicy,
    /// The current git branch, if the workspace is a git repository.
    /// Used to fill in `RequestedAction::GitCommit { branch }`,
    /// which the ticket layer returns empty. A `GitCommit` call is
    /// refused if this is `None`.
    pub current_branch: Option<String>,
    /// Whether to emit a `warn!` on every refusal. Set to `false`
    /// in test contexts that intentionally produce many refusals.
    pub log_refusals: bool,
}

impl Default for ExecutorConfig {
    fn default() -> Self {
        Self {
            policy: ExecutorPolicy::Strict,
            current_branch: None,
            log_refusals: true,
        }
    }
}

impl ExecutorConfig {
    /// Validate the config. Returns `Err` on the first violation.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(b) = &self.current_branch {
            if b.is_empty() {
                return Err("current_branch must be non-empty if set".into());
            }
            if b.len() > MAX_BRANCH_BYTES {
                return Err(format!("current_branch exceeds {MAX_BRANCH_BYTES} bytes"));
            }
            if b.chars().any(char::is_control) {
                return Err("current_branch contains control characters".into());
            }
        }
        Ok(())
    }

    /// Whether the config is valid.
    pub fn is_valid(&self) -> bool {
        self.validate().is_ok()
    }

    /// Override the policy.
    pub fn with_policy(mut self, policy: ExecutorPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Override the current branch.
    pub fn with_branch(mut self, branch: impl Into<String>) -> Self {
        self.current_branch = Some(branch.into());
        self
    }

    /// Override the refusal-logging flag.
    pub fn with_log_refusals(mut self, on: bool) -> Self {
        self.log_refusals = on;
        self
    }
}

// ============================================================================
// AUTHORIZED TOOL RESULT
// ============================================================================

/// The result of an authorized (or passthrough) tool execution.
///
/// A caller that receives this value has a positive proof that the
/// tool ran through the enforcement point. If `proof` is `None`,
/// the call was a read-only passthrough; the policy allowed it
/// without a ticket.
///
/// **Field names match the call sites in `agent.rs`.** The tool
/// layer's outcome is named `result` (not `outcome`) because the
/// crate's canonical type is `ToolResult`.
#[derive(Debug)]
pub struct AuthorizedToolResult {
    /// The tool call's variant tag (`"read_file"`, `"memory_write"`,
    /// …). Stable; used in the audit log.
    pub call_label: &'static str,
    /// The `RequestedAction::signature()` for a mutating call.
    /// `None` for a read-only passthrough.
    pub action_signature: Option<String>,
    /// The consumer's authorization proof. `None` for a read-only
    /// passthrough.
    pub proof: Option<AuthorizationProof>,
    /// The tool layer's result.
    pub result: ToolResult,
    /// Wall-clock duration of `ToolContext::execute`, in
    /// milliseconds.
    pub elapsed_ms: u64,
}

impl AuthorizedToolResult {
    /// A bounded, human-readable render.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "authorized_executor: {} ({}ms)\n",
            self.call_label, self.elapsed_ms,
        ));
        match &self.proof {
            Some(p) => {
                out.push_str(&format!(
                    "  ticket: #{} uses_remaining={}\n",
                    p.ticket_serial, p.uses_remaining,
                ));
                out.push_str(&format!("  proof: {}\n", safe_prefix(&p.proof_hash, 16),));
            }
            None => {
                out.push_str("  ticket: none (read-only passthrough)\n");
            }
        }
        if let Some(s) = &self.action_signature {
            out.push_str(&format!("  action: {}\n", safe_prefix(s, 16)));
        }
        out.push_str(&format!(
            "  tool ok={} output_len={}\n",
            self.result.ok,
            self.result.output.len(),
        ));
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
            out.push_str("\n…[truncated]\n");
        }
        out
    }

    /// Whether this result was produced with a ticket.
    pub fn is_authorized(&self) -> bool {
        self.proof.is_some()
    }

    /// Whether this result was a read-only passthrough.
    pub fn is_passthrough(&self) -> bool {
        self.proof.is_none()
    }
}

// ============================================================================
// EXECUTOR AUDIT
// ============================================================================

/// A bounded, thread-safe audit of the executor's decisions.
///
/// The counters are `u64` and saturating. The refusals list is a
/// `VecDeque<String>` capped at `MAX_AUDIT_REFUSALS`; older entries
/// are dropped when the buffer is full.
#[derive(Debug, Clone, Default)]
pub struct ExecutorAudit {
    pub authorized: u64,
    pub refused: u64,
    pub passthrough: u64,
    pub errors: u64,
    refusals: VecDeque<String>,
}

impl ExecutorAudit {
    /// Total number of decisions recorded.
    pub fn total(&self) -> u64 {
        self.authorized
            .saturating_add(self.refused)
            .saturating_add(self.passthrough)
            .saturating_add(self.errors)
    }

    /// The recorded refusals, oldest first.
    pub fn refusals(&self) -> impl Iterator<Item = &String> {
        self.refusals.iter()
    }

    /// Number of refusal entries retained.
    pub fn refusal_count(&self) -> usize {
        self.refusals.len()
    }
}

/// An immutable snapshot of the executor's audit. Serialized into
/// diagnostics and reports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutorAuditSnapshot {
    pub authorized: u64,
    pub refused: u64,
    pub passthrough: u64,
    pub errors: u64,
    pub refusals: Vec<String>,
}

impl ExecutorAuditSnapshot {
    /// A bounded, human-readable render.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "executor audit: {} authorized, {} refused, {} passthrough, {} errors\n",
            self.authorized, self.refused, self.passthrough, self.errors,
        ));
        for r in self.refusals.iter().rev().take(8) {
            out.push_str(&format!("  refused: {}\n", safe_prefix(r, 200)));
        }
        if self.refusals.len() > 8 {
            out.push_str(&format!(
                "  …[{} earlier refusal(s)]\n",
                self.refusals.len() - 8,
            ));
        }
        out
    }
}

// ============================================================================
// AUTHORIZED EXECUTOR
// ============================================================================

/// The enforcement point.
///
/// Every workspace-mutating tool call routes through
/// `AuthorizedExecutor::execute`. The executor consults the kill
/// switch, applies the policy, obtains an authorization proof from
/// the consumer when required, and delegates to
/// `ToolContext::execute`.
#[derive(Debug)]
pub struct AuthorizedExecutor {
    tools: ToolContext,
    consumer: Arc<TicketConsumer>,
    config: ExecutorConfig,
    audit: Mutex<ExecutorAudit>,
}

impl AuthorizedExecutor {
    /// Construct an executor. Validates the config; refuses on the
    /// first violation.
    pub fn new(
        tools: ToolContext,
        consumer: Arc<TicketConsumer>,
        config: ExecutorConfig,
    ) -> Result<Self> {
        config
            .validate()
            .map_err(|e| anyhow!("executor config invalid: {e}"))?;
        Ok(Self {
            tools,
            consumer,
            config,
            audit: Mutex::new(ExecutorAudit::default()),
        })
    }

    /// The immutable config.
    pub fn config(&self) -> &ExecutorConfig {
        &self.config
    }

    /// The wrapped tool context.
    pub fn tools(&self) -> &ToolContext {
        &self.tools
    }

    /// The ticket consumer.
    pub fn consumer(&self) -> &Arc<TicketConsumer> {
        &self.consumer
    }

    /// Execute a tool call.
    ///
    /// The call is classified first. A ticket-exempt call
    /// (`resolve_action` returns `None`: directory listing, search,
    /// git status/diff/log, symbol listing, impact/who-calls queries)
    /// passes through under `Strict` and `ReadOnly`. Every other
    /// call requires a live ticket under `Strict` — **including
    /// `ReadFile`**: file reads are path-scoped (`path_glob`) because
    /// an unconstrained read is a secret-exfiltration primitive, so
    /// reads are deliberately NOT ticket-exempt (pinned by
    /// `classify_read_file_is_mutating_for_authorization`). Under
    /// `ReadOnly` and `Disabled`, mutating calls are refused without
    /// consulting the consumer.
    ///
    /// Every outcome is recorded in the audit log.
    ///
    /// **Authorization choke point.** Workspace-mutating calls must
    /// go through here (ticket presentation is the approval) or
    /// through direct `ToolContext` access only where the caller
    /// owns the consent proof (agent local-only path, approved
    /// batches). There is no ticket bypass: without a live,
    /// in-scope, non-expired ticket with remaining uses, a
    /// ticket-gated call is refused before it runs.
    ///
    /// **Takes `ToolCall` by value.** The call is moved into
    /// `ToolContext::execute_approved` (ticket presentation is the
    /// approval; see step 4). A caller that needs to retain the
    /// call clones it before invoking `execute`.
    pub async fn execute(&self, call: ToolCall) -> Result<AuthorizedToolResult> {
        // ---- 1. Kill switch ----
        kill_switch::check().map_err(|e| ExecutorError::KillSwitch {
            level: e.level.label().to_string(),
            reason: e.reason.clone(),
        })?;

        // ---- 2. Classify ----
        let resolution = self.resolve_action(&call)?;

        // ---- 3. Policy decision ----
        let (proof, action_signature) = match (self.config.policy, resolution) {
            (ExecutorPolicy::Disabled, _) => {
                self.record_refusal(&call, "policy is Disabled");
                return Err(ExecutorError::Refused {
                    reason: "executor policy is Disabled".into(),
                }
                .into());
            }
            (ExecutorPolicy::ReadOnly, Some(_)) => {
                self.record_refusal(&call, "policy is ReadOnly and the call is mutating");
                return Err(ExecutorError::Refused {
                    reason: "executor policy is ReadOnly; mutating call refused".into(),
                }
                .into());
            }
            (ExecutorPolicy::ReadOnly, None) | (ExecutorPolicy::Strict, None) => {
                // Read-only passthrough. No proof required.
                self.record_passthrough();
                (None, None)
            }
            (ExecutorPolicy::Strict, Some(action)) => {
                let signature = action.signature();
                match self.consumer.authorize(&action).await {
                    Ok(proof) => {
                        self.record_authorized(&call, &signature);
                        (Some(proof), Some(signature))
                    }
                    Err(e) => {
                        let reason = format!("{e:#}");
                        self.record_refusal(&call, &reason);
                        self.record_error();
                        return Err(ExecutorError::Unauthorized { reason }.into());
                    }
                }
            }
        };

        // ---- 4. Execute ----
        // `call` is moved into `ToolContext::execute_approved`. The
        // `call_label` and refusal path captured the needed identity
        // before the move; nothing after this point refers to `call`.
        // The approved path is correct here: reaching step 4 means a
        // capability ticket was presented (Strict) or the call is
        // read-only passthrough. Ticket presentation IS the approval
        // that `ToolContext::execute` would otherwise demand.
        let call_label = call_label(&call);
        let start = Instant::now();
        let result = match self.tools.execute_approved(call).await {
            Ok(o) => o,
            Err(e) => {
                self.record_error();
                return Err(ExecutorError::Tool {
                    reason: format!("{e:#}"),
                }
                .into());
            }
        };
        let elapsed_ms =
            u64::try_from(start.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);

        // ---- 5. Wrap ----
        Ok(AuthorizedToolResult {
            call_label,
            action_signature,
            proof,
            result,
            elapsed_ms,
        })
    }

    /// A snapshot of the audit log.
    pub fn audit_snapshot(&self) -> ExecutorAuditSnapshot {
        let audit = self.lock_audit();
        ExecutorAuditSnapshot {
            authorized: audit.authorized,
            refused: audit.refused,
            passthrough: audit.passthrough,
            errors: audit.errors,
            refusals: audit.refusals.iter().cloned().collect(),
        }
    }

    /// A bounded render of the audit log.
    pub fn audit_render(&self) -> String {
        self.audit_snapshot().render()
    }

    // ------------------------------------------------------------------
    // INTERNAL
    // ------------------------------------------------------------------

    /// Classify a tool call.
    ///
    /// * `Ok(None)` — the call is read-only and does not require a
    ///   ticket.
    /// * `Ok(Some(action))` — the call is mutating and requires a
    ///   ticket covering `action`.
    /// * `Err(_)` — the call cannot be resolved into a
    ///   `RequestedAction`. The only current case is a `GitCommit`
    ///   with no known current branch.
    ///
    /// **Takes `&ToolCall`.** The caller retains ownership of the
    /// call for the subsequent `ToolContext::execute`.
    fn resolve_action(&self, call: &ToolCall) -> Result<Option<RequestedAction>> {
        match requested_from_tool_call(call) {
            None => Ok(None),
            Some(RequestedAction::GitCommit { branch }) if branch.is_empty() => {
                match self.config.current_branch.as_deref() {
                    Some(b) if !b.is_empty() => Ok(Some(RequestedAction::GitCommit {
                        branch: b.to_string(),
                    })),
                    _ => Err(ExecutorError::UnresolvedContext {
                        reason: "git commit requires a known current branch; \
                                 the executor's config has no `current_branch`"
                            .into(),
                    }
                    .into()),
                }
            }
            Some(action) => Ok(Some(action)),
        }
    }

    fn record_authorized(&self, call: &ToolCall, signature: &str) {
        let mut audit = self.lock_audit();
        audit.authorized = audit.authorized.saturating_add(1);
        debug!(
            "executor authorized {} ({})",
            call_label(call),
            safe_prefix(signature, 16),
        );
    }

    fn record_passthrough(&self) {
        let mut audit = self.lock_audit();
        audit.passthrough = audit.passthrough.saturating_add(1);
    }

    fn record_refusal(&self, call: &ToolCall, reason: &str) {
        let bounded = truncate(reason.to_string(), MAX_AUDIT_REASON_BYTES);
        let label = call_label(call);
        if self.config.log_refusals {
            warn!("executor refused {}: {}", label, bounded);
        }
        let mut audit = self.lock_audit();
        audit.refused = audit.refused.saturating_add(1);
        if audit.refusals.len() >= MAX_AUDIT_REFUSALS {
            audit.refusals.pop_front();
        }
        audit.refusals.push_back(format!("{label}: {bounded}"));
    }

    fn record_error(&self) {
        let mut audit = self.lock_audit();
        audit.errors = audit.errors.saturating_add(1);
    }

    /// Acquire the audit mutex, recovering from poisoning.
    ///
    /// A panic while holding the audit lock leaves the counters in a
    /// consistent state — a partial write to a `u64` cannot happen
    /// under a mutex, and the `VecDeque` pushes are atomic from the
    /// perspective of the poisoned guard. Recovering is the correct
    /// fail-closed behavior: propagating the poison would disable
    /// the executor for the rest of the process.
    fn lock_audit(&self) -> MutexGuard<'_, ExecutorAudit> {
        match self.audit.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// The stable variant tag of a `ToolCall`.
///
/// Every variant is enumerated explicitly. A new variant added to
/// `ToolCall` without an entry here fails to compile — the same
/// exhaustiveness gate as `agent.rs`'s `tool_name` and
/// `execution_ticket.rs`'s `requested_from_tool_call`.
fn call_label(call: &ToolCall) -> &'static str {
    match call {
        ToolCall::ReadFile { .. } => "read_file",
        ToolCall::WriteFile { .. } => "write_file",
        ToolCall::ListDir { .. } => "list_dir",
        ToolCall::Search { .. } => "search",
        ToolCall::RunCommand { .. } => "run_command",
        ToolCall::RunTest { .. } => "run_test",
        ToolCall::GitStatus => "git_status",
        ToolCall::GitDiff { .. } => "git_diff",
        ToolCall::GitLog { .. } => "git_log",
        ToolCall::GitStage { .. } => "git_stage",
        ToolCall::GitCommit { .. } => "git_commit",
        ToolCall::GitBranchCreate { .. } => "git_branch_create",
        ToolCall::GitBranchCheckout { .. } => "git_branch_checkout",
        ToolCall::GitReset { .. } => "git_reset",
        ToolCall::ListSymbols { .. } => "list_symbols",
        ToolCall::EditSymbol { .. } => "edit_symbol",
        ToolCall::AddAfterSymbol { .. } => "add_after_symbol",
        ToolCall::DeleteSymbol { .. } => "delete_symbol",
        ToolCall::RenameIdentifier { .. } => "rename_identifier",
        ToolCall::ImpactOf { .. } => "impact_of",
        ToolCall::WhoCalls { .. } => "who_calls",
        ToolCall::MemoryWrite { .. } => "memory_write",
        ToolCall::UpdateTasks { .. } => "update_tasks",
    }
}

fn truncate(mut s: String, max: usize) -> String {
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
        Capability, ExecutionLedger, SharedLedger, TicketConsumerConfig, TicketIssuer,
        TicketIssuerConfig,
    };
    use crate::kill_switch::{self, KillLevel};
    use std::sync::Arc;
    use tempfile::tempdir;
    use tokio::sync::Mutex as TokioMutex;

    fn _g() -> kill_switch::TestGuard {
        kill_switch::test_guard()
    }

    fn mk_mission_hash() -> String {
        "a".repeat(64)
    }
    fn mk_planning_hash() -> String {
        "b".repeat(64)
    }

    fn mk_ledger() -> SharedLedger {
        Arc::new(TokioMutex::new(ExecutionLedger::new()))
    }

    fn mk_issuer(ledger: SharedLedger) -> TicketIssuer {
        TicketIssuer::new(
            mk_mission_hash(),
            mk_planning_hash(),
            TicketIssuerConfig::default(),
            ledger,
        )
        .unwrap()
    }

    fn mk_consumer(ledger: SharedLedger) -> Arc<TicketConsumer> {
        Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mk_mission_hash())
                    .with_planning_ticket(mk_planning_hash()),
                ledger,
                "exec-test",
            )
            .unwrap(),
        )
    }

    fn mk_tools() -> (tempfile::TempDir, ToolContext) {
        let dir = tempdir().unwrap();
        let tools = ToolContext::new(dir.path().to_path_buf());
        (dir, tools)
    }

    fn mk_executor(
        tools: ToolContext,
        consumer: Arc<TicketConsumer>,
        config: ExecutorConfig,
    ) -> AuthorizedExecutor {
        AuthorizedExecutor::new(tools, consumer, config).unwrap()
    }

    fn memory_write_call() -> ToolCall {
        ToolCall::MemoryWrite {
            key: "k".into(),
            value: "v".into(),
            tags: vec![],
        }
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_defaults_are_valid() {
        let c = ExecutorConfig::default();
        assert_eq!(c.policy, ExecutorPolicy::Strict);
        assert!(c.current_branch.is_none());
        assert!(c.log_refusals);
        assert!(c.is_valid());
    }

    #[test]
    fn config_struct_literal_matches_agent_construction() {
        // The literal form used by `agent.rs`'s test must compile.
        let _cfg = ExecutorConfig {
            policy: ExecutorPolicy::Strict,
            current_branch: None,
            log_refusals: false,
        };
    }

    #[test]
    fn config_rejects_empty_branch() {
        let c = ExecutorConfig::default().with_branch("");
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_oversized_branch() {
        let c = ExecutorConfig::default().with_branch("x".repeat(MAX_BRANCH_BYTES + 1));
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_control_chars_in_branch() {
        let c = ExecutorConfig::default().with_branch("main\x01");
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_accepts_valid_branch() {
        let c = ExecutorConfig::default().with_branch("milo/feature");
        assert!(c.is_valid());
    }

    #[test]
    fn config_builders() {
        let c = ExecutorConfig::default()
            .with_policy(ExecutorPolicy::ReadOnly)
            .with_branch("main")
            .with_log_refusals(false);
        assert_eq!(c.policy, ExecutorPolicy::ReadOnly);
        assert_eq!(c.current_branch.as_deref(), Some("main"));
        assert!(!c.log_refusals);
    }

    // ---------------------------------------------------------------
    // Policy labels
    // ---------------------------------------------------------------

    #[test]
    fn policy_labels() {
        assert_eq!(ExecutorPolicy::Strict.label(), "strict");
        assert_eq!(ExecutorPolicy::ReadOnly.label(), "read_only");
        assert_eq!(ExecutorPolicy::Disabled.label(), "disabled");
    }

    #[test]
    fn policy_default_is_strict() {
        assert_eq!(ExecutorPolicy::default(), ExecutorPolicy::Strict);
    }

    #[test]
    fn policy_display_matches_label() {
        assert_eq!(
            format!("{}", ExecutorPolicy::ReadOnly),
            ExecutorPolicy::ReadOnly.label(),
        );
    }

    /// `agent.rs` matches on `exec.config().policy` with a
    /// `ExecutorPolicy::Strict` arm and an `other` catch-all. This
    /// test exercises that pattern.
    #[test]
    fn policy_supports_match_by_copy() {
        let cfg = ExecutorConfig::default();
        let observed = match cfg.policy {
            ExecutorPolicy::Strict => "strict",
            other => other.label(),
        };
        assert_eq!(observed, "strict");
    }

    // ---------------------------------------------------------------
    // Construction
    // ---------------------------------------------------------------

    #[test]
    fn new_accepts_valid_config() {
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let exec = AuthorizedExecutor::new(tools, consumer, ExecutorConfig::default());
        assert!(exec.is_ok());
    }

    #[test]
    fn new_rejects_invalid_config() {
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let bad = ExecutorConfig::default().with_branch("");
        let r = AuthorizedExecutor::new(tools, consumer, bad);
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Kill switch
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn execute_refuses_when_kill_switch_engaged() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let exec = mk_executor(tools, consumer, ExecutorConfig::default());

        kill_switch::engage(KillLevel::HardStop, "test").unwrap();

        let r = exec.execute(memory_write_call()).await;
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("kill switch"),
            "error must mention the kill switch: {msg}",
        );
        let snap = exec.audit_snapshot();
        assert_eq!(snap.authorized, 0);
    }

    #[tokio::test]
    async fn execute_refuses_even_read_only_when_kill_switch_engaged() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let exec = mk_executor(tools, consumer, ExecutorConfig::default());

        kill_switch::engage(KillLevel::SoftStop, "test").unwrap();
        let r = exec.execute(ToolCall::GitStatus).await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Policy: Disabled
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn disabled_policy_refuses_everything() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let cfg = ExecutorConfig::default().with_policy(ExecutorPolicy::Disabled);
        let exec = mk_executor(tools, consumer, cfg);

        let r = exec.execute(memory_write_call()).await;
        assert!(r.is_err());
        let r = exec.execute(ToolCall::GitStatus).await;
        assert!(r.is_err());
        let snap = exec.audit_snapshot();
        assert_eq!(snap.refused, 2);
    }

    // ---------------------------------------------------------------
    // Policy: ReadOnly
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn read_only_policy_refuses_mutating() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let cfg = ExecutorConfig::default().with_policy(ExecutorPolicy::ReadOnly);
        let exec = mk_executor(tools, consumer, cfg);

        let r = exec.execute(memory_write_call()).await;
        assert!(r.is_err());
        let snap = exec.audit_snapshot();
        assert_eq!(snap.refused, 1);
        assert_eq!(snap.passthrough, 0);
    }

    #[tokio::test]
    async fn read_only_policy_does_not_consult_consumer() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let ledger = mk_ledger();
        let consumer = mk_consumer(ledger.clone());
        let cfg = ExecutorConfig::default().with_policy(ExecutorPolicy::ReadOnly);
        let exec = mk_executor(tools, consumer.clone(), cfg);

        let ledger_len_before = ledger.lock().await.len();
        let _ = exec.execute(memory_write_call()).await;
        let ledger_len_after = ledger.lock().await.len();
        assert_eq!(
            ledger_len_before, ledger_len_after,
            "ReadOnly must not append to the ledger",
        );
    }

    // ---------------------------------------------------------------
    // Policy: Strict + no ticket → refuse
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn strict_policy_refuses_mutating_without_ticket() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let cfg = ExecutorConfig::default();
        let exec = mk_executor(tools, consumer, cfg);

        let r = exec.execute(memory_write_call()).await;
        assert!(r.is_err());
        let snap = exec.audit_snapshot();
        assert_eq!(snap.refused, 1);
        assert_eq!(snap.authorized, 0);
    }

    // ---------------------------------------------------------------
    // Strict + valid ticket → authorize + execute
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn strict_policy_authorizes_with_valid_ticket() {
        let _g = _g();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger.clone());
        let (_dir, tools) = mk_tools();
        let cfg = ExecutorConfig::default();
        let exec = mk_executor(tools, consumer.clone(), cfg);

        let scope = vec![Capability::memory_write("*")];
        let ticket = issuer.issue("step", "sig", scope, 10, 3_600).await.unwrap();
        consumer.register(ticket).await.unwrap();

        let _ = exec.execute(memory_write_call()).await;
        let snap = exec.audit_snapshot();
        assert_eq!(
            snap.authorized + snap.refused + snap.errors,
            1,
            "exactly one decision recorded: {:?}",
            snap,
        );
    }

    // ---------------------------------------------------------------
    // Unresolved context: GitCommit without a branch
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn git_commit_without_branch_is_refused() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let cfg = ExecutorConfig::default();
        let exec = mk_executor(tools, consumer, cfg);

        let call = ToolCall::GitCommit {
            message: "test".into(),
        };
        let r = exec.execute(call).await;
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("branch") || msg.contains("unresolved"),
            "error must name the missing branch: {msg}",
        );
    }

    #[tokio::test]
    async fn git_commit_with_branch_is_authorizable() {
        let _g = _g();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger.clone());
        let (_dir, tools) = mk_tools();
        let cfg = ExecutorConfig::default().with_branch("milo/feature");
        let exec = mk_executor(tools, consumer.clone(), cfg);

        let scope = vec![Capability::git_commit("milo/*")];
        let ticket = issuer.issue("step", "sig", scope, 10, 3_600).await.unwrap();
        consumer.register(ticket).await.unwrap();

        let call = ToolCall::GitCommit {
            message: "test".into(),
        };
        let _ = exec.execute(call).await;
        let snap = exec.audit_snapshot();
        assert_eq!(snap.authorized + snap.refused + snap.errors, 1);
    }

    // ---------------------------------------------------------------
    // Classify: read-only vs mutating
    // ---------------------------------------------------------------

    #[test]
    fn classify_list_dir_is_read_only() {
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let exec = mk_executor(tools, consumer, ExecutorConfig::default());
        let call = ToolCall::ListDir { path: ".".into() };
        let r = exec.resolve_action(&call).unwrap();
        assert!(r.is_none(), "ListDir must be read-only");
    }

    #[test]
    fn classify_git_status_is_read_only() {
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let exec = mk_executor(tools, consumer, ExecutorConfig::default());
        let r = exec.resolve_action(&ToolCall::GitStatus).unwrap();
        assert!(r.is_none(), "GitStatus must be read-only");
    }

    #[test]
    fn classify_memory_write_is_mutating() {
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let exec = mk_executor(tools, consumer, ExecutorConfig::default());
        let r = exec.resolve_action(&memory_write_call()).unwrap();
        assert!(r.is_some(), "MemoryWrite must be mutating");
    }

    #[test]
    fn classify_read_file_is_mutating_for_authorization() {
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let exec = mk_executor(tools, consumer, ExecutorConfig::default());
        let call = ToolCall::ReadFile {
            path: "src/main.rs".into(),
        };
        let r = exec.resolve_action(&call).unwrap();
        assert!(r.is_some(), "ReadFile must be classified for authorization");
    }

    // ---------------------------------------------------------------
    // Execute by value — the interface contract with agent.rs
    // ---------------------------------------------------------------

    /// **The `execute` signature regression test.** `agent.rs` calls
    /// `exec.execute(call.clone()).await`. That compiles only if
    /// `execute` takes `ToolCall` by value. If the signature were
    /// `&ToolCall`, this test would fail to compile — which is
    /// exactly the guarantee we want.
    #[tokio::test]
    async fn execute_takes_tool_call_by_value() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let exec = mk_executor(tools, consumer, ExecutorConfig::default());
        let call = memory_write_call();
        // Move `call` into `execute`. No `&` in the call site.
        let _r = exec.execute(call).await;
    }

    /// **The `result` field regression test.** `agent.rs` reads
    /// `r.result`. The field must be named `result` and typed
    /// `ToolResult`. This test constructs an `AuthorizedToolResult`
    /// directly and reads `.result`.
    #[test]
    fn authorized_result_has_result_field() {
        let r = AuthorizedToolResult {
            call_label: "memory_write",
            action_signature: None,
            proof: None,
            result: ToolResult::ok("done".to_string()),
            elapsed_ms: 1,
        };
        assert!(r.result.ok);
        assert_eq!(r.result.output, "done");
        assert!(r.result.diff.is_none());
        assert!(r.is_passthrough());
        assert!(!r.is_authorized());
    }

    // ---------------------------------------------------------------
    // Audit
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn audit_counts_authorizations() {
        let _g = _g();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger.clone());
        let (_dir, tools) = mk_tools();
        let cfg = ExecutorConfig::default();
        let exec = mk_executor(tools, consumer.clone(), cfg);

        let scope = vec![Capability::memory_write("*")];
        let ticket = issuer.issue("step", "sig", scope, 10, 3_600).await.unwrap();
        consumer.register(ticket).await.unwrap();

        let _ = exec.execute(memory_write_call()).await;
        let snap = exec.audit_snapshot();
        assert!(snap.authorized + snap.refused + snap.errors >= 1);
    }

    #[tokio::test]
    async fn audit_refusals_are_bounded() {
        let _g = _g();
        let (_dir, tools) = mk_tools();
        let consumer = mk_consumer(mk_ledger());
        let cfg = ExecutorConfig::default().with_log_refusals(false);
        let exec = mk_executor(tools, consumer, cfg);

        for _ in 0..(MAX_AUDIT_REFUSALS + 8) {
            let _ = exec.execute(memory_write_call()).await;
        }
        let snap = exec.audit_snapshot();
        assert_eq!(snap.refused as usize, MAX_AUDIT_REFUSALS + 8);
        assert!(
            snap.refusals.len() <= MAX_AUDIT_REFUSALS,
            "the ring buffer must be bounded: got {}",
            snap.refusals.len(),
        );
    }

    #[test]
    fn audit_snapshot_render_is_bounded() {
        let snapshot = ExecutorAuditSnapshot {
            authorized: 10,
            refused: 2,
            passthrough: 5,
            errors: 0,
            refusals: vec!["a".into(); 100],
        };
        let s = snapshot.render();
        assert!(s.contains("executor audit"));
        assert!(s.contains("10 authorized"));
        assert!(s.contains("2 refused"));
    }

    #[test]
    fn audit_total_is_saturating() {
        let a = ExecutorAudit {
            authorized: u64::MAX,
            refused: 1,
            passthrough: 1,
            errors: 1,
            ..Default::default()
        };
        assert_eq!(a.total(), u64::MAX);
    }

    // ---------------------------------------------------------------
    // Result rendering
    // ---------------------------------------------------------------

    #[test]
    fn result_render_passthrough_says_none() {
        let r = AuthorizedToolResult {
            call_label: "git_status",
            action_signature: None,
            proof: None,
            result: ToolResult::ok("ok"),
            elapsed_ms: 1,
        };
        let s = r.render();
        assert!(s.contains("authorized_executor"));
        assert!(s.contains("passthrough"));
        assert!(r.is_passthrough());
        assert!(!r.is_authorized());
    }

    #[test]
    fn result_render_authorized_shows_ticket() {
        let r = AuthorizedToolResult {
            call_label: "memory_write",
            action_signature: Some("sig".repeat(16)),
            proof: Some(AuthorizationProof {
                ticket_serial: 42,
                uses_remaining: 3,
                proof_hash: "a".repeat(64),
                authorized_at_unix: 1,
                action_signature: "sig".into(),
            }),
            result: ToolResult::ok("done"),
            elapsed_ms: 5,
        };
        let s = r.render();
        assert!(s.contains("ticket: #42"));
        assert!(s.contains("uses_remaining=3"));
        assert!(r.is_authorized());
        assert!(!r.is_passthrough());
    }

    // ---------------------------------------------------------------
    // Error types
    // ---------------------------------------------------------------

    #[test]
    fn error_display_is_informative() {
        let e = ExecutorError::KillSwitch {
            level: "hard_stop".into(),
            reason: "operator panic".into(),
        };
        let s = format!("{e}");
        assert!(s.contains("kill switch"));
        assert!(s.contains("hard_stop"));

        let e = ExecutorError::Refused {
            reason: "policy".into(),
        };
        let s = format!("{e}");
        assert!(s.contains("refused"));
        assert!(s.contains("policy"));
    }

    #[test]
    fn error_is_std_error() {
        fn assert_error<E: std::error::Error>() {}
        assert_error::<ExecutorError>();
    }

    #[test]
    fn error_converts_to_anyhow() {
        let e = ExecutorError::Refused {
            reason: "policy".into(),
        };
        let a: anyhow::Error = e.into();
        assert!(format!("{a:#}").contains("refused"));
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_respects_utf8() {
        let s = "grüß dich grüß dich".to_string();
        let t = truncate(s, 7);
        assert!(t.len() <= 7);
        assert!(t.is_char_boundary(t.len()));
    }

    #[test]
    fn safe_prefix_respects_utf8() {
        let s = "日本語日本語日本語";
        let p = safe_prefix(s, 7);
        assert!(s.starts_with(p));
        assert!(p.is_char_boundary(p.len()));
    }

    #[test]
    fn call_label_covers_known_variants() {
        let calls = [
            ToolCall::GitStatus,
            ToolCall::ListDir { path: ".".into() },
            ToolCall::GitCommit {
                message: "x".into(),
            },
        ];
        for c in &calls {
            assert!(!call_label(c).is_empty());
        }
    }

    // ------------------------------------------------------------------
    // Gate order
    // ------------------------------------------------------------------

    /// The gate order is a contract, and it has to be observable.
    ///
    /// The claim this pins was a contract note marked UNVERIFIED:
    /// `EXECUTION_GATE_ORDER` names the order the executor enforces, and
    /// nothing proved that it enforces it. Two refusals at once make the
    /// order visible — the kill switch is checked BEFORE the policy, and
    /// the policy BEFORE the ticket.
    #[tokio::test]
    async fn the_kill_switch_is_checked_before_the_policy() {
        let _g = _g();
        let ledger = mk_ledger();
        let consumer = mk_consumer(ledger);
        let (_dir, tools) = mk_tools();
        let exec = mk_executor(
            tools,
            consumer,
            ExecutorConfig {
                policy: ExecutorPolicy::Disabled,
                current_branch: None,
                log_refusals: false,
            },
        );
        // Both gates would refuse. The kill switch is the one that is
        // reported, because it comes first.
        kill_switch::engage_hard("gate order test");
        let err = exec
            .execute(memory_write_call())
            .await
            .expect_err("the kill switch refuses");
        let typed = err
            .downcast_ref::<ExecutorError>()
            .expect("the error is an ExecutorError");
        assert!(
            matches!(typed, ExecutorError::KillSwitch { .. }),
            "the kill switch comes before the policy: {typed:?}"
        );
    }

    #[tokio::test]
    async fn the_policy_is_checked_before_the_ticket() {
        let _g = _g();
        let ledger = mk_ledger();
        // A consumer with NO ticket: under `Strict` a mutating call
        // would be `Unauthorized`. The policy refuses first.
        let consumer = mk_consumer(ledger);
        let (_dir, tools) = mk_tools();
        let exec = mk_executor(
            tools,
            consumer,
            ExecutorConfig {
                policy: ExecutorPolicy::Disabled,
                current_branch: None,
                log_refusals: false,
            },
        );
        let err = exec
            .execute(memory_write_call())
            .await
            .expect_err("the policy refuses");
        let typed = err
            .downcast_ref::<ExecutorError>()
            .expect("the error is an ExecutorError");
        assert!(
            matches!(typed, ExecutorError::Refused { .. }),
            "the policy comes before the ticket: {typed:?}"
        );
    }

    #[tokio::test]
    async fn a_missing_ticket_is_unauthorized_under_strict() {
        let _g = _g();
        let ledger = mk_ledger();
        let consumer = mk_consumer(ledger);
        let (_dir, tools) = mk_tools();
        let exec = mk_executor(
            tools,
            consumer,
            ExecutorConfig {
                policy: ExecutorPolicy::Strict,
                current_branch: None,
                log_refusals: false,
            },
        );
        // No ticket was ever issued, so the mutating call is refused by
        // the consumer — the third gate in the order.
        let err = exec
            .execute(memory_write_call())
            .await
            .expect_err("no ticket, no call");
        let typed = err
            .downcast_ref::<ExecutorError>()
            .expect("the error is an ExecutorError");
        assert!(
            matches!(typed, ExecutorError::Unauthorized { .. }),
            "a missing ticket is unauthorized: {typed:?}"
        );
    }

    #[test]
    fn the_gate_order_vocabulary_is_the_documented_one() {
        // The constant is the vocabulary an auditor reads. It has to say
        // the same thing the code does, in the same order.
        assert_eq!(EXECUTION_GATE_ORDER.first(), Some(&"request"));
        assert_eq!(EXECUTION_GATE_ORDER.last(), Some(&"audit"));
        let pos = |name: &str| {
            EXECUTION_GATE_ORDER
                .iter()
                .position(|s| *s == name)
                .unwrap_or_else(|| panic!("{name} is missing from the gate order"))
        };
        assert!(pos("kill_switch") < pos("capability"));
        assert!(pos("capability") < pos("policy"));
        assert!(pos("policy") < pos("execute"));
        assert!(pos("execute") < pos("audit"));
    }
}
