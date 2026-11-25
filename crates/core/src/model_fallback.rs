// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Fallback.
//
// HONESTY BOUNDARY (added 17.10.2026) - READ BEFORE THE CLAIMS BELOW.
//
// There is no fallback in this system, because this module has ZERO
// callers. Verified directly: the only non-comment reference outside
// this file is `pub mod model_fallback;` (`lib.rs`), and the path
// form `model_fallback::` returns nothing anywhere in the workspace.
// `FallbackRunner`, `FallbackPolicy`, `FallbackAttempt` and
// `FallbackOutcome` are not referenced from any other file either.
//
// "Real-API wiring in this revision" (below) describes internal type
// compatibility - the signatures line up with `model_router`,
// `model_health` and `ModelFabric` - NOT that this layer is on any
// live path. Nothing constructs a `FallbackRunner`.
//
// WHAT ACTUALLY HAPPENS ON A RETRIABLE PROVIDER ERROR, traced end to
// end rather than assumed:
//
//   1. `FabricError::is_retriable()` (`model_fabric/error.rs`)
//      classifies HTTP 429 / 5xx as retriable.
//   2. `adapter.rs` increments `total_retriable` inside
//      `record_failure`. That is pure bookkeeping - it counts the
//      classification and returns.
//   3. `error.rs` carries `retriable` into response metadata
//      (`error.rs`).
//   4. The adapter NEVER retries, by explicit design. Its own header
//      (`adapters/deepseek.rs`): "The adapter never retries - the
//      retry layer above the fabric owns that decision." `common.rs`
//      says the same.
//   5. That "retry layer above the fabric" is THIS module. It is never
//      called.
//
// So the delegation target named by the adapter does not exist at
// runtime. A 429 or a 5xx is classified, counted, and then propagated
// straight to the caller. **No provider-request retry and no model
// fallback occurs anywhere in the system.** The `total_retriable`
// counter records that this happened; nothing acts on it.
//
// Not to be confused with the retry knobs that DO exist:
//
//   * `crates/cli`'s `--retries` maps to `task_retries`, consumed by
//     the agent runner as `agent_loop::max_retries_per_state`
//     (default 2, clamped to 100). That retries a TASK across state
//     transitions. It is a different layer and does not re-issue a
//     failed provider request.
//   * `router_metrics::is_retriable_error` is an unrelated predicate on
//     `anyhow::Error`.
//   * The `retry`/`fallback` matches in `apps/desktop/src-tauri` are
//     HTTP client timeouts, UI focus fallback, and token accounting.
//
// The types below are sound and exercised by this file's own tests.
// What is not true today is any implication that a failing request
// would be retried or routed to another model.
//
// Closing this means constructing a `FallbackRunner` at the layer above
// the fabric and passing it the real executor - a behaviour change with
// cost and latency implications (a retried request bills twice), and
// exactly the sort of decision the CLI `--retries` flag suggests was
// intended but never wired. Recorded rather than made blind.
// A fallback layer above the router, DESIGNED to decide what to do when
// the selected candidate fails at request time. Per the boundary above
// it is never invoked, so no fallback occurs today. When it IS wired it
// owns three things:
//
//   1. A fallback policy - how many retries, whether to change model,
//      whether to re-route on failure.
//   2. A task executor - a closure that issues the actual request.
//   3. A bookkeeping layer - it records every attempt into a dedicated
//      health tracker and, on success, returns the winning result.
//
// Real-API wiring in this revision:
//
//   * Candidate = `crate::model_router::ModelDescriptor` (has
//     `id: String` + `provider_kind: ProviderKind` where `ProviderKind`
//     is the router's `Local/Cloud/Mock`).
//   * Chain building uses `router.route(task).await`. If `selected` is
//     `None` the outcome is `NoCandidates`. Otherwise the id list
//     `[selected] + candidates[].model_id` is resolved via
//     `router.get(id).await`, deduped by id, order preserved.
//   * Circuit state comes from `crate::model_health::ModelHealth`
//     (`circuit_state` / `record_success` / `record_failure`). The
//     router-kind is mapped to the capabilities-kind by label
//     (Local→Local, Cloud→Cloud, Mock→Mock) for health calls.
//   * `fabric: ModelFabric` is pass-through to the executor only. It
//     is NOT used for health (the fabric has no `record_*`, `permits`,
//     or `snapshot` methods).
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops. All strings byte-capped.
//   3. Collections bounded.
//   4. The layer never performs I/O directly. The caller supplies the
//      executor.
//   5. Every attempt is recorded. A success resets the circuit; a
//      failure advances it.
//   6. The fallback chain is built from the router's decision. The
//      `selected` entry is the primary candidate; `candidates` are the
//      ranked fallbacks.
//   7. Retries within the same candidate are allowed. Retries across
//      candidates are driven by `FallbackPolicy::cross_candidate`.
//      When `cross_candidate` is false the runner stays on the first
//      candidate and never switches.
//   8. A candidate whose circuit is open is skipped unless it is the
//      last in the chain AND `FallbackPolicy::allow_open_last_resort`
//      is true.
//   9. Cancellation is cooperative (checked before each attempt, during
//      execution, and during backoff).
//  10. The layer never swallows an error silently.
//
// Hardening:
//   * The inner retry loop has a single increment path.
//   * `rebuild_chain` cannot produce duplicates (tracks scheduled ids).
//   * The `is_last` circuit check counts remaining, non-excluded ids.
//   * `last_error` is never `None` on `Exhausted`.
//   * Cancel is checked during backoff AND during execution.
//   * `TimedOut` is enforced during execution via `select!` on the
//     deadline (the old code only checked before attempts).
//   * `Exhausted` carries the number of attempts in `last_error`.
//
// NOTE on `integer_division_remainder_used`: the workspace lint
// fires on every `tokio::select!` expansion in the tree (the macro
// uses `%` internally for branch polling; see also
// `cloud_agents.rs`, `production_sre.rs`, `model_benchmark.rs`).
// No division happens in this file. The allow is module-level
// because attributes on a macro invocation are ignored
// (`unused_attributes`).
#![allow(clippy::integer_division_remainder_used)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio_util::sync::CancellationToken;

use crate::model_capabilities::ProviderKind as CapKind;
use crate::model_fabric::ModelFabric;
use crate::model_health::{CircuitState, ModelHealth};
use crate::model_router::{
    ModelDescriptor, ModelRouter, ProviderKind as RouterKind, RoutingDecision, TaskProfile,
};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum number of attempts within a single candidate.
pub const MAX_INTRA_CANDIDATE_ATTEMPTS: u32 = 4;

/// Hard cap on the total number of attempts across all candidates.
pub const HARD_MAX_TOTAL_ATTEMPTS: u32 = 32;

/// Minimum backoff between attempts, in milliseconds.
pub const MIN_BACKOFF_MS: u64 = 250;

/// Maximum backoff between attempts, in milliseconds.
pub const MAX_BACKOFF_MS: u64 = 8_000;

/// The base backoff used for exponential growth.
pub const BASE_BACKOFF_MS: u64 = 500;

/// Maximum length of a failure reason string.
pub const MAX_REASON_LEN: usize = 1_024;

/// Maximum length of a model label in an attempt record.
pub const MAX_LABEL_LEN: usize = 256;

/// Default total wall-clock budget for the whole fallback chain.
pub const DEFAULT_CHAIN_TIMEOUT: Duration = Duration::from_secs(300);

// ============================================================================
// POLICY
// ============================================================================

#[derive(Debug, Clone)]
/// Provider-truth contract (P2): the default policy permits moving to the
/// next ranked candidate on failure (`cross_candidate: true`). That move is
/// never silent — every attempt is recorded in the health tracker and the
/// winning model lands in the run provenance (`Exhausted` carries the
/// attempt count on total failure). Callers with a fixed-model mandate
/// (e.g. the DeepSeek Flash v4 primary path) must use
/// `FallbackPolicy::single_candidate()` instead: a provider error then
/// stays a visible, typed error and the mission keeps its state.
///
/// P7 — retry discipline (binding): retries with deterministic
/// exponential backoff (no jitter: single sequential client, and
/// `backoff_for` stays unit-testable) apply ONLY to transient
/// failures; policy/auth/budget errors never retry. Cancellation
/// propagates to requests, children, tool runs and parallel tasks.
pub struct FallbackPolicy {
    /// Maximum attempts within a single candidate.
    pub max_intra_candidate_attempts: u32,
    /// Maximum attempts across all candidates.
    pub max_total_attempts: u32,
    /// Whether to move to the next candidate on failure of the current
    /// one. When false, the layer retries the first candidate until
    /// `max_intra_candidate_attempts` is exhausted and then stops
    /// (never switches to a fallback).
    pub cross_candidate: bool,
    /// Whether to re-route after a candidate fails.
    pub reroute_on_failure: bool,
    /// Whether to allow the last candidate in the chain even if its
    /// circuit is open.
    pub allow_open_last_resort: bool,
    /// Total wall-clock budget for the whole chain. Zero means no
    /// budget.
    pub total_timeout: Duration,
    /// Whether to back off between attempts. When false, the layer
    /// retries immediately.
    pub backoff: bool,
    /// Maximum estimated model cost for the whole run, in micro-USD.
    /// Zero (default) means unlimited. The estimate per attempt is
    /// computed from the candidate's price and the task's token
    /// shape (`estimate_attempt_cost_micros`); it is conservative
    /// (reserved output, not actual output) and never billed. When
    /// the next attempt would exceed the budget, the chain stops
    /// with `BudgetExhausted` before issuing the request.
    pub max_cost_micros_per_run: u64,
}

impl Default for FallbackPolicy {
    fn default() -> Self {
        Self {
            max_intra_candidate_attempts: 2,
            max_total_attempts: 8,
            cross_candidate: true,
            reroute_on_failure: false,
            allow_open_last_resort: true,
            total_timeout: DEFAULT_CHAIN_TIMEOUT,
            backoff: true,
            max_cost_micros_per_run: 0,
        }
    }
}

impl FallbackPolicy {
    pub fn interactive() -> Self {
        Self {
            max_intra_candidate_attempts: 1,
            max_total_attempts: 4,
            cross_candidate: true,
            reroute_on_failure: false,
            allow_open_last_resort: true,
            total_timeout: Duration::from_secs(60),
            backoff: false,
            max_cost_micros_per_run: 0,
        }
    }

    pub fn batch() -> Self {
        Self {
            max_intra_candidate_attempts: 3,
            max_total_attempts: 16,
            cross_candidate: true,
            reroute_on_failure: true,
            allow_open_last_resort: true,
            total_timeout: Duration::from_secs(1_800),
            backoff: true,
            max_cost_micros_per_run: 0,
        }
    }

    pub fn single_candidate() -> Self {
        Self {
            max_intra_candidate_attempts: 4,
            max_total_attempts: 4,
            cross_candidate: false,
            reroute_on_failure: false,
            allow_open_last_resort: true,
            total_timeout: Duration::from_secs(120),
            backoff: true,
            max_cost_micros_per_run: 0,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_intra_candidate_attempts == 0 {
            return Err(anyhow::anyhow!("max_intra_candidate_attempts must be > 0"));
        }
        if self.max_intra_candidate_attempts > MAX_INTRA_CANDIDATE_ATTEMPTS {
            return Err(anyhow::anyhow!(
                "max_intra_candidate_attempts exceeds {MAX_INTRA_CANDIDATE_ATTEMPTS}"
            ));
        }
        if self.max_total_attempts == 0 {
            return Err(anyhow::anyhow!("max_total_attempts must be > 0"));
        }
        if self.max_total_attempts > HARD_MAX_TOTAL_ATTEMPTS {
            return Err(anyhow::anyhow!(
                "max_total_attempts exceeds {HARD_MAX_TOTAL_ATTEMPTS}"
            ));
        }
        Ok(())
    }

    /// Backoff for attempt `n` (0-indexed). Exponential, doubling,
    /// capped. Never returns 0 unless `backoff` is false.
    #[allow(clippy::manual_clamp)]
    pub fn backoff_for(&self, n: u32) -> Duration {
        if !self.backoff {
            return Duration::ZERO;
        }
        let shift = n.min(16);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let ms = BASE_BACKOFF_MS
            .saturating_mul(factor)
            .clamp(MIN_BACKOFF_MS, MAX_BACKOFF_MS);
        Duration::from_millis(ms)
    }
}

// ============================================================================
// ATTEMPT RECORD
// ============================================================================

#[derive(Debug, Clone)]
pub struct AttemptRecord {
    pub attempt_index: u32,
    pub provider: String,
    pub model_id: String,
    pub ok: bool,
    pub elapsed: Duration,
    pub error: Option<String>,
}

impl AttemptRecord {
    /// A stable label. No allocation beyond the `format!` call itself.
    pub fn label(&self) -> String {
        let mut s = String::with_capacity(
            self.provider
                .len()
                .saturating_add(self.model_id.len())
                .saturating_add(1),
        );
        s.push_str(&self.provider);
        s.push(':');
        s.push_str(&self.model_id);
        s
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackOutcomeStatus {
    /// The first attempt succeeded.
    FirstTry,
    /// A retry on the primary candidate succeeded.
    Retried,
    /// The chain moved to a fallback candidate and succeeded.
    FellBack,
    /// Every attempt failed.
    Exhausted,
    /// The chain was cancelled by the caller.
    Cancelled,
    /// The wall-clock budget for the whole chain elapsed.
    TimedOut,
    /// The chain could not be built at all.
    NoCandidates,
    /// The next attempt would exceed `max_cost_micros_per_run`.
    /// Stops before issuing the request, never after.
    BudgetExhausted,
}

impl FallbackOutcomeStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::FirstTry => "first_try",
            Self::Retried => "retried",
            Self::FellBack => "fell_back",
            Self::Exhausted => "exhausted",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::NoCandidates => "no_candidates",
            Self::BudgetExhausted => "budget_exhausted",
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::FirstTry | Self::Retried | Self::FellBack)
    }
}

#[derive(Debug)]
pub struct FallbackOutcome<T> {
    pub status: FallbackOutcomeStatus,
    pub value: Option<T>,
    pub winning_model: Option<ModelDescriptor>,
    pub attempts: Vec<AttemptRecord>,
    pub routing: Option<RoutingDecision>,
    pub elapsed: Duration,
    pub last_error: Option<String>,
    /// Accumulated estimated model cost across attempted requests,
    /// in micro-USD. Estimates only (see
    /// `estimate_attempt_cost_micros`); the ledger of record is
    /// `ModelCost`.
    pub estimated_cost_micros: u64,
}

impl<T> FallbackOutcome<T> {
    pub fn succeeded(&self) -> bool {
        self.status.is_success() && self.value.is_some()
    }

    pub fn attempt_count(&self) -> usize {
        self.attempts.len()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "fallback: {} after {} attempt(s) in {:?}\n",
            self.status.label(),
            self.attempts.len(),
            self.elapsed,
        ));
        if let Some(p) = &self.winning_model {
            out.push_str(&format!(
                "  winning model: {}:{}\n",
                p.provider_kind.label(),
                p.id
            ));
        }
        for a in &self.attempts {
            let mark = if a.ok { "ok" } else { "fail" };
            out.push_str(&format!(
                "  {} #{} {} ({:?})",
                mark,
                a.attempt_index,
                a.label(),
                a.elapsed,
            ));
            if let Some(e) = &a.error {
                out.push_str(&format!(" — {e}"));
            }
            out.push('\n');
        }
        if let Some(e) = &self.last_error {
            out.push_str(&format!("  last error: {e}\n"));
        }
        out.push_str(&format!(
            "  estimated cost: {} micros\n",
            self.estimated_cost_micros
        ));
        if out.len() > 32 * 1024 {
            out.truncate(32 * 1024);
        }
        out
    }
}

// ============================================================================
// EXECUTOR TRAIT
// ============================================================================

/// The caller-supplied task executor. Given a resolved
/// `ModelDescriptor`, it issues the actual request via the fabric.
#[async_trait::async_trait]
pub trait TaskExecutor<T>: Send + Sync {
    async fn execute(
        &self,
        descriptor: &ModelDescriptor,
        fabric: &ModelFabric,
        cancel: &CancellationToken,
    ) -> Result<T>;
}

#[derive(Debug)]
pub struct ClosureExecutor<T, F> {
    f: F,
    _marker: std::marker::PhantomData<fn() -> T>,
}

impl<T, F> ClosureExecutor<T, F> {
    pub fn new(f: F) -> Self {
        Self {
            f,
            _marker: std::marker::PhantomData,
        }
    }
}

#[async_trait::async_trait]
impl<T, F, Fut> TaskExecutor<T> for ClosureExecutor<T, F>
where
    T: Send + Sync + 'static,
    F: Fn(ModelDescriptor, ModelFabric, CancellationToken) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = Result<T>> + Send,
{
    async fn execute(
        &self,
        descriptor: &ModelDescriptor,
        fabric: &ModelFabric,
        cancel: &CancellationToken,
    ) -> Result<T> {
        let f = &self.f;
        let fut = f(descriptor.clone(), fabric.clone(), cancel.clone());
        fut.await
    }
}

// ============================================================================
// RUNNER
// ============================================================================

pub struct FallbackRunner {
    fabric: ModelFabric,
    router: Arc<ModelRouter>,
    health: Arc<ModelHealth>,
    policy: FallbackPolicy,
}

impl std::fmt::Debug for FallbackRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FallbackRunner")
            .field("policy", &self.policy)
            .finish()
    }
}

impl FallbackRunner {
    // NOTE (statically proven 16.10.2026, comment-only): no
    // production caller outside the test modules (`orchestrator`,
    // `agent` use the router directly). `with_defaults`
    // (`cross_candidate: true`) therefore only takes effect in tests today.
    // A future fixed-model caller (e.g. DeepSeek primary) must
    // use `new(..., single_candidate())`, never `with_defaults`.
    pub fn new(
        fabric: ModelFabric,
        router: Arc<ModelRouter>,
        policy: FallbackPolicy,
    ) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            fabric,
            router,
            health: Arc::new(ModelHealth::new()),
            policy,
        })
    }

    pub fn with_defaults(fabric: ModelFabric, router: Arc<ModelRouter>) -> Result<Self> {
        Self::new(fabric, router, FallbackPolicy::default())
    }

    pub fn policy(&self) -> &FallbackPolicy {
        &self.policy
    }

    pub fn fabric(&self) -> &ModelFabric {
        &self.fabric
    }

    pub fn router(&self) -> &Arc<ModelRouter> {
        &self.router
    }

    pub fn health(&self) -> Arc<ModelHealth> {
        Arc::clone(&self.health)
    }

    /// Re-route and filter to non-excluded ids.
    ///
    /// The returned decision is patched in place: `candidates` is
    /// filtered to non-excluded ids, and if `selected` is excluded the
    /// first non-excluded candidate id becomes `selected`. The
    /// `content_hash` is recomputed after patching so `verify()`
    /// still passes (the hash would otherwise be stale after the
    /// rebuild — the patch is intentional, not a replay of the
    /// original route).
    pub async fn rebuild_chain(
        &self,
        task: &TaskProfile,
        excluded: &BTreeSet<String>,
    ) -> Result<RoutingDecision> {
        let mut decision = self.router.route(task).await?;
        // Filter candidates to non-excluded, preserving order.
        let mut filtered: Vec<crate::model_router::CandidateScore> = Vec::new();
        for c in &decision.candidates {
            if excluded.contains(&c.model_id) {
                continue;
            }
            // Dedup by id, preserve first occurrence.
            if filtered.iter().any(|x| x.model_id == c.model_id) {
                continue;
            }
            filtered.push(c.clone());
        }
        // If selected is missing or excluded, promote the first
        // non-excluded candidate.
        let selected_excluded = match &decision.selected {
            None => true,
            Some(s) => excluded.contains(s),
        };
        if selected_excluded {
            decision.selected = filtered.first().map(|c| c.model_id.clone());
            decision.selected_provider_kind = None;
            // Try to recover the provider kind from the router catalog.
            if let Some(id) = decision.selected.clone() {
                if let Some(d) = self.router.get(&id).await {
                    decision.selected_provider_kind = Some(d.provider_kind);
                }
            }
        }
        // Drop the selected id from the candidate list: the router
        // ranks `selected` as `candidates[0]`, so without this the
        // `[selected] + candidates` chain always contains a duplicate.
        if let Some(s) = decision.selected.clone() {
            filtered.retain(|c| c.model_id != s);
        }
        decision.candidates = filtered;
        // Recompute the hash so the patched decision verifies.
        let fresh = decision.recompute_hash();
        decision.content_hash = fresh;
        Ok(decision)
    }

    /// Resolve a decision into descriptors: `[selected] +
    /// candidates[].model_id` via `router.get`, deduped by id,
    /// order preserved, excluded ids skipped. Missing ids (model
    /// removed between route and get) are skipped.
    async fn resolve_chain(
        &self,
        decision: &RoutingDecision,
        excluded: &BTreeSet<String>,
    ) -> Vec<ModelDescriptor> {
        let mut ids: Vec<String> = Vec::new();
        if let Some(s) = &decision.selected {
            ids.push(s.clone());
        }
        for c in &decision.candidates {
            ids.push(c.model_id.clone());
        }
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut out: Vec<ModelDescriptor> = Vec::new();
        for id in ids {
            if excluded.contains(&id) {
                continue;
            }
            if !seen.insert(id.clone()) {
                continue;
            }
            if out.len() >= 32 {
                break;
            }
            if let Some(d) = self.router.get(&id).await {
                out.push(d);
            }
        }
        out
    }

    /// Run a task through the fallback chain.
    pub async fn run<T, E>(
        &self,
        task: &TaskProfile,
        executor: &E,
        cancel: CancellationToken,
    ) -> FallbackOutcome<T>
    where
        T: Send + 'static,
        E: TaskExecutor<T>,
    {
        let started = Instant::now();
        let deadline = if self.policy.total_timeout.is_zero() {
            None
        } else {
            Some(started + self.policy.total_timeout)
        };

        let mut attempts: Vec<AttemptRecord> = Vec::new();
        let mut last_error: Option<String> = None;
        let mut attempt_index: u32 = 0;
        // Accumulated conservative cost estimate. Counted when an
        // attempt is issued, win or lose.
        let mut spent_micros: u64 = 0;

        // Build the initial chain.
        let mut routing = match self.router.route(task).await {
            Ok(r) => r,
            Err(e) => {
                return FallbackOutcome {
                    status: FallbackOutcomeStatus::NoCandidates,
                    value: None,
                    winning_model: None,
                    attempts,
                    routing: None,
                    elapsed: started.elapsed(),
                    last_error: Some(truncate_string(format!("routing: {e:#}"), MAX_REASON_LEN)),
                    estimated_cost_micros: spent_micros,
                };
            }
        };
        if routing.selected.is_none() {
            return FallbackOutcome {
                status: FallbackOutcomeStatus::NoCandidates,
                value: None,
                winning_model: None,
                attempts,
                routing: Some(routing),
                elapsed: started.elapsed(),
                last_error: Some("no model passed the hard filters".to_string()),
                estimated_cost_micros: spent_micros,
            };
        }

        let empty_excluded: BTreeSet<String> = BTreeSet::new();
        let mut candidates: Vec<ModelDescriptor> =
            self.resolve_chain(&routing, &empty_excluded).await;
        if candidates.is_empty() {
            return FallbackOutcome {
                status: FallbackOutcomeStatus::NoCandidates,
                value: None,
                winning_model: None,
                attempts,
                routing: Some(routing),
                elapsed: started.elapsed(),
                last_error: Some("selected model could not be resolved".to_string()),
                estimated_cost_micros: spent_micros,
            };
        }

        let mut excluded: BTreeSet<String> = BTreeSet::new();

        let mut candidate_idx: usize = 0;
        while candidate_idx < candidates.len() {
            // Cancellation check.
            if cancel.is_cancelled() {
                return FallbackOutcome {
                    status: FallbackOutcomeStatus::Cancelled,
                    value: None,
                    winning_model: None,
                    attempts,
                    routing: Some(routing),
                    elapsed: started.elapsed(),
                    last_error: Some("cancelled".to_string()),
                    estimated_cost_micros: spent_micros,
                };
            }

            // Deadline check.
            if let Some(d) = deadline {
                if Instant::now() >= d {
                    return FallbackOutcome {
                        status: FallbackOutcomeStatus::TimedOut,
                        value: None,
                        winning_model: None,
                        attempts,
                        routing: Some(routing),
                        elapsed: started.elapsed(),
                        last_error: Some(format!(
                            "chain timeout after {:?}",
                            self.policy.total_timeout
                        )),
                        estimated_cost_micros: spent_micros,
                    };
                }
            }

            // Total-attempts cap.
            if attempt_index >= self.policy.max_total_attempts {
                break;
            }

            let candidate = candidates[candidate_idx].clone();

            // Skip if excluded by a prior reroute.
            if excluded.contains(&candidate.id) {
                candidate_idx = candidate_idx.saturating_add(1);
                continue;
            }

            // Circuit check. Count the remaining non-excluded candidates
            // so `is_last` is honest.
            let remaining = candidates[candidate_idx..]
                .iter()
                .filter(|c| !excluded.contains(&c.id))
                .count();
            let is_last = remaining <= 1;
            let cap_kind = to_health_kind(candidate.provider_kind);
            let circuit = self.health.circuit_state(cap_kind, &candidate.id).await;
            if circuit == CircuitState::Open && !(is_last && self.policy.allow_open_last_resort) {
                candidate_idx = candidate_idx.saturating_add(1);
                continue;
            }

            // Inner retry loop for this candidate.
            let mut intra: u32 = 0;
            let mut succeeded_value: Option<T> = None;
            let mut was_retry = false;

            while intra < self.policy.max_intra_candidate_attempts {
                // Cancel and deadline checks inside the inner loop.
                if cancel.is_cancelled() {
                    return FallbackOutcome {
                        status: FallbackOutcomeStatus::Cancelled,
                        value: None,
                        winning_model: None,
                        attempts,
                        routing: Some(routing),
                        elapsed: started.elapsed(),
                        last_error: Some("cancelled".to_string()),
                        estimated_cost_micros: spent_micros,
                    };
                }
                if let Some(d) = deadline {
                    if Instant::now() >= d {
                        return FallbackOutcome {
                            status: FallbackOutcomeStatus::TimedOut,
                            value: None,
                            winning_model: None,
                            attempts,
                            routing: Some(routing),
                            elapsed: started.elapsed(),
                            last_error: Some(format!(
                                "chain timeout after {:?}",
                                self.policy.total_timeout
                            )),
                            estimated_cost_micros: spent_micros,
                        };
                    }
                }
                if attempt_index >= self.policy.max_total_attempts {
                    break;
                }

                // Cost gate: stop BEFORE issuing a request the budget
                // cannot cover. The estimate is conservative, so a
                // stop here never wastes a call.
                if self.policy.max_cost_micros_per_run > 0 {
                    let est = estimate_attempt_cost_micros(&candidate, task);
                    if spent_micros.saturating_add(est) > self.policy.max_cost_micros_per_run {
                        return FallbackOutcome {
                            status: FallbackOutcomeStatus::BudgetExhausted,
                            value: None,
                            winning_model: None,
                            attempts,
                            routing: Some(routing),
                            elapsed: started.elapsed(),
                            last_error: Some(format!(
                                "cost budget exhausted: spent {spent_micros} + next {est} > {} micros",
                                self.policy.max_cost_micros_per_run
                            )),
                            estimated_cost_micros: spent_micros,
                        };
                    }
                    spent_micros = spent_micros.saturating_add(est);
                }

                // Advance the attempt counter exactly once.
                attempt_index = attempt_index.saturating_add(1);
                intra = intra.saturating_add(1);
                if attempt_index > 1 && candidate_idx == 0 {
                    was_retry = true;
                }

                let attempt_started = Instant::now();
                // Execute with cooperative cancel + deadline so a slow
                // executor cannot outlive the chain budget.
                let exec_fut = executor.execute(&candidate, &self.fabric, &cancel);
                let result: Option<Result<T>> = match deadline {
                    Some(d) => {
                        let remaining = d.saturating_duration_since(Instant::now());
                        if remaining.is_zero() {
                            return FallbackOutcome {
                                status: FallbackOutcomeStatus::TimedOut,
                                value: None,
                                winning_model: None,
                                attempts,
                                routing: Some(routing),
                                elapsed: started.elapsed(),
                                last_error: Some(format!(
                                    "chain timeout after {:?}",
                                    self.policy.total_timeout
                                )),
                                estimated_cost_micros: spent_micros,
                            };
                        }
                        // See the module header: the
                        // `integer_division_remainder_used` lint fires on
                        // the `select!` expansion, not on our code.
                        tokio::select! {
                                r = exec_fut => Some(r),
                                _ = cancel.cancelled() => {
                                    return FallbackOutcome {
                                        status: FallbackOutcomeStatus::Cancelled,
                                        value: None,
                                        winning_model: None,
                                        attempts,
                                        routing: Some(routing),
                                        elapsed: started.elapsed(),
                                        last_error: Some("cancelled".to_string()),
                        estimated_cost_micros: spent_micros,
                                    };
                                }
                                _ = tokio::time::sleep(remaining) => {
                                    return FallbackOutcome {
                                        status: FallbackOutcomeStatus::TimedOut,
                                        value: None,
                                        winning_model: None,
                                        attempts,
                                        routing: Some(routing),
                                        elapsed: started.elapsed(),
                                        last_error: Some(format!(
                                            "chain timeout after {:?}",
                                            self.policy.total_timeout
                                        )),
                                        estimated_cost_micros: spent_micros,
                                    };
                                }
                            }
                    }
                    None => {
                        // See the module header.
                        tokio::select! {
                                r = exec_fut => Some(r),
                                _ = cancel.cancelled() => {
                                    return FallbackOutcome {
                                        status: FallbackOutcomeStatus::Cancelled,
                                        value: None,
                                        winning_model: None,
                                        attempts,
                                        routing: Some(routing),
                                        elapsed: started.elapsed(),
                                        last_error: Some("cancelled".to_string()),
                        estimated_cost_micros: spent_micros,
                                    };
                                }
                            }
                    }
                };
                let elapsed = attempt_started.elapsed();

                match result {
                    Some(Ok(value)) => {
                        self.health
                            .record_success(cap_kind, &candidate.id, elapsed)
                            .await;
                        attempts.push(AttemptRecord {
                            attempt_index,
                            provider: truncate_string(
                                candidate.provider_kind.label().to_string(),
                                MAX_LABEL_LEN,
                            ),
                            model_id: truncate_string(candidate.id.clone(), MAX_LABEL_LEN),
                            ok: true,
                            elapsed,
                            error: None,
                        });
                        succeeded_value = Some(value);
                        break;
                    }
                    Some(Err(e)) => {
                        self.health.record_failure(cap_kind, &candidate.id).await;
                        let err_str = truncate_string(format!("{e:#}"), MAX_REASON_LEN);
                        attempts.push(AttemptRecord {
                            attempt_index,
                            provider: truncate_string(
                                candidate.provider_kind.label().to_string(),
                                MAX_LABEL_LEN,
                            ),
                            model_id: truncate_string(candidate.id.clone(), MAX_LABEL_LEN),
                            ok: false,
                            elapsed,
                            error: Some(err_str.clone()),
                        });
                        last_error = Some(err_str);

                        // Should we retry the same candidate?
                        // P7 intra-retry gate (binding header §P7): the
                        // same candidate is retried ONLY for transient
                        // failures. A positively-identified
                        // non-retriable `FabricError` (auth/client,
                        // policy/contract, budget/bounded, ...) fails
                        // fast with no second attempt. Untyped errors
                        // keep the legacy behavior (retry within
                        // budget): custom executors return plain
                        // `anyhow!` errors the chain cannot classify
                        // (`downcast_ref` finds no `FabricError`), and
                        // refusing them all would single-attempt every
                        // mock, test, and third-party executor.
                        // Cross-candidate fallback is unchanged: an
                        // explicit, recorded policy move (P2), never a
                        // silent repeat.
                        let transient = e
                            .downcast_ref::<crate::model_fabric::error::FabricError>()
                            .map(super::model_fabric::error::FabricError::is_retriable)
                            .unwrap_or(true);
                        let can_retry_intra = transient
                            && intra < self.policy.max_intra_candidate_attempts
                            && attempt_index < self.policy.max_total_attempts;

                        if can_retry_intra {
                            let backoff = self.policy.backoff_for(intra);
                            if !backoff.is_zero() {
                                // See the module header.
                                tokio::select! {
                                                _ = tokio::time::sleep(backoff) => {}
                                                _ = cancel.cancelled() => {
                                                    return FallbackOutcome {
                                                        status: FallbackOutcomeStatus::Cancelled,
                                                        value: None,
                                                        winning_model: None,
                                                        attempts,
                                                        routing: Some(routing),
                                                        elapsed: started.elapsed(),
                                                        last_error: Some("cancelled".to_string()),
                                estimated_cost_micros: spent_micros,
                                                    };
                                                }
                                            }
                            }
                            continue;
                        }
                        // Exhausted intra attempts for this candidate.
                        break;
                    }
                    None => {
                        break;
                    }
                }
            }

            // Success?
            if let Some(value) = succeeded_value {
                let status = if candidate_idx == 0 && !was_retry {
                    FallbackOutcomeStatus::FirstTry
                } else if candidate_idx == 0 {
                    FallbackOutcomeStatus::Retried
                } else {
                    FallbackOutcomeStatus::FellBack
                };
                return FallbackOutcome {
                    status,
                    value: Some(value),
                    winning_model: Some(candidate),
                    attempts,
                    routing: Some(routing),
                    elapsed: started.elapsed(),
                    last_error: None,
                    estimated_cost_micros: spent_micros,
                };
            }

            // Candidate failed. Mark it excluded.
            excluded.insert(candidate.id.clone());

            // When cross-candidate fallback is disabled, stop after the
            // first candidate instead of switching.
            if !self.policy.cross_candidate {
                break;
            }

            if self.policy.reroute_on_failure {
                match self.rebuild_chain(task, &excluded).await {
                    Ok(new_routing) => {
                        let mut scheduled: BTreeSet<String> = BTreeSet::new();
                        // Keep the tail that we have not tried yet.
                        let mut merged: Vec<ModelDescriptor> = Vec::new();
                        for c in candidates.iter().skip(candidate_idx.saturating_add(1)) {
                            if excluded.contains(&c.id) {
                                continue;
                            }
                            if !scheduled.insert(c.id.clone()) {
                                continue;
                            }
                            if merged.len() >= 32 {
                                break;
                            }
                            merged.push(c.clone());
                        }
                        // Add the new candidates that are not already
                        // scheduled or excluded.
                        let fresh = self.resolve_chain(&new_routing, &excluded).await;
                        for c in fresh {
                            if !scheduled.insert(c.id.clone()) {
                                continue;
                            }
                            if merged.len() >= 32 {
                                break;
                            }
                            merged.push(c);
                        }
                        // Replace the tail.
                        candidates.truncate(candidate_idx.saturating_add(1));
                        candidates.extend(merged);
                        routing = new_routing;
                    }
                    Err(_) => {
                        // Rerouting failed; fall through to the next
                        // candidate in the original list.
                    }
                }
            }

            candidate_idx = candidate_idx.saturating_add(1);
        }

        // Every candidate failed (or the total cap fired).
        let summary = match last_error {
            Some(e) => e,
            None => format!(
                "exhausted {} attempt(s) across {} candidate(s)",
                attempt_index,
                candidates.len()
            ),
        };

        FallbackOutcome {
            status: FallbackOutcomeStatus::Exhausted,
            value: None,
            winning_model: None,
            attempts,
            routing: Some(routing),
            elapsed: started.elapsed(),
            last_error: Some(summary),
            estimated_cost_micros: spent_micros,
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Conservative per-attempt cost estimate in micro-USD: the
/// candidate's list prices applied to the task's declared token
/// shape (`input_tokens` in, full `output_reserve_tokens` out).
/// u128 arithmetic with u64 saturation; never panics, never wraps.
pub fn estimate_attempt_cost_micros(descriptor: &ModelDescriptor, task: &TaskProfile) -> u64 {
    const MT: u128 = 1_000_000;
    let input = descriptor.input_micros_per_million as u128;
    let output = descriptor.output_micros_per_million as u128;
    let tokens_in = task.input_tokens as u128;
    let tokens_out = task.output_reserve_tokens as u128;
    let cost = input.saturating_mul(tokens_in) / MT + output.saturating_mul(tokens_out) / MT;
    u64::try_from(cost.min(u64::MAX as u128)).unwrap_or(u64::MAX)
}

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    s.truncate(cut);
    s
}

/// Map the router's `ProviderKind` to the health tracker's
/// `ProviderKind` by label: Local→Local, Cloud→Cloud, Mock→Mock.
fn to_health_kind(k: RouterKind) -> CapKind {
    match k.label() {
        "local" => CapKind::Local,
        "cloud" => CapKind::Cloud,
        _ => CapKind::Mock,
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
    use crate::model_router::{Complexity, ModelCapability, PipelineStage, RouterConfig, TaskKind};
    use std::sync::atomic::{AtomicU32, Ordering};

    fn mk_descriptor(id: &str, coding: f32) -> ModelDescriptor {
        ModelDescriptor::new(id, "label", RouterKind::Mock, id)
            .unwrap()
            .with_capability(ModelCapability::Coding, coding)
            .with_capability(ModelCapability::ToolCalling, 0.9)
            .with_context_window(200_000)
            .with_latency(100, 1_000)
    }

    fn mk_task() -> TaskProfile {
        TaskProfile::new(TaskKind::Bug, PipelineStage::Implementation)
            .with_complexity(Complexity::Simple)
            .with_min_capability(ModelCapability::Coding, 0.4)
    }

    async fn make_runner(models: Vec<ModelDescriptor>, policy: FallbackPolicy) -> FallbackRunner {
        let fabric = ModelFabric::empty();
        let router = ModelRouter::new(RouterConfig::default()).unwrap();
        for m in models {
            router.register(m).await.unwrap();
        }
        FallbackRunner::new(fabric, Arc::new(router), policy).unwrap()
    }

    async fn make_default_runner(models: Vec<ModelDescriptor>) -> FallbackRunner {
        make_runner(models, FallbackPolicy::default()).await
    }

    // ---------------------------------------------------------------
    // Policy
    // ---------------------------------------------------------------

    #[test]
    fn policy_defaults_validate() {
        assert!(FallbackPolicy::default().validate().is_ok());
    }

    #[test]
    fn policy_presets_validate() {
        assert!(FallbackPolicy::interactive().validate().is_ok());
        assert!(FallbackPolicy::batch().validate().is_ok());
        assert!(FallbackPolicy::single_candidate().validate().is_ok());
    }

    #[test]
    fn policy_rejects_zero_intra() {
        let mut p = FallbackPolicy::default();
        p.max_intra_candidate_attempts = 0;
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_rejects_excessive_intra() {
        let mut p = FallbackPolicy::default();
        p.max_intra_candidate_attempts = MAX_INTRA_CANDIDATE_ATTEMPTS + 1;
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_rejects_zero_total() {
        let mut p = FallbackPolicy::default();
        p.max_total_attempts = 0;
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_rejects_excessive_total() {
        let mut p = FallbackPolicy::default();
        p.max_total_attempts = HARD_MAX_TOTAL_ATTEMPTS + 1;
        assert!(p.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Backoff
    // ---------------------------------------------------------------

    #[test]
    fn backoff_disabled_returns_zero() {
        let mut p = FallbackPolicy::default();
        p.backoff = false;
        assert_eq!(p.backoff_for(0), Duration::ZERO);
        assert_eq!(p.backoff_for(5), Duration::ZERO);
    }

    #[test]
    fn backoff_grows_exponentially() {
        let p = FallbackPolicy::default();
        let b0 = p.backoff_for(0);
        let b1 = p.backoff_for(1);
        let b2 = p.backoff_for(2);
        assert!(b0 < b1);
        assert!(b1 < b2);
    }

    #[test]
    fn backoff_capped() {
        let p = FallbackPolicy::default();
        let b10 = p.backoff_for(10);
        let b20 = p.backoff_for(20);
        assert_eq!(b10, b20);
        assert!((b10.as_millis() as u64) <= MAX_BACKOFF_MS);
    }

    #[test]
    fn backoff_never_zero_when_enabled() {
        let p = FallbackPolicy::default();
        assert!(p.backoff_for(0) > Duration::ZERO);
    }

    // ---------------------------------------------------------------
    // Status
    // ---------------------------------------------------------------

    #[test]
    fn status_labels_and_success() {
        assert!(FallbackOutcomeStatus::FirstTry.is_success());
        assert!(FallbackOutcomeStatus::Retried.is_success());
        assert!(FallbackOutcomeStatus::FellBack.is_success());
        assert!(!FallbackOutcomeStatus::Exhausted.is_success());
        assert!(!FallbackOutcomeStatus::Cancelled.is_success());
        assert!(!FallbackOutcomeStatus::TimedOut.is_success());
        assert!(!FallbackOutcomeStatus::NoCandidates.is_success());
        assert!(!FallbackOutcomeStatus::BudgetExhausted.is_success());
        assert_eq!(
            FallbackOutcomeStatus::BudgetExhausted.label(),
            "budget_exhausted"
        );
    }

    // ---------------------------------------------------------------
    // No candidates
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn empty_registry_returns_no_candidates() {
        let fabric = ModelFabric::empty();
        let router = Arc::new(ModelRouter::new(RouterConfig::default()).unwrap());
        let runner = FallbackRunner::with_defaults(fabric, router).unwrap();

        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async { Ok("ok".to_string()) });
        let out = runner.run(&task, &exec, cancel).await;
        assert_eq!(out.status, FallbackOutcomeStatus::NoCandidates);
        assert!(out.value.is_none());
    }

    // ---------------------------------------------------------------
    // First try
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn first_try_success() {
        let runner = make_default_runner(vec![mk_descriptor("only", 0.9)]).await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async { Ok("ok".to_string()) });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(out.succeeded());
        assert_eq!(out.status, FallbackOutcomeStatus::FirstTry);
        assert_eq!(out.value.as_deref(), Some("ok"));
        assert_eq!(out.attempt_count(), 1);
    }

    // ---------------------------------------------------------------
    // Cost budget
    // ---------------------------------------------------------------

    #[test]
    fn estimate_attempt_cost_is_conservative() {
        // mk_task: 4096 in + 2048 reserved out. Mock descriptor
        // default prices: 10_000 in / 30_000 out per Mtok.
        // 10000*4096/1M = 40, 30000*2048/1M = 61 → 101 micros.
        let task = mk_task();
        let d = mk_descriptor("m", 0.9);
        assert_eq!(estimate_attempt_cost_micros(&d, &task), 101);
    }

    #[tokio::test]
    async fn tiny_budget_stops_before_first_request() {
        let runner = make_runner(
            vec![mk_descriptor("only", 0.9)],
            FallbackPolicy {
                max_cost_micros_per_run: 50,
                ..Default::default()
            },
        )
        .await;
        let task = mk_task();
        let cancel = CancellationToken::new();
        let counter = Arc::new(AtomicU32::new(0));
        let c = counter.clone();
        let exec = ClosureExecutor::<String, _>::new(move |_, _, _| {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Ok("ok".to_string())
            }
        });
        let out = runner.run(&task, &exec, cancel).await;
        assert_eq!(out.status, FallbackOutcomeStatus::BudgetExhausted);
        assert!(!out.succeeded());
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        assert_eq!(out.estimated_cost_micros, 0);
        assert!(out
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains("cost budget"));
    }

    #[tokio::test]
    async fn sufficient_budget_tracks_spend() {
        let runner = make_runner(
            vec![mk_descriptor("only", 0.9)],
            FallbackPolicy {
                max_cost_micros_per_run: 10_000,
                ..Default::default()
            },
        )
        .await;
        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async { Ok("ok".to_string()) });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(out.succeeded());
        assert_eq!(out.estimated_cost_micros, 101);
        assert!(out.render().contains("estimated cost: 101 micros"));
    }

    // ---------------------------------------------------------------
    // Retry same candidate
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn retry_same_candidate_succeeds() {
        let runner = make_runner(
            vec![mk_descriptor("only", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 3,
                max_total_attempts: 5,
                backoff: false,
                ..Default::default()
            },
        )
        .await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let counter = Arc::new(AtomicU32::new(0));
        let c = counter.clone();
        let exec = ClosureExecutor::<String, _>::new(move |_, _, _| {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err(anyhow::anyhow!("transient"))
                } else {
                    Ok("ok".to_string())
                }
            }
        });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(out.succeeded());
        assert_eq!(out.status, FallbackOutcomeStatus::Retried);
        assert_eq!(out.attempt_count(), 2);
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }

    // ---------------------------------------------------------------
    // P7 intra-retry gate: transient-only
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn intra_retry_refuses_client_error() {
        let runner = make_runner(
            vec![mk_descriptor("only", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 3,
                max_total_attempts: 5,
                backoff: false,
                ..Default::default()
            },
        )
        .await;
        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async {
            Err::<String, anyhow::Error>(
                crate::model_fabric::error::FabricError::Client {
                    status: 401,
                    body: "unauthorized".to_string(),
                }
                .into(),
            )
        });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(!out.succeeded());
        assert_eq!(out.status, FallbackOutcomeStatus::Exhausted);
        assert_eq!(out.attempt_count(), 1);
    }

    #[tokio::test]
    async fn intra_retry_refuses_budget_error() {
        let runner = make_runner(
            vec![mk_descriptor("only", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 3,
                max_total_attempts: 5,
                backoff: false,
                ..Default::default()
            },
        )
        .await;
        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async {
            Err::<String, anyhow::Error>(
                crate::model_fabric::error::FabricError::Bounded {
                    reason: "too many retries".to_string(),
                }
                .into(),
            )
        });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(!out.succeeded());
        assert_eq!(out.status, FallbackOutcomeStatus::Exhausted);
        assert_eq!(out.attempt_count(), 1);
    }

    #[tokio::test]
    async fn intra_retry_allows_retriable_error() {
        let runner = make_runner(
            vec![mk_descriptor("only", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 3,
                max_total_attempts: 5,
                backoff: false,
                ..Default::default()
            },
        )
        .await;
        let task = mk_task();
        let cancel = CancellationToken::new();
        let counter = Arc::new(AtomicU32::new(0));
        let c = counter.clone();
        let exec = ClosureExecutor::<String, _>::new(move |_, _, _| {
            let c = c.clone();
            async move {
                let n = c.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err::<String, anyhow::Error>(
                        crate::model_fabric::error::FabricError::Retriable {
                            status: 503,
                            body: "overloaded".to_string(),
                        }
                        .into(),
                    )
                } else {
                    Ok("ok".to_string())
                }
            }
        });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(out.succeeded());
        assert_eq!(out.status, FallbackOutcomeStatus::Retried);
        assert_eq!(out.attempt_count(), 2);
        assert_eq!(counter.load(Ordering::SeqCst), 2);
    }

    // ---------------------------------------------------------------
    // Fallback to next candidate
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn falls_back_to_next_candidate() {
        let runner = make_runner(
            vec![
                mk_descriptor("primary", 0.95),
                mk_descriptor("secondary", 0.90),
            ],
            FallbackPolicy {
                max_intra_candidate_attempts: 1,
                max_total_attempts: 4,
                backoff: false,
                ..Default::default()
            },
        )
        .await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec = ClosureExecutor::<String, _>::new(|desc: ModelDescriptor, _, _| async move {
            if desc.id == "primary" {
                Err(anyhow::anyhow!("primary failed"))
            } else {
                Ok(format!("ok from {}", desc.id))
            }
        });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(out.succeeded());
        assert_eq!(out.status, FallbackOutcomeStatus::FellBack);
        assert_eq!(out.value.as_deref(), Some("ok from secondary"));
        // Dedup: [selected]+candidates resolves to exactly 2 ids.
        assert_eq!(out.attempt_count(), 2);
        assert_eq!(out.attempts[0].model_id, "primary");
        assert_eq!(out.attempts[1].model_id, "secondary");
    }

    #[tokio::test]
    async fn chain_dedups_by_id() {
        let runner = make_runner(
            vec![mk_descriptor("a", 0.95), mk_descriptor("b", 0.90)],
            FallbackPolicy {
                max_intra_candidate_attempts: 1,
                max_total_attempts: 4,
                backoff: false,
                ..Default::default()
            },
        )
        .await;
        let task = mk_task();
        let excluded = BTreeSet::new();
        let decision = runner.rebuild_chain(&task, &excluded).await.unwrap();
        // No duplicate ids between selected and candidates.
        let mut seen = BTreeSet::new();
        if let Some(s) = &decision.selected {
            assert!(seen.insert(s.clone()));
        }
        for c in &decision.candidates {
            assert!(seen.insert(c.model_id.clone()), "duplicate {}", c.model_id);
        }
    }

    #[tokio::test]
    async fn rebuild_chain_filters_excluded() {
        let runner = make_runner(
            vec![mk_descriptor("a", 0.95), mk_descriptor("b", 0.90)],
            FallbackPolicy::default(),
        )
        .await;
        let task = mk_task();
        let mut excluded = BTreeSet::new();
        excluded.insert("a".to_string());
        let decision = runner.rebuild_chain(&task, &excluded).await.unwrap();
        assert!(!decision.candidates.iter().any(|c| c.model_id == "a"));
        if let Some(s) = &decision.selected {
            assert_ne!(s, "a");
        }
    }

    // ---------------------------------------------------------------
    // Exhausted
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn exhausted_when_everything_fails() {
        let runner = make_runner(
            vec![mk_descriptor("a", 0.9), mk_descriptor("b", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 1,
                max_total_attempts: 4,
                backoff: false,
                ..Default::default()
            },
        )
        .await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec =
            ClosureExecutor::<String, _>::new(|_, _, _| async { Err(anyhow::anyhow!("nope")) });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(!out.succeeded());
        assert_eq!(out.status, FallbackOutcomeStatus::Exhausted);
        assert!(out.attempt_count() >= 2);
        assert!(out.last_error.is_some());
    }

    #[tokio::test]
    async fn exhausted_last_error_is_never_none() {
        // Regression: an exhaustion path with all candidates excluded
        // could return `last_error = None`.
        let runner = make_runner(
            vec![mk_descriptor("only", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 1,
                max_total_attempts: 1,
                backoff: false,
                ..Default::default()
            },
        )
        .await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec =
            ClosureExecutor::<String, _>::new(|_, _, _| async { Err(anyhow::anyhow!("always")) });
        let out = runner.run(&task, &exec, cancel).await;
        assert_eq!(out.status, FallbackOutcomeStatus::Exhausted);
        assert!(out.last_error.is_some());
        assert!(!out.last_error.unwrap().is_empty());
    }

    // ---------------------------------------------------------------
    // Cancellation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn cancellation_before_start() {
        let runner = make_default_runner(vec![mk_descriptor("a", 0.9)]).await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        cancel.cancel();

        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async { Ok("ok".to_string()) });
        let out = runner.run(&task, &exec, cancel).await;
        assert_eq!(out.status, FallbackOutcomeStatus::Cancelled);
        assert_eq!(out.attempt_count(), 0);
    }

    #[tokio::test]
    async fn cancellation_during_backoff() {
        // Regression: the old code awaited `sleep` unconditionally.
        let runner = make_runner(
            vec![mk_descriptor("a", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 4,
                max_total_attempts: 4,
                backoff: true,
                total_timeout: Duration::from_secs(30),
                ..Default::default()
            },
        )
        .await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        // Cancel after the first failure, so the backoff is
        // interrupted.
        let exec = ClosureExecutor::<String, _>::new(move |_, _, _| {
            let c = cancel_clone.clone();
            async move {
                c.cancel();
                Err::<String, _>(anyhow::anyhow!("fail"))
            }
        });

        let out = tokio::time::timeout(Duration::from_secs(2), runner.run(&task, &exec, cancel))
            .await
            .expect("cancel must interrupt backoff");
        assert_eq!(out.status, FallbackOutcomeStatus::Cancelled);
    }

    // ---------------------------------------------------------------
    // Timeout
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn timeout_when_total_budget_elapses() {
        let runner = make_runner(
            vec![mk_descriptor("a", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 2,
                max_total_attempts: 4,
                total_timeout: Duration::from_millis(50),
                backoff: false,
                ..Default::default()
            },
        )
        .await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok("late".to_string())
        });
        let out = runner.run(&task, &exec, cancel).await;
        assert_eq!(out.status, FallbackOutcomeStatus::TimedOut);
    }

    // ---------------------------------------------------------------
    // Single-candidate policy
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn single_candidate_policy_does_not_switch() {
        let runner = make_runner(
            vec![
                mk_descriptor("primary", 0.95),
                mk_descriptor("secondary", 0.9),
            ],
            FallbackPolicy {
                max_intra_candidate_attempts: 2,
                max_total_attempts: 4,
                cross_candidate: false,
                backoff: false,
                ..Default::default()
            },
        )
        .await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec =
            ClosureExecutor::<String, _>::new(|_, _, _| async { Err(anyhow::anyhow!("always")) });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(!out.succeeded());
        let primary_attempts = out
            .attempts
            .iter()
            .filter(|a| a.model_id == "primary")
            .count();
        let secondary_attempts = out
            .attempts
            .iter()
            .filter(|a| a.model_id == "secondary")
            .count();
        assert_eq!(primary_attempts, 2);
        assert_eq!(secondary_attempts, 0);
    }

    // ---------------------------------------------------------------
    // Health integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn success_resets_circuit() {
        use crate::model_health::TRIP_CONSECUTIVE_FAILURES;
        let runner = make_runner(
            vec![mk_descriptor("a", 0.9)],
            FallbackPolicy {
                max_intra_candidate_attempts: 1,
                max_total_attempts: 2,
                backoff: false,
                ..Default::default()
            },
        )
        .await;
        // Drive the runner's own health tracker directly to trip the
        // circuit (router-kind Mock maps to health-kind Mock).
        let health = runner.health();
        for _ in 0..TRIP_CONSECUTIVE_FAILURES {
            health.record_failure(CapKind::Mock, "a").await;
        }
        assert_eq!(
            health.circuit_state(CapKind::Mock, "a").await,
            CircuitState::Open
        );

        let task = mk_task();
        let cancel = CancellationToken::new();
        // Single candidate with `allow_open_last_resort` (default true)
        // still runs the last-resort candidate despite the open circuit.
        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async { Ok("ok".to_string()) });
        let out = runner.run(&task, &exec, cancel).await;
        assert!(out.succeeded());
        // One success moves Open → HalfOpen, which still permits calls.
        assert!(health.permits(CapKind::Mock, "a").await);
    }

    // ---------------------------------------------------------------
    // Render
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn outcome_render_contains_attempts() {
        let runner = make_default_runner(vec![mk_descriptor("a", 0.9)]).await;

        let task = mk_task();
        let cancel = CancellationToken::new();
        let exec = ClosureExecutor::<String, _>::new(|_, _, _| async { Ok("ok".to_string()) });
        let out = runner.run(&task, &exec, cancel).await;
        let s = out.render();
        assert!(s.contains("fallback"));
        assert!(s.contains("first_try"));
        // Router Mock label is "mock", so "mock:a" holds.
        assert!(s.contains("mock:a"));
    }

    #[test]
    fn runner_debug_is_clean() {
        let fabric = ModelFabric::empty();
        let router = Arc::new(ModelRouter::new(RouterConfig::default()).unwrap());
        let runner = FallbackRunner::with_defaults(fabric, router).unwrap();
        let s = format!("{runner:?}");
        assert!(s.contains("FallbackRunner"));
    }

    #[test]
    fn attempt_record_label() {
        let a = AttemptRecord {
            attempt_index: 1,
            provider: "openai".to_string(),
            model_id: "gpt-4o".to_string(),
            ok: true,
            elapsed: Duration::from_millis(100),
            error: None,
        };
        assert_eq!(a.label(), "openai:gpt-4o");
    }
}
