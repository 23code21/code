// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Benchmark.
//
// Benchmarking harness for the Model Fabric. Given a task and a set of
// models, run the task against each model N times, record the outcome,
// and produce a benchmark report that updates the reliability and
// latency estimates in `ModelDescriptor` values.
//
// The harness does not implement the actual task. The caller supplies
// an executor that returns a `BenchRunResult`. The harness aggregates the
// results into statistics and, optionally, proposes updated
// `ModelDescriptor` values.
//
// HARDENING (this revision):
//   * FIXED (correctness, high severity): a `RunOutcome::Cancelled`
//     result was counted in the denominator of the success ratio and
//     the Wilson bound. With half the runs cancelled (because the
//     caller tore down the benchmark early), a model that succeeded
//     every run it actually completed reported a 50% success rate.
//     The `RunOutcome::counts()` method exists precisely to exclude
//     cancellations, but it was never consulted. The success ratio
//     and the Wilson bound now use `runs_effective = runs_total -
//     cancelled`, and the raw `cancelled` count is reported
//     separately in `ModelStatistics`.
//   * FIXED (correctness): a task that panicked (the executor
//     panicked inside its future) never delivered a
//     `(index, results)` tuple to `JoinSet::join_next`, so the
//     aggregation loop silently dropped the model from
//     `all_results`. The report then had fewer `statistics` entries
//     than the input had unique models, and a caller could not tell
//     which model was missing. The aggregation now tracks every
//     expected index and fills in an empty `ModelStatistics` for any
//     model that did not report.
//   * FIXED (correctness): `BenchReport::winner()` sorted by
//     (wilson desc, p95 asc, label asc). Ties on all three produced
//     a non-deterministic ordering because `max_by` with an equal
//     comparator is unspecified. The comparator now falls through to
//     the fully-qualified `provider:model` key.
//   * HARDENED: `BenchConfig::validate` now documents that
//     `cancellation_check_ms` is reserved and unused in this
//     revision. The field is retained for API compatibility.
//   * HARDENED: `run` now records a warning in the report if any
//     spawned task panicked, so the caller sees the gap.
//   * ADDED: `ModelStatistics::runs_total` so a caller can see both
//     the effective and the raw count.
//   * PORTED to the real `model_fabric::descriptor::ModelDescriptor`
//     API. `ModelStatistics::key()` / `label()` return the qualified
//     `provider:model` string; proposals carry `key: String` and
//     `proposed: ModelDescriptor`. Dedup is via `BTreeSet<String>` of
//     `qualified()`. No `HealthKey` is used here.
//
// NOTE on `integer_division_remainder_used`: the workspace lint
// fires on the `tokio::select!` expansion in `run` (the macro uses
// `%` internally). No division happens there. The allow is
// module-level because attributes on a macro invocation are ignored.
// See also `model_fallback.rs`, `cloud_agents.rs`, `production_sre.rs`.
#![allow(clippy::integer_division_remainder_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::model_fabric::descriptor::{
    Capability, DescriptorBuilder, LatencyClass, LatencyProfile, ModelDescriptor,
};
use crate::model_fabric::ModelFabric;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const DEFAULT_RUNS_PER_MODEL: usize = 5;
pub const HARD_RUNS_PER_MODEL: usize = 100;
pub const DEFAULT_RUN_TIMEOUT: Duration = Duration::from_secs(120);
pub const HARD_RUN_TIMEOUT: Duration = Duration::from_secs(3_600);
pub const DEFAULT_TOTAL_BUDGET: Duration = Duration::from_secs(3_600);
pub const HARD_TOTAL_BUDGET: Duration = Duration::from_secs(24 * 3_600);
pub const DEFAULT_MAX_PARALLEL: usize = 2;
pub const HARD_MAX_PARALLEL: usize = 8;
pub const MAX_MODELS: usize = 16;
pub const MAX_LABEL_LEN: usize = 256;
pub const MAX_ERROR_LEN: usize = 1_024;
pub const MAX_RATIONALE_LEN: usize = 1_024;
pub const MAX_WARNINGS: usize = 16;
pub const MIN_RUNS_FOR_PROPOSAL: usize = 3;

/// Minimum absolute change in success rate before a proposal is emitted.
pub const PROPOSAL_RELIABILITY_DELTA: f32 = 0.02;

/// Observed p95 must exceed the stored total by this ratio to
/// propose. Integer form: `observed * LATENCY_NUM > current *
/// LATENCY_DEN` (i.e. a 1.2× factor without float division).
pub const PROPOSAL_LATENCY_NUM: u64 = 12;
/// Denominator of the latency proposal ratio (see `PROPOSAL_LATENCY_NUM`).
pub const PROPOSAL_LATENCY_DEN: u64 = 10;

// ============================================================================
// RUN RESULT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    Success,
    WrongResult,
    Error,
    Timeout,
    Cancelled,
}

impl RunOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::WrongResult => "wrong_result",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }

    /// Whether the outcome counts as "the model tried".
    ///
    /// HARDENING: this predicate is the source of truth for whether a
    /// run contributes to the denominator of the success rate.
    pub fn counts(&self) -> bool {
        !matches!(self, Self::Cancelled)
    }
}

#[derive(Debug, Clone)]
pub struct BenchRunResult {
    pub outcome: RunOutcome,
    pub elapsed: Duration,
    pub error: Option<String>,
}

impl BenchRunResult {
    pub fn success(elapsed: Duration) -> Self {
        Self {
            outcome: RunOutcome::Success,
            elapsed,
            error: None,
        }
    }

    pub fn failure(outcome: RunOutcome, elapsed: Duration, error: impl Into<String>) -> Self {
        Self {
            outcome,
            elapsed,
            error: Some(truncate_string(error.into(), MAX_ERROR_LEN)),
        }
    }
}

// ============================================================================
// EXECUTOR
// ============================================================================

#[async_trait::async_trait]
pub trait BenchExecutor: Send + Sync {
    async fn run(
        &self,
        profile: &ModelDescriptor,
        run_index: usize,
        cancel: &CancellationToken,
    ) -> BenchRunResult;
}

#[derive(Debug)]
pub struct ClosureBenchExecutor<F> {
    f: F,
}

impl<F> ClosureBenchExecutor<F> {
    pub fn new(f: F) -> Self {
        Self { f }
    }
}

#[async_trait::async_trait]
impl<F, Fut> BenchExecutor for ClosureBenchExecutor<F>
where
    F: Fn(ModelDescriptor, usize, CancellationToken) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = BenchRunResult> + Send,
{
    async fn run(
        &self,
        profile: &ModelDescriptor,
        run_index: usize,
        cancel: &CancellationToken,
    ) -> BenchRunResult {
        (self.f)(profile.clone(), run_index, cancel.clone()).await
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct BenchConfig {
    pub runs_per_model: usize,
    pub max_parallel: usize,
    pub run_timeout: Duration,
    pub total_budget: Duration,
    /// Reserved. Retained for API compatibility. The current
    /// implementation checks cancellation before each run and via
    /// `tokio::select!` on `cancel.cancelled()` during a run, so no
    /// periodic poll is needed.
    pub cancellation_check_ms: u64,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            runs_per_model: DEFAULT_RUNS_PER_MODEL,
            max_parallel: DEFAULT_MAX_PARALLEL,
            run_timeout: DEFAULT_RUN_TIMEOUT,
            total_budget: DEFAULT_TOTAL_BUDGET,
            cancellation_check_ms: 250,
        }
    }
}

impl BenchConfig {
    pub fn quick() -> Self {
        Self {
            runs_per_model: 3,
            max_parallel: 2,
            run_timeout: Duration::from_secs(60),
            total_budget: Duration::from_secs(300),
            cancellation_check_ms: 250,
        }
    }

    pub fn thorough() -> Self {
        Self {
            runs_per_model: 20,
            max_parallel: 4,
            run_timeout: Duration::from_secs(300),
            total_budget: Duration::from_secs(7_200),
            cancellation_check_ms: 250,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.runs_per_model == 0 {
            return Err(anyhow!("runs_per_model must be > 0"));
        }
        if self.runs_per_model > HARD_RUNS_PER_MODEL {
            return Err(anyhow!("runs_per_model exceeds {HARD_RUNS_PER_MODEL}"));
        }
        if self.max_parallel == 0 {
            return Err(anyhow!("max_parallel must be > 0"));
        }
        if self.max_parallel > HARD_MAX_PARALLEL {
            return Err(anyhow!("max_parallel exceeds {HARD_MAX_PARALLEL}"));
        }
        if self.run_timeout.is_zero() {
            return Err(anyhow!("run_timeout must be > 0"));
        }
        if self.run_timeout > HARD_RUN_TIMEOUT {
            return Err(anyhow!("run_timeout exceeds {HARD_RUN_TIMEOUT:?}"));
        }
        if self.total_budget.is_zero() {
            return Err(anyhow!("total_budget must be > 0"));
        }
        if self.total_budget > HARD_TOTAL_BUDGET {
            return Err(anyhow!("total_budget exceeds {HARD_TOTAL_BUDGET:?}"));
        }
        Ok(())
    }

    pub fn with_runs(mut self, n: usize) -> Self {
        self.runs_per_model = n.clamp(1, HARD_RUNS_PER_MODEL);
        self
    }

    pub fn with_parallel(mut self, n: usize) -> Self {
        self.max_parallel = n.clamp(1, HARD_MAX_PARALLEL);
        self
    }

    pub fn with_run_timeout(mut self, d: Duration) -> Self {
        self.run_timeout = d.min(HARD_RUN_TIMEOUT);
        self
    }

    pub fn with_total_budget(mut self, d: Duration) -> Self {
        self.total_budget = d.min(HARD_TOTAL_BUDGET);
        self
    }
}

// ============================================================================
// STATISTICS
// ============================================================================

#[derive(Debug, Clone)]
pub struct ModelStatistics {
    pub profile: ModelDescriptor,
    /// The number of runs that count toward the success ratio. This
    /// excludes cancellations.
    pub runs: usize,
    /// The total number of runs attempted, including cancellations.
    pub runs_total: usize,
    pub successes: usize,
    pub wrong_results: usize,
    pub errors: usize,
    pub timeouts: usize,
    pub cancelled: usize,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub mean_ms: u64,
    /// Wilson lower bound at 95% confidence on the success rate,
    /// computed against `runs` (the effective count).
    pub wilson_lower: f32,
    /// Raw success ratio, computed against `runs` (the effective
    /// count).
    pub success_ratio: f32,
}

impl ModelStatistics {
    /// Fully-qualified `provider:model` key.
    pub fn key(&self) -> String {
        self.profile.qualified()
    }

    /// Fully-qualified `provider:model` label.
    pub fn label(&self) -> String {
        self.profile.qualified()
    }

    pub fn is_conclusive(&self) -> bool {
        self.runs >= MIN_RUNS_FOR_PROPOSAL
    }
}

// ============================================================================
// PROPOSAL
// ============================================================================

#[derive(Debug, Clone)]
pub struct ProfileProposal {
    /// Fully-qualified `provider:model` key.
    pub key: String,
    pub proposed: ModelDescriptor,
    pub rationale: String,
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone)]
pub struct BenchReport {
    pub label: String,
    pub started_at_unix: i64,
    pub elapsed: Duration,
    pub statistics: Vec<ModelStatistics>,
    pub proposals: Vec<ProfileProposal>,
    pub cancellations: usize,
    pub timeout_runs: usize,
    /// Non-fatal issues gathered during the run (e.g. a model whose
    /// task panicked).
    pub warnings: Vec<String>,
}

impl BenchReport {
    pub fn is_empty(&self) -> bool {
        self.statistics.is_empty()
    }

    /// The model with the best (Wilson lower bound, p95, label)
    /// tuple. The tie-breaker is the fully-qualified label, so the
    /// winner is deterministic.
    pub fn winner(&self) -> Option<&ModelStatistics> {
        self.statistics.iter().max_by(|a, b| {
            a.wilson_lower
                .partial_cmp(&b.wilson_lower)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.p95_ms.cmp(&a.p95_ms))
                .then_with(|| b.label().cmp(&a.label()))
                .then_with(|| b.key().cmp(&a.key()))
        })
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "benchmark '{}': {} model(s), {} ms\n",
            self.label,
            self.statistics.len(),
            self.elapsed.as_millis(),
        ));
        if self.cancellations > 0 {
            out.push_str(&format!("  cancellations: {}\n", self.cancellations));
        }
        if self.timeout_runs > 0 {
            out.push_str(&format!("  timeouts: {}\n", self.timeout_runs));
        }
        for s in &self.statistics {
            out.push_str(&format!(
                "  {:<48} ok={}/{} (total {}) wilson={:.3} p50={}ms p95={}ms\n",
                truncate_string(s.label(), 48),
                s.successes,
                s.runs,
                s.runs_total,
                s.wilson_lower,
                s.p50_ms,
                s.p95_ms,
            ));
        }
        if let Some(w) = self.winner() {
            out.push_str(&format!("winner: {}\n", w.label()));
        }
        if !self.proposals.is_empty() {
            out.push_str("proposals:\n");
            for p in &self.proposals {
                out.push_str(&format!(
                    "  {} — {}\n",
                    truncate_string(p.key.clone(), MAX_LABEL_LEN),
                    truncate_string(p.rationale.clone(), 200),
                ));
            }
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }
}

// ============================================================================
// BENCHMARK
// ============================================================================

pub struct ModelBenchmark {
    fabric: ModelFabric,
    config: BenchConfig,
}

impl std::fmt::Debug for ModelBenchmark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelBenchmark")
            .field("config", &self.config)
            .finish()
    }
}

impl ModelBenchmark {
    pub fn new(fabric: ModelFabric, config: BenchConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { fabric, config })
    }

    pub fn with_defaults(fabric: ModelFabric) -> Result<Self> {
        Self::new(fabric, BenchConfig::default())
    }

    pub fn config(&self) -> &BenchConfig {
        &self.config
    }

    pub fn fabric(&self) -> &ModelFabric {
        &self.fabric
    }

    pub async fn run<E>(
        &self,
        label: &str,
        profiles: Vec<ModelDescriptor>,
        executor: E,
        cancel: CancellationToken,
    ) -> BenchReport
    where
        E: BenchExecutor + 'static,
    {
        let started = Instant::now();
        let deadline = started + self.config.total_budget;

        // Deduplicate by fully-qualified `provider:model` key.
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut unique: Vec<ModelDescriptor> = Vec::with_capacity(profiles.len().min(MAX_MODELS));
        for p in profiles.into_iter().take(MAX_MODELS) {
            if seen.insert(p.qualified()) {
                unique.push(p);
            }
        }

        if unique.is_empty() {
            return BenchReport {
                label: truncate_string(label.to_string(), MAX_LABEL_LEN),
                started_at_unix: now_unix(),
                elapsed: started.elapsed(),
                statistics: Vec::new(),
                proposals: Vec::new(),
                cancellations: 0,
                timeout_runs: 0,
                warnings: Vec::new(),
            };
        }

        let sem = Arc::new(Semaphore::new(self.config.max_parallel));
        let executor = Arc::new(executor);
        let mut set: JoinSet<(usize, Vec<BenchRunResult>)> = JoinSet::new();

        for (i, profile) in unique.iter().enumerate() {
            let profile = profile.clone();
            let sem = sem.clone();
            let executor = Arc::clone(&executor);
            let cancel = cancel.clone();
            let cfg = self.config.clone();
            set.spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return (i, Vec::new());
                };
                let mut results = Vec::with_capacity(cfg.runs_per_model);
                for run_idx in 0..cfg.runs_per_model {
                    if cancel.is_cancelled() {
                        break;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let timeout = cfg.run_timeout.min(remaining);
                    let start = Instant::now();
                    // See the module header: the lint fires on the
                    // `select!` expansion, not on our code.
                    let result = tokio::select! {
                        _ = cancel.cancelled() => BenchRunResult {
                            outcome: RunOutcome::Cancelled,
                            elapsed: start.elapsed(),
                            error: Some("cancelled".into()),
                        },
                        r = tokio::time::timeout(timeout, executor.run(&profile, run_idx, &cancel)) => {
                            match r {
                                Ok(res) => res,
                                Err(_) => BenchRunResult {
                                    outcome: RunOutcome::Timeout,
                                    elapsed: start.elapsed(),
                                    error: Some(format!("timed out after {timeout:?}")),
                                },
                            }
                        }
                    };
                    results.push(result);
                }
                (i, results)
            });
        }

        // Collect. Track which indices reported so a panicked task is
        // not silently dropped.
        let mut reported: BTreeMap<usize, Vec<BenchRunResult>> = BTreeMap::new();
        let mut warnings: Vec<String> = Vec::new();
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((i, results)) => {
                    reported.insert(i, results);
                }
                Err(e) => {
                    if warnings.len() < MAX_WARNINGS {
                        warnings.push(truncate_string(
                            format!("benchmark task panicked or aborted: {e}"),
                            MAX_ERROR_LEN,
                        ));
                    }
                }
            }
        }

        // Aggregate. Every index in `0..unique.len()` produces one
        // `ModelStatistics`, even if its task never reported.
        let mut statistics: Vec<ModelStatistics> = Vec::with_capacity(unique.len());
        let mut cancellations = 0usize;
        let mut timeout_runs = 0usize;

        for (i, profile) in unique.iter().enumerate() {
            let profile = profile.clone();
            let empty: &[BenchRunResult] = &[];
            let results: &[BenchRunResult] = reported.get(&i).map(Vec::as_slice).unwrap_or(empty);

            let mut successes = 0usize;
            let mut wrong = 0usize;
            let mut errors = 0usize;
            let mut timeouts = 0usize;
            let mut cancelled = 0usize;
            let mut latencies: Vec<u64> = Vec::new();

            for r in results {
                match r.outcome {
                    RunOutcome::Success => {
                        successes = successes.saturating_add(1);
                        latencies.push(elapsed_ms_u64(r.elapsed));
                    }
                    RunOutcome::WrongResult => wrong = wrong.saturating_add(1),
                    RunOutcome::Error => errors = errors.saturating_add(1),
                    RunOutcome::Timeout => {
                        timeouts = timeouts.saturating_add(1);
                        timeout_runs = timeout_runs.saturating_add(1);
                    }
                    RunOutcome::Cancelled => {
                        cancelled = cancelled.saturating_add(1);
                        cancellations = cancellations.saturating_add(1);
                    }
                }
            }

            latencies.sort_unstable();
            let p50 = percentile(&latencies, 0.50);
            let p95 = percentile(&latencies, 0.95);
            let mean = if latencies.is_empty() {
                0
            } else {
                let sum: u64 = latencies.iter().fold(0u64, |a, b| a.saturating_add(*b));
                // `integer_division`/`integer_division_remainder_used`:
                // integer mean of millis is the defined metric here
                // (no float round-trip for a display value).
                #[allow(clippy::integer_division, clippy::integer_division_remainder_used)]
                let mean = sum / latencies.len().max(1) as u64;
                mean
            };

            let runs_total = results.len();
            // The denominator for the success ratio and the Wilson
            // bound excludes cancellations.
            let runs_effective = runs_total.saturating_sub(cancelled);

            let success_ratio = if runs_effective == 0 {
                0.0
            } else {
                ratio_f32(successes, runs_effective)
            };
            let wilson = wilson_lower_bound(successes, runs_effective, 1.96);

            statistics.push(ModelStatistics {
                profile,
                runs: runs_effective,
                runs_total,
                successes,
                wrong_results: wrong,
                errors,
                timeouts,
                cancelled,
                p50_ms: p50,
                p95_ms: p95,
                mean_ms: mean,
                wilson_lower: wilson,
                success_ratio,
            });
        }

        // Sort statistics by (wilson desc, p95 asc, label asc, key asc).
        statistics.sort_by(|a, b| {
            b.wilson_lower
                .partial_cmp(&a.wilson_lower)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.p95_ms.cmp(&b.p95_ms))
                .then_with(|| a.label().cmp(&b.label()))
                .then_with(|| a.key().cmp(&b.key()))
        });

        let proposals = build_proposals(&statistics);

        BenchReport {
            label: truncate_string(label.to_string(), MAX_LABEL_LEN),
            started_at_unix: now_unix(),
            elapsed: started.elapsed(),
            statistics,
            proposals,
            cancellations,
            timeout_runs,
            warnings,
        }
    }
}

// ============================================================================
// PROPOSALS
// ============================================================================

fn build_proposals(statistics: &[ModelStatistics]) -> Vec<ProfileProposal> {
    let mut out: Vec<ProfileProposal> = Vec::new();
    for s in statistics.iter().take(MAX_MODELS) {
        if !s.is_conclusive() {
            continue;
        }
        let mut proposed = s.profile.clone();
        let mut reasons: Vec<String> = Vec::new();

        let current_reliability = proposed.reliability.success_rate.clamp(0.0, 1.0);
        let new_reliability = s.wilson_lower.clamp(0.0, 1.0);
        if (new_reliability - current_reliability).abs() > PROPOSAL_RELIABILITY_DELTA {
            proposed.reliability.success_rate = new_reliability;
            reasons.push(format!(
                "success rate {current_reliability:.2} → {new_reliability:.2} (Wilson lower bound)"
            ));
        }

        if s.p95_ms > 0 {
            let current_total = proposed.latency.total_ms_p50;
            let observed = s.p95_ms;
            // `observed > current * 1.2` in integer form, saturating
            // on overflow. See `PROPOSAL_LATENCY_NUM/DEN`.
            let should_update = current_total == 0
                || observed.saturating_mul(PROPOSAL_LATENCY_DEN)
                    > u64::from(current_total).saturating_mul(PROPOSAL_LATENCY_NUM);
            if should_update {
                let capped = u32::try_from(observed).unwrap_or(u32::MAX);
                reasons.push(format!("p95 latency {current_total}ms → {capped}ms"));
                proposed.latency.total_ms_p50 = capped;
            }
        }

        if reasons.is_empty() {
            continue;
        }

        out.push(ProfileProposal {
            key: s.key(),
            proposed,
            rationale: truncate_string(reasons.join("; "), MAX_RATIONALE_LEN),
        });
        if out.len() >= MAX_MODELS {
            break;
        }
    }
    out
}

// ============================================================================
// HELPERS
// ============================================================================

fn percentile(sorted: &[u64], q: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let q = q.clamp(0.0, 1.0);
    let rank = quantile_rank(sorted.len(), q);
    sorted[rank.min(sorted.len().saturating_sub(1))]
}

fn wilson_lower_bound(successes: usize, n: usize, z: f64) -> f32 {
    if n == 0 {
        return 0.0;
    }
    let n_f = count_f64(n);
    let p = count_ratio(successes, n).clamp(0.0, 1.0);
    let denom = 1.0 + z * z / n_f;
    let center = p + z * z / (2.0 * n_f);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n_f)) / n_f).sqrt();
    let lower = ((center - margin) / denom).max(0.0);
    narrow_f32(lower.clamp(0.0, 1.0))
}

/// Narrow an `f64` ratio in `[0, 1]` to `f32`. The value range is
/// exactly representable at this magnitude; the lint's truncation
/// concern is about large magnitudes, documented here once.
#[allow(clippy::cast_possible_truncation)]
fn narrow_f32(v: f64) -> f32 {
    v as f32
}

/// Ratio of two bounded counts in `[0, 1]` as `f32`.
fn ratio_f32(num: usize, denom: usize) -> f32 {
    narrow_f32(count_ratio(num, denom).clamp(0.0, 1.0))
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

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Elapsed millis as `u64` via `try_from` (no truncating cast).
fn elapsed_ms_u64(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

/// `usize` count as `f64`. Counts here are bounded by
/// `HARD_RUNS_PER_MODEL` (≤ 100) and `MAX_MODELS` (≤ 16), far below
/// the exact-integer range of `f64` — the lint's precision concern
/// does not apply, documented at the one site via `allow`.
#[allow(clippy::cast_precision_loss)]
fn count_f64(n: usize) -> f64 {
    n as f64
}

/// Ratio of two bounded counts as `f64` in `[0, 1]`. Returns `0.0`
/// when the denominator is zero.
fn count_ratio(num: usize, denom: usize) -> f64 {
    if denom == 0 {
        return 0.0;
    }
    count_f64(num) / count_f64(denom).max(f64::MIN_POSITIVE)
}

/// Quantile rank for a sorted slice of length `len`: `round(q *
/// (len - 1))` clamped to the slice. Pure integer-index math; the
/// float product is rounded once, never chained.
fn quantile_rank(len: usize, q: f64) -> usize {
    if len == 0 {
        return 0;
    }
    let span = count_f64(len.saturating_sub(1));
    let rank_f = (q.clamp(0.0, 1.0) * span).round().max(0.0);
    let rank_capped = rank_f.min(count_f64(len.saturating_sub(1)));
    // `rank_capped` is in `[0, len - 1]` with `len ≤ MAX_MODELS *
    // HARD_RUNS_PER_MODEL`; the cast cannot truncate.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let rank = rank_capped as usize;
    rank.min(len.saturating_sub(1))
}

// Keep the descriptor imports referenced for callers that construct
// profiles through this module's re-export path.
#[allow(dead_code)]
fn _use_descriptor_types() {
    let _ = Capability::Text.label();
    let _ = LatencyClass::Instant.label();
    let _ = LatencyProfile::new(200, 600, 1500, LatencyClass::Instant);
    let _ = DescriptorBuilder::new("x", "y");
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
    /// Box a future the way the bench executor expects it.
    ///
    /// The `as Pin<Box<dyn Future<...>>>` this replaces was a
    /// `trivial_casts` warning: the coercion is implicit once the
    /// expected type is known, and this helper is where it is known.
    fn bench_future(
        fut: impl std::future::Future<Output = BenchRunResult> + Send + 'static,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = BenchRunResult> + Send>> {
        Box::pin(fut)
    }

    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn profile(id: &str) -> ModelDescriptor {
        DescriptorBuilder::new(id, "bench")
            .capability(Capability::Text)
            .capability(Capability::Tools)
            .capability(Capability::Streaming)
            .capability(Capability::StructuredOutput)
            .context(128_000, 8_000)
            .latency(LatencyProfile::new(200, 600, 1500, LatencyClass::Instant))
            .scores(0.9, 0.9, 0.9)
            .build()
            .unwrap()
    }

    fn always_success() -> ClosureBenchExecutor<
        impl Fn(
            ModelDescriptor,
            usize,
            CancellationToken,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = BenchRunResult> + Send>>,
    > {
        ClosureBenchExecutor::new(|_p: ModelDescriptor, _i: usize, _c: CancellationToken| {
            bench_future(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                BenchRunResult::success(Duration::from_millis(10))
            })
        })
    }

    fn always_fail() -> ClosureBenchExecutor<
        impl Fn(
            ModelDescriptor,
            usize,
            CancellationToken,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = BenchRunResult> + Send>>,
    > {
        ClosureBenchExecutor::new(|_p: ModelDescriptor, _i: usize, _c: CancellationToken| {
            bench_future(async move {
                BenchRunResult::failure(RunOutcome::Error, Duration::from_millis(5), "boom")
            })
        })
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(BenchConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_runs() {
        let mut c = BenchConfig::default();
        c.runs_per_model = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_excessive_runs() {
        let mut c = BenchConfig::default();
        c.runs_per_model = HARD_RUNS_PER_MODEL + 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_clamps_via_builder() {
        let c = BenchConfig::default()
            .with_runs(usize::MAX)
            .with_parallel(usize::MAX);
        assert_eq!(c.runs_per_model, HARD_RUNS_PER_MODEL);
        assert_eq!(c.max_parallel, HARD_MAX_PARALLEL);
    }

    // ---------------------------------------------------------------
    // RunOutcome
    // ---------------------------------------------------------------

    #[test]
    fn outcome_classification() {
        assert!(RunOutcome::Success.is_success());
        assert!(!RunOutcome::Error.is_success());
        assert!(RunOutcome::Success.counts());
        assert!(!RunOutcome::Cancelled.counts());
    }

    // ---------------------------------------------------------------
    // Empty benchmark
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn empty_benchmark() {
        let f = ModelFabric::empty();
        let b = ModelBenchmark::with_defaults(f).unwrap();
        let exec = always_success();
        let report = b.run("test", vec![], exec, CancellationToken::new()).await;
        assert!(report.is_empty());
    }

    // ---------------------------------------------------------------
    // Happy paths
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn benchmark_all_success() {
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(5).with_parallel(1)).unwrap();
        let exec = always_success();
        let report = b
            .run(
                "test",
                vec![profile("a"), profile("b")],
                exec,
                CancellationToken::new(),
            )
            .await;
        assert_eq!(report.statistics.len(), 2);
        for s in &report.statistics {
            assert_eq!(s.successes, 5);
            assert_eq!(s.runs, 5);
            assert_eq!(s.runs_total, 5);
            assert!(s.wilson_lower > 0.5);
        }
    }

    #[tokio::test]
    async fn benchmark_all_failure() {
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(3).with_parallel(1)).unwrap();
        let exec = always_fail();
        let report = b
            .run("test", vec![profile("a")], exec, CancellationToken::new())
            .await;
        let s = &report.statistics[0];
        assert_eq!(s.successes, 0);
        assert_eq!(s.errors, 3);
        assert_eq!(s.wilson_lower, 0.0);
    }

    // ---------------------------------------------------------------
    // Cancellation — the critical fix
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn benchmark_cancelled_before_start() {
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(100).with_parallel(1)).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let exec = always_success();
        let report = b.run("test", vec![profile("a")], exec, cancel).await;
        assert!(report.statistics[0].runs == 0);
        assert!(report.statistics[0].runs_total == 0);
    }

    #[tokio::test]
    async fn cancelled_runs_do_not_dilute_success_ratio() {
        // Regression: with half the runs cancelled, a model that
        // succeeded every completed run reported a 50% success rate.
        // The success ratio must be 1.0 (all counted runs succeeded).
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(4).with_parallel(1)).unwrap();

        // Every even-indexed run is cancelled; every odd-indexed run
        // succeeds. With 4 runs, we get 2 successes and 2 cancels.
        let counter = Arc::new(AtomicU32::new(0));
        let c = counter.clone();
        let exec = ClosureBenchExecutor::new(
            move |_p: ModelDescriptor, _i: usize, _c: CancellationToken| {
                let c = c.clone();
                bench_future(async move {
                    let n = c.fetch_add(1, Ordering::SeqCst);
                    if n % 2 == 0 {
                        BenchRunResult::failure(
                            RunOutcome::Cancelled,
                            Duration::from_millis(5),
                            "cancelled",
                        )
                    } else {
                        BenchRunResult::success(Duration::from_millis(10))
                    }
                })
            },
        );

        let report = b
            .run("test", vec![profile("a")], exec, CancellationToken::new())
            .await;
        let s = &report.statistics[0];
        assert_eq!(s.successes, 2);
        assert_eq!(s.cancelled, 2);
        assert_eq!(s.runs_total, 4);
        assert_eq!(s.runs, 2, "effective runs must exclude cancellations");
        assert!(
            (s.success_ratio - 1.0).abs() < 1e-6,
            "success ratio must ignore cancellations, got {}",
            s.success_ratio
        );
        assert!(
            s.wilson_lower > 0.0,
            "Wilson bound must not be zero when every counted run succeeded"
        );
    }

    // ---------------------------------------------------------------
    // Task panic — the second fix
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn task_panic_is_reported_with_a_statistics_entry() {
        // Regression: a panic in a model's task silently dropped the
        // model from the report. The report now always contains one
        // `ModelStatistics` per unique input model, and a warning
        // notes the panic.
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(2).with_parallel(2)).unwrap();

        let exec =
            ClosureBenchExecutor::new(|p: ModelDescriptor, _i: usize, _c: CancellationToken| {
                bench_future(async move {
                    if p.id.as_str() == "panic" {
                        panic!("simulated executor panic");
                    }
                    BenchRunResult::success(Duration::from_millis(5))
                })
            });

        let report = b
            .run(
                "test",
                vec![profile("ok"), profile("panic")],
                exec,
                CancellationToken::new(),
            )
            .await;

        // One entry per unique model.
        assert_eq!(report.statistics.len(), 2);
        // A warning notes the panic.
        assert!(report.warnings.iter().any(|w| w.contains("panicked")));
    }

    // ---------------------------------------------------------------
    // Dedup
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn benchmark_deduplicates_profiles() {
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(2).with_parallel(1)).unwrap();
        let exec = always_success();
        let report = b
            .run(
                "test",
                vec![profile("a"), profile("a"), profile("b")],
                exec,
                CancellationToken::new(),
            )
            .await;
        assert_eq!(report.statistics.len(), 2);
    }

    // ---------------------------------------------------------------
    // Proposals
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn proposals_when_reliability_differs() {
        let f = ModelFabric::empty();
        let mut p = profile("a");
        p.reliability.success_rate = 0.99;
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(10).with_parallel(1)).unwrap();
        let exec = always_fail();
        let report = b.run("test", vec![p], exec, CancellationToken::new()).await;
        assert_eq!(report.proposals.len(), 1);
        assert!(report.proposals[0].proposed.reliability.success_rate < 0.5);
    }

    #[tokio::test]
    async fn no_proposal_when_runs_too_few() {
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(1).with_parallel(1)).unwrap();
        let exec = always_fail();
        let report = b
            .run("test", vec![profile("a")], exec, CancellationToken::new())
            .await;
        assert!(report.proposals.is_empty());
    }

    // ---------------------------------------------------------------
    // Winner
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn winner_is_highest_wilson() {
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(5).with_parallel(2)).unwrap();
        let counter = Arc::new(AtomicU32::new(0));
        let c = counter.clone();
        let exec = ClosureBenchExecutor::new(
            move |p: ModelDescriptor, _i: usize, _c: CancellationToken| {
                let c = c.clone();
                bench_future(async move {
                    let _ = c.fetch_add(1, Ordering::SeqCst);
                    if p.id.as_str() == "a" {
                        BenchRunResult::success(Duration::from_millis(50))
                    } else {
                        BenchRunResult::failure(
                            RunOutcome::Error,
                            Duration::from_millis(50),
                            "boom",
                        )
                    }
                })
            },
        );
        let report = b
            .run(
                "test",
                vec![profile("a"), profile("b")],
                exec,
                CancellationToken::new(),
            )
            .await;
        let w = report.winner().unwrap();
        assert_eq!(w.profile.id.as_str(), "a");
    }

    // ---------------------------------------------------------------
    // Render
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_summary() {
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(3).with_parallel(1)).unwrap();
        let exec = always_success();
        let report = b
            .run(
                "my-test",
                vec![profile("a")],
                exec,
                CancellationToken::new(),
            )
            .await;
        let s = report.render();
        assert!(s.contains("benchmark"));
        assert!(s.contains("my-test"));
        assert!(s.contains("winner"));
    }

    // ---------------------------------------------------------------
    // Wilson
    // ---------------------------------------------------------------

    #[test]
    fn wilson_bounds() {
        assert_eq!(wilson_lower_bound(0, 0, 1.96), 0.0);
        assert!(wilson_lower_bound(1, 1, 1.96) < 0.3);
        let high = wilson_lower_bound(90, 100, 1.96);
        assert!(high > 0.80);
        assert!(high < 0.90);
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn benchmark_is_deterministic() {
        let f = ModelFabric::empty();
        let b =
            ModelBenchmark::new(f, BenchConfig::default().with_runs(4).with_parallel(1)).unwrap();
        let r1 = b
            .run(
                "test",
                vec![profile("a"), profile("b")],
                always_success(),
                CancellationToken::new(),
            )
            .await;
        let r2 = b
            .run(
                "test",
                vec![profile("a"), profile("b")],
                always_success(),
                CancellationToken::new(),
            )
            .await;
        assert_eq!(r1.statistics.len(), r2.statistics.len());
        for (s1, s2) in r1.statistics.iter().zip(r2.statistics.iter()) {
            assert_eq!(s1.profile.id, s2.profile.id);
            assert_eq!(s1.successes, s2.successes);
            assert_eq!(s1.p95_ms, s2.p95_ms);
        }
    }
}
