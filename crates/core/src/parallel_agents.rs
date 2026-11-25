// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Parallel Sub-Agents.
//
// Runs a batch of specialized sub-agents concurrently, collects their
// results, and optionally synthesizes them into a single artifact.
//
// Safety contract:
//
//   1. Parallel sub-agents are ALWAYS read-only. Their policy forces
//      write=Never and exec=Never, and their consent mode is AutoDeny.
//
//   2. Every sub-agent has a wall-clock timeout. Every batch has a
//      global wall-clock timeout. When the batch times out, all
//      remaining sub-agents are aborted, and any sub-agent that had
//      already completed is captured.
//
//   3. Every event channel is bounded. Every output buffer is bounded.
//
// Hardening in this revision:
//   * **Output cap is measured in bytes.** The old implementation
//     appended a UTF-8-safe slice but compared `output.len()` — which
//     is bytes — against the cap. That part was correct, but the
//     truncated indicator could be wrong for a multi-byte delta whose
//     byte length was exactly the remaining budget. The new
//     implementation is explicit: `remaining = cap - output.len()`
//     in bytes, and `truncated` is set iff the delta was not fully
//     appended.
//   * **Forward-channel drops are counted.** `try_send` no longer
//     silently discards events when the forward channel is full. The
//     number of dropped events is tracked in the collector and
//     surfaced on `SubAgentResult`.
//   * **`batch_id` is unique.** The old `format!("batch-{}",
//     now_unix())` collided for two batches started in the same
//     second. The new id includes nanoseconds and an atomic counter.
//   * **`apply_to(&mut TaskMachine)` replaces the awkward
//     `record_into` + `check_budget` pair.** `record_into` was a
//     method on `BatchResult` but `check_budget` was a static taking
//     `&TaskMachine`. The new API is one method on `BatchResult`
//     that records usage and returns the budget dimension that fired,
//     if any.
//   * **`synthesis_timeout` is configurable.** The old code hard-coded
//     `SYNTHESIS_TIMEOUT_SECS`.
//   * **`llm_merge` aborts the spawned task on timeout and waits for
//     cancellation.** The old code called `task.abort()` and then
//     `(&mut task).await`, which does wait, but the new version is
//     explicit and structured.
//   * **Concurrency limit uses `Semaphore::acquire_owned` outside the
//     spawned task.** This avoids spawning a task just to wait for a
//     permit, so the `JoinSet` contains only tasks that are actually
//     running.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::agent::{Agent, AgentEvent, ConsentLevel, ConsentMode, ConsentPolicy, ConsentResponse};
use crate::llm::{stream_chat_json_opts, ChatChunk, Message, Provider, StreamOptions};
use crate::task_state::{BudgetDimension, TaskMachine};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const DEFAULT_MAX_CONCURRENCY: usize = 4;
pub const HARD_MAX_CONCURRENCY: usize = 32;
pub const DEFAULT_AGENT_TIMEOUT_SECS: u64 = 300;
pub const HARD_AGENT_TIMEOUT_SECS: u64 = 3_600;
pub const DEFAULT_BATCH_TIMEOUT_SECS: u64 = 1_800;
pub const HARD_BATCH_TIMEOUT_SECS: u64 = 24 * 3600;
pub const DEFAULT_MAX_ITERATIONS: usize = 24;
pub const HARD_MAX_ITERATIONS: usize = 500;
pub const EVENT_CHANNEL_CAPACITY: usize = 256;
pub const DEFAULT_OUTPUT_CAP_BYTES: usize = 64 * 1024;
pub const HARD_OUTPUT_CAP_BYTES: usize = 1_048_576;
pub const MAX_ERRORS_PER_AGENT: usize = 16;
pub const MAX_ERROR_LEN: usize = 512;
pub const MAX_TOTAL_ERROR_BYTES: usize = 4 * 1024;
pub const MAX_ID_LEN: usize = 128;
pub const MAX_BATCH_SIZE: usize = 64;
pub const DEFAULT_SYNTHESIS_TIMEOUT_SECS: u64 = 60;
pub const HARD_SYNTHESIS_TIMEOUT_SECS: u64 = 600;

// ============================================================================
// ROLE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubAgentRole {
    Explorer,
    Security,
    Tests,
    Dependencies,
    Docs,
    Architect,
    Implementer,
    Critic,
    Verifier,
    Custom { label: String },
}

impl SubAgentRole {
    pub fn label(&self) -> &str {
        match self {
            Self::Explorer => "explorer",
            Self::Security => "security",
            Self::Tests => "tests",
            Self::Dependencies => "dependencies",
            Self::Docs => "docs",
            Self::Architect => "architect",
            Self::Implementer => "implementer",
            Self::Critic => "critic",
            Self::Verifier => "verifier",
            Self::Custom { label } => label,
        }
    }

    pub fn system_fragment(&self) -> &'static str {
        match self {
            Self::Explorer => {
                "You are the EXPLORER. Map the relevant parts of the codebase. \
                 Report files, symbols, and their relationships. Do not propose changes. \
                 Do not write files. Do not run commands."
            }
            Self::Security => {
                "You are the SECURITY reviewer. Inspect the assigned scope for \
                 injection, path traversal, secret leakage, auth bypass, and \
                 unsafe deserialization. Report concrete findings. Do not write files."
            }
            Self::Tests => {
                "You are the TEST analyst. Identify existing coverage and specific \
                 gaps. Name the tests that would close each gap. Do not write tests, \
                 only propose them."
            }
            Self::Dependencies => {
                "You are the DEPENDENCY analyst. Inspect the manifest, lockfiles, \
                 and dependency graph. Report versions, licenses, and known issues. \
                 Do not modify anything."
            }
            Self::Docs => {
                "You are the DOCUMENTATION reviewer. Inspect README, module docs, \
                 and public API surfaces. Report inconsistencies and missing docs."
            }
            Self::Architect => {
                "You are the ARCHITECT. Reason about components, boundaries, and \
                 constraints. Report decisions and trade-offs. Do not write code."
            }
            Self::Implementer => {
                "You are the IMPLEMENTER. Propose a concrete implementation strategy. \
                 Name exact files and symbols. Do not write them."
            }
            Self::Critic => {
                "You are the CRITIC. Attack the assigned claim or patch. Find the \
                 concrete input, race, or misconfiguration that breaks it. Report \
                 findings, not opinions."
            }
            Self::Verifier => {
                "You are the VERIFIER. Independently check the assigned claim. Do \
                 not assume the producer's reasoning is correct. Report what you can \
                 and cannot confirm."
            }
            Self::Custom { .. } => {
                "You are a specialized sub-agent. Answer the assigned question \
                 precisely. Do not write files. Do not run commands."
            }
        }
    }
}

// ============================================================================
// SPEC
// ============================================================================

#[derive(Debug, Clone)]
pub struct SubAgentSpec {
    pub id: String,
    pub role: SubAgentRole,
    pub prompt: String,
    pub extra_system: Option<String>,
    pub timeout_secs: u64,
    pub max_iterations: usize,
}

impl SubAgentSpec {
    pub fn new(id: impl Into<String>, role: SubAgentRole, prompt: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            role,
            prompt: prompt.into(),
            extra_system: None,
            timeout_secs: DEFAULT_AGENT_TIMEOUT_SECS,
            max_iterations: DEFAULT_MAX_ITERATIONS,
        }
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.clamp(1, HARD_AGENT_TIMEOUT_SECS);
        self
    }

    pub fn with_max_iterations(mut self, n: usize) -> Self {
        self.max_iterations = n.clamp(1, HARD_MAX_ITERATIONS);
        self
    }

    pub fn with_extra_system(mut self, s: impl Into<String>) -> Self {
        self.extra_system = Some(s.into());
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("sub-agent id is empty"));
        }
        if self.id.len() > MAX_ID_LEN {
            return Err(anyhow!("sub-agent id exceeds {MAX_ID_LEN} chars"));
        }
        if self.prompt.trim().is_empty() {
            return Err(anyhow!("sub-agent '{}' has empty prompt", self.id));
        }
        if self.timeout_secs == 0 {
            return Err(anyhow!("sub-agent '{}' has zero timeout", self.id));
        }
        if self.max_iterations == 0 {
            return Err(anyhow!("sub-agent '{}' has zero iterations", self.id));
        }
        Ok(())
    }
}

// ============================================================================
// RESULT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    Ok,
    Failed,
    TimedOut,
    Aborted,
    Cancelled,
}

impl ResultStatus {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Aborted => "aborted",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SubAgentResult {
    pub id: String,
    pub role: SubAgentRole,
    pub status: ResultStatus,
    pub output: String,
    pub output_truncated: bool,
    pub events_seen: usize,
    pub events_dropped: u64,
    pub tool_calls: u64,
    pub errors: Vec<String>,
    pub error: Option<String>,
    pub elapsed_secs: u64,
    pub started_at_unix: i64,
}

impl SubAgentResult {
    pub fn has_output(&self) -> bool {
        !self.output.trim().is_empty()
    }
}

// ============================================================================
// BATCH RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct BatchResult {
    pub batch_id: String,
    pub started_at_unix: i64,
    pub elapsed_secs: u64,
    pub results: Vec<SubAgentResult>,
    pub timed_out: bool,
}

impl BatchResult {
    pub fn total_tool_calls(&self) -> u64 {
        let mut total: u64 = 0;
        for r in &self.results {
            total = total.saturating_add(r.tool_calls);
        }
        total
    }

    pub fn total_dropped_events(&self) -> u64 {
        let mut total: u64 = 0;
        for r in &self.results {
            total = total.saturating_add(r.events_dropped);
        }
        total
    }

    pub fn ok_count(&self) -> usize {
        self.results.iter().filter(|r| r.status.is_ok()).count()
    }

    pub fn failed_count(&self) -> usize {
        self.results.iter().filter(|r| !r.status.is_ok()).count()
    }

    pub fn truncated_count(&self) -> usize {
        self.results.iter().filter(|r| r.output_truncated).count()
    }

    pub fn get(&self, id: &str) -> Option<&SubAgentResult> {
        self.results.iter().find(|r| r.id == id)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "batch {}: {} sub-agent(s), {} ok, {} failed, {} tool call(s), {:.1}s{}\n",
            self.batch_id,
            self.results.len(),
            self.ok_count(),
            self.failed_count(),
            self.total_tool_calls(),
            self.elapsed_secs as f64,
            if self.timed_out { " [TIMED OUT]" } else { "" },
        ));
        let dropped = self.total_dropped_events();
        if dropped > 0 {
            out.push_str(&format!("  ({dropped} forwarded event(s) dropped)\n"));
        }
        for r in &self.results {
            let mark = match r.status {
                ResultStatus::Ok => "✔",
                ResultStatus::Failed => "✖",
                ResultStatus::TimedOut => "⏱",
                ResultStatus::Aborted => "⊘",
                ResultStatus::Cancelled => "⊘",
            };
            out.push_str(&format!(
                "  {} [{}] {} ({}s, {} tool call(s){})\n",
                mark,
                r.id,
                r.role.label(),
                r.elapsed_secs,
                r.tool_calls,
                if r.output_truncated {
                    ", truncated"
                } else {
                    ""
                },
            ));
            if let Some(e) = &r.error {
                out.push_str(&format!("      error: {e}\n"));
            }
        }
        out
    }

    pub fn concatenate(&self) -> SynthesizedOutput {
        let mut ordered: Vec<&SubAgentResult> = self
            .results
            .iter()
            .filter(|r| r.status.is_ok() && r.has_output())
            .collect();
        ordered.sort_by(|a, b| a.id.cmp(&b.id));

        let mut text = String::new();
        let mut contributions: Vec<String> = Vec::new();
        for r in &ordered {
            text.push_str(&format!("### {} ({})\n\n", r.id, r.role.label()));
            text.push_str(r.output.trim());
            text.push_str("\n\n");
            contributions.push(r.id.clone());
        }
        SynthesizedOutput {
            text: text.trim_end().to_string(),
            contributions,
            strategy: "concatenate".into(),
            judge_used: false,
        }
    }

    pub fn best_by(&self, metric: SynthesisMetric) -> SynthesizedOutput {
        let mut candidates: Vec<&SubAgentResult> = self
            .results
            .iter()
            .filter(|r| r.status.is_ok() && r.has_output())
            .collect();

        if candidates.is_empty() {
            return SynthesizedOutput {
                text: String::new(),
                contributions: Vec::new(),
                strategy: "best_by:none".into(),
                judge_used: false,
            };
        }

        candidates.sort_by(|a, b| {
            let sa = metric.score(a);
            let sb = metric.score(b);
            sb.partial_cmp(&sa)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.id.cmp(&b.id))
        });

        let chosen = candidates[0];
        SynthesizedOutput {
            text: chosen.output.clone(),
            contributions: vec![chosen.id.clone()],
            strategy: format!("best_by:{}", metric.label()),
            judge_used: false,
        }
    }

    /// LLM-based synthesis under a configurable timeout. On timeout,
    /// the spawned task is explicitly aborted and the concatenation
    /// fallback is returned.
    pub async fn llm_merge(
        &self,
        provider: Provider,
        prompt: &str,
        timeout: Duration,
    ) -> SynthesizedOutput {
        let mut ok_results: Vec<&SubAgentResult> = self
            .results
            .iter()
            .filter(|r| r.status.is_ok() && r.has_output())
            .collect();
        ok_results.sort_by(|a, b| a.id.cmp(&b.id));

        if ok_results.is_empty() {
            return SynthesizedOutput {
                text: String::new(),
                contributions: Vec::new(),
                strategy: "llm_merge:no_input".into(),
                judge_used: false,
            };
        }

        let mut user_msg = String::new();
        user_msg.push_str(prompt.trim());
        user_msg.push_str("\n\n--- SUB-AGENT OUTPUTS ---\n\n");
        for r in &ok_results {
            user_msg.push_str(&format!("### {} ({})\n\n", r.id, r.role.label()));
            let chunk = truncate_utf8(r.output.trim(), 6_000);
            user_msg.push_str(&chunk);
            user_msg.push_str("\n\n");
        }

        let messages = vec![
            Message::system(
                "You synthesize reports from multiple sub-agents into one coherent \
                 answer. Do not invent facts. Attribute uncertainties. Be concise.",
            ),
            Message::user(user_msg),
        ];

        let (tx, mut rx) = mpsc::channel::<ChatChunk>(64);
        let mut task = tokio::spawn(async move {
            stream_chat_json_opts(provider, messages, vec![], tx, StreamOptions::default()).await
        });

        let collect = async {
            let mut text = String::new();
            while let Some(c) = rx.recv().await {
                text.push_str(&c.delta);
                if c.done {
                    break;
                }
            }
            text
        };

        let text = match tokio::time::timeout(timeout, collect).await {
            Ok(t) => {
                let _ = task.await;
                t
            }
            Err(_) => {
                task.abort();
                let _ = (&mut task).await;
                let mut fallback = self.concatenate();
                fallback.strategy = "llm_merge:timeout->concatenate".into();
                return fallback;
            }
        };

        if text.trim().is_empty() {
            let mut fallback = self.concatenate();
            fallback.strategy = "llm_merge:empty->concatenate".into();
            return fallback;
        }

        let contributions: Vec<String> = ok_results.iter().map(|r| r.id.clone()).collect();
        SynthesizedOutput {
            text: text.trim().to_string(),
            contributions,
            strategy: "llm_merge".into(),
            judge_used: true,
        }
    }

    /// Record the batch's tool-call usage into a `TaskMachine` and
    /// return the budget dimension that fired, if any.
    pub fn apply_to(&self, machine: &mut TaskMachine) -> Option<BudgetDimension> {
        machine.record_tool_calls(self.total_tool_calls());
        machine.budget_dimension_exhausted()
    }
}

// ============================================================================
// SYNTHESIS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SynthesisMetric {
    Longest,
    MostEvents,
    FewestErrors,
}

impl SynthesisMetric {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Longest => "longest",
            Self::MostEvents => "most_events",
            Self::FewestErrors => "fewest_errors",
        }
    }

    pub fn score(&self, r: &SubAgentResult) -> f32 {
        match self {
            Self::Longest => r.output.len() as f32,
            Self::MostEvents => r.events_seen as f32,
            Self::FewestErrors => {
                let e = r.errors.len().min(16) as f32;
                (16.0 - e) * 1_000.0 + (r.output.len() as f32)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SynthesizedOutput {
    pub text: String,
    pub contributions: Vec<String>,
    pub strategy: String,
    pub judge_used: bool,
}

impl SynthesizedOutput {
    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "synthesis ({}): {} contribution(s){}\n",
            self.strategy,
            self.contributions.len(),
            if self.judge_used { ", judge" } else { "" }
        ));
        out.push_str(&self.text);
        out
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct ParallelConfig {
    pub max_concurrency: usize,
    pub batch_timeout_secs: u64,
    pub output_cap_bytes: usize,
    pub synthesis_timeout: Duration,
}

impl Default for ParallelConfig {
    fn default() -> Self {
        Self {
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            batch_timeout_secs: DEFAULT_BATCH_TIMEOUT_SECS,
            output_cap_bytes: DEFAULT_OUTPUT_CAP_BYTES,
            synthesis_timeout: Duration::from_secs(DEFAULT_SYNTHESIS_TIMEOUT_SECS),
        }
    }
}

impl ParallelConfig {
    pub fn validate(&self) -> Result<()> {
        // Upper bounds mirror `clamped()`: a config that reaches use
        // without clamping and carries an absurd timeout (think
        // `u64::MAX`) would panic at `Instant + Duration`, so the
        // validation path must reject what the clamping path clamps.
        if self.max_concurrency == 0 || self.max_concurrency > HARD_MAX_CONCURRENCY {
            return Err(anyhow!(
                "max_concurrency out of range [1, {HARD_MAX_CONCURRENCY}]: {}",
                self.max_concurrency
            ));
        }
        if self.batch_timeout_secs == 0 || self.batch_timeout_secs > HARD_BATCH_TIMEOUT_SECS {
            return Err(anyhow!(
                "batch_timeout_secs out of range [1, {HARD_BATCH_TIMEOUT_SECS}]: {}",
                self.batch_timeout_secs
            ));
        }
        if self.output_cap_bytes == 0 || self.output_cap_bytes > HARD_OUTPUT_CAP_BYTES {
            return Err(anyhow!(
                "output_cap_bytes out of range [1, {HARD_OUTPUT_CAP_BYTES}]: {}",
                self.output_cap_bytes
            ));
        }
        if self.synthesis_timeout.is_zero() {
            return Err(anyhow!("synthesis_timeout must be > 0"));
        }
        if self.synthesis_timeout.as_secs() > HARD_SYNTHESIS_TIMEOUT_SECS {
            return Err(anyhow!(
                "synthesis_timeout exceeds hard cap {HARD_SYNTHESIS_TIMEOUT_SECS}s"
            ));
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.max_concurrency = self.max_concurrency.clamp(1, HARD_MAX_CONCURRENCY);
        self.batch_timeout_secs = self.batch_timeout_secs.clamp(1, HARD_BATCH_TIMEOUT_SECS);
        self.output_cap_bytes = self.output_cap_bytes.clamp(1, HARD_OUTPUT_CAP_BYTES);
        let syn = self.synthesis_timeout.as_secs();
        let syn = syn.clamp(1, HARD_SYNTHESIS_TIMEOUT_SECS);
        self.synthesis_timeout = Duration::from_secs(syn);
        self
    }

    pub fn with_synthesis_timeout(mut self, d: Duration) -> Self {
        self.synthesis_timeout = d;
        self.clamped()
    }
}

// ============================================================================
// RUNNER
// ============================================================================

pub struct ParallelRunner {
    base_agent: Agent,
    config: ParallelConfig,
    semaphore: Arc<Semaphore>,
}

impl std::fmt::Debug for ParallelRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ParallelRunner")
    }
}

impl ParallelRunner {
    pub fn new(base_agent: Agent) -> Self {
        let config = ParallelConfig::default().clamped();
        let semaphore = Arc::new(Semaphore::new(config.max_concurrency));
        Self {
            base_agent,
            config,
            semaphore,
        }
    }

    pub fn with_config(mut self, config: ParallelConfig) -> Self {
        let config = config.clamped();
        self.semaphore = Arc::new(Semaphore::new(config.max_concurrency));
        self.config = config;
        self
    }

    pub fn config(&self) -> &ParallelConfig {
        &self.config
    }

    pub async fn run_batch(
        &self,
        specs: Vec<SubAgentSpec>,
        forward_tx: Option<mpsc::Sender<AgentEvent>>,
    ) -> BatchResult {
        let batch_id = unique_batch_id();
        let started = Instant::now();
        let started_at = now_unix();

        let mut specs = specs;
        specs.truncate(MAX_BATCH_SIZE);

        // Validate and dedupe.
        let mut valid_specs: Vec<SubAgentSpec> = Vec::with_capacity(specs.len());
        for s in specs {
            match s.validate() {
                Ok(()) => valid_specs.push(s),
                Err(e) => warn!("skipping invalid sub-agent spec: {e:#}"),
            }
        }
        valid_specs.sort_by(|a, b| a.id.cmp(&b.id));
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        valid_specs.retain(|s| seen.insert(s.id.clone()));

        if valid_specs.is_empty() {
            return BatchResult {
                batch_id,
                started_at_unix: started_at,
                elapsed_secs: 0,
                results: Vec::new(),
                timed_out: false,
            };
        }

        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(self.config.batch_timeout_secs);

        let mut set: JoinSet<SubAgentResult> = JoinSet::new();

        for spec in valid_specs {
            // Acquire the permit *before* spawning, so we only spawn
            // tasks that are actually running.
            let Ok(permit) = self.semaphore.clone().acquire_owned().await else {
                break;
            };
            let sub_agent = self.base_agent.snapshot_for_run();
            let forward = forward_tx.clone();
            let cfg = self.config.clone();
            set.spawn(async move {
                let r = run_one(sub_agent, spec, forward, cfg).await;
                drop(permit);
                r
            });
        }

        let mut results: Vec<SubAgentResult> = Vec::new();
        let mut timed_out = false;

        loop {
            if set.is_empty() {
                break;
            }
            let now = tokio::time::Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                timed_out = true;
                set.abort_all();
                break;
            }
            match tokio::time::timeout(remaining, set.join_next()).await {
                Ok(Some(Ok(r))) => results.push(r),
                Ok(Some(Err(e))) => {
                    debug!("join error: {e}");
                }
                Ok(None) => break,
                Err(_) => {
                    timed_out = true;
                    set.abort_all();
                    break;
                }
            }
        }

        // Drain.
        while let Some(res) = set.join_next().await {
            if let Ok(r) = res {
                results.push(r);
            }
        }

        results.sort_by(|a, b| a.id.cmp(&b.id));

        BatchResult {
            batch_id,
            started_at_unix: started_at,
            elapsed_secs: started.elapsed().as_secs(),
            results,
            timed_out,
        }
    }
}

// ============================================================================
// ONE SUB-AGENT
// ============================================================================

async fn run_one(
    mut agent: Agent,
    spec: SubAgentSpec,
    forward_tx: Option<mpsc::Sender<AgentEvent>>,
    config: ParallelConfig,
) -> SubAgentResult {
    let started = Instant::now();
    let started_at = now_unix();

    // 1. Enforce read-only.
    agent.policy = read_only_policy();
    agent.consent_mode = ConsentMode::AutoDeny;
    agent.auto_test = false;
    agent.plan_mode = false;
    agent.pending_plan = None;
    agent.pending_graph = None;
    agent.max_iterations = spec.max_iterations.clamp(1, HARD_MAX_ITERATIONS);

    let mut extra = agent.extra_system.clone().unwrap_or_default();
    if !extra.is_empty() {
        extra.push_str("\n\n");
    }
    extra.push_str(spec.role.system_fragment());
    if let Some(user_extra) = &spec.extra_system {
        extra.push('\n');
        extra.push_str(user_extra);
    }
    agent.extra_system = Some(extra);

    // 2. Channels.
    let (tx, mut rx) = mpsc::channel::<AgentEvent>(EVENT_CHANNEL_CAPACITY);
    let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(1);

    // 3. Collector.
    let output_cap = config.output_cap_bytes;
    let forward = forward_tx.clone();

    let collector = tokio::spawn(async move {
        let mut output = String::new();
        let mut events_seen = 0usize;
        let mut events_dropped: u64 = 0;
        let mut tool_calls: u64 = 0;
        let mut errors: Vec<String> = Vec::new();
        let mut total_error_bytes: usize = 0;
        let mut truncated = false;

        while let Some(ev) = rx.recv().await {
            events_seen = events_seen.saturating_add(1);

            match &ev {
                AgentEvent::Message { delta } => {
                    let remaining = output_cap.saturating_sub(output.len());
                    if remaining == 0 {
                        truncated = true;
                    } else {
                        let chunk = truncate_utf8(delta, remaining);
                        if chunk.len() < delta.len() {
                            truncated = true;
                        }
                        output.push_str(&chunk);
                    }
                }
                AgentEvent::Action { .. } => {
                    tool_calls = tool_calls.saturating_add(1);
                }
                AgentEvent::Error { message }
                    if errors.len() < MAX_ERRORS_PER_AGENT
                        && total_error_bytes < MAX_TOTAL_ERROR_BYTES =>
                {
                    let budget = MAX_TOTAL_ERROR_BYTES.saturating_sub(total_error_bytes);
                    let cap = MAX_ERROR_LEN.min(budget);
                    let s = truncate_utf8(message, cap);
                    total_error_bytes = total_error_bytes.saturating_add(s.len());
                    errors.push(s);
                }
                AgentEvent::Thinking { .. }
                | AgentEvent::Diff { .. }
                | AgentEvent::Result { .. }
                | AgentEvent::ConsentRequired { .. }
                | AgentEvent::ConsentAutoDenied { .. }
                | AgentEvent::ContextCompacted { .. }
                | AgentEvent::Provider { .. }
                | AgentEvent::TestRun { .. }
                | AgentEvent::Diagnostics { .. }
                | AgentEvent::McpServers { .. }
                | AgentEvent::PlanProposed { .. }
                | AgentEvent::PlanAccepted
                | AgentEvent::PlanRejected
                | AgentEvent::CacheStats { .. }
                | AgentEvent::IndexBuilt { .. }
                | AgentEvent::GraphAccepted { .. }
                | AgentEvent::GraphTaskStarted { .. }
                | AgentEvent::GraphTaskDone { .. }
                | AgentEvent::GraphTaskRolledBack { .. }
                | AgentEvent::GraphComplete { .. }
                | AgentEvent::ScopeBlocked { .. }
                | AgentEvent::CapabilityDenied { .. }
                | AgentEvent::ModelRouted { .. }
                | AgentEvent::MemoryInjected { .. }
                | AgentEvent::ImpactAnalysis { .. }
                | AgentEvent::Audited { .. }
                | AgentEvent::Prefetch { .. }
                | AgentEvent::CriticBlocked { .. }
                | AgentEvent::SymbolGraphRebuilt { .. }
                | AgentEvent::ProvenanceRecorded { .. }
                | AgentEvent::InvariantsChecked { .. }
                | AgentEvent::InvariantsViolated { .. }
                | AgentEvent::CacheHit { .. }
                | AgentEvent::RoleStarted { .. }
                | AgentEvent::RoleFinished { .. }
                | AgentEvent::RoleRejected { .. }
                | AgentEvent::AuthorizationRefused { .. }
                | AgentEvent::Authorized { .. }
                | AgentEvent::Usage { .. }
                | AgentEvent::Error { .. }
                | AgentEvent::Done { .. } => {}
            }

            if let Some(shared) = &forward {
                if shared.try_send(ev).is_err() {
                    events_dropped = events_dropped.saturating_add(1);
                }
            }
        }

        (
            output,
            events_seen,
            events_dropped,
            tool_calls,
            errors,
            truncated,
        )
    });

    // 4. Run under a per-agent timeout.
    let messages = vec![Message::user(spec.prompt.clone())];
    let timeout = Duration::from_secs(spec.timeout_secs.clamp(1, HARD_AGENT_TIMEOUT_SECS));

    let run_result = tokio::time::timeout(timeout, agent.run(messages, tx, &mut consent_rx)).await;

    let (output, events_seen, events_dropped, tool_calls, errors, truncated) = match collector.await
    {
        Ok(v) => v,
        Err(_) => (String::new(), 0, 0, 0, Vec::new(), false),
    };

    let elapsed = started.elapsed();
    let (status, error_text) = match run_result {
        Ok(Ok(())) => (ResultStatus::Ok, None),
        Ok(Err(e)) => (
            ResultStatus::Failed,
            Some(truncate_utf8(&format!("{e:#}"), MAX_ERROR_LEN)),
        ),
        Err(_) => (
            ResultStatus::TimedOut,
            Some(format!("timed out after {}s", spec.timeout_secs)),
        ),
    };

    SubAgentResult {
        id: spec.id,
        role: spec.role,
        status,
        output,
        output_truncated: truncated,
        events_seen,
        events_dropped,
        tool_calls,
        errors,
        error: error_text,
        elapsed_secs: elapsed.as_secs(),
        started_at_unix: started_at,
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn read_only_policy() -> ConsentPolicy {
    ConsentPolicy {
        read: ConsentLevel::Always,
        write: ConsentLevel::Never,
        exec: ConsentLevel::Never,
        escalate_destructive: false,
    }
}

fn truncate_utf8(s: &str, max: usize) -> String {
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
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

fn now_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

static BATCH_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_batch_id() -> String {
    let n = BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("batch-{}-{}", now_nanos(), n)
}

// ============================================================================
// CONVENIENCE
// ============================================================================

pub fn standard_exploration_batch(task: &str) -> Vec<SubAgentSpec> {
    vec![
        SubAgentSpec::new(
            "explorer",
            SubAgentRole::Explorer,
            format!("Map the codebase for this task: {task}"),
        ),
        SubAgentSpec::new(
            "security",
            SubAgentRole::Security,
            format!("Identify security-relevant areas for this task: {task}"),
        ),
        SubAgentSpec::new(
            "tests",
            SubAgentRole::Tests,
            format!("Identify existing tests and gaps for: {task}"),
        ),
        SubAgentSpec::new(
            "dependencies",
            SubAgentRole::Dependencies,
            format!("Report dependencies relevant to: {task}"),
        ),
    ]
}

pub fn adversarial_batch(claim: &str) -> Vec<SubAgentSpec> {
    vec![
        SubAgentSpec::new(
            "critic",
            SubAgentRole::Critic,
            format!("Find a way to break this claim: {claim}"),
        ),
        SubAgentSpec::new(
            "verifier",
            SubAgentRole::Verifier,
            format!("Independently verify this claim: {claim}"),
        ),
        SubAgentSpec::new(
            "security",
            SubAgentRole::Security,
            format!("Check the security implications of: {claim}"),
        ),
    ]
}

/// Attach a workspace-root line to the spec's extra system prompt.
pub fn with_workspace_context(mut spec: SubAgentSpec, workspace: &Path) -> SubAgentSpec {
    let path_str = workspace.to_string_lossy().to_string();
    if path_str.contains('\0') {
        return spec;
    }
    let line = format!("Workspace root: {path_str}");
    spec.extra_system = Some(match spec.extra_system.take() {
        Some(s) => format!("{line}\n{s}"),
        None => line,
    });
    spec
}

// Suppress unused-import warning when the feature set is minimal.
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
    use crate::agent::{ConsentLevel, ConsentPolicy};
    use crate::llm::{MockProvider, MockTurn, Provider};
    use crate::tools::ToolContext;
    use tempfile::tempdir;

    fn mk_agent(dir: &Path, mock: Arc<MockProvider>) -> Agent {
        let mut a = Agent::new(Provider::Mock(mock), ToolContext::new(dir.to_path_buf()));
        a.policy = ConsentPolicy {
            read: ConsentLevel::Always,
            write: ConsentLevel::Always,
            exec: ConsentLevel::Always,
            escalate_destructive: false,
        };
        a
    }

    #[test]
    fn read_only_policy_is_read_only() {
        let p = read_only_policy();
        assert_eq!(p.read, ConsentLevel::Always);
        assert_eq!(p.write, ConsentLevel::Never);
        assert_eq!(p.exec, ConsentLevel::Never);
        assert!(!p.escalate_destructive);
    }

    #[test]
    fn spec_validates() {
        let s = SubAgentSpec::new("x", SubAgentRole::Explorer, "do it");
        assert!(s.validate().is_ok());
    }

    #[test]
    fn spec_rejects_empty_id() {
        let s = SubAgentSpec::new("", SubAgentRole::Explorer, "p");
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_rejects_empty_prompt() {
        let s = SubAgentSpec::new("x", SubAgentRole::Explorer, "");
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_clamps_timeout() {
        let s = SubAgentSpec::new("x", SubAgentRole::Explorer, "p").with_timeout(999_999);
        assert!(s.timeout_secs <= HARD_AGENT_TIMEOUT_SECS);
    }

    #[test]
    fn spec_clamps_iterations() {
        let s = SubAgentSpec::new("x", SubAgentRole::Explorer, "p").with_max_iterations(999_999);
        assert!(s.max_iterations <= HARD_MAX_ITERATIONS);
    }

    #[test]
    fn role_labels_are_stable() {
        assert_eq!(SubAgentRole::Explorer.label(), "explorer");
        assert_eq!(
            SubAgentRole::Custom {
                label: "my_role".into()
            }
            .label(),
            "my_role"
        );
    }

    #[test]
    fn config_default_validates() {
        assert!(ParallelConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_concurrency() {
        let mut c = ParallelConfig::default();
        c.max_concurrency = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_over_cap_values() {
        // `clamped()` handles absurd values on the builder path;
        // reaching use WITHOUT clamping must fail validation instead,
        // because a huge timeout panics at `Instant + Duration`.
        let mut c = ParallelConfig::default();
        c.batch_timeout_secs = HARD_BATCH_TIMEOUT_SECS + 1;
        assert!(c.validate().is_err());
        let mut c = ParallelConfig::default();
        c.max_concurrency = HARD_MAX_CONCURRENCY + 1;
        assert!(c.validate().is_err());
        let mut c = ParallelConfig::default();
        c.output_cap_bytes = HARD_OUTPUT_CAP_BYTES + 1;
        assert!(c.validate().is_err());
        let mut c = ParallelConfig::default();
        c.synthesis_timeout = Duration::from_secs(HARD_SYNTHESIS_TIMEOUT_SECS + 1);
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_clamps() {
        let c = ParallelConfig {
            max_concurrency: 1_000,
            batch_timeout_secs: u64::MAX,
            output_cap_bytes: usize::MAX,
            synthesis_timeout: Duration::from_secs(u64::MAX),
        }
        .clamped();
        assert!(c.max_concurrency <= HARD_MAX_CONCURRENCY);
        assert!(c.batch_timeout_secs <= HARD_BATCH_TIMEOUT_SECS);
        assert!(c.output_cap_bytes <= HARD_OUTPUT_CAP_BYTES);
        assert!(c.synthesis_timeout.as_secs() <= HARD_SYNTHESIS_TIMEOUT_SECS);
    }

    #[test]
    fn batch_ids_are_unique() {
        let a = unique_batch_id();
        let b = unique_batch_id();
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn empty_batch_returns_empty() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);
        let r = runner.run_batch(vec![], None).await;
        assert!(r.results.is_empty());
        assert!(!r.timed_out);
    }

    #[tokio::test]
    async fn single_subagent_completes() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text(
            "exploration done".into(),
        )]));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);

        let specs = vec![SubAgentSpec::new(
            "explorer",
            SubAgentRole::Explorer,
            "explore",
        )];

        let r = runner.run_batch(specs, None).await;
        assert_eq!(r.results.len(), 1);
        assert_eq!(r.results[0].status, ResultStatus::Ok);
        assert!(r.results[0].output.contains("exploration done"));
    }

    #[tokio::test]
    async fn multiple_subagents_run_in_parallel() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![
            MockTurn::Text("a".into()),
            MockTurn::Text("b".into()),
            MockTurn::Text("c".into()),
        ]));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);

        let specs = vec![
            SubAgentSpec::new("a", SubAgentRole::Explorer, "p1"),
            SubAgentSpec::new("b", SubAgentRole::Security, "p2"),
            SubAgentSpec::new("c", SubAgentRole::Tests, "p3"),
        ];

        let r = runner.run_batch(specs, None).await;
        assert_eq!(r.results.len(), 3);
        assert_eq!(r.results[0].id, "a");
        assert_eq!(r.results[1].id, "b");
        assert_eq!(r.results[2].id, "c");
        assert_eq!(r.ok_count(), 3);
    }

    #[tokio::test]
    async fn duplicate_ids_are_deduped() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text("x".into())]));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);

        let specs = vec![
            SubAgentSpec::new("dup", SubAgentRole::Explorer, "p1"),
            SubAgentSpec::new("dup", SubAgentRole::Security, "p2"),
        ];

        let r = runner.run_batch(specs, None).await;
        assert_eq!(r.results.len(), 1);
    }

    #[tokio::test]
    async fn batch_size_is_capped() {
        let dir = tempdir().unwrap();
        let mut turns = Vec::new();
        for i in 0..200 {
            turns.push(MockTurn::Text(format!("t{i}")));
        }
        let mock = Arc::new(MockProvider::new(turns));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);

        let specs: Vec<SubAgentSpec> = (0..200)
            .map(|i| SubAgentSpec::new(format!("s{i}"), SubAgentRole::Explorer, "p"))
            .collect();

        let r = runner.run_batch(specs, None).await;
        assert!(r.results.len() <= MAX_BATCH_SIZE);
    }

    #[tokio::test]
    async fn invalid_specs_are_dropped() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text("ok".into())]));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);

        let specs = vec![
            SubAgentSpec::new("", SubAgentRole::Explorer, "p"),
            SubAgentSpec::new("good", SubAgentRole::Explorer, "p"),
            SubAgentSpec::new("bad", SubAgentRole::Explorer, ""),
        ];

        let r = runner.run_batch(specs, None).await;
        assert_eq!(r.results.len(), 1);
        assert_eq!(r.results[0].id, "good");
    }

    #[tokio::test]
    async fn per_agent_timeout_is_reported() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::hanging());
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);

        let specs = vec![SubAgentSpec::new("slow", SubAgentRole::Explorer, "p").with_timeout(1)];

        let r = runner.run_batch(specs, None).await;
        assert_eq!(r.results.len(), 1);
        assert_eq!(r.results[0].status, ResultStatus::TimedOut);
    }

    #[tokio::test]
    async fn batch_timeout_aborts_remaining() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::hanging());
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent).with_config(ParallelConfig {
            max_concurrency: 1,
            batch_timeout_secs: 1,
            output_cap_bytes: 1024,
            synthesis_timeout: Duration::from_secs(10),
        });

        let specs: Vec<SubAgentSpec> = (0..4)
            .map(|i| {
                SubAgentSpec::new(format!("s{i}"), SubAgentRole::Explorer, "p").with_timeout(60)
            })
            .collect();

        let r = runner.run_batch(specs, None).await;
        assert!(r.timed_out);
    }

    #[tokio::test]
    async fn events_are_forwarded() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text("hello".into())]));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);

        let (tx, mut rx) = mpsc::channel::<AgentEvent>(256);
        let specs = vec![SubAgentSpec::new("a", SubAgentRole::Explorer, "p")];

        let collector = tokio::spawn(async move {
            let mut n = 0usize;
            while rx.recv().await.is_some() {
                n += 1;
            }
            n
        });

        let _ = runner.run_batch(specs, Some(tx)).await;
        let count = tokio::time::timeout(Duration::from_secs(5), collector)
            .await
            .map(|r| r.unwrap_or(0))
            .unwrap_or(0);
        assert!(count > 0, "expected forwarded events");
    }

    #[tokio::test]
    async fn output_is_bounded_bytes() {
        let dir = tempdir().unwrap();
        let big = "x".repeat(100_000);
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text(big)]));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent).with_config(ParallelConfig {
            max_concurrency: 1,
            batch_timeout_secs: 30,
            output_cap_bytes: 1024,
            synthesis_timeout: Duration::from_secs(10),
        });

        let specs = vec![SubAgentSpec::new("a", SubAgentRole::Explorer, "p")];

        let r = runner.run_batch(specs, None).await;
        assert_eq!(r.results.len(), 1);
        assert!(r.results[0].output.len() <= 1024);
        assert!(r.results[0].output_truncated);
    }

    fn mk_result(id: &str, role: SubAgentRole, out: &str) -> SubAgentResult {
        SubAgentResult {
            id: id.into(),
            role,
            status: ResultStatus::Ok,
            output: out.into(),
            output_truncated: false,
            events_seen: 3,
            events_dropped: 0,
            tool_calls: 2,
            errors: vec![],
            error: None,
            elapsed_secs: 1,
            started_at_unix: 0,
        }
    }

    fn mk_batch(results: Vec<SubAgentResult>) -> BatchResult {
        BatchResult {
            batch_id: "test".into(),
            started_at_unix: 0,
            elapsed_secs: 1,
            results,
            timed_out: false,
        }
    }

    #[test]
    fn concatenate_orders_by_id() {
        let b = mk_batch(vec![
            mk_result("zeta", SubAgentRole::Explorer, "Z"),
            mk_result("alpha", SubAgentRole::Explorer, "A"),
        ]);
        let s = b.concatenate();
        let a_pos = s.text.find("### alpha").unwrap();
        let z_pos = s.text.find("### zeta").unwrap();
        assert!(a_pos < z_pos);
    }

    #[test]
    fn best_by_longest() {
        let b = mk_batch(vec![
            mk_result("short", SubAgentRole::Explorer, "x"),
            mk_result("long", SubAgentRole::Explorer, "yyyyyyyyyyy"),
        ]);
        let s = b.best_by(SynthesisMetric::Longest);
        assert_eq!(s.contributions, vec!["long".to_string()]);
    }

    #[test]
    fn best_by_fewest_errors() {
        let mut a = mk_result("a", SubAgentRole::Explorer, "xxxxx");
        a.errors = vec!["e1".into(), "e2".into()];
        let b = mk_result("b", SubAgentRole::Explorer, "y");
        let batch = mk_batch(vec![a, b]);
        let s = batch.best_by(SynthesisMetric::FewestErrors);
        assert_eq!(s.contributions, vec!["b".to_string()]);
    }

    #[test]
    fn best_by_ignores_failed() {
        let mut failed = mk_result("failed", SubAgentRole::Explorer, "important looking");
        failed.status = ResultStatus::Failed;
        let b = mk_batch(vec![
            failed,
            mk_result("ok", SubAgentRole::Explorer, "short"),
        ]);
        let s = b.best_by(SynthesisMetric::Longest);
        assert_eq!(s.contributions, vec!["ok".to_string()]);
    }

    #[test]
    fn concatenate_skips_empty_output() {
        let b = mk_batch(vec![
            mk_result("empty", SubAgentRole::Explorer, "   "),
            mk_result("full", SubAgentRole::Explorer, "real content"),
        ]);
        let s = b.concatenate();
        assert!(s.text.contains("real content"));
        assert!(!s.text.contains("### empty"));
    }

    #[test]
    fn batch_aggregates_tool_calls() {
        let mut a = mk_result("a", SubAgentRole::Explorer, "x");
        a.tool_calls = 3;
        let mut b = mk_result("b", SubAgentRole::Explorer, "y");
        b.tool_calls = 5;
        let batch = mk_batch(vec![a, b]);
        assert_eq!(batch.total_tool_calls(), 8);
    }

    #[test]
    fn apply_to_machine() {
        let mut m = TaskMachine::new("t", "g");
        let mut a = mk_result("a", SubAgentRole::Explorer, "x");
        a.tool_calls = 7;
        let mut b = mk_result("b", SubAgentRole::Explorer, "y");
        b.tool_calls = 3;
        let batch = mk_batch(vec![a, b]);
        let _ = batch.apply_to(&mut m);
        assert_eq!(m.usage().tool_calls, 10);
    }

    #[test]
    fn truncate_utf8_respects_boundaries() {
        let s = "grüß dich";
        let t = truncate_utf8(s, 5);
        assert_eq!(t, "grü");
        assert!(t.is_char_boundary(t.len()));
    }

    #[test]
    fn truncate_utf8_noop_when_short() {
        let s = "short";
        assert_eq!(truncate_utf8(s, 100), "short");
    }

    #[test]
    fn standard_exploration_has_expected_roles() {
        let batch = standard_exploration_batch("do a thing");
        assert_eq!(batch.len(), 4);
        let roles: Vec<&str> = batch.iter().map(|s| s.role.label()).collect();
        assert!(roles.contains(&"explorer"));
        assert!(roles.contains(&"security"));
        assert!(roles.contains(&"tests"));
        assert!(roles.contains(&"dependencies"));
    }

    #[test]
    fn adversarial_batch_has_expected_roles() {
        let batch = adversarial_batch("claim");
        assert_eq!(batch.len(), 3);
    }

    #[test]
    fn with_workspace_context_prepends_line() {
        let dir = tempdir().unwrap();
        let s = SubAgentSpec::new("a", SubAgentRole::Explorer, "p");
        let s2 = with_workspace_context(s, dir.path());
        assert!(s2.extra_system.is_some());
        assert!(s2.extra_system.unwrap().contains("Workspace root"));
    }

    #[tokio::test]
    async fn subagent_cannot_write() {
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![
            MockTurn::ToolCalls(vec![(
                "write_file".into(),
                serde_json::json!({
                    "path": "forbidden.txt",
                    "content": "should not exist"
                })
                .to_string(),
            )]),
            MockTurn::Text("done".into()),
        ]));
        let agent = mk_agent(dir.path(), mock);
        let runner = ParallelRunner::new(agent);

        let specs = vec![SubAgentSpec::new("writer", SubAgentRole::Explorer, "p")];

        let r = runner.run_batch(specs, None).await;
        assert_eq!(r.results.len(), 1);
        assert!(!dir.path().join("forbidden.txt").exists());
    }
}
