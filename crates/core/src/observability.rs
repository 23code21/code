// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Live metrics for a run. Subscribes to AgentEvents, updates counters
// in memory, and produces a RunMetrics snapshot on demand.
//
// Hardening in this revision:
//   * **Single-lock design.** All mutable state (metrics + repeat
//     tracking + latency histogram) lives under one `Mutex`. The
//     previous three-lock layout could deadlock if a future held two
//     locks at once in a different order.
//   * **`longest_repeat` is the historical maximum.** It is now a
//     dedicated field, not the current run length.
//   * **`LatencyHistogram` uses a `VecDeque`.** `Vec::remove(0)` was
//     O(n) per record; the ring buffer is O(1).
//   * **No code duplication.** `MetricsRecorder::record` and
//     `metrics_from_events` share a single `apply_event` helper.
//   * All ratio computations use saturating arithmetic.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use crate::agent::AgentEvent;

const MAX_LATENCY_SAMPLES: usize = 512;

// ============================================================================
// RUN METRICS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunMetrics {
    pub started_at: Option<i64>,
    pub elapsed_secs: f64,
    pub messages: usize,
    pub tool_calls: usize,
    pub tool_failures: usize,
    pub tools_by_name: HashMap<String, usize>,
    pub errors: usize,
    pub scope_blocks: usize,
    pub capability_denials: usize,
    pub test_runs: usize,
    pub test_failures: usize,
    pub diagnostics_count: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_writes: u64,
    pub context_compactions: usize,
    pub graph_tasks_started: usize,
    pub graph_tasks_done: usize,
    pub invariants_checked: usize,
    pub invariants_violated: usize,
    pub role_rejections: usize,
    pub provenance_records: usize,
    pub last_error: Option<String>,
}

impl RunMetrics {
    pub fn cache_ratio(&self) -> f64 {
        let total = self.cache_hits.saturating_add(self.cache_misses);
        if total == 0 {
            0.0
        } else {
            self.cache_hits as f64 / total as f64
        }
    }

    pub fn tool_success_ratio(&self) -> f64 {
        if self.tool_calls == 0 {
            1.0
        } else {
            let ok = self.tool_calls.saturating_sub(self.tool_failures);
            ok as f64 / self.tool_calls as f64
        }
    }

    pub fn test_success_ratio(&self) -> f64 {
        if self.test_runs == 0 {
            1.0
        } else {
            let ok = self.test_runs.saturating_sub(self.test_failures);
            ok as f64 / self.test_runs as f64
        }
    }

    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.tool_calls >= 5 && self.tool_success_ratio() < 0.5 {
            out.push(format!(
                "{:.0}% of tool calls failed",
                (1.0 - self.tool_success_ratio()) * 100.0
            ));
        }
        let cache_total = self.cache_hits.saturating_add(self.cache_misses);
        if cache_total >= 20 && self.cache_ratio() < 0.2 {
            out.push("cache hit ratio below 20%".into());
        }
        if self.invariants_violated > 0 {
            out.push(format!(
                "{} invariant violation(s)",
                self.invariants_violated
            ));
        }
        if self.capability_denials > 0 {
            out.push(format!("{} capability denial(s)", self.capability_denials));
        }
        if self.scope_blocks >= 3 {
            out.push(format!(
                "{} scope blocks — the plan may be under-specified",
                self.scope_blocks
            ));
        }
        out
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("elapsed: {:.1}s\n", self.elapsed_secs));
        out.push_str(&format!(
            "messages: {}, tool calls: {} ({} failed, {:.0}% ok)\n",
            self.messages,
            self.tool_calls,
            self.tool_failures,
            self.tool_success_ratio() * 100.0
        ));
        if !self.tools_by_name.is_empty() {
            let mut entries: Vec<_> = self.tools_by_name.iter().collect();
            entries.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            out.push_str("top tools:\n");
            for (name, count) in entries.iter().take(8) {
                out.push_str(&format!("  {name} × {count}\n"));
            }
        }
        if self.test_runs > 0 {
            out.push_str(&format!(
                "test runs: {} ({} failed)\n",
                self.test_runs, self.test_failures
            ));
        }
        if self.diagnostics_count > 0 {
            out.push_str(&format!("lsp diagnostics: {}\n", self.diagnostics_count));
        }
        let cache_total = self.cache_hits.saturating_add(self.cache_misses);
        if cache_total > 0 {
            out.push_str(&format!(
                "cache: {:.1}% ({} hit / {} miss / {} write)\n",
                self.cache_ratio() * 100.0,
                self.cache_hits,
                self.cache_misses,
                self.cache_writes,
            ));
        }
        if self.context_compactions > 0 {
            out.push_str(&format!(
                "context compactions: {}\n",
                self.context_compactions
            ));
        }
        if self.scope_blocks > 0 {
            out.push_str(&format!("scope blocks: {}\n", self.scope_blocks));
        }
        if self.capability_denials > 0 {
            out.push_str(&format!(
                "capability denials: {}\n",
                self.capability_denials
            ));
        }
        if self.invariants_checked > 0 {
            out.push_str(&format!(
                "invariants: {} checked, {} violated\n",
                self.invariants_checked, self.invariants_violated
            ));
        }
        if self.graph_tasks_started > 0 {
            out.push_str(&format!(
                "graph tasks: {}/{} done\n",
                self.graph_tasks_done, self.graph_tasks_started
            ));
        }
        if self.errors > 0 {
            out.push_str(&format!("errors: {}\n", self.errors));
            if let Some(e) = &self.last_error {
                out.push_str(&format!("  last: {e}\n"));
            }
        }
        out
    }
}

// ============================================================================
// LATENCY HISTOGRAM
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LatencyHistogram {
    samples: VecDeque<u64>,
}

impl LatencyHistogram {
    pub fn record(&mut self, ms: u64) {
        if self.samples.len() >= MAX_LATENCY_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(ms);
    }

    pub fn percentile(&self, q: f64) -> u64 {
        if self.samples.is_empty() {
            return 0;
        }
        let mut sorted: Vec<u64> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        if sorted.len() == 1 {
            return sorted[0];
        }
        let q = q.clamp(0.0, 1.0);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let rank = (q * (sorted.len() - 1) as f64)
            .round()
            .clamp(0.0, usize::MAX as f64) as usize;
        sorted[rank.min(sorted.len() - 1)]
    }

    pub fn p50(&self) -> u64 {
        self.percentile(0.50)
    }
    pub fn p95(&self) -> u64 {
        self.percentile(0.95)
    }
    pub fn p99(&self) -> u64 {
        self.percentile(0.99)
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    pub fn clear(&mut self) {
        self.samples.clear();
    }
}

// ============================================================================
// RECORDER
// ============================================================================

/// All mutable state lives under one lock. This eliminates any
/// possibility of a deadlock caused by two futures acquiring the same
/// locks in different orders.
#[derive(Debug)]
struct RecorderInner {
    metrics: RunMetrics,
    latencies: LatencyHistogram,
    last_tool: Option<String>,
    current_repeat: usize,
    max_repeat: usize,
}

#[derive(Debug)]
pub struct MetricsRecorder {
    started: Instant,
    started_at_unix: i64,
    inner: Arc<Mutex<RecorderInner>>,
}

impl MetricsRecorder {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            started_at_unix: now_ts(),
            inner: Arc::new(Mutex::new(RecorderInner {
                metrics: RunMetrics {
                    started_at: Some(now_ts()),
                    ..Default::default()
                },
                latencies: LatencyHistogram::default(),
                last_tool: None,
                current_repeat: 0,
                max_repeat: 0,
            })),
        }
    }

    pub async fn record(&self, ev: &AgentEvent) {
        let mut g = self.inner.lock().await;
        let previous_tool = g.last_tool.clone();
        let previous_repeat = g.current_repeat;
        let max_repeat_limit = g.max_repeat;
        let (current_repeat, max_repeat, last_tool) = apply_event(
            &mut g.metrics,
            previous_tool.as_deref(),
            previous_repeat,
            max_repeat_limit,
            ev,
        );
        g.current_repeat = current_repeat;
        g.max_repeat = max_repeat;
        g.last_tool = last_tool;
    }

    pub async fn record_turn_latency(&self, latency: Duration) {
        let mut g = self.inner.lock().await;
        g.latencies
            .record(u64::try_from(latency.as_millis()).unwrap_or(u64::MAX));
    }

    pub async fn snapshot(&self) -> RunMetrics {
        let g = self.inner.lock().await;
        let mut m = g.metrics.clone();
        m.elapsed_secs = self.started.elapsed().as_secs_f64();
        m.started_at = Some(self.started_at_unix);
        m
    }

    pub async fn latency(&self) -> LatencyHistogram {
        self.inner.lock().await.latencies.clone()
    }

    /// The historical maximum number of consecutive identical tool
    /// calls.
    pub async fn longest_repeat(&self) -> usize {
        self.inner.lock().await.max_repeat
    }

    pub async fn reset(&self) {
        let mut g = self.inner.lock().await;
        g.metrics = RunMetrics {
            started_at: Some(now_ts()),
            ..Default::default()
        };
        g.latencies.clear();
        g.last_tool = None;
        g.current_repeat = 0;
        g.max_repeat = 0;
    }
}

impl Default for MetricsRecorder {
    fn default() -> Self {
        Self::new()
    }
}

/// Apply a single event to the metrics, returning the updated
/// repeat-tracking state.
fn apply_event(
    m: &mut RunMetrics,
    last_tool: Option<&str>,
    current_repeat: usize,
    max_repeat: usize,
    ev: &AgentEvent,
) -> (usize, usize, Option<String>) {
    let mut current_repeat = current_repeat;
    let mut max_repeat = max_repeat;
    let mut last_tool = last_tool.map(ToString::to_string);

    match ev {
        AgentEvent::Message { .. } => m.messages = m.messages.saturating_add(1),
        AgentEvent::Action { tool, .. } => {
            m.tool_calls = m.tool_calls.saturating_add(1);
            *m.tools_by_name.entry(tool.clone()).or_insert(0) = m
                .tools_by_name
                .get(tool)
                .copied()
                .unwrap_or(0)
                .saturating_add(1);

            if last_tool.as_deref() == Some(tool.as_str()) {
                current_repeat = current_repeat.saturating_add(1);
            } else {
                current_repeat = 1;
                last_tool = Some(tool.clone());
            }
            if current_repeat > max_repeat {
                max_repeat = current_repeat;
            }
        }
        AgentEvent::Result { ok, .. } => {
            if !ok {
                m.tool_failures = m.tool_failures.saturating_add(1);
            }
        }
        AgentEvent::ScopeBlocked { .. } => m.scope_blocks = m.scope_blocks.saturating_add(1),
        AgentEvent::CapabilityDenied { .. } => {
            m.capability_denials = m.capability_denials.saturating_add(1);
        }
        AgentEvent::Error { message } => {
            m.errors = m.errors.saturating_add(1);
            m.last_error = Some(message.clone());
        }
        AgentEvent::TestRun { ok, .. } => {
            m.test_runs = m.test_runs.saturating_add(1);
            if !ok {
                m.test_failures = m.test_failures.saturating_add(1);
            }
        }
        AgentEvent::Diagnostics { count, .. } => {
            m.diagnostics_count = m.diagnostics_count.saturating_add(*count);
        }
        AgentEvent::CacheStats {
            hit, miss, write, ..
        } => {
            m.cache_hits = m.cache_hits.saturating_add(*hit);
            m.cache_misses = m.cache_misses.saturating_add(*miss);
            m.cache_writes = m.cache_writes.saturating_add(*write);
        }
        AgentEvent::ContextCompacted { .. } => {
            m.context_compactions = m.context_compactions.saturating_add(1);
        }
        AgentEvent::GraphTaskStarted { .. } => {
            m.graph_tasks_started = m.graph_tasks_started.saturating_add(1);
        }
        AgentEvent::GraphTaskDone { .. } => {
            m.graph_tasks_done = m.graph_tasks_done.saturating_add(1);
        }
        AgentEvent::InvariantsChecked {
            checked,
            violations,
        } => {
            m.invariants_checked = m.invariants_checked.saturating_add(*checked);
            m.invariants_violated = m.invariants_violated.saturating_add(*violations);
        }
        AgentEvent::RoleRejected { .. } => {
            m.role_rejections = m.role_rejections.saturating_add(1);
        }
        AgentEvent::ProvenanceRecorded { .. } => {
            m.provenance_records = m.provenance_records.saturating_add(1);
        }
        AgentEvent::Thinking { .. }
        | AgentEvent::Diff { .. }
        | AgentEvent::ConsentRequired { .. }
        | AgentEvent::ConsentAutoDenied { .. }
        | AgentEvent::Provider { .. }
        | AgentEvent::McpServers { .. }
        | AgentEvent::PlanProposed { .. }
        | AgentEvent::PlanAccepted
        | AgentEvent::PlanRejected
        | AgentEvent::IndexBuilt { .. }
        | AgentEvent::GraphAccepted { .. }
        | AgentEvent::GraphTaskRolledBack { .. }
        | AgentEvent::GraphComplete { .. }
        | AgentEvent::TasksUpdated { .. }
        | AgentEvent::ModelRouted { .. }
        | AgentEvent::MemoryInjected { .. }
        | AgentEvent::ImpactAnalysis { .. }
        | AgentEvent::Audited { .. }
        | AgentEvent::Prefetch { .. }
        | AgentEvent::CriticBlocked { .. }
        | AgentEvent::SymbolGraphRebuilt { .. }
        | AgentEvent::InvariantsViolated { .. }
        | AgentEvent::CacheHit { .. }
        | AgentEvent::RoleStarted { .. }
        | AgentEvent::RoleFinished { .. }
        | AgentEvent::AuthorizationRefused { .. }
        | AgentEvent::Authorized { .. }
        | AgentEvent::Usage { .. }
        | AgentEvent::Done { .. } => {}
    }

    (current_repeat, max_repeat, last_tool)
}

/// Convenience: derive metrics from a batch of events.
pub fn metrics_from_events(events: &[AgentEvent]) -> RunMetrics {
    let mut m = RunMetrics::default();
    let mut last_tool: Option<String> = None;
    let mut current_repeat = 0usize;
    let mut max_repeat = 0usize;
    for e in events {
        let (cr, mr, lt) = apply_event(&mut m, last_tool.as_deref(), current_repeat, max_repeat, e);
        current_repeat = cr;
        max_repeat = mr;
        last_tool = lt;
    }
    m
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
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

    #[tokio::test]
    async fn recorder_tracks_tool_calls() {
        let r = MetricsRecorder::new();
        r.record(&AgentEvent::Action {
            tool: "read_file".into(),
            preview: "".into(),
        })
        .await;
        r.record(&AgentEvent::Action {
            tool: "read_file".into(),
            preview: "".into(),
        })
        .await;
        r.record(&AgentEvent::Action {
            tool: "write_file".into(),
            preview: "".into(),
        })
        .await;
        r.record(&AgentEvent::Result {
            ok: true,
            output: "".into(),
        })
        .await;
        r.record(&AgentEvent::Result {
            ok: false,
            output: "".into(),
        })
        .await;

        let m = r.snapshot().await;
        assert_eq!(m.tool_calls, 3);
        assert_eq!(m.tool_failures, 1);
        assert_eq!(*m.tools_by_name.get("read_file").unwrap(), 2);
    }

    #[tokio::test]
    async fn recorder_tracks_cache() {
        let r = MetricsRecorder::new();
        r.record(&AgentEvent::CacheStats {
            hit: 80,
            miss: 20,
            write: 5,
            ratio: 0.8,
        })
        .await;
        let m = r.snapshot().await;
        assert_eq!(m.cache_hits, 80);
        assert_eq!(m.cache_misses, 20);
        assert!((m.cache_ratio() - 0.8).abs() < 1e-6);
    }

    #[tokio::test]
    async fn recorder_tracks_new_events() {
        let r = MetricsRecorder::new();
        r.record(&AgentEvent::CapabilityDenied {
            tool: "t".into(),
            requirement: "r".into(),
            reason: "x".into(),
        })
        .await;
        r.record(&AgentEvent::InvariantsChecked {
            checked: 5,
            violations: 2,
        })
        .await;
        r.record(&AgentEvent::RoleRejected {
            role: "critic".into(),
            reason: "no".into(),
        })
        .await;
        r.record(&AgentEvent::ProvenanceRecorded {
            seq: 1,
            path: "a".into(),
        })
        .await;

        let m = r.snapshot().await;
        assert_eq!(m.capability_denials, 1);
        assert_eq!(m.invariants_checked, 5);
        assert_eq!(m.invariants_violated, 2);
        assert_eq!(m.role_rejections, 1);
        assert_eq!(m.provenance_records, 1);
    }

    #[tokio::test]
    async fn latency_histogram_percentiles() {
        let r = MetricsRecorder::new();
        for i in 1..=100u64 {
            r.record_turn_latency(Duration::from_millis(i)).await;
        }
        let h = r.latency().await;
        assert!(h.p50() >= 45 && h.p50() <= 55);
        assert!(h.p95() >= 90);
        assert!(h.p99() >= 95);
    }

    #[tokio::test]
    async fn longest_repeat_tracks_historical_max() {
        let r = MetricsRecorder::new();
        // 5 reads in a row → repeat max = 5
        for _ in 0..5 {
            r.record(&AgentEvent::Action {
                tool: "read".into(),
                preview: "".into(),
            })
            .await;
        }
        // Then 2 writes → current = 2, but max stays at 5
        for _ in 0..2 {
            r.record(&AgentEvent::Action {
                tool: "write".into(),
                preview: "".into(),
            })
            .await;
        }
        assert_eq!(r.longest_repeat().await, 5);
    }

    #[tokio::test]
    async fn reset_clears_state() {
        let r = MetricsRecorder::new();
        r.record(&AgentEvent::Action {
            tool: "x".into(),
            preview: "".into(),
        })
        .await;
        r.record_turn_latency(Duration::from_millis(50)).await;
        r.reset().await;
        let m = r.snapshot().await;
        assert_eq!(m.tool_calls, 0);
        assert!(r.latency().await.is_empty());
        assert_eq!(r.longest_repeat().await, 0);
    }

    #[test]
    fn metrics_from_events_matches_recorder() {
        let events = vec![
            AgentEvent::Action {
                tool: "a".into(),
                preview: "".into(),
            },
            AgentEvent::Action {
                tool: "a".into(),
                preview: "".into(),
            },
            AgentEvent::Result {
                ok: false,
                output: "".into(),
            },
            AgentEvent::TestRun {
                ok: false,
                summary: "".into(),
            },
            AgentEvent::CacheStats {
                hit: 10,
                miss: 5,
                write: 0,
                ratio: 0.66,
            },
            AgentEvent::CapabilityDenied {
                tool: "x".into(),
                requirement: "y".into(),
                reason: "z".into(),
            },
        ];
        let m = metrics_from_events(&events);
        assert_eq!(m.tool_calls, 2);
        assert_eq!(m.tool_failures, 1);
        assert_eq!(m.test_runs, 1);
        assert_eq!(m.cache_hits, 10);
        assert_eq!(m.capability_denials, 1);
    }

    #[test]
    fn success_ratio_handles_zero_calls() {
        let m = RunMetrics::default();
        assert_eq!(m.tool_success_ratio(), 1.0);
        assert_eq!(m.cache_ratio(), 0.0);
        assert_eq!(m.test_success_ratio(), 1.0);
    }

    #[test]
    fn warnings_flag_problem_conditions() {
        let m = RunMetrics {
            tool_calls: 10,
            tool_failures: 8,
            cache_hits: 0,
            cache_misses: 100,
            invariants_violated: 2,
            capability_denials: 1,
            ..Default::default()
        };
        let w = m.warnings();
        assert!(w.iter().any(|s| s.contains("tool calls failed")));
        assert!(w.iter().any(|s| s.contains("cache")));
        assert!(w.iter().any(|s| s.contains("invariant")));
        assert!(w.iter().any(|s| s.contains("capability")));
    }

    #[test]
    fn latency_empty_percentiles_zero() {
        let h = LatencyHistogram::default();
        assert_eq!(h.p50(), 0);
        assert_eq!(h.p95(), 0);
        assert_eq!(h.p99(), 0);
    }

    #[test]
    fn latency_single_sample() {
        let mut h = LatencyHistogram::default();
        h.record(42);
        assert_eq!(h.p50(), 42);
        assert_eq!(h.p95(), 42);
        assert_eq!(h.p99(), 42);
    }

    #[test]
    fn latency_ring_buffer_is_bounded() {
        let mut h = LatencyHistogram::default();
        for i in 0..(MAX_LATENCY_SAMPLES + 100) {
            h.record(i as u64);
        }
        assert_eq!(h.len(), MAX_LATENCY_SAMPLES);
    }
}
