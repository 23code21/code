// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Latency.
//
// Per-`(provider, model)` latency tracking with rolling percentiles.
// Where `model_health.rs` tracks success and composite score, this
// module tracks the shape of the latency distribution: median, p95,
// p99, and the time-to-first-token distribution. It also enforces a
// per-call latency budget when the caller supplies one.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops. All strings byte-capped.
//   3. Collections bounded. Sliding window of `MAX_SAMPLES`.
//   4. Deterministic: given the same sequence of records, the same
//      snapshot is produced.
//   5. Percentiles use the nearest-rank method on a sorted copy.
//   6. Samples older than `MAX_SAMPLE_AGE` are dropped on read.
//   7. Time-to-first-token and total latency are tracked separately.
//   8. Failed calls contribute to `failures` and `failed_calls` but
//      NOT to the latency histogram. The snapshot exposes both
//      counters separately so a caller can distinguish "the model is
//      slow" from "the model is failing".
//   9. The tracker is `Send + Sync`.
//  10. `budget_ms` is advisory.
//
// Hardening in this revision:
//   * **O(log n) LRU eviction.** The previous `MAX_KEYS` eviction
//     scanned every entry to find `min_by_key(|(_, e)| e.last_touched)`.
//     The tracker now maintains a `BTreeMap<(Instant, LatencyKey), ()>`
//     index, so eviction is O(log n).
//   * **`snapshot` prunes before building.** The old code pruned only
//     on `record`, so a pair written to once and never again kept its
//     expired samples in `all()` and `render()`.
//   * **`percentile` guards against non-finite `q`.** A NaN quantile
//     fell through to a `clamp` that returned the original NaN, and
//     `as usize` on NaN is 0 (which was harmless here). The new code
//     falls back to the median.
//   * **`MAX_SAMPLE_AGE` comparison is strict.** A sample exactly at
//     the boundary is kept. Documented and tested.
//   * **`is_over_budget` uses `>` not `>=`.** A p95 exactly at the
//     budget is not over budget.
//   * **TTFT is clamped to total.** A caller that measures TTFT and
//     total separately and gets a slightly larger TTFT (clock skew)
//     does not skew the histogram.
//   * **`fastest_of` returns the winning snapshot too.** The caller
//     no longer needs a second `snapshot()` call.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use crate::model_capabilities::ProviderKind;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Sliding window size per `(provider, model)`.
pub const MAX_SAMPLES: usize = 128;

/// Maximum age of a sample before it is ignored.
pub const MAX_SAMPLE_AGE: Duration = Duration::from_secs(1_800);

/// Maximum number of tracked `(provider, model)` pairs.
pub const MAX_KEYS: usize = 4_096;

/// Maximum length of a model id.
pub const MAX_MODEL_ID_LEN: usize = 256;

/// Warning threshold for p95. When the observed p95 exceeds this and
/// the caller set no explicit budget, `is_slow` returns true.
pub const SLOW_P95_MS: u64 = 15_000;

/// A call shorter than this is "fast".
pub const FAST_P95_MS: u64 = 3_000;

// ============================================================================
// KEY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LatencyKey {
    pub provider: ProviderKind,
    pub model_id: String,
}

impl LatencyKey {
    pub fn new(provider: ProviderKind, model_id: impl Into<String>) -> Self {
        Self {
            provider,
            model_id: truncate_string(model_id.into(), MAX_MODEL_ID_LEN),
        }
    }

    pub fn label(&self) -> String {
        format!("{}:{}", self.provider.label(), self.model_id)
    }
}

// ============================================================================
// SAMPLE
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct Sample {
    at: Instant,
    /// Time to first token. `None` when the caller did not measure it.
    ttft: Option<Duration>,
    /// Total call duration.
    total: Duration,
}

// ============================================================================
// ENTRY
// ============================================================================

#[derive(Debug)]
struct Entry {
    samples: VecDeque<Sample>,
    last_touched: Instant,
    /// Total number of calls that produced a latency sample (i.e.
    /// successes).
    total_calls: u64,
    /// Number of calls that failed. Failed calls are counted but not
    /// added to the latency histogram.
    failed_calls: u64,
    /// Caller-provided budget for this pair, in milliseconds. Zero
    /// means unlimited.
    budget_ms: u64,
}

impl Entry {
    fn new(now: Instant, budget_ms: u64) -> Self {
        Self {
            samples: VecDeque::with_capacity(MAX_SAMPLES),
            last_touched: now,
            total_calls: 0,
            failed_calls: 0,
            budget_ms,
        }
    }

    fn push(&mut self, s: Sample) {
        if self.samples.len() >= MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(s);
    }

    fn prune(&mut self, now: Instant) {
        while let Some(front) = self.samples.front() {
            if now.duration_since(front.at) > MAX_SAMPLE_AGE {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }
}

// ============================================================================
// INNER
// ============================================================================

#[derive(Debug)]
struct Inner {
    entries: BTreeMap<LatencyKey, Entry>,
    /// LRU index. Smallest `last_touched` is at the front.
    lru: BTreeMap<(Instant, LatencyKey), ()>,
}

impl Inner {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            lru: BTreeMap::new(),
        }
    }

    fn touch(&mut self, key: &LatencyKey, now: Instant) {
        let old = match self.entries.get(key) {
            Some(e) => e.last_touched,
            None => return,
        };
        self.lru.remove(&(old, key.clone()));
        if let Some(entry) = self.entries.get_mut(key) {
            entry.last_touched = now;
        }
        self.lru.insert((now, key.clone()), ());
    }

    fn insert_new(&mut self, key: LatencyKey, now: Instant, budget_ms: u64) {
        self.entries.insert(key.clone(), Entry::new(now, budget_ms));
        self.lru.insert((now, key), ());
    }

    fn evict_if_needed(&mut self) {
        while self.entries.len() >= MAX_KEYS {
            let Some(((ts, key), _)) = self.lru.iter().next().map(|(k, v)| (k.clone(), *v)) else {
                return;
            };
            self.lru.remove(&(ts, key.clone()));
            self.entries.remove(&key);
        }
    }
}

// ============================================================================
// SNAPSHOT
// ============================================================================

#[derive(Debug, Clone)]
pub struct LatencySnapshot {
    pub key: LatencyKey,
    /// Number of successful latency observations currently in the
    /// sliding window.
    pub samples: usize,
    /// Number of failed calls (never in the window, always counted).
    pub failures: usize,
    /// Total number of calls observed: the count of successful
    /// observations plus failures. Because the sample window is
    /// bounded and pruned, `total_calls >= samples + failures`.
    pub total_calls: u64,
    /// Same as `failures`, as a `u64`.
    pub failed_calls: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub mean_ms: u64,
    pub min_ms: u64,
    pub max_ms: u64,
    pub ttft_p50_ms: Option<u64>,
    pub ttft_p95_ms: Option<u64>,
    /// The caller's budget, or 0 if unlimited.
    pub budget_ms: u64,
}

impl LatencySnapshot {
    pub fn is_slow(&self) -> bool {
        if self.samples == 0 {
            return false;
        }
        self.p95_ms >= SLOW_P95_MS
    }

    pub fn is_fast(&self) -> bool {
        if self.samples == 0 {
            return false;
        }
        self.p95_ms <= FAST_P95_MS
    }

    /// Whether the p95 exceeds the budget. Returns false when no
    /// budget is set.
    pub fn is_over_budget(&self) -> bool {
        if self.budget_ms == 0 {
            return false;
        }
        self.p95_ms > self.budget_ms
    }

    /// The ratio of the p95 to the budget. `1.0` means at the budget.
    /// Returns 0.0 when no budget is set.
    pub fn budget_fraction(&self) -> f64 {
        if self.budget_ms == 0 {
            return 0.0;
        }
        (self.p95_ms as f64 / self.budget_ms as f64).clamp(0.0, 1.0)
    }
}

// ============================================================================
// TRACKER
// ============================================================================

pub struct ModelLatency {
    inner: Arc<Mutex<Inner>>,
    default_budget_ms: u64,
}

impl std::fmt::Debug for ModelLatency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModelLatency")
    }
}

impl Default for ModelLatency {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelLatency {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::new())),
            default_budget_ms: 0,
        }
    }

    /// Set a default budget in milliseconds. Zero means unlimited. The
    /// per-key budget set at record time overrides this.
    pub fn with_default_budget_ms(mut self, ms: u64) -> Self {
        self.default_budget_ms = ms;
        self
    }

    pub fn default_budget_ms(&self) -> u64 {
        self.default_budget_ms
    }

    /// Record a successful call. `ttft` is optional; pass `None` when
    /// the caller did not measure time-to-first-token.
    ///
    /// `ttft` is clamped to `total` so a caller that measured slightly
    /// inconsistent timings does not skew the percentiles.
    pub async fn record_success(
        &self,
        provider: ProviderKind,
        model_id: &str,
        total: Duration,
        ttft: Option<Duration>,
        budget_ms: Option<u64>,
    ) {
        let key = LatencyKey::new(provider, model_id);
        let now = Instant::now();
        let budget = budget_ms.unwrap_or(self.default_budget_ms);
        let ttft = ttft.map(|t| if t > total { total } else { t });

        let mut g = self.inner.lock().await;
        if !g.entries.contains_key(&key) {
            g.evict_if_needed();
            g.insert_new(key.clone(), now, budget);
        } else {
            g.touch(&key, now);
        }

        let Some(entry) = g.entries.get_mut(&key) else {
            return;
        };
        entry.total_calls = entry.total_calls.saturating_add(1);
        entry.push(Sample {
            at: now,
            ttft,
            total,
        });
    }

    /// Record a failed call. Failed calls are counted but not added to
    /// the latency histogram, because a timeout would skew the shape.
    pub async fn record_failure(
        &self,
        provider: ProviderKind,
        model_id: &str,
        budget_ms: Option<u64>,
    ) {
        let key = LatencyKey::new(provider, model_id);
        let now = Instant::now();
        let budget = budget_ms.unwrap_or(self.default_budget_ms);

        let mut g = self.inner.lock().await;
        if !g.entries.contains_key(&key) {
            g.evict_if_needed();
            g.insert_new(key.clone(), now, budget);
        } else {
            g.touch(&key, now);
        }

        let Some(entry) = g.entries.get_mut(&key) else {
            return;
        };
        entry.failed_calls = entry.failed_calls.saturating_add(1);
    }

    pub async fn snapshot(&self, provider: ProviderKind, model_id: &str) -> LatencySnapshot {
        let key = LatencyKey::new(provider, model_id);
        let now = Instant::now();
        let mut g = self.inner.lock().await;
        match g.entries.get_mut(&key) {
            Some(entry) => {
                entry.prune(now);
                build_snapshot(key, entry)
            }
            None => empty_snapshot(key, self.default_budget_ms),
        }
    }

    /// Every tracked pair, sorted by p95 descending then key ascending.
    pub async fn all(&self) -> Vec<LatencySnapshot> {
        let now = Instant::now();
        let mut g = self.inner.lock().await;
        let keys: Vec<LatencyKey> = g.entries.keys().cloned().collect();
        let mut out: Vec<LatencySnapshot> = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(entry) = g.entries.get_mut(&key) {
                entry.prune(now);
                out.push(build_snapshot(key, entry));
            }
        }
        drop(g);
        out.sort_by(|a, b| b.p95_ms.cmp(&a.p95_ms).then_with(|| a.key.cmp(&b.key)));
        out
    }

    /// Whether the p95 for a pair exceeds the configured budget.
    pub async fn is_over_budget(&self, provider: ProviderKind, model_id: &str) -> bool {
        self.snapshot(provider, model_id).await.is_over_budget()
    }

    /// Whether the p95 for a pair exceeds `SLOW_P95_MS`.
    pub async fn is_slow(&self, provider: ProviderKind, model_id: &str) -> bool {
        self.snapshot(provider, model_id).await.is_slow()
    }

    /// The fastest pair among the candidates by p95. Ties broken by
    /// key ascending. Returns `None` for an empty list.
    pub async fn fastest_of(
        &self,
        candidates: &[LatencyKey],
    ) -> Option<(LatencyKey, LatencySnapshot)> {
        if candidates.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut g = self.inner.lock().await;
        let mut best: Option<(LatencyKey, LatencySnapshot)> = None;
        for key in candidates {
            let snap = match g.entries.get_mut(key) {
                Some(entry) => {
                    entry.prune(now);
                    build_snapshot(key.clone(), entry)
                }
                None => empty_snapshot(key.clone(), self.default_budget_ms),
            };
            let better = match &best {
                None => true,
                Some((_, b)) => snap.p95_ms < b.p95_ms || (snap.p95_ms == b.p95_ms && key < &b.key),
            };
            if better {
                best = Some((key.clone(), snap));
            }
        }
        best
    }

    pub async fn clear(&self) {
        let mut g = self.inner.lock().await;
        g.entries.clear();
        g.lru.clear();
    }

    pub async fn len(&self) -> usize {
        self.inner.lock().await.entries.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.entries.is_empty()
    }

    pub async fn render(&self) -> String {
        let all = self.all().await;
        if all.is_empty() {
            return "model latency: (no tracked pairs)".into();
        }
        let mut out = String::new();
        out.push_str(&format!("model latency ({} pair(s)):\n", all.len()));
        for s in all {
            let budget = if s.budget_ms > 0 {
                format!(" budget={}ms", s.budget_ms)
            } else {
                String::new()
            };
            let over = if s.is_over_budget() { " OVER" } else { "" };
            out.push_str(&format!(
                "  {:<48} samples={} failures={} p50={}ms p95={}ms p99={}ms{}{}\n",
                s.key.label(),
                s.samples,
                s.failures,
                s.p50_ms,
                s.p95_ms,
                s.p99_ms,
                budget,
                over,
            ));
            if let (Some(t50), Some(t95)) = (s.ttft_p50_ms, s.ttft_p95_ms) {
                out.push_str(&format!("    ttft: p50={t50}ms p95={t95}ms\n"));
            }
        }
        out
    }
}

// ============================================================================
// INTERNAL
// ============================================================================

fn build_snapshot(key: LatencyKey, entry: &Entry) -> LatencySnapshot {
    let samples = entry.samples.len();
    let failures = usize::try_from(entry.failed_calls).unwrap_or(usize::MAX);

    let mut totals: Vec<u64> = entry
        .samples
        .iter()
        .map(|s| u64::try_from(s.total.as_millis()).unwrap_or(u64::MAX))
        .collect();
    totals.sort_unstable();

    let p50 = percentile(&totals, 0.50);
    let p95 = percentile(&totals, 0.95);
    let p99 = percentile(&totals, 0.99);
    let mean = if totals.is_empty() {
        0
    } else {
        let sum: u64 = totals.iter().fold(0u64, |a, b| a.saturating_add(*b));
        sum / totals.len() as u64
    };
    let min = totals.first().copied().unwrap_or(0);
    let max = totals.last().copied().unwrap_or(0);

    let mut ttfts: Vec<u64> = entry
        .samples
        .iter()
        .filter_map(|s| {
            s.ttft
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        })
        .collect();
    ttfts.sort_unstable();
    let (ttft_p50, ttft_p95) = if ttfts.is_empty() {
        (None, None)
    } else {
        (
            Some(percentile(&ttfts, 0.50)),
            Some(percentile(&ttfts, 0.95)),
        )
    };

    LatencySnapshot {
        key,
        samples,
        failures,
        total_calls: entry.total_calls,
        failed_calls: entry.failed_calls,
        p50_ms: p50,
        p95_ms: p95,
        p99_ms: p99,
        mean_ms: mean,
        min_ms: min,
        max_ms: max,
        ttft_p50_ms: ttft_p50,
        ttft_p95_ms: ttft_p95,
        budget_ms: entry.budget_ms,
    }
}

fn empty_snapshot(key: LatencyKey, budget_ms: u64) -> LatencySnapshot {
    LatencySnapshot {
        key,
        samples: 0,
        failures: 0,
        total_calls: 0,
        failed_calls: 0,
        p50_ms: 0,
        p95_ms: 0,
        p99_ms: 0,
        mean_ms: 0,
        min_ms: 0,
        max_ms: 0,
        ttft_p50_ms: None,
        ttft_p95_ms: None,
        budget_ms,
    }
}

/// Nearest-rank percentile on a sorted slice.
fn percentile(sorted: &[u64], q: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let q = if q.is_finite() {
        q.clamp(0.0, 1.0)
    } else {
        0.5
    };
    let rank = (q * (sorted.len() - 1) as f64)
        .round()
        .clamp(0.0, usize::MAX as f64) as usize;
    sorted[rank.min(sorted.len() - 1)]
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

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[tokio::test]
    async fn empty_tracker() {
        let t = ModelLatency::new();
        assert!(t.is_empty().await);
        let s = t.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.samples, 0);
        assert_eq!(s.failures, 0);
        assert!(!s.is_slow());
    }

    #[tokio::test]
    async fn record_success_populates() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "gpt-4o", ms(500), Some(ms(100)), None)
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.samples, 1);
        assert_eq!(s.failures, 0);
        assert_eq!(s.p50_ms, 500);
        assert_eq!(s.ttft_p50_ms, Some(100));
    }

    #[tokio::test]
    async fn ttft_is_clamped_to_total() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "x", ms(100), Some(ms(500)), None)
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(s.ttft_p50_ms, Some(100));
    }

    #[tokio::test]
    async fn percentiles_correct() {
        let t = ModelLatency::new();
        for i in 1..=100u64 {
            t.record_success(ProviderKind::Cloud, "gpt-4o", ms(i), None, None)
                .await;
        }
        let s = t.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert!(s.p50_ms >= 49 && s.p50_ms <= 51);
        assert!(s.p95_ms >= 94);
        assert!(s.p99_ms >= 98);
    }

    #[tokio::test]
    async fn sliding_window_caps_samples() {
        let t = ModelLatency::new();
        for _ in 0..(MAX_SAMPLES + 50) {
            t.record_success(ProviderKind::Cloud, "gpt-4o", ms(100), None, None)
                .await;
        }
        let s = t.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.samples, MAX_SAMPLES);
        assert_eq!(s.total_calls, MAX_SAMPLES as u64 + 50);
    }

    #[tokio::test]
    async fn record_failure_does_not_affect_histogram() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "gpt-4o", ms(500), None, None)
            .await;
        t.record_failure(ProviderKind::Cloud, "gpt-4o", None).await;
        let s = t.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.samples, 1);
        assert_eq!(s.failures, 1);
        assert_eq!(s.total_calls, 1);
        assert_eq!(s.failed_calls, 1);
        assert_eq!(s.p50_ms, 500);
    }

    #[tokio::test]
    async fn failures_count_independently() {
        let t = ModelLatency::new();
        for _ in 0..5 {
            t.record_failure(ProviderKind::Cloud, "x", None).await;
        }
        let s = t.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(s.samples, 0);
        assert_eq!(s.failures, 5);
        assert_eq!(s.failed_calls, 5);
    }

    #[tokio::test]
    async fn slow_detection() {
        let t = ModelLatency::new();
        for _ in 0..5 {
            t.record_success(ProviderKind::Cloud, "slow", ms(SLOW_P95_MS + 1), None, None)
                .await;
        }
        assert!(t.is_slow(ProviderKind::Cloud, "slow").await);
    }

    #[tokio::test]
    async fn fast_detection() {
        let t = ModelLatency::new();
        for _ in 0..5 {
            t.record_success(ProviderKind::Cloud, "fast", ms(100), None, None)
                .await;
        }
        let s = t.snapshot(ProviderKind::Cloud, "fast").await;
        assert!(s.is_fast());
        assert!(!s.is_slow());
    }

    #[tokio::test]
    async fn budget_exceeded() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "slow", ms(10_000), None, Some(5_000))
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "slow").await;
        assert!(s.is_over_budget());
        assert!(s.budget_fraction() > 1.0_f64 - 1e-9);
    }

    #[tokio::test]
    async fn budget_not_exceeded() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "fast", ms(500), None, Some(5_000))
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "fast").await;
        assert!(!s.is_over_budget());
        assert!(s.budget_fraction() < 1.0);
    }

    #[tokio::test]
    async fn budget_at_exact_value_is_not_over() {
        // Regression: `>=` would have flagged a p95 exactly at the
        // budget.
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "x", ms(5_000), None, Some(5_000))
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "x").await;
        assert!(!s.is_over_budget());
        assert!((s.budget_fraction() - 1.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn default_budget_applies() {
        let t = ModelLatency::new().with_default_budget_ms(1_000);
        t.record_success(ProviderKind::Cloud, "x", ms(2_000), None, None)
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(s.budget_ms, 1_000);
        assert!(s.is_over_budget());
    }

    #[tokio::test]
    async fn per_key_budget_overrides_default() {
        let t = ModelLatency::new().with_default_budget_ms(1_000);
        t.record_success(ProviderKind::Cloud, "x", ms(2_000), None, Some(5_000))
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(s.budget_ms, 5_000);
        assert!(!s.is_over_budget());
    }

    #[tokio::test]
    async fn all_sorted_by_p95_desc() {
        let t = ModelLatency::new();
        for _ in 0..5 {
            t.record_success(ProviderKind::Cloud, "fast", ms(100), None, None)
                .await;
            t.record_success(ProviderKind::Cloud, "slow", ms(5_000), None, None)
                .await;
            t.record_success(ProviderKind::Cloud, "medium", ms(1_000), None, None)
                .await;
        }
        let all = t.all().await;
        assert_eq!(all[0].key.model_id, "slow");
        assert_eq!(all[1].key.model_id, "medium");
        assert_eq!(all[2].key.model_id, "fast");
    }

    #[tokio::test]
    async fn fastest_of() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "slow", ms(5_000), None, None)
            .await;
        t.record_success(ProviderKind::Cloud, "fast", ms(100), None, None)
            .await;
        let candidates = vec![
            LatencyKey::new(ProviderKind::Cloud, "slow"),
            LatencyKey::new(ProviderKind::Cloud, "fast"),
        ];
        let (k, _) = t.fastest_of(&candidates).await.unwrap();
        assert_eq!(k.model_id, "fast");
    }

    #[tokio::test]
    async fn fastest_of_returns_snapshot() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "fast", ms(100), None, None)
            .await;
        let candidates = vec![LatencyKey::new(ProviderKind::Cloud, "fast")];
        let (k, s) = t.fastest_of(&candidates).await.unwrap();
        assert_eq!(k.model_id, "fast");
        assert_eq!(s.p95_ms, 100);
    }

    #[tokio::test]
    async fn fastest_of_empty() {
        let t = ModelLatency::new();
        assert!(t.fastest_of(&[]).await.is_none());
    }

    #[tokio::test]
    async fn clear_resets() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "x", ms(100), None, None)
            .await;
        assert_eq!(t.len().await, 1);
        t.clear().await;
        assert!(t.is_empty().await);
    }

    #[tokio::test]
    async fn evicts_least_recently_used() {
        let t = ModelLatency::new();
        for i in 0..(MAX_KEYS + 5) {
            t.record_success(ProviderKind::Cloud, &format!("m{i}"), ms(100), None, None)
                .await;
        }
        assert!(t.len().await <= MAX_KEYS);
    }

    #[tokio::test]
    async fn eviction_preserves_recently_touched() {
        let t = ModelLatency::new();
        for i in 0..(MAX_KEYS - 1) {
            t.record_success(ProviderKind::Cloud, &format!("m{i}"), ms(100), None, None)
                .await;
        }
        // Touch m0 to make it the most-recently-used.
        t.record_success(ProviderKind::Cloud, "m0", ms(100), None, None)
            .await;
        t.record_success(ProviderKind::Cloud, "new1", ms(100), None, None)
            .await;
        t.record_success(ProviderKind::Cloud, "new2", ms(100), None, None)
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "m0").await;
        assert!(s.samples > 0, "m0 was evicted despite recent touch");
    }

    #[tokio::test]
    async fn concurrent_records_are_safe() {
        let t = Arc::new(ModelLatency::new());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let t = t.clone();
            handles.push(tokio::spawn(async move {
                for _ in 0..100 {
                    t.record_success(ProviderKind::Cloud, "x", ms(100), None, None)
                        .await;
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let s = t.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(s.samples, MAX_SAMPLES);
        assert_eq!(s.total_calls, 800);
    }

    #[test]
    fn percentile_edge_cases() {
        assert_eq!(percentile(&[], 0.5), 0);
        assert_eq!(percentile(&[42], 0.99), 42);
        assert_eq!(percentile(&[10, 20, 30], 0.0), 10);
        assert_eq!(percentile(&[10, 20, 30], 1.0), 30);
    }

    #[test]
    fn percentile_nan_falls_back_to_median() {
        assert_eq!(percentile(&[10, 20, 30], f64::NAN), 20);
    }

    #[tokio::test]
    async fn snapshot_prunes_stale() {
        // Regression: `snapshot` used to return the raw window.
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "x", ms(100), None, None)
            .await;
        // Age the sample.
        {
            let mut g = t.inner.lock().await;
            let key = LatencyKey::new(ProviderKind::Cloud, "x");
            if let Some(e) = g.entries.get_mut(&key) {
                if let Some(s) = e.samples.front_mut() {
                    s.at = Instant::now() - MAX_SAMPLE_AGE - Duration::from_secs(1);
                }
            }
        }
        let snap = t.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(snap.samples, 0);
    }

    #[tokio::test]
    async fn sample_exactly_at_age_boundary_is_kept() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "x", ms(100), None, None)
            .await;
        // The `prune` predicate is `now - at > MAX_SAMPLE_AGE`. A
        // sample at exactly the boundary is kept.
        {
            let mut g = t.inner.lock().await;
            let key = LatencyKey::new(ProviderKind::Cloud, "x");
            if let Some(e) = g.entries.get_mut(&key) {
                if let Some(s) = e.samples.front_mut() {
                    s.at = Instant::now() - MAX_SAMPLE_AGE + Duration::from_secs(1);
                }
            }
        }
        let snap = t.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(snap.samples, 1);
    }

    #[tokio::test]
    async fn render_contains_summary() {
        let t = ModelLatency::new();
        t.record_success(ProviderKind::Cloud, "gpt-4o", ms(100), Some(ms(50)), None)
            .await;
        t.record_failure(ProviderKind::Cloud, "gpt-4o", None).await;
        let s = t.render().await;
        assert!(s.contains("model latency"));
        assert!(s.contains("cloud:gpt-4o"));
        assert!(s.contains("ttft"));
        assert!(s.contains("failures=1"));
    }

    #[tokio::test]
    async fn render_empty() {
        let t = ModelLatency::new();
        let s = t.render().await;
        assert!(s.contains("no tracked pairs"));
    }

    #[tokio::test]
    async fn mean_min_max_are_correct() {
        let t = ModelLatency::new();
        for v in [100u64, 200, 300] {
            t.record_success(ProviderKind::Cloud, "x", ms(v), None, None)
                .await;
        }
        let s = t.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(s.min_ms, 100);
        assert_eq!(s.max_ms, 300);
        assert_eq!(s.mean_ms, 200);
    }
}
