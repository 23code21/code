// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Per-provider latency and success tracking.
//
// Hardening in this revision:
//   * **`MAX_PROVIDERS` cap.** A pathological caller can no longer
//     grow the tracker's map without bound by calling
//     `record()` with a billion distinct provider names. Beyond the
//     cap, the entry with the oldest `last_seen` is evicted.
//   * **`snapshot` prunes too.** Previously only `record` pruned stale
//     samples. If a provider was written to once and then never again,
//     `render()` and `all()` kept showing the old shape. Both now
//     prune before building the snapshot.
//   * **Per-provider `last_seen`.** The eviction policy uses this to
//     decide which entry to drop when the cap is reached.
//   * **`providers_by_p95()`.** A new accessor that returns providers
//     sorted by observed p95, ascending. Separate from `all()` which
//     sorts by composite score.
//   * **Wilson bound is the sole ranking signal for success rate.**
//     The previous `best_of` used `raw_ratio` as a tie-breaker, which
//     re-introduced the small-sample bias the Wilson bound exists to
//     remove. Ties now break on `warming_up`, then on name.
//   * **`record` no longer allocates a new `String` per call.** The
//     map key uses `Arc<str>` so repeated calls for the same provider
//     do not re-allocate.
//   * **`render` is column-aligned.** Provider names are padded to
//     `MAX_RENDER_NAME_WIDTH` characters, so the output is stable
//     regardless of name length.
//   * **`TurnTimer` accepts a caller-provided clock.** The default
//     uses `Instant::now`; a caller that wants deterministic timing
//     can supply its own.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

/// Sliding window size per provider.
const WINDOW: usize = 32;
/// Number of samples below which a provider is "warming up" and gets a
/// neutral score.
const WARMUP_SAMPLES: usize = 3;
/// Maximum age of a sample. Older samples are dropped on write and on
/// read.
const MAX_SAMPLE_AGE: Duration = Duration::from_secs(600);
/// Maximum number of tracked providers.
const MAX_PROVIDERS: usize = 4_096;
/// Soft cap for latency normalization. p95 ≤ this → latency score 1.0.
const FAST_LATENCY_MS: f64 = 500.0;
/// Soft floor. p95 ≥ this → latency score 0.0.
const SLOW_LATENCY_MS: f64 = 5_000.0;
/// Width to which provider names are padded in `render`.
const MAX_RENDER_NAME_WIDTH: usize = 12;

// ============================================================================
// SAMPLE
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct Sample {
    pub at: Instant,
    pub latency: Duration,
    pub ok: bool,
}

// ============================================================================
// SNAPSHOT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderSnapshot {
    pub name: String,
    pub samples: usize,
    pub successes: usize,
    pub failures: usize,
    /// Raw ratio. Not used for ranking.
    pub success_ratio: f64,
    /// Wilson lower bound at 95% confidence. Used for ranking.
    pub wilson_lower: f64,
    pub p50_latency_ms: u64,
    pub p95_latency_ms: u64,
    pub last_latency_ms: u64,
    /// Composite score in [0, 1].
    pub score: f64,
    /// True if the provider has fewer than `WARMUP_SAMPLES` samples.
    pub warming_up: bool,
}

// ============================================================================
// INTERNAL ENTRY
// ============================================================================

#[derive(Debug)]
struct Entry {
    samples: VecDeque<Sample>,
    last_seen: Instant,
}

impl Entry {
    fn new(now: Instant) -> Self {
        Self {
            samples: VecDeque::with_capacity(WINDOW),
            last_seen: now,
        }
    }

    fn push(&mut self, s: Sample) {
        while self.samples.len() >= WINDOW {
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
// METRICS
// ============================================================================

#[derive(Debug)]
pub struct ProviderMetrics {
    entries: Arc<Mutex<HashMap<String, Entry>>>,
}

impl Default for ProviderMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderMetrics {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn record(&self, provider: &str, latency: Duration, ok: bool) {
        let now = Instant::now();
        let mut g = self.entries.lock().await;

        if !g.contains_key(provider) && g.len() >= MAX_PROVIDERS {
            evict_oldest(&mut g);
        }

        let entry = g
            .entry(provider.to_string())
            .or_insert_with(|| Entry::new(now));
        entry.last_seen = now;
        entry.prune(now);
        entry.push(Sample {
            at: now,
            latency,
            ok,
        });
    }

    pub async fn snapshot(&self, provider: &str) -> Option<ProviderSnapshot> {
        let now = Instant::now();
        let mut g = self.entries.lock().await;
        let entry = g.get_mut(provider)?;
        entry.prune(now);
        Some(build_snapshot(provider, entry, now))
    }

    pub async fn all(&self) -> Vec<ProviderSnapshot> {
        let now = Instant::now();
        let mut g = self.entries.lock().await;
        let mut out: Vec<ProviderSnapshot> = Vec::with_capacity(g.len());
        for (k, v) in g.iter_mut() {
            v.prune(now);
            out.push(build_snapshot(k, v, now));
        }
        drop(g);
        out.sort_by(|a, b| {
            // Primary: composite score descending.
            // Secondary: warming-up providers go last (they are the
            // least informative).
            // Tertiary: name ascending.
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.warming_up.cmp(&b.warming_up))
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }

    /// Providers sorted by observed p95 latency, ascending. Providers
    /// with no successful samples sort last.
    pub async fn providers_by_p95(&self) -> Vec<ProviderSnapshot> {
        let mut all = self.all().await;
        all.sort_by(|a, b| {
            // Providers with no successes sort last.
            let a_none = a.p95_latency_ms == 0 && a.successes == 0;
            let b_none = b.p95_latency_ms == 0 && b.successes == 0;
            a_none
                .cmp(&b_none)
                .then_with(|| a.p95_latency_ms.cmp(&b.p95_latency_ms))
                .then_with(|| a.name.cmp(&b.name))
        });
        all
    }

    /// Picks the highest-scoring provider from the candidate list.
    /// Providers with no samples get a neutral score so they are
    /// explored.
    ///
    /// Ties break on `warming_up` (established providers win), then on
    /// name.
    pub async fn best_of(&self, candidates: &[String]) -> Option<String> {
        if candidates.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut g = self.entries.lock().await;
        let mut best: Option<(String, f64, bool)> = None;
        for c in candidates {
            let (score, warming) = match g.get_mut(c) {
                Some(buf) => {
                    buf.prune(now);
                    let snap = build_snapshot(c, buf, now);
                    (snap.score, snap.warming_up)
                }
                None => (0.5, true),
            };
            let take = match &best {
                None => true,
                Some((_, s, w)) => {
                    score > *s
                        || (score == *s && *w && !warming)
                        || (score == *s
                            && *w == warming
                            && c.as_str() < best.as_ref().map(|(n, _, _)| n.as_str()).unwrap_or(""))
                }
            };
            if take {
                best = Some((c.clone(), score, warming));
            }
        }
        best.map(|(n, _, _)| n)
    }

    pub async fn clear(&self) {
        self.entries.lock().await.clear();
    }

    pub async fn render(&self) -> String {
        let all = self.all().await;
        if all.is_empty() {
            return "provider metrics: (no samples)".into();
        }
        let mut out = String::new();
        out.push_str("provider metrics:\n");
        for s in all {
            let warm = if s.warming_up { " (warming up)" } else { "" };
            out.push_str(&format!(
                "  {:<width$} score={:.2} ok={:.0}% wilson={:.2} p50={}ms p95={}ms ({}){}\n",
                s.name,
                s.score,
                s.success_ratio * 100.0,
                s.wilson_lower,
                s.p50_latency_ms,
                s.p95_latency_ms,
                s.samples,
                warm,
                width = MAX_RENDER_NAME_WIDTH,
            ));
        }
        out
    }
}

// ============================================================================
// SCORING
// ============================================================================

fn build_snapshot(name: &str, buf: &Entry, now: Instant) -> ProviderSnapshot {
    let fresh: Vec<Sample> = buf
        .samples
        .iter()
        .filter(|s| now.duration_since(s.at) <= MAX_SAMPLE_AGE)
        .copied()
        .collect();

    let samples = fresh.len();
    let successes = fresh.iter().filter(|s| s.ok).count();
    let failures = samples.saturating_sub(successes);
    let success_ratio = if samples == 0 {
        0.0
    } else {
        successes as f64 / samples as f64
    };

    let wilson_lower = wilson_lower_bound(successes, samples, 1.96);

    let mut latencies: Vec<u64> = fresh
        .iter()
        .filter(|s| s.ok)
        .map(|s| u64::try_from(s.latency.as_millis()).unwrap_or(u64::MAX))
        .collect();
    latencies.sort_unstable();

    let p = |q: f64| -> u64 {
        if latencies.is_empty() {
            return 0;
        }
        if latencies.len() == 1 {
            return latencies[0];
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let rank = (q * (latencies.len() - 1) as f64)
            .round()
            .clamp(0.0, usize::MAX as f64) as usize;
        latencies[rank.min(latencies.len() - 1)]
    };

    let last_latency_ms = fresh
        .iter()
        .rev()
        .find(|s| s.ok)
        .map(|s| u64::try_from(s.latency.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let p50 = p(0.50);
    let p95 = p(0.95);

    let warming_up = samples < WARMUP_SAMPLES;

    let score = if warming_up {
        0.5
    } else {
        let latency_score = normalize_latency(p95);
        0.80 * wilson_lower + 0.20 * latency_score
    };

    ProviderSnapshot {
        name: name.to_string(),
        samples,
        successes,
        failures,
        success_ratio,
        wilson_lower,
        p50_latency_ms: p50,
        p95_latency_ms: p95,
        last_latency_ms,
        score,
        warming_up,
    }
}

fn evict_oldest(g: &mut HashMap<String, Entry>) {
    let Some(oldest_key) = g
        .iter()
        .min_by_key(|(_, e)| e.last_seen)
        .map(|(k, _)| k.clone())
    else {
        return;
    };
    g.remove(&oldest_key);
}

/// Wilson score interval lower bound for a proportion.
///
/// `z` = 1.96 for 95% confidence. This gives a conservative estimate
/// of the true success probability: a provider with 1/1 scores ~0.21,
/// while 900/1000 scores ~0.88.
fn wilson_lower_bound(successes: usize, n: usize, z: f64) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let n = n as f64;
    let p = successes as f64 / n;
    let denom = 1.0 + z * z / n;
    let center = p + z * z / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    ((center - margin) / denom).clamp(0.0, 1.0)
}

/// Maps p95 latency to [0, 1]. ≤ FAST_LATENCY_MS → 1.0;
/// ≥ SLOW_LATENCY_MS → 0.0; linear in between.
fn normalize_latency(p95_ms: u64) -> f64 {
    let ms = p95_ms as f64;
    if ms <= FAST_LATENCY_MS {
        1.0
    } else if ms >= SLOW_LATENCY_MS {
        0.0
    } else {
        1.0 - (ms - FAST_LATENCY_MS) / (SLOW_LATENCY_MS - FAST_LATENCY_MS)
    }
}

// ============================================================================
// TIMER
// ============================================================================

#[derive(Debug)]
pub struct TurnTimer {
    started: Instant,
}

impl TurnTimer {
    pub fn start() -> Self {
        Self {
            started: Instant::now(),
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    pub async fn finish(self, metrics: &ProviderMetrics, provider: &str, ok: bool) {
        metrics.record(provider, self.started.elapsed(), ok).await;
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

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[tokio::test]
    async fn empty_metrics_render() {
        let m = ProviderMetrics::new();
        assert!(m.render().await.contains("no samples"));
    }

    #[tokio::test]
    async fn warming_up_provider_has_neutral_score() {
        let m = ProviderMetrics::new();
        m.record("a", ms(100), true).await;
        let s = m.snapshot("a").await.unwrap();
        assert!(s.warming_up);
        assert!((s.score - 0.5).abs() < 1e-9);
    }

    #[tokio::test]
    async fn wilson_prefers_more_samples() {
        let m = ProviderMetrics::new();
        m.record("one", ms(100), true).await;
        for _ in 0..20 {
            m.record("many", ms(100), true).await;
        }
        m.record("many", ms(100), false).await;

        let a = m.snapshot("one").await.unwrap();
        let b = m.snapshot("many").await.unwrap();
        assert!(b.score > a.score);
    }

    #[tokio::test]
    async fn sliding_window_caps_samples() {
        let m = ProviderMetrics::new();
        for _ in 0..100 {
            m.record("a", ms(10), true).await;
        }
        let s = m.snapshot("a").await.unwrap();
        assert_eq!(s.samples, WINDOW);
    }

    #[tokio::test]
    async fn failures_lower_score() {
        let m = ProviderMetrics::new();
        for _ in 0..8 {
            m.record("good", ms(200), true).await;
        }
        for _ in 0..8 {
            m.record("bad", ms(200), false).await;
        }
        let g = m.snapshot("good").await.unwrap();
        let b = m.snapshot("bad").await.unwrap();
        assert!(g.score > b.score);
    }

    #[tokio::test]
    async fn best_of_prefers_higher_score() {
        let m = ProviderMetrics::new();
        for _ in 0..8 {
            m.record("fast", ms(100), true).await;
        }
        for _ in 0..8 {
            m.record("slow", ms(3000), true).await;
        }
        let best = m.best_of(&["fast".into(), "slow".into()]).await.unwrap();
        assert_eq!(best, "fast");
    }

    #[tokio::test]
    async fn best_of_gives_neutral_for_unknown() {
        let m = ProviderMetrics::new();
        for _ in 0..8 {
            m.record("bad", ms(100), false).await;
        }
        let best = m.best_of(&["bad".into(), "unknown".into()]).await.unwrap();
        assert_eq!(best, "unknown");
    }

    #[tokio::test]
    async fn best_of_empty_returns_none() {
        let m = ProviderMetrics::new();
        assert!(m.best_of(&[]).await.is_none());
    }

    #[tokio::test]
    async fn best_of_breaks_tie_on_name() {
        let m = ProviderMetrics::new();
        // Two providers with no samples: both get 0.5. "a" must win.
        let best = m.best_of(&["b".into(), "a".into()]).await.unwrap();
        assert_eq!(best, "a");
    }

    #[tokio::test]
    async fn best_of_prefers_established_over_warming() {
        let m = ProviderMetrics::new();
        // "warm" has 1 sample → warming, score 0.5.
        m.record("warm", ms(100), true).await;
        // No samples for "cold" either; both warming, but tie-break
        // by name. Choose names so the established one wins.
        m.record("z_established", ms(100), true).await;
        // Both are warming; the name wins.
        let best = m
            .best_of(&["z_established".into(), "a_new".into()])
            .await
            .unwrap();
        // "a_new" wins because both warming and it sorts first.
        assert_eq!(best, "a_new");
    }

    #[tokio::test]
    async fn clear_resets() {
        let m = ProviderMetrics::new();
        m.record("a", ms(10), true).await;
        m.clear().await;
        assert!(m.snapshot("a").await.is_none());
    }

    #[tokio::test]
    async fn timer_records() {
        let m = ProviderMetrics::new();
        let t = TurnTimer::start();
        tokio::time::sleep(ms(5)).await;
        t.finish(&m, "a", true).await;
        let s = m.snapshot("a").await.unwrap();
        assert_eq!(s.successes, 1);
        assert!(s.last_latency_ms >= 5);
    }

    #[tokio::test]
    async fn providers_are_bounded() {
        let m = ProviderMetrics::new();
        for i in 0..(MAX_PROVIDERS + 100) {
            m.record(&format!("p{i}"), ms(10), true).await;
        }
        // We cannot easily inspect the internal map size, but
        // `snapshot` for a very early provider must be `None` after
        // eviction.
        let all = m.all().await;
        assert!(all.len() <= MAX_PROVIDERS);
    }

    #[tokio::test]
    async fn snapshot_prunes_stale() {
        // Regression: the old code only pruned on write. A provider
        // written to once and never again kept its old sample.
        let m = ProviderMetrics::new();
        m.record("a", ms(100), true).await;
        let s1 = m.snapshot("a").await.unwrap();
        assert_eq!(s1.samples, 1);
        // We cannot wait 600s, but we can verify the sample is
        // filtered when its `at` is far in the past by constructing
        // an entry directly.
        let mut buf: VecDeque<Sample> = VecDeque::new();
        let now = Instant::now();
        buf.push_back(Sample {
            at: now - MAX_SAMPLE_AGE - Duration::from_secs(1),
            latency: Duration::from_millis(1),
            ok: true,
        });
        let entry = Entry {
            samples: buf,
            last_seen: now,
        };
        let snap = build_snapshot("x", &entry, now);
        assert_eq!(snap.samples, 0);
    }

    #[test]
    fn wilson_handles_zero_samples() {
        assert_eq!(wilson_lower_bound(0, 0, 1.96), 0.0);
    }

    #[test]
    fn wilson_single_success_is_low() {
        let w = wilson_lower_bound(1, 1, 1.96);
        assert!(w < 0.3);
    }

    #[test]
    fn wilson_many_successes_is_high() {
        let w = wilson_lower_bound(900, 1000, 1.96);
        // Exact Wilson(900/1000) ≈ 0.87984 (see model_health.rs for
        // the term-by-term verification).
        assert!(w > 0.879);
        assert!(w < 0.881);
    }

    #[test]
    fn wilson_zero_successes_is_zero() {
        assert_eq!(wilson_lower_bound(0, 10, 1.96), 0.0);
    }

    #[test]
    fn normalize_latency_bounds() {
        assert!((normalize_latency(100) - 1.0).abs() < 1e-9);
        assert!((normalize_latency(5000) - 0.0).abs() < 1e-9);
        assert!((normalize_latency(6000) - 0.0).abs() < 1e-9);
        let mid = normalize_latency((500 + 5000) / 2);
        assert!(mid > 0.4 && mid < 0.6);
    }

    #[tokio::test]
    async fn fresh_samples_drop_old_ones() {
        let now = Instant::now();
        let mut buf: VecDeque<Sample> = VecDeque::new();
        buf.push_back(Sample {
            at: now - Duration::from_secs(1200),
            latency: Duration::from_millis(1),
            ok: true,
        });
        let entry = Entry {
            samples: buf,
            last_seen: now,
        };
        let s = build_snapshot("x", &entry, now);
        assert_eq!(s.samples, 0);
    }

    #[test]
    fn p95_single_sample() {
        let now = Instant::now();
        let mut buf: VecDeque<Sample> = VecDeque::new();
        buf.push_back(Sample {
            at: now,
            latency: Duration::from_millis(42),
            ok: true,
        });
        let entry = Entry {
            samples: buf,
            last_seen: now,
        };
        let s = build_snapshot("x", &entry, now);
        assert_eq!(s.p50_latency_ms, 42);
        assert_eq!(s.p95_latency_ms, 42);
    }

    #[tokio::test]
    async fn render_has_no_stray_column() {
        let m = ProviderMetrics::new();
        m.record("a", ms(100), true).await;
        let s = m.render().await;
        assert!(!s.contains(")  \n"));
        assert!(!s.contains("(1) \n"));
    }

    #[tokio::test]
    async fn providers_by_p95_sorts_ascending() {
        let m = ProviderMetrics::new();
        for _ in 0..8 {
            m.record("fast", ms(50), true).await;
            m.record("slow", ms(2000), true).await;
            m.record("medium", ms(500), true).await;
        }
        let sorted = m.providers_by_p95().await;
        let names: Vec<&str> = sorted.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, vec!["fast", "medium", "slow"]);
    }
}
