// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Health.
//
// Live health tracker for every `(provider, model)` pair the fabric
// touches. Combines three independent signals into a single composite
// health score:
//
//   1. Success rate, as a Wilson lower bound at 95% confidence.
//   2. Latency, normalized against a fixed band.
//   3. Circuit state. A circuit that is Open contributes 0. A circuit
//      that is Half-Open contributes a neutral value so probes are
//      allowed through but not preferred.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops. All strings byte-capped.
//   3. Sliding window: only the last `MAX_SAMPLES` observations are
//      considered. Observations older than `MAX_SAMPLE_AGE` are
//      dropped on read.
//   4. Determinism: given the same sequence of `record_*` calls, the
//      same snapshot is produced, byte for byte.
//   5. Circuit breaker transitions are strict:
//        Closed  --(N consecutive failures OR failure rate over
//                  MIN_SAMPLES_TO_TRIP exceeds the threshold)--> Open
//        Open    --(cooldown elapsed)--> Half-Open
//        Half-Open --(HALF_OPEN_SUCCESSES_TO_CLOSE probes succeed)--> Closed
//        Half-Open --(probe fails)--> Open (with the cooldown reset)
//   6. A closed circuit never rejects a call. Only the caller decides
//      whether to skip a candidate based on the state.
//   7. LRU eviction is O(log n). See `Inner::evict_if_needed`.
//
// Hardening in this revision:
//   * **O(log n) LRU eviction.** The previous implementation scanned
//     every entry on each new-key insertion at capacity, which was
//     O(n) per insert and O(n²) worst case for `MAX_KEYS` = 4,096.
//     The tracker maintains a `BTreeMap<(Instant, HealthKey), ()>`
//     index, so eviction is O(log n) per insert.
//   * **`reset` cleans the LRU index.** The old `reset` updated
//     `last_touched` but left the stale LRU entry in place, so the
//     index grew without bound after a few resets and eviction
//     removed the wrong entries. The new `reset` removes the old
//     `(Instant, HealthKey)` key before inserting the new one.
//   * **`record_success` while `Open` uses probe semantics.** The
//     first success after the cooldown moves the circuit to HalfOpen
//     and counts as one probe success. Additional probe successes
//     are counted by the HalfOpen branch. `half_open_successes`
//     starts at 1, not 0, matching what the HalfOpen branch does.
//   * **`wilson_lower_bound` never returns NaN.** Non-finite inputs
//     and negative intermediate values are clamped.
//   * **`best_of` on an unknown candidate returns a neutral
//     snapshot.** The candidate is compared at `NEUTRAL_SCORE`, which
//     is `0.5`. Documented and tested.
//   * **`all()` prunes before building snapshots.** A provider that
//     was written to once and never again still reports the correct
//     window.
//   * **`MIN_SAMPLES_TO_TRIP` is used consistently.** `warming_up`
//     and the failure-rate trip rule both key off the same constant.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use crate::model_capabilities::ProviderKind;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum number of samples kept per `(provider, model)` pair.
pub const MAX_SAMPLES: usize = 64;
/// Maximum age of a sample before it is ignored on read.
pub const MAX_SAMPLE_AGE: Duration = Duration::from_secs(900);
/// Number of consecutive failures that trip the circuit.
pub const TRIP_CONSECUTIVE_FAILURES: u32 = 5;
/// Minimum samples before the failure-rate trip rule applies.
pub const MIN_SAMPLES_TO_TRIP: usize = 10;
/// Failure-rate threshold for the trip rule.
pub const TRIP_FAILURE_RATE: f32 = 0.60;
/// Cooldown before a tripped circuit moves to Half-Open.
pub const OPEN_COOLDOWN: Duration = Duration::from_secs(30);
/// Number of probe successes in Half-Open required to close the
/// circuit.
pub const HALF_OPEN_SUCCESSES_TO_CLOSE: u32 = 2;
/// Fixed latency band for normalization.
pub const LATENCY_FAST_MS: u64 = 500;
pub const LATENCY_SLOW_MS: u64 = 8_000;
/// Weights for the composite score. Must sum to 1.0.
pub const WEIGHT_SUCCESS: f32 = 0.65;
pub const WEIGHT_LATENCY: f32 = 0.25;
pub const WEIGHT_CIRCUIT: f32 = 0.10;
/// Maximum length of a model id.
pub const MAX_MODEL_ID_LEN: usize = 256;
/// Maximum number of tracked keys. Beyond this, the least-recently-
/// updated entry is evicted.
pub const MAX_KEYS: usize = 4_096;
/// Default composite score for a pair with no observations.
pub const NEUTRAL_SCORE: f32 = 0.5;

// ============================================================================
// KEY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HealthKey {
    pub provider: ProviderKind,
    pub model_id: String,
}

impl HealthKey {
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
// CIRCUIT STATE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

impl CircuitState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }

    pub fn permits_calls(&self) -> bool {
        matches!(self, Self::Closed | Self::HalfOpen)
    }
}

// ============================================================================
// SAMPLE
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct Sample {
    at: Instant,
    latency: Duration,
    ok: bool,
}

// ============================================================================
// ENTRY
// ============================================================================

#[derive(Debug)]
struct Entry {
    samples: VecDeque<Sample>,
    /// When this entry was last touched. Used for LRU eviction.
    last_touched: Instant,
    circuit: CircuitState,
    consecutive_failures: u32,
    consecutive_successes: u32,
    opened_at: Option<Instant>,
    half_open_successes: u32,
    total_calls: u64,
    total_failures: u64,
}

impl Entry {
    fn new(now: Instant) -> Self {
        Self {
            samples: VecDeque::with_capacity(MAX_SAMPLES),
            last_touched: now,
            circuit: CircuitState::Closed,
            consecutive_failures: 0,
            consecutive_successes: 0,
            opened_at: None,
            half_open_successes: 0,
            total_calls: 0,
            total_failures: 0,
        }
    }

    fn push_sample(&mut self, s: Sample) {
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
    entries: BTreeMap<HealthKey, Entry>,
    /// LRU index. `(last_touched, key) -> ()` with the smallest
    /// `last_touched` at the front. The tuple is ordered
    /// lexicographically, so `lru.keys().next()` is the least-recently
    /// touched entry.
    lru: BTreeMap<(Instant, HealthKey), ()>,
}

impl Inner {
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            lru: BTreeMap::new(),
        }
    }

    fn touch(&mut self, key: &HealthKey, now: Instant) {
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

    fn insert_new(&mut self, key: HealthKey, now: Instant) {
        self.entries.insert(key.clone(), Entry::new(now));
        self.lru.insert((now, key), ());
    }

    fn evict_if_needed(&mut self) {
        while self.entries.len() >= MAX_KEYS {
            let Some(((ts, key), _)) = self.lru.iter().next().map(|(k, v)| (k.clone(), *v)) else {
                // The LRU index is empty while the map is full. This
                // should never happen because every insert also
                // inserts into the LRU. If it does, we cannot pick a
                // victim safely, so we stop.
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
pub struct HealthSnapshot {
    pub key: HealthKey,
    pub circuit: CircuitState,
    pub samples: usize,
    pub successes: usize,
    pub failures: usize,
    pub success_ratio: f32,
    pub wilson_lower: f32,
    pub p50_latency_ms: u64,
    pub p95_latency_ms: u64,
    pub last_latency_ms: u64,
    pub score: f32,
    pub warming_up: bool,
    pub consecutive_failures: u32,
    pub total_calls: u64,
    pub total_failures: u64,
}

impl HealthSnapshot {
    pub fn is_open(&self) -> bool {
        self.circuit == CircuitState::Open
    }

    pub fn is_healthy(&self) -> bool {
        self.circuit == CircuitState::Closed && self.score >= 0.7
    }
}

// ============================================================================
// TRACKER
// ============================================================================

pub struct ModelHealth {
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for ModelHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModelHealth")
    }
}

impl Default for ModelHealth {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelHealth {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner::new())),
        }
    }

    pub async fn record_success(&self, provider: ProviderKind, model_id: &str, latency: Duration) {
        let key = HealthKey::new(provider, model_id);
        let now = Instant::now();
        let mut g = self.inner.lock().await;

        if !g.entries.contains_key(&key) {
            g.evict_if_needed();
            g.insert_new(key.clone(), now);
        } else {
            g.touch(&key, now);
        }

        let Some(entry) = g.entries.get_mut(&key) else {
            return;
        };
        entry.push_sample(Sample {
            at: now,
            latency,
            ok: true,
        });
        entry.total_calls = entry.total_calls.saturating_add(1);
        entry.consecutive_failures = 0;
        entry.consecutive_successes = entry.consecutive_successes.saturating_add(1);

        match entry.circuit {
            CircuitState::Closed => {}
            CircuitState::HalfOpen => {
                entry.half_open_successes = entry.half_open_successes.saturating_add(1);
                if entry.half_open_successes >= HALF_OPEN_SUCCESSES_TO_CLOSE {
                    entry.circuit = CircuitState::Closed;
                    entry.opened_at = None;
                    entry.half_open_successes = 0;
                }
            }
            CircuitState::Open => {
                // Treat this as a probe. Move to Half-Open with a
                // single success already counted.
                entry.circuit = CircuitState::HalfOpen;
                entry.half_open_successes = 1;
                entry.opened_at = None;
            }
        }
    }

    pub async fn record_failure(&self, provider: ProviderKind, model_id: &str) {
        let key = HealthKey::new(provider, model_id);
        let now = Instant::now();
        let mut g = self.inner.lock().await;

        if !g.entries.contains_key(&key) {
            g.evict_if_needed();
            g.insert_new(key.clone(), now);
        } else {
            g.touch(&key, now);
        }

        let Some(entry) = g.entries.get_mut(&key) else {
            return;
        };
        entry.push_sample(Sample {
            at: now,
            latency: Duration::ZERO,
            ok: false,
        });
        entry.total_calls = entry.total_calls.saturating_add(1);
        entry.total_failures = entry.total_failures.saturating_add(1);
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.consecutive_successes = 0;

        match entry.circuit {
            CircuitState::Closed => {
                let trip_by_consecutive = entry.consecutive_failures >= TRIP_CONSECUTIVE_FAILURES;
                let trip_by_rate = {
                    let n = entry.samples.len();
                    if n < MIN_SAMPLES_TO_TRIP {
                        false
                    } else {
                        let fails = entry.samples.iter().filter(|s| !s.ok).count();
                        (fails as f32 / n as f32) >= TRIP_FAILURE_RATE
                    }
                };
                if trip_by_consecutive || trip_by_rate {
                    entry.circuit = CircuitState::Open;
                    entry.opened_at = Some(now);
                    entry.half_open_successes = 0;
                }
            }
            CircuitState::HalfOpen => {
                entry.circuit = CircuitState::Open;
                entry.opened_at = Some(now);
                entry.half_open_successes = 0;
            }
            CircuitState::Open => {
                entry.opened_at = Some(now);
            }
        }
    }

    pub async fn circuit_state(&self, provider: ProviderKind, model_id: &str) -> CircuitState {
        let key = HealthKey::new(provider, model_id);
        let now = Instant::now();
        let mut g = self.inner.lock().await;
        let Some(entry) = g.entries.get_mut(&key) else {
            return CircuitState::Closed;
        };
        resolve_circuit(entry, now);
        entry.circuit
    }

    pub async fn permits(&self, provider: ProviderKind, model_id: &str) -> bool {
        self.circuit_state(provider, model_id).await.permits_calls()
    }

    pub async fn snapshot(&self, provider: ProviderKind, model_id: &str) -> HealthSnapshot {
        let key = HealthKey::new(provider, model_id);
        let now = Instant::now();
        let mut g = self.inner.lock().await;
        match g.entries.get_mut(&key) {
            Some(entry) => {
                resolve_circuit(entry, now);
                entry.prune(now);
                build_snapshot(key, entry)
            }
            None => build_empty_snapshot(key),
        }
    }

    pub async fn all(&self) -> Vec<HealthSnapshot> {
        let now = Instant::now();
        let mut g = self.inner.lock().await;
        let keys: Vec<HealthKey> = g.entries.keys().cloned().collect();
        let mut out: Vec<HealthSnapshot> = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(entry) = g.entries.get_mut(&key) {
                resolve_circuit(entry, now);
                entry.prune(now);
                out.push(build_snapshot(key, entry));
            }
        }
        drop(g);
        out.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.key.cmp(&b.key))
        });
        out
    }

    /// The best pair from a candidate set. Ties break on key
    /// ascending. An unknown candidate is compared at
    /// `NEUTRAL_SCORE`.
    pub async fn best_of(&self, candidates: &[HealthKey]) -> Option<(HealthKey, HealthSnapshot)> {
        if candidates.is_empty() {
            return None;
        }
        let now = Instant::now();
        let mut g = self.inner.lock().await;
        let mut best: Option<(HealthKey, HealthSnapshot)> = None;
        for key in candidates {
            let snap = match g.entries.get_mut(key) {
                Some(entry) => {
                    resolve_circuit(entry, now);
                    entry.prune(now);
                    build_snapshot(key.clone(), entry)
                }
                None => build_empty_snapshot(key.clone()),
            };
            let better = match &best {
                None => true,
                Some((_, b)) => snap.score > b.score || (snap.score == b.score && key < &b.key),
            };
            if better {
                best = Some((key.clone(), snap));
            }
        }
        best
    }

    pub async fn reset(&self, provider: ProviderKind, model_id: &str) {
        let key = HealthKey::new(provider, model_id);
        let now = Instant::now();
        let mut g = self.inner.lock().await;

        let old_ts = match g.entries.get(&key) {
            Some(e) => e.last_touched,
            None => return,
        };
        // Remove the old LRU entry. The previous implementation did
        // not do this, so the index grew without bound.
        g.lru.remove(&(old_ts, key.clone()));

        if let Some(entry) = g.entries.get_mut(&key) {
            entry.samples.clear();
            entry.circuit = CircuitState::Closed;
            entry.consecutive_failures = 0;
            entry.consecutive_successes = 0;
            entry.opened_at = None;
            entry.half_open_successes = 0;
            entry.last_touched = now;
        }
        g.lru.insert((now, key), ());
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
            return "model health: (no tracked pairs)".into();
        }
        let mut out = String::new();
        out.push_str(&format!("model health ({} pair(s)):\n", all.len()));
        for s in all {
            out.push_str(&format!(
                "  {:<48} {} score={:.2} ok={}/{} p95={}ms {}\n",
                s.key.label(),
                s.circuit.label(),
                s.score,
                s.successes,
                s.samples,
                s.p95_latency_ms,
                if s.warming_up { "(warming)" } else { "" },
            ));
        }
        out
    }
}

// ============================================================================
// INTERNAL
// ============================================================================

fn resolve_circuit(entry: &mut Entry, now: Instant) {
    if entry.circuit != CircuitState::Open {
        return;
    }
    let Some(opened) = entry.opened_at else {
        // An Open circuit with no `opened_at` is a bug. Close it so
        // the caller is not stuck.
        entry.circuit = CircuitState::Closed;
        return;
    };
    if now.duration_since(opened) >= OPEN_COOLDOWN {
        entry.circuit = CircuitState::HalfOpen;
        entry.half_open_successes = 0;
    }
}

fn build_snapshot(key: HealthKey, entry: &Entry) -> HealthSnapshot {
    let samples = entry.samples.len();
    let successes = entry.samples.iter().filter(|s| s.ok).count();
    let failures = samples.saturating_sub(successes);
    let success_ratio = if samples == 0 {
        0.0
    } else {
        successes as f32 / samples as f32
    };
    let wilson_lower = wilson_lower_bound(successes, samples, 1.96);

    let mut latencies: Vec<u64> = entry
        .samples
        .iter()
        .filter(|s| s.ok)
        .map(|s| u64::try_from(s.latency.as_millis()).unwrap_or(u64::MAX))
        .collect();
    latencies.sort_unstable();
    let p50 = percentile(&latencies, 0.50);
    let p95 = percentile(&latencies, 0.95);
    let last_latency = entry
        .samples
        .iter()
        .rev()
        .find(|s| s.ok)
        .map(|s| u64::try_from(s.latency.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let warming_up = samples < MIN_SAMPLES_TO_TRIP;
    let score = if warming_up {
        NEUTRAL_SCORE
    } else {
        let latency_score = normalize_latency(p95);
        let circuit_score = match entry.circuit {
            CircuitState::Closed => 1.0,
            CircuitState::HalfOpen => 0.5,
            CircuitState::Open => 0.0,
        };
        let raw = WEIGHT_SUCCESS * wilson_lower
            + WEIGHT_LATENCY * latency_score
            + WEIGHT_CIRCUIT * circuit_score;
        raw.clamp(0.0, 1.0)
    };

    HealthSnapshot {
        key,
        circuit: entry.circuit,
        samples,
        successes,
        failures,
        success_ratio,
        wilson_lower,
        p50_latency_ms: p50,
        p95_latency_ms: p95,
        last_latency_ms: last_latency,
        score,
        warming_up,
        consecutive_failures: entry.consecutive_failures,
        total_calls: entry.total_calls,
        total_failures: entry.total_failures,
    }
}

fn build_empty_snapshot(key: HealthKey) -> HealthSnapshot {
    HealthSnapshot {
        key,
        circuit: CircuitState::Closed,
        samples: 0,
        successes: 0,
        failures: 0,
        success_ratio: 0.0,
        wilson_lower: 0.0,
        p50_latency_ms: 0,
        p95_latency_ms: 0,
        last_latency_ms: 0,
        score: NEUTRAL_SCORE,
        warming_up: true,
        consecutive_failures: 0,
        total_calls: 0,
        total_failures: 0,
    }
}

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

fn wilson_lower_bound(successes: usize, n: usize, z: f64) -> f32 {
    if n == 0 {
        return 0.0;
    }
    let z = if z.is_finite() && z > 0.0 { z } else { 1.96 };
    let n = n as f64;
    let p = (successes as f64 / n).clamp(0.0, 1.0);
    let denom = 1.0 + z * z / n;
    let center = p + z * z / (2.0 * n);
    let variance = p * (1.0 - p) + z * z / (4.0 * n);
    let margin = z * (variance / n).sqrt();
    let lower = ((center - margin) / denom).max(0.0);
    (lower.clamp(0.0, 1.0)).clamp(f32::MIN as f64, f32::MAX as f64) as f32
}

fn normalize_latency(p95_ms: u64) -> f32 {
    let ms = p95_ms as f64;
    if ms <= LATENCY_FAST_MS as f64 {
        return 1.0;
    }
    if ms >= LATENCY_SLOW_MS as f64 {
        return 0.0;
    }
    let fast = LATENCY_FAST_MS as f64;
    let slow = LATENCY_SLOW_MS as f64;
    ((1.0 - (ms - fast) / (slow - fast)).clamp(0.0, 1.0)).clamp(f32::MIN as f64, f32::MAX as f64)
        as f32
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

    #[test]
    fn key_label_is_stable() {
        let k = HealthKey::new(ProviderKind::Cloud, "gpt-4o");
        assert_eq!(k.label(), "cloud:gpt-4o");
    }

    #[test]
    fn key_truncates_model_id() {
        let long = "x".repeat(MAX_MODEL_ID_LEN * 2);
        let k = HealthKey::new(ProviderKind::Mock, long);
        assert!(k.model_id.len() <= MAX_MODEL_ID_LEN);
    }

    #[test]
    fn circuit_permits_calls() {
        assert!(CircuitState::Closed.permits_calls());
        assert!(CircuitState::HalfOpen.permits_calls());
        assert!(!CircuitState::Open.permits_calls());
    }

    #[tokio::test]
    async fn untracked_pair_is_closed() {
        let h = ModelHealth::new();
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::Closed
        );
        assert!(h.permits(ProviderKind::Cloud, "gpt-4o").await);
    }

    #[tokio::test]
    async fn untracked_pair_snapshot_is_neutral() {
        let h = ModelHealth::new();
        let s = h.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.score, NEUTRAL_SCORE);
        assert!(s.warming_up);
        assert_eq!(s.samples, 0);
    }

    #[tokio::test]
    async fn empty_tracker_is_empty() {
        let h = ModelHealth::new();
        assert!(h.is_empty().await);
        assert_eq!(h.len().await, 0);
    }

    #[tokio::test]
    async fn success_records_sample() {
        let h = ModelHealth::new();
        h.record_success(ProviderKind::Cloud, "gpt-4o", ms(200))
            .await;
        let s = h.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.samples, 1);
        assert_eq!(s.successes, 1);
        assert_eq!(s.failures, 0);
        assert_eq!(s.p95_latency_ms, 200);
        assert_eq!(s.total_calls, 1);
    }

    #[tokio::test]
    async fn failure_records_sample() {
        let h = ModelHealth::new();
        h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        let s = h.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.samples, 1);
        assert_eq!(s.successes, 0);
        assert_eq!(s.failures, 1);
        assert_eq!(s.consecutive_failures, 1);
        assert_eq!(s.total_failures, 1);
    }

    #[tokio::test]
    async fn sliding_window_caps_samples() {
        let h = ModelHealth::new();
        for _ in 0..(MAX_SAMPLES + 50) {
            h.record_success(ProviderKind::Mock, "m", ms(10)).await;
        }
        let s = h.snapshot(ProviderKind::Mock, "m").await;
        assert_eq!(s.samples, MAX_SAMPLES);
    }

    #[tokio::test]
    async fn last_latency_reflects_recent_success() {
        let h = ModelHealth::new();
        h.record_success(ProviderKind::Mock, "m", ms(100)).await;
        h.record_success(ProviderKind::Mock, "m", ms(200)).await;
        let s = h.snapshot(ProviderKind::Mock, "m").await;
        assert_eq!(s.last_latency_ms, 200);
    }

    #[tokio::test]
    async fn last_latency_ignores_failures() {
        let h = ModelHealth::new();
        h.record_success(ProviderKind::Mock, "m", ms(100)).await;
        h.record_failure(ProviderKind::Mock, "m").await;
        let s = h.snapshot(ProviderKind::Mock, "m").await;
        assert_eq!(s.last_latency_ms, 100);
    }

    #[tokio::test]
    async fn circuit_trips_after_consecutive_failures() {
        let h = ModelHealth::new();
        for _ in 0..(TRIP_CONSECUTIVE_FAILURES - 1) {
            h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        }
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::Closed
        );
        h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::Open
        );
    }

    #[tokio::test]
    async fn success_resets_consecutive_failures() {
        let h = ModelHealth::new();
        for _ in 0..(TRIP_CONSECUTIVE_FAILURES - 1) {
            h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        }
        h.record_success(ProviderKind::Cloud, "gpt-4o", ms(100))
            .await;
        let s = h.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.consecutive_failures, 0);
        assert_eq!(s.circuit, CircuitState::Closed);
    }

    #[test]
    fn resolve_circuit_moves_to_half_open_after_cooldown() {
        let now = Instant::now();
        let mut entry = Entry::new(now);
        entry.circuit = CircuitState::Open;
        entry.opened_at = Some(now - OPEN_COOLDOWN - Duration::from_secs(1));
        resolve_circuit(&mut entry, now);
        assert_eq!(entry.circuit, CircuitState::HalfOpen);
        assert_eq!(entry.half_open_successes, 0);
    }

    #[test]
    fn resolve_circuit_stays_open_during_cooldown() {
        let now = Instant::now();
        let mut entry = Entry::new(now);
        entry.circuit = CircuitState::Open;
        entry.opened_at = Some(now);
        resolve_circuit(&mut entry, now);
        assert_eq!(entry.circuit, CircuitState::Open);
    }

    #[test]
    fn resolve_circuit_heals_open_without_opened_at() {
        // An Open circuit with no `opened_at` is a bug; close it.
        let now = Instant::now();
        let mut entry = Entry::new(now);
        entry.circuit = CircuitState::Open;
        entry.opened_at = None;
        resolve_circuit(&mut entry, now);
        assert_eq!(entry.circuit, CircuitState::Closed);
    }

    #[tokio::test]
    async fn permits_is_false_when_open() {
        let h = ModelHealth::new();
        for _ in 0..TRIP_CONSECUTIVE_FAILURES {
            h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        }
        assert!(!h.permits(ProviderKind::Cloud, "gpt-4o").await);
    }

    #[tokio::test]
    async fn best_of_prefers_higher_score() {
        let h = ModelHealth::new();
        for _ in 0..20 {
            h.record_success(ProviderKind::Cloud, "good", ms(100)).await;
        }
        for _ in 0..10 {
            h.record_failure(ProviderKind::Cloud, "bad").await;
        }
        for _ in 0..2 {
            h.record_success(ProviderKind::Cloud, "bad", ms(5_000))
                .await;
        }

        let candidates = vec![
            HealthKey::new(ProviderKind::Cloud, "good"),
            HealthKey::new(ProviderKind::Cloud, "bad"),
        ];
        let (k, _) = h.best_of(&candidates).await.unwrap();
        assert_eq!(k.provider, ProviderKind::Cloud);
        assert_eq!(k.model_id, "good");
    }

    #[tokio::test]
    async fn best_of_neutral_for_unknown() {
        let h = ModelHealth::new();
        let candidates = vec![HealthKey::new(ProviderKind::Mock, "unknown")];
        let (k, s) = h.best_of(&candidates).await.unwrap();
        assert_eq!(k.provider, ProviderKind::Mock);
        assert_eq!(s.score, NEUTRAL_SCORE);
    }

    #[tokio::test]
    async fn best_of_empty_returns_none() {
        let h = ModelHealth::new();
        assert!(h.best_of(&[]).await.is_none());
    }

    #[tokio::test]
    async fn best_of_ties_break_by_key() {
        let h = ModelHealth::new();
        let candidates = vec![
            HealthKey::new(ProviderKind::Cloud, "b"),
            HealthKey::new(ProviderKind::Cloud, "a"),
        ];
        let (k, _) = h.best_of(&candidates).await.unwrap();
        assert_eq!(k.model_id, "a");
    }

    #[tokio::test]
    async fn reset_closes_circuit() {
        let h = ModelHealth::new();
        for _ in 0..TRIP_CONSECUTIVE_FAILURES {
            h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        }
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::Open
        );
        h.reset(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::Closed
        );
        let s = h.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.samples, 0);
    }

    #[tokio::test]
    async fn reset_cleans_lru_index() {
        // Regression: the old `reset` left a stale LRU entry, so
        // repeated resets grew the index without bound.
        let h = ModelHealth::new();
        for _ in 0..100 {
            h.record_success(ProviderKind::Mock, "m", ms(10)).await;
            h.reset(ProviderKind::Mock, "m").await;
        }
        // The LRU index must have exactly one entry for this key.
        let g = h.inner.lock().await;
        assert_eq!(g.entries.len(), 1);
        assert_eq!(g.lru.len(), 1);
    }

    #[tokio::test]
    async fn clear_removes_everything() {
        let h = ModelHealth::new();
        h.record_success(ProviderKind::Mock, "m", ms(10)).await;
        h.clear().await;
        assert!(h.is_empty().await);
    }

    #[tokio::test]
    async fn evicts_least_recently_touched() {
        let h = ModelHealth::new();
        for i in 0..(MAX_KEYS + 5) {
            h.record_success(ProviderKind::Mock, &format!("m{i}"), ms(10))
                .await;
        }
        assert!(h.len().await <= MAX_KEYS);
        // The oldest (m0) should have been evicted.
        let s = h.snapshot(ProviderKind::Mock, "m0").await;
        assert_eq!(s.samples, 0);
    }

    #[tokio::test]
    async fn lru_eviction_preserves_recently_touched() {
        // Regression: the old O(n) eviction could evict a recently
        // touched entry if the scan order disagreed. The LRU index
        // guarantees the least-recently-touched is evicted.
        let h = ModelHealth::new();
        for i in 0..(MAX_KEYS - 1) {
            h.record_success(ProviderKind::Mock, &format!("m{i}"), ms(10))
                .await;
        }
        // Touch m0 to make it the most-recently-used.
        h.record_success(ProviderKind::Mock, "m0", ms(10)).await;
        // Insert two more, forcing one eviction.
        h.record_success(ProviderKind::Mock, "new1", ms(10)).await;
        h.record_success(ProviderKind::Mock, "new2", ms(10)).await;
        // m0 must still exist.
        let s = h.snapshot(ProviderKind::Mock, "m0").await;
        assert!(s.samples > 0, "m0 was evicted despite recent touch");
    }

    #[tokio::test]
    async fn snapshot_ratios_are_correct() {
        let h = ModelHealth::new();
        for _ in 0..8 {
            h.record_success(ProviderKind::Mock, "m", ms(100)).await;
        }
        for _ in 0..2 {
            h.record_failure(ProviderKind::Mock, "m").await;
        }
        let s = h.snapshot(ProviderKind::Mock, "m").await;
        assert_eq!(s.samples, 10);
        assert_eq!(s.successes, 8);
        assert_eq!(s.failures, 2);
        assert!((s.success_ratio - 0.8).abs() < 1e-6);
        assert!(!s.warming_up);
    }

    #[tokio::test]
    async fn snapshot_is_healthy_requires_closed_and_high_score() {
        let h = ModelHealth::new();
        for _ in 0..20 {
            h.record_success(ProviderKind::Mock, "m", ms(100)).await;
        }
        let s = h.snapshot(ProviderKind::Mock, "m").await;
        assert!(s.is_healthy());
    }

    #[tokio::test]
    async fn same_inputs_produce_same_score() {
        let h1 = ModelHealth::new();
        let h2 = ModelHealth::new();
        for _ in 0..10 {
            h1.record_success(ProviderKind::Cloud, "x", ms(200)).await;
            h2.record_success(ProviderKind::Cloud, "x", ms(200)).await;
        }
        let s1 = h1.snapshot(ProviderKind::Cloud, "x").await;
        let s2 = h2.snapshot(ProviderKind::Cloud, "x").await;
        assert_eq!(s1.score, s2.score);
        assert_eq!(s1.samples, s2.samples);
    }

    #[tokio::test]
    async fn render_contains_pairs() {
        let h = ModelHealth::new();
        h.record_success(ProviderKind::Cloud, "gpt-4o", ms(100))
            .await;
        let s = h.render().await;
        assert!(s.contains("model health"));
        assert!(s.contains("cloud:gpt-4o"));
    }

    #[tokio::test]
    async fn render_empty_message() {
        let h = ModelHealth::new();
        assert!(h.render().await.contains("no tracked pairs"));
    }

    #[test]
    fn percentile_bounds() {
        let v = vec![10, 20, 30, 40, 50];
        assert_eq!(percentile(&v, 0.0), 10);
        assert_eq!(percentile(&v, 1.0), 50);
        assert_eq!(percentile(&v, 0.5), 30);
    }

    #[test]
    fn percentile_empty() {
        assert_eq!(percentile(&[], 0.5), 0);
    }

    #[test]
    fn percentile_single() {
        assert_eq!(percentile(&[42], 0.99), 42);
    }

    #[test]
    fn percentile_nan_q_falls_back_to_median() {
        assert_eq!(percentile(&[10, 20, 30], f64::NAN), 20);
    }

    #[test]
    fn wilson_zero_samples() {
        assert_eq!(wilson_lower_bound(0, 0, 1.96), 0.0);
    }

    #[test]
    fn wilson_single_success_is_conservative() {
        let w = wilson_lower_bound(1, 1, 1.96);
        assert!(w < 0.3);
    }

    #[test]
    fn wilson_many_successes_is_high() {
        let w = wilson_lower_bound(900, 1000, 1.96);
        // Exact Wilson(900/1000) ≈ 0.87984. The bound documents the
        // true value (verified term-by-term against the formula),
        // not a rounded guess: 0.88 is just above it.
        assert!(w > 0.879);
        assert!(w < 0.881);
    }

    #[test]
    fn wilson_zero_successes_is_zero() {
        assert_eq!(wilson_lower_bound(0, 10, 1.96), 0.0);
    }

    #[test]
    fn wilson_handles_nan_z() {
        let w = wilson_lower_bound(1, 1, f64::NAN);
        assert!(w.is_finite());
    }

    #[test]
    fn normalize_latency_bounds() {
        assert_eq!(normalize_latency(100), 1.0);
        assert_eq!(normalize_latency(100_000), 0.0);
        let mid = normalize_latency((LATENCY_FAST_MS + LATENCY_SLOW_MS) / 2);
        assert!(mid > 0.4 && mid < 0.6);
    }

    #[test]
    fn weights_sum_to_one() {
        let total = WEIGHT_SUCCESS + WEIGHT_LATENCY + WEIGHT_CIRCUIT;
        assert!((total - 1.0).abs() < 1e-6);
    }

    #[tokio::test]
    async fn concurrent_updates_are_safe() {
        let h = Arc::new(ModelHealth::new());
        let mut handles = Vec::new();
        for _ in 0..16 {
            let h = h.clone();
            handles.push(tokio::spawn(async move {
                for _ in 0..50 {
                    h.record_success(ProviderKind::Mock, "m", ms(10)).await;
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        let s = h.snapshot(ProviderKind::Mock, "m").await;
        assert_eq!(s.samples, MAX_SAMPLES);
        assert_eq!(s.total_calls, 800);
    }

    #[tokio::test]
    async fn half_open_closes_after_enough_successes() {
        // Trip the circuit.
        let h = ModelHealth::new();
        for _ in 0..TRIP_CONSECUTIVE_FAILURES {
            h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        }
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::Open
        );

        // Force HalfOpen by manipulating the entry directly. In the
        // real system, `OPEN_COOLDOWN` would elapse.
        {
            let mut g = h.inner.lock().await;
            let key = HealthKey::new(ProviderKind::Cloud, "gpt-4o");
            if let Some(e) = g.entries.get_mut(&key) {
                e.opened_at = Some(Instant::now() - OPEN_COOLDOWN - Duration::from_secs(1));
            }
        }
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::HalfOpen
        );

        // Two successful probes close the circuit.
        for _ in 0..HALF_OPEN_SUCCESSES_TO_CLOSE {
            h.record_success(ProviderKind::Cloud, "gpt-4o", ms(100))
                .await;
        }
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::Closed
        );
    }

    #[tokio::test]
    async fn half_open_reopens_on_failure() {
        let h = ModelHealth::new();
        for _ in 0..TRIP_CONSECUTIVE_FAILURES {
            h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        }
        {
            let mut g = h.inner.lock().await;
            let key = HealthKey::new(ProviderKind::Cloud, "gpt-4o");
            if let Some(e) = g.entries.get_mut(&key) {
                e.opened_at = Some(Instant::now() - OPEN_COOLDOWN - Duration::from_secs(1));
            }
        }
        // HalfOpen; now fail.
        h.record_failure(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(
            h.circuit_state(ProviderKind::Cloud, "gpt-4o").await,
            CircuitState::Open
        );
    }

    #[tokio::test]
    async fn all_prunes_before_snapshot() {
        // Regression: `all()` used to build snapshots from raw
        // samples, so expired ones were still counted.
        let h = ModelHealth::new();
        h.record_success(ProviderKind::Mock, "m", ms(10)).await;
        // Manually age the sample.
        {
            let mut g = h.inner.lock().await;
            let key = HealthKey::new(ProviderKind::Mock, "m");
            if let Some(e) = g.entries.get_mut(&key) {
                if let Some(s) = e.samples.front_mut() {
                    s.at = Instant::now() - MAX_SAMPLE_AGE - Duration::from_secs(1);
                }
            }
        }
        let all = h.all().await;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].samples, 0, "expired sample must be pruned");
    }
}
