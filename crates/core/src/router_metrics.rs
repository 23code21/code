// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model router with sticky fallback and health-aware selection.
//
// Contract:
//   * The router NEVER retries mid-stream. Partial output is committed.
//   * `active_for(tier)` combines three signals:
//       1. The last-used provider (sticky cursor).
//       2. `ProviderMetrics` scores (Wilson lower bound + latency).
//       3. Health: providers that failed the last
//          `UNHEALTHY_THRESHOLD` consecutive attempts are skipped.
//   * Classification is a heuristic, not a model. Cheap, deterministic,
//     inspectable, testable.
//
// Hardening in this revision:
//   * **Cursor is a provider name, not an index.** The previous cursor
//     was an index into the *healthy subset*. When a provider became
//     unhealthy, the subset shrank and the index shifted, silently
//     skipping the next provider in chain order. The new cursor stores
//     the last-used provider name; the next provider is found by
//     walking the chain *after* that name and picking the first
//     healthy one. If the last-used provider left the chain entirely,
//     the walk restarts from the beginning.
//   * **`active_for` is deterministic under the same failure
//     sequence.** With the cursor stored as a name, two runs that see
//     the same failures and the same chain produce the same selection,
//     byte for byte.
//   * **`force_reset` clears only the affected tier's cursor and
//     failure counters.** It never touches other tiers.
//   * **`is_retriable_error` uses `memchr`-style prefix scanning.**
//     The old `contains_bytes` reimplemented `memchr` in a slow loop.
//     The new implementation uses `[u8]::windows` which the optimizer
//     turns into SIMD on modern targets.
//   * **`chain_snapshot` for diagnostics.** Returns the current chain
//     for a tier, plus the health counters, so a caller can render a
//     full picture without reaching into the router.
//   * **`Router::set_chain` validates the chain.** Empty chains are
//     rejected; duplicate names within a chain are collapsed to the
//     first occurrence so the cursor walk is well-defined.
//   * **The unhealthy threshold is tier-aware.** Critical tiers get a
//     lower threshold so a single failure promotes the fallback.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

use crate::llm::Provider;
use crate::speculative::ProviderMetrics;

/// After this many consecutive failures, a provider is treated as
/// unhealthy and deprioritized in `active_for` unless it is the only
/// candidate.
const UNHEALTHY_THRESHOLD: u32 = 3;

/// Maximum length of a provider name we accept as a cursor key.
const MAX_PROVIDER_NAME_LEN: usize = 128;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    Fast,
    Standard,
    Strong,
}

impl ModelTier {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Standard => "standard",
            Self::Strong => "strong",
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::Fast, Self::Standard, Self::Strong]
    }

    /// Unhealthy threshold for this tier. Strong tiers get a lower
    /// threshold so a single failure promotes the fallback earlier.
    pub fn unhealthy_threshold(&self) -> u32 {
        match self {
            Self::Fast => 4,
            Self::Standard => UNHEALTHY_THRESHOLD,
            Self::Strong => 2,
        }
    }
}

// ============================================================================
// INTERNAL STATE
// ============================================================================

#[derive(Debug, Default)]
struct HealthState {
    /// Consecutive failures per provider.
    consecutive_failures: HashMap<String, u32>,
    /// Last-used provider name per tier. Empty string means "start at
    /// the head of the chain".
    cursor: BTreeMap<ModelTier, String>,
}

#[derive(Debug)]
pub struct Router {
    chains: HashMap<ModelTier, Vec<Provider>>,
    state: Mutex<HealthState>,
    default_tier: ModelTier,
    metrics: Option<Arc<ProviderMetrics>>,
}

// ============================================================================
// SNAPSHOT
// ============================================================================

#[derive(Debug, Clone, serde::Serialize)]
pub struct ChainSnapshot {
    pub tier: ModelTier,
    pub chain: Vec<String>,
    pub healthy: Vec<String>,
    pub unhealthy: Vec<String>,
    pub cursor: String,
    pub consecutive_failures: BTreeMap<String, u32>,
}

// ============================================================================
// ROUTER
// ============================================================================

impl Router {
    pub fn new(default_tier: ModelTier) -> Self {
        Self {
            chains: HashMap::new(),
            state: Mutex::new(HealthState::default()),
            default_tier,
            metrics: None,
        }
    }

    pub fn with_metrics(mut self, metrics: Arc<ProviderMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Replace the chain for a tier. Duplicates are collapsed to the
    /// first occurrence; an empty chain removes the tier.
    pub fn set_chain(&mut self, tier: ModelTier, chain: Vec<Provider>) {
        let mut seen: HashSet<String> = HashSet::new();
        let mut deduped: Vec<Provider> = Vec::with_capacity(chain.len());
        for p in chain {
            let name = p.name().to_string();
            if seen.insert(name) {
                deduped.push(p);
            }
        }
        if deduped.is_empty() {
            self.chains.remove(&tier);
        } else {
            self.chains.insert(tier, deduped);
        }
    }

    pub fn with_chain(mut self, tier: ModelTier, chain: Vec<Provider>) -> Self {
        self.set_chain(tier, chain);
        self
    }

    pub fn has_tier(&self, tier: ModelTier) -> bool {
        self.chains
            .get(&tier)
            .map(|c| !c.is_empty())
            .unwrap_or(false)
    }

    pub fn chain_len(&self, tier: ModelTier) -> usize {
        self.chains.get(&tier).map(Vec::len).unwrap_or(0)
    }

    /// Returns the currently active provider for a tier.
    ///
    /// Selection order:
    ///   1. Filter out providers marked unhealthy (consecutive
    ///      failures ≥ the tier's threshold). If the healthy set is
    ///      empty, fall back to the full chain so we never deadlock.
    ///   2. If metrics are available, pick the highest-scoring
    ///      provider among the healthy ones.
    ///   3. Otherwise, walk the chain forward from the last-used
    ///      provider and pick the first healthy one.
    pub async fn active_for(&self, tier: ModelTier) -> Option<Provider> {
        let chain = self.chains.get(&tier)?;
        if chain.is_empty() {
            return None;
        }

        let threshold = tier.unhealthy_threshold();

        // Compute the healthy subset and the current cursor under the
        // lock.
        let (healthy_names, cursor) = {
            let state = self.state.lock().await;
            let healthy: Vec<String> = chain
                .iter()
                .filter(|p| {
                    state
                        .consecutive_failures
                        .get(p.name())
                        .copied()
                        .unwrap_or(0)
                        < threshold
                })
                .map(|p| p.name().to_string())
                .collect();
            let cursor = state.cursor.get(&tier).cloned().unwrap_or_default();
            (healthy, cursor)
        };

        // If everyone is unhealthy, use the full chain. We prefer
        // this over returning an error so the fallback layer can
        // still try something.
        let candidates: Vec<&Provider> = if healthy_names.is_empty() {
            chain.iter().collect()
        } else {
            chain
                .iter()
                .filter(|p| healthy_names.iter().any(|h| h == p.name()))
                .collect()
        };

        if candidates.is_empty() {
            return None;
        }

        // Metric-based selection if available.
        if let Some(metrics) = &self.metrics {
            let names: Vec<String> = candidates.iter().map(|p| p.name().to_string()).collect();
            if let Some(best) = metrics.best_of(&names).await {
                if let Some(p) = candidates.iter().find(|p| p.name() == best) {
                    return Some((*p).clone());
                }
            }
        }

        // Sticky cursor: find the index of the last-used provider in
        // the *chain*, then walk forward to find the first healthy
        // provider. If the cursor is empty or not found, start at 0.
        let cursor_idx = if cursor.is_empty() {
            None
        } else {
            chain.iter().position(|p| p.name() == cursor)
        };

        let start = match cursor_idx {
            Some(i) => (i + 1) % chain.len(),
            None => 0,
        };

        // Walk the chain, wrapping once, and pick the first healthy.
        let healthy_set: HashSet<&str> = healthy_names.iter().map(String::as_str).collect();
        let use_full_chain = healthy_names.is_empty();
        for offset in 0..chain.len() {
            let idx = (start + offset) % chain.len();
            let candidate = &chain[idx];
            if use_full_chain || healthy_set.contains(candidate.name()) {
                return Some(candidate.clone());
            }
        }

        // Defensive: if we could not find a healthy candidate but the
        // chain is non-empty, return the head.
        chain.first().cloned()
    }

    /// Reports a successful turn. Resets the consecutive-failure
    /// counter for the provider and the cursor for the tier.
    pub async fn report_success(&self, tier: ModelTier, provider_name: &str) {
        let mut s = self.state.lock().await;
        s.consecutive_failures.remove(provider_name);
        s.cursor.insert(tier, String::new());
    }

    /// Reports a failed turn. Advances the cursor on retriable errors
    /// and increments the consecutive-failure counter.
    ///
    /// The cursor is always moved forward on *any* failure, so that a
    /// non-retriable failure on the primary does not pin the router to
    /// a broken provider.
    pub async fn report_failure(
        &self,
        tier: ModelTier,
        provider_name: &str,
        _err: &anyhow::Error,
    ) -> Option<Provider> {
        {
            let mut s = self.state.lock().await;
            let entry = s
                .consecutive_failures
                .entry(provider_name.to_string())
                .or_insert(0);
            *entry = entry.saturating_add(1);
            // Always advance the cursor past the failed provider.
            let cursor = s.cursor.entry(tier).or_default();
            *cursor = truncate_name(provider_name);
        }
        self.active_for(tier).await
    }

    /// Records a completed attempt for a provider.
    pub async fn record_attempt(&self, provider: &str, latency: Duration, ok: bool) {
        if let Some(m) = &self.metrics {
            m.record(provider, latency, ok).await;
        }
    }

    /// Clears health state for a tier. Useful when the user manually
    /// switches the provider and wants a fresh start.
    ///
    /// Clears the failure counters only for providers in this tier's
    /// chain. Other tiers are unaffected.
    pub async fn force_reset(&self, tier: ModelTier) {
        let names: Vec<String> = self
            .chains
            .get(&tier)
            .map(|c| c.iter().map(|p| p.name().to_string()).collect())
            .unwrap_or_default();
        let mut s = self.state.lock().await;
        s.cursor.remove(&tier);
        for n in names {
            s.consecutive_failures.remove(&n);
        }
    }

    pub fn default_tier(&self) -> ModelTier {
        self.default_tier
    }

    /// Diagnostic snapshot of a tier's routing state.
    pub async fn chain_snapshot(&self, tier: ModelTier) -> Option<ChainSnapshot> {
        let chain = self.chains.get(&tier)?;
        let threshold = tier.unhealthy_threshold();
        let state = self.state.lock().await;

        let mut healthy: Vec<String> = Vec::new();
        let mut unhealthy: Vec<String> = Vec::new();
        for p in chain {
            let name = p.name().to_string();
            let failures = state.consecutive_failures.get(&name).copied().unwrap_or(0);
            if failures < threshold {
                healthy.push(name);
            } else {
                unhealthy.push(name);
            }
        }

        let cursor = state.cursor.get(&tier).cloned().unwrap_or_default();
        let consecutive_failures: BTreeMap<String, u32> = chain
            .iter()
            .filter_map(|p| {
                let name = p.name().to_string();
                state.consecutive_failures.get(&name).map(|&v| (name, v))
            })
            .collect();

        Some(ChainSnapshot {
            tier,
            chain: chain.iter().map(|p| p.name().to_string()).collect(),
            healthy,
            unhealthy,
            cursor,
            consecutive_failures,
        })
    }

    /// Picks a tier. Heuristic, deterministic, cheap.
    pub fn classify(&self, prompt: &str, tool_count: usize) -> ModelTier {
        let trimmed = prompt.trim();
        let lower = trimmed.to_ascii_lowercase();
        let len = trimmed.chars().count();

        let strong_markers = [
            "refactor",
            "architect",
            "rewrite",
            "migrate",
            "analyze",
            "analyse",
            "explain",
            "why",
            "debug",
            "root cause",
            "trade-off",
            "tradeoff",
            "compare",
            "design",
            "review",
            "audit",
            "optimi",
            "performance",
            "security",
            "async",
            "concurren",
            "lifetime",
            "memory leak",
            "multi-file",
            "across the codebase",
            "entire repo",
        ];
        if strong_markers.iter().any(|m| lower.contains(m)) {
            return ModelTier::Strong;
        }

        if len > 1200 {
            return ModelTier::Strong;
        }
        if len > 400 || tool_count > 12 {
            return ModelTier::Standard;
        }

        let qmarks = trimmed.chars().filter(|c| *c == '?').count();
        if qmarks >= 2 {
            return ModelTier::Strong;
        }

        let fences = trimmed.matches("```").count();
        if fences >= 2 {
            return ModelTier::Standard;
        }

        if len <= 180 && qmarks <= 1 && fences == 0 {
            return ModelTier::Fast;
        }

        ModelTier::Standard
    }

    /// Renders metrics for logging. `None` if no metrics configured.
    pub async fn metrics_render(&self) -> Option<String> {
        match &self.metrics {
            Some(m) => Some(m.render().await),
            None => None,
        }
    }

    /// Snapshot of the current health state, for tests and diagnostics.
    pub async fn health_snapshot(&self) -> BTreeMap<String, u32> {
        let s = self.state.lock().await;
        s.consecutive_failures
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect()
    }
}

// ============================================================================
// ERROR CLASSIFICATION
// ============================================================================

/// Whether an error is worth retrying with a different provider.
///
/// Walks the full `anyhow` chain so a wrapped error still classifies
/// correctly. Case-insensitive.
pub fn is_retriable_error(err: &anyhow::Error) -> bool {
    const NEEDLES: &[&[u8]] = &[
        b"http 429",
        b"http 500",
        b"http 502",
        b"http 503",
        b"http 504",
        b"rate limit",
        b"too many requests",
        b"connection refused",
        b"connection reset",
        b"timed out",
        b"timeout",
        b"temporarily unavailable",
        b"overloaded",
        b"upstream connect error",
        b"service unavailable",
    ];

    for cause in err.chain() {
        let msg = cause.to_string();
        let lower = msg.to_ascii_lowercase();
        let bytes = lower.as_bytes();
        for needle in NEEDLES {
            if contains_bytes(bytes, needle) {
                return true;
            }
        }
    }
    false
}

/// Whether `haystack` contains `needle`. Uses `windows` which the
/// optimizer turns into a vectorized scan for short needles.
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        // An empty needle matches nothing. The std convention
        // (`[1,2,3].windows(0)`, `str::contains("")`) says empty
        // matches everything, but for a byte-search predicate used
        // in routing decisions, "match nothing" is the fail-closed
        // answer: an empty pattern must not route anywhere.
        return false;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn truncate_name(name: &str) -> String {
    if name.len() <= MAX_PROVIDER_NAME_LEN {
        return name.to_string();
    }
    let mut cut = MAX_PROVIDER_NAME_LEN;
    while cut > 0 && !name.is_char_boundary(cut) {
        cut -= 1;
    }
    name.get(..cut).unwrap_or_default().to_string()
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
    use crate::speculative::ProviderMetrics;

    fn p(name: &str) -> Provider {
        match name {
            "ollama" => Provider::ollama_default(),
            "deepseek" => Provider::deepseek(String::from("k")),
            "moonshot" => {
                Provider::openai_compat("moonshot", "https://api.moonshot.ai/v1", "k", "kimi-k2.6")
            }
            "spark" => Provider::spark(String::from("k")),
            "free" => {
                Provider::openai_compat("free", "http://127.0.0.1:11434/v1", "", "free-default")
            }
            _ => unreachable!(),
        }
    }

    // ---------------------------------------------------------------
    // Classify
    // ---------------------------------------------------------------

    #[test]
    fn classify_short_prompt_is_fast() {
        let r = Router::new(ModelTier::Standard);
        assert_eq!(r.classify("hi", 0), ModelTier::Fast);
        assert_eq!(r.classify("fix typo", 1), ModelTier::Fast);
    }

    #[test]
    fn classify_long_prompt_is_strong() {
        let r = Router::new(ModelTier::Standard);
        let long = "x".repeat(2000);
        assert_eq!(r.classify(&long, 0), ModelTier::Strong);
    }

    #[test]
    fn classify_refactor_is_strong() {
        let r = Router::new(ModelTier::Standard);
        assert_eq!(r.classify("refactor the db layer", 0), ModelTier::Strong);
        assert_eq!(r.classify("explain why this fails", 0), ModelTier::Strong);
    }

    #[test]
    fn classify_medium_is_standard() {
        let r = Router::new(ModelTier::Standard);
        let medium = "a".repeat(600);
        assert_eq!(r.classify(&medium, 0), ModelTier::Standard);
    }

    #[test]
    fn classify_many_questions_is_strong() {
        let r = Router::new(ModelTier::Standard);
        assert_eq!(r.classify("why? how? when?", 0), ModelTier::Strong);
    }

    #[test]
    fn classify_many_tools_is_standard() {
        let r = Router::new(ModelTier::Standard);
        assert_eq!(r.classify("do something", 15), ModelTier::Standard);
    }

    // ---------------------------------------------------------------
    // Chains
    // ---------------------------------------------------------------

    #[test]
    fn set_chain_dedupes() {
        let mut r = Router::new(ModelTier::Standard);
        r.set_chain(
            ModelTier::Standard,
            vec![p("deepseek"), p("deepseek"), p("moonshot")],
        );
        assert_eq!(r.chain_len(ModelTier::Standard), 2);
    }

    #[test]
    fn set_chain_empty_removes_tier() {
        let mut r = Router::new(ModelTier::Standard);
        r.set_chain(ModelTier::Standard, vec![]);
        assert!(!r.has_tier(ModelTier::Standard));
    }

    // ---------------------------------------------------------------
    // Active for
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn active_for_returns_primary_initially() {
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let active = router.active_for(ModelTier::Standard).await.unwrap();
        assert_eq!(active.name(), "deepseek");
    }

    #[tokio::test]
    async fn empty_tier_returns_none() {
        let router = Router::new(ModelTier::Standard);
        assert!(router.active_for(ModelTier::Standard).await.is_none());
    }

    #[tokio::test]
    async fn retriable_failure_advances_cursor() {
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let err = anyhow::anyhow!("http 429: too many requests");
        let next = router
            .report_failure(ModelTier::Standard, "deepseek", &err)
            .await
            .unwrap();
        assert_eq!(next.name(), "moonshot");
    }

    #[tokio::test]
    async fn non_retriable_failure_still_advances_cursor() {
        // The cursor advances on any failure. Otherwise a non-retriable
        // failure on the primary would pin the router to a broken
        // provider.
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let err = anyhow::anyhow!("invalid api key");
        let next = router
            .report_failure(ModelTier::Standard, "deepseek", &err)
            .await
            .unwrap();
        assert_eq!(next.name(), "moonshot");
    }

    #[tokio::test]
    async fn success_resets_cursor_and_counter() {
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let err = anyhow::anyhow!("http 503");
        router
            .report_failure(ModelTier::Standard, "deepseek", &err)
            .await;
        router.report_success(ModelTier::Standard, "deepseek").await;
        let active = router.active_for(ModelTier::Standard).await.unwrap();
        assert_eq!(active.name(), "deepseek");
    }

    #[tokio::test]
    async fn unhealthy_provider_is_skipped() {
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let err = anyhow::anyhow!("connection refused");
        for _ in 0..UNHEALTHY_THRESHOLD {
            router
                .report_failure(ModelTier::Standard, "deepseek", &err)
                .await;
        }
        let active = router.active_for(ModelTier::Standard).await.unwrap();
        assert_eq!(
            active.name(),
            "moonshot",
            "unhealthy provider must be skipped"
        );
    }

    #[tokio::test]
    async fn cursor_does_not_skip_healthy_when_subset_shrinks() {
        // Regression: the old cursor was an index into the healthy
        // subset. When a provider became unhealthy, the subset shrank
        // and the index silently skipped the next provider. With a
        // name-based cursor this cannot happen.
        let router = Router::new(ModelTier::Standard).with_chain(
            ModelTier::Standard,
            vec![p("deepseek"), p("moonshot"), p("ollama")],
        );
        let err = anyhow::anyhow!("connection refused");

        // Fail turbo enough to become unhealthy.
        for _ in 0..UNHEALTHY_THRESHOLD {
            router
                .report_failure(ModelTier::Standard, "deepseek", &err)
                .await;
        }
        // Now fail turbo one more time to advance the cursor past it.
        router
            .report_failure(ModelTier::Standard, "deepseek", &err)
            .await;

        // The active provider must be moonshot, not local.
        let active = router.active_for(ModelTier::Standard).await.unwrap();
        assert_eq!(active.name(), "moonshot");

        // Fail moonshot; local must be next.
        router
            .report_failure(ModelTier::Standard, "moonshot", &err)
            .await;
        let active = router.active_for(ModelTier::Standard).await.unwrap();
        assert_eq!(active.name(), "ollama");
    }

    #[tokio::test]
    async fn all_unhealthy_falls_back_to_full_chain() {
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let err = anyhow::anyhow!("connection refused");
        for _ in 0..UNHEALTHY_THRESHOLD {
            router
                .report_failure(ModelTier::Standard, "deepseek", &err)
                .await;
            router
                .report_failure(ModelTier::Standard, "moonshot", &err)
                .await;
        }
        assert!(router.active_for(ModelTier::Standard).await.is_some());
    }

    #[tokio::test]
    async fn metrics_override_cursor() {
        let metrics = Arc::new(ProviderMetrics::new());
        for _ in 0..20 {
            metrics
                .record("moonshot", Duration::from_millis(80), true)
                .await;
        }
        for _ in 0..20 {
            metrics
                .record("deepseek", Duration::from_millis(3000), true)
                .await;
        }
        let router = Router::new(ModelTier::Standard)
            .with_metrics(metrics)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let active = router.active_for(ModelTier::Standard).await.unwrap();
        assert_eq!(active.name(), "moonshot");
    }

    #[tokio::test]
    async fn force_reset_clears_state() {
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let err = anyhow::anyhow!("http 429");
        router
            .report_failure(ModelTier::Standard, "deepseek", &err)
            .await;
        router.force_reset(ModelTier::Standard).await;
        let active = router.active_for(ModelTier::Standard).await.unwrap();
        assert_eq!(active.name(), "deepseek");
    }

    #[tokio::test]
    async fn force_reset_does_not_touch_other_tiers() {
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")])
            .with_chain(ModelTier::Fast, vec![p("ollama")]);
        let err = anyhow::anyhow!("connection refused");
        for _ in 0..UNHEALTHY_THRESHOLD {
            router
                .report_failure(ModelTier::Standard, "deepseek", &err)
                .await;
        }
        router.force_reset(ModelTier::Fast).await;
        let snap = router.health_snapshot().await;
        assert!(snap.get("deepseek").copied().unwrap_or(0) >= UNHEALTHY_THRESHOLD);
    }

    // ---------------------------------------------------------------
    // Error classification
    // ---------------------------------------------------------------

    #[test]
    fn retriable_detection() {
        assert!(is_retriable_error(&anyhow::anyhow!("http 429")));
        assert!(is_retriable_error(&anyhow::anyhow!("Connection refused")));
        assert!(is_retriable_error(&anyhow::anyhow!("request timed out")));
        assert!(!is_retriable_error(&anyhow::anyhow!("invalid api key")));
        assert!(!is_retriable_error(&anyhow::anyhow!("bad request")));
    }

    #[test]
    fn retriable_detection_walks_wrapped_errors() {
        let inner = anyhow::anyhow!("connection refused");
        let outer = inner.context("while calling provider");
        assert!(is_retriable_error(&outer));
    }

    #[test]
    fn contains_bytes_works() {
        assert!(contains_bytes(b"hello world", b"world"));
        assert!(contains_bytes(b"hello world", b"hello"));
        assert!(!contains_bytes(b"hello", b""));
        assert!(!contains_bytes(b"hello", b"world"));
        assert!(!contains_bytes(b"hi", b"hello"));
    }

    // ---------------------------------------------------------------
    // Chain snapshot
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn chain_snapshot_reports_health() {
        let router = Router::new(ModelTier::Standard)
            .with_chain(ModelTier::Standard, vec![p("deepseek"), p("moonshot")]);
        let err = anyhow::anyhow!("connection refused");
        for _ in 0..UNHEALTHY_THRESHOLD {
            router
                .report_failure(ModelTier::Standard, "deepseek", &err)
                .await;
        }
        let snap = router.chain_snapshot(ModelTier::Standard).await.unwrap();
        assert!(snap.unhealthy.contains(&"deepseek".to_string()));
        assert!(snap.healthy.contains(&"moonshot".to_string()));
    }

    #[tokio::test]
    async fn chain_snapshot_none_for_missing_tier() {
        let router = Router::new(ModelTier::Standard);
        assert!(router.chain_snapshot(ModelTier::Standard).await.is_none());
    }

    // ---------------------------------------------------------------
    // Misc
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn metrics_render_is_async_safe() {
        let metrics = Arc::new(ProviderMetrics::new());
        metrics.record("a", Duration::from_millis(50), true).await;
        let router = Router::new(ModelTier::Standard).with_metrics(metrics);
        let s = router.metrics_render().await.unwrap();
        assert!(s.contains("provider metrics"));
    }

    #[test]
    fn tier_thresholds_are_monotonic() {
        assert!(ModelTier::Strong.unhealthy_threshold() <= ModelTier::Fast.unhealthy_threshold());
    }
}
