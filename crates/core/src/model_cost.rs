// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Cost.
//
// Cumulative cost accounting for the Model Fabric. Every call that
// succeeds or fails contributes to a running total per
// `(provider, model)` and, when a caller supplies a label, per label.
// The module also projects future cost from observed token rates so a
// caller can decide whether a model is affordable before issuing a
// request.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops. Costs are in micro-USD
//      (`u64`). No float math on money.
//   3. All collections bounded. All strings byte-capped.
//   4. Determinism: given the same sequence of `record_*` calls, the
//      same snapshot is produced. Snapshots are sorted by key
//      ascending.
//   5. The tracker is `Send + Sync`. Mutation goes through a single
//      `Mutex`. Reads are cheap clones of the derived snapshot.
//   6. The tracker never invents a cost. A model with a zero
//      `CostProfile` accumulates zero cost. This is the correct
//      behaviour for local models.
//   7. Budgets are advisory. `budget_exceeded` returns true when the
//      accumulated cost passes the configured budget. The tracker
//      never refuses a call; it is the caller's decision whether to
//      stop.
//   8. Token counts are always recorded even when the cost is zero.
//      This lets a caller compute per-token averages and projections.
//   9. A `Label` is an opaque caller-supplied string. It is never
//      interpreted. It is used only for grouping.
//  10. Persistence is atomic (tmp + rename) and versioned.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;

use anyhow::{anyhow, Context, Result};

use crate::model_capabilities::ProviderKind;
use crate::model_fabric::{CostProfile, ModelRegistry};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version of the persisted ledger. v2 adds the patch
/// ledger (`patches`); v1 files are rejected by the version gate in
/// `load`, never silently misread.
pub const SCHEMA_VERSION: u32 = 2;

/// Maximum number of `(provider, model)` entries tracked.
pub const MAX_MODELS: usize = 4_096;

/// Maximum number of distinct labels tracked.
pub const MAX_LABELS: usize = 4_096;

/// Maximum length of a label string.
pub const MAX_LABEL_LEN: usize = 128;

/// Maximum length of a model id inside a tracker key.
pub const MAX_MODEL_ID_LEN: usize = 256;

/// Default budget. Zero means unlimited.
pub const DEFAULT_BUDGET_MICROS: u64 = 0;

/// A warning threshold as a fraction of the budget. When the tracker
/// passes this fraction, `is_near_budget` returns true.
pub const NEAR_BUDGET_FRACTION: f64 = 0.85;

/// Hard cap on any single reported cost. Beyond this, the value is
/// clamped. 10 billion USD is far above any realistic single-run cost
/// but below `u64::MAX`, leaving headroom for saturating addition.
pub const HARD_MAX_COST_MICROS: u64 = 10_000_000_000_000_000;

// ============================================================================
// KEY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CostKey {
    pub provider: ProviderKind,
    pub model_id: String,
}

impl CostKey {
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
// RECORD
// ============================================================================

#[derive(Debug, Clone, Copy, Default)]
struct ModelRecord {
    calls: u64,
    failures: u64,
    input_tokens: u64,
    output_tokens: u64,
    cached_read_tokens: u64,
    cached_write_tokens: u64,
    cost_micros: u64,
}

impl ModelRecord {
    fn add(&mut self, other: &Self) {
        self.calls = self.calls.saturating_add(other.calls);
        self.failures = self.failures.saturating_add(other.failures);
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cached_read_tokens = self
            .cached_read_tokens
            .saturating_add(other.cached_read_tokens);
        self.cached_write_tokens = self
            .cached_write_tokens
            .saturating_add(other.cached_write_tokens);
        self.cost_micros = self.cost_micros.saturating_add(other.cost_micros);
    }
}

// ============================================================================
// PATCH OUTCOME (cost per ACCEPTED patch, not per request)
// ============================================================================
//
// A "successful call" is not an accepted patch: a model can produce
// fluent, billed output that the verification pipeline rejects. The
// patch ledger attributes a patch's accumulated cost to the producing
// model exactly once, when the accept/reject verdict is known. The
// headline metric is `cost_per_accepted_patch_micros`: total patch
// cost divided by accepted patches, 0 when none was accepted.

#[derive(Debug, Clone, Copy, Default)]
struct PatchRecord {
    patches: u64,
    accepted: u64,
    cost_micros: u64,
}

impl PatchRecord {
    fn add(&mut self, other: &Self) {
        self.patches = self.patches.saturating_add(other.patches);
        self.accepted = self.accepted.saturating_add(other.accepted);
        self.cost_micros = self.cost_micros.saturating_add(other.cost_micros);
    }
}

/// Per-model patch ledger snapshot.
#[derive(Debug, Clone)]
pub struct PatchSnapshot {
    pub key: CostKey,
    pub patches: u64,
    pub accepted: u64,
    pub cost_micros: u64,
}

impl PatchSnapshot {
    pub fn acceptance_rate(&self) -> f32 {
        if self.patches == 0 {
            return 1.0;
        }
        {
            #[allow(clippy::cast_possible_truncation)]
            let v = ((self.accepted as f64 / self.patches as f64).clamp(0.0, 1.0))
                .clamp(f32::MIN as f64, f32::MAX as f64) as f32;
            v
        }
    }

    /// Average cost per accepted patch. Returns 0 when no patch was
    /// accepted — "no evidence", never a fabricated average.
    pub fn cost_per_accepted_patch_micros(&self) -> u64 {
        if self.accepted == 0 {
            return 0;
        }
        self.cost_micros / self.accepted
    }
}

// ============================================================================
// SNAPSHOT
// ============================================================================

#[derive(Debug, Clone)]
pub struct CostSnapshot {
    pub key: CostKey,
    pub calls: u64,
    pub failures: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_read_tokens: u64,
    pub cached_write_tokens: u64,
    pub cost_micros: u64,
}

impl CostSnapshot {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cached_read_tokens)
            .saturating_add(self.cached_write_tokens)
    }

    pub fn success_rate(&self) -> f32 {
        if self.calls == 0 {
            return 1.0;
        }
        let ok = self.calls.saturating_sub(self.failures);
        {
            #[allow(clippy::cast_possible_truncation)]
            let v = ((ok as f64 / self.calls as f64).clamp(0.0, 1.0)).clamp(f32::MIN as f64, f32::MAX as f64) as f32;
            v
        }
    }

    /// Average cost per successful call. Returns 0 when there are no
    /// successful calls.
    pub fn cost_per_success_micros(&self) -> u64 {
        let successes = self.calls.saturating_sub(self.failures);
        if successes == 0 {
            return 0;
        }
        self.cost_micros / successes
    }

    /// Average cost per 1k tokens.
    pub fn cost_per_1k_tokens_micros(&self) -> u64 {
        let total = self.total_tokens();
        if total == 0 {
            return 0;
        }
        self.cost_micros.saturating_mul(1_000) / total
    }
}

// ============================================================================
// LABEL SNAPSHOT
// ============================================================================

#[derive(Debug, Clone)]
pub struct LabelSnapshot {
    pub label: String,
    pub calls: u64,
    pub cost_micros: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

// ============================================================================
// CANONICAL PRICE FUNCTION (P2 §5.3)
// ============================================================================
//
// One price truth for the agent's cost counters.

/// Resolve a run's cost from the model-fabric registry.
///
/// The returned closure takes
/// `(provider, model, input_tokens, output_tokens,
/// cached_read_tokens, cached_write_tokens)` and returns micro-USD.
///
/// One price truth: the descriptor's `CostProfile::cost_for`, the
/// same function `ModelCost::record_success` uses. An unknown
/// provider returns 0 — UNKNOWN, never a guessed price, and every
/// consumer prints "unknown" for it.
///
/// The registry is rebuilt per call so the closure stays `Fn` (no
/// interior mutability, no lock on the hot path); it is a cheap,
/// deterministic structure over compiled-in data.
pub fn descriptor_cost_fn() -> impl Fn(&str, &str, u64, u64, u64, u64) -> u64 + Send + Sync {
    move |provider: &str, model: &str, input, output, cached_read, _cached_write| {
        use crate::model_fabric::descriptor::ProviderId;
        let registry = ModelRegistry::builtin();
        let descriptors = registry.by_provider(&ProviderId::new(provider.to_string()));
        // Prefer an exact id match; otherwise take the FIRST
        // descriptor of that provider, which is the registry's
        // documented default. Unknown provider → 0 (unknown), never
        // a guessed price.
        let d = descriptors
            .iter()
            .find(|d| d.id.as_str() == model)
            .or_else(|| descriptors.first())
            .copied();
        let Some(d) = d else { return 0 };
        d.cost.cost_for(input, output, cached_read, _cached_write)
    }
}

// ============================================================================
// TRACKER
// ============================================================================

#[derive(Debug, Clone)]
struct Inner {
    models: BTreeMap<CostKey, ModelRecord>,
    labels: BTreeMap<String, ModelRecord>,
    patches: BTreeMap<CostKey, PatchRecord>,
}

#[derive(Debug)]
pub struct ModelCost {
    inner: Arc<Mutex<Inner>>,
    budget_micros: u64,
}

impl Default for ModelCost {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelCost {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                models: BTreeMap::new(),
                labels: BTreeMap::new(),
                patches: BTreeMap::new(),
            })),
            budget_micros: DEFAULT_BUDGET_MICROS,
        }
    }

    /// Set a total budget in micro-USD. Zero means unlimited.
    pub fn with_budget_micros(mut self, micros: u64) -> Self {
        self.budget_micros = micros.min(HARD_MAX_COST_MICROS);
        self
    }

    pub fn budget_micros(&self) -> u64 {
        self.budget_micros
    }

    /// P2 — budget pre-check (one-pass V5, UNVERIFIED). Pure: returns
    /// `true` when `spent + estimate` reaches the configured budget.
    /// Budget 0 means unlimited (never blocks). Callers check this
    /// BEFORE a cloud call and skip the request on `true` — no call
    /// on exceeded budget, unknown cost stays unknown (never null).
    pub fn budget_would_exceed(&self, spent_micros: u64, estimate_micros: u64) -> bool {
        if self.budget_micros == 0 {
            return false;
        }
        spent_micros.saturating_add(estimate_micros) >= self.budget_micros
    }

    // ------------------------------------------------------------------
    // Recording
    // ------------------------------------------------------------------

    /// Record a successful call.
    pub async fn record_success(
        &self,
        provider: ProviderKind,
        model_id: &str,
        profile: &CostProfile,
        label: Option<&str>,
        input_tokens: u64,
        output_tokens: u64,
        cached_read_tokens: u64,
        cached_write_tokens: u64,
    ) {
        let cost = profile
            .cost_for(
                input_tokens,
                output_tokens,
                cached_read_tokens,
                cached_write_tokens,
            )
            .min(HARD_MAX_COST_MICROS);
        let rec = ModelRecord {
            calls: 1,
            failures: 0,
            input_tokens,
            output_tokens,
            cached_read_tokens,
            cached_write_tokens,
            cost_micros: cost,
        };
        self.record_inner(provider, model_id, label, rec).await;
    }

    /// Record a failed call. A failed call has no tokens and no cost in
    /// most providers; the tracker records the failure count only. If
    /// the caller knows the provider still billed for the attempt, it
    /// can pass a nonzero `cost_micros`.
    pub async fn record_failure(
        &self,
        provider: ProviderKind,
        model_id: &str,
        label: Option<&str>,
        cost_micros: u64,
    ) {
        let rec = ModelRecord {
            calls: 1,
            failures: 1,
            input_tokens: 0,
            output_tokens: 0,
            cached_read_tokens: 0,
            cached_write_tokens: 0,
            cost_micros: cost_micros.min(HARD_MAX_COST_MICROS),
        };
        self.record_inner(provider, model_id, label, rec).await;
    }

    /// Record a patch verdict. Call exactly once per patch, when the
    /// verification pipeline accepts or rejects it. `cost_micros` is
    /// the patch's total accumulated model cost (all calls that
    /// produced and repaired it), attributed to the producing model.
    /// Rejected patches still count toward `patches` and cost — that
    /// is the point of the metric: waste is visible.
    pub async fn record_patch_outcome(
        &self,
        provider: ProviderKind,
        model_id: &str,
        accepted: bool,
        cost_micros: u64,
    ) {
        let key = CostKey::new(provider, model_id);
        let rec = PatchRecord {
            patches: 1,
            accepted: u64::from(accepted),
            cost_micros: cost_micros.min(HARD_MAX_COST_MICROS),
        };
        let mut g = self.inner.lock().await;
        match g.patches.get_mut(&key) {
            Some(existing) => existing.add(&rec),
            None => {
                if g.patches.len() >= MAX_MODELS {
                    if let Some(k) = g
                        .patches
                        .iter()
                        .min_by_key(|(_, r)| r.patches)
                        .map(|(k, _)| k.clone())
                    {
                        g.patches.remove(&k);
                    }
                }
                g.patches.insert(key, rec);
            }
        }
    }

    /// Per-model patch ledger snapshot. Zero when the model produced
    /// no recorded patch.
    pub async fn snapshot_patches(&self, provider: ProviderKind, model_id: &str) -> PatchSnapshot {
        let key = CostKey::new(provider, model_id);
        let g = self.inner.lock().await;
        match g.patches.get(&key) {
            Some(r) => PatchSnapshot {
                key,
                patches: r.patches,
                accepted: r.accepted,
                cost_micros: r.cost_micros,
            },
            None => PatchSnapshot {
                key,
                patches: 0,
                accepted: 0,
                cost_micros: 0,
            },
        }
    }

    /// Average cost per accepted patch for one model. Convenience
    /// over `snapshot_patches`. Returns 0 without evidence.
    pub async fn cost_per_accepted_patch_micros(
        &self,
        provider: ProviderKind,
        model_id: &str,
    ) -> u64 {
        self.snapshot_patches(provider, model_id)
            .await
            .cost_per_accepted_patch_micros()
    }

    async fn record_inner(
        &self,
        provider: ProviderKind,
        model_id: &str,
        label: Option<&str>,
        rec: ModelRecord,
    ) {
        let key = CostKey::new(provider, model_id);
        let label = label.map(|s| truncate_string(s.to_string(), MAX_LABEL_LEN));

        let mut g = self.inner.lock().await;

        // Models.
        match g.models.get_mut(&key) {
            Some(existing) => existing.add(&rec),
            None => {
                if g.models.len() >= MAX_MODELS {
                    // Evict the least-used entry.
                    if let Some(k) = g
                        .models
                        .iter()
                        .min_by_key(|(_, r)| r.calls)
                        .map(|(k, _)| k.clone())
                    {
                        g.models.remove(&k);
                    }
                }
                g.models.insert(key, rec);
            }
        }

        // Labels.
        if let Some(l) = label {
            match g.labels.get_mut(&l) {
                Some(existing) => existing.add(&rec),
                None => {
                    if g.labels.len() >= MAX_LABELS {
                        if let Some(k) = g
                            .labels
                            .iter()
                            .min_by_key(|(_, r)| r.calls)
                            .map(|(k, _)| k.clone())
                        {
                            g.labels.remove(&k);
                        }
                    }
                    g.labels.insert(l, rec);
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    pub async fn total_cost_micros(&self) -> u64 {
        let g = self.inner.lock().await;
        g.models
            .values()
            .fold(0u64, |acc, r| acc.saturating_add(r.cost_micros))
    }

    pub async fn total_calls(&self) -> u64 {
        let g = self.inner.lock().await;
        g.models
            .values()
            .fold(0u64, |acc, r| acc.saturating_add(r.calls))
    }

    pub async fn total_tokens(&self) -> u64 {
        let g = self.inner.lock().await;
        g.models.values().fold(0u64, |acc, r| {
            acc.saturating_add(r.input_tokens)
                .saturating_add(r.output_tokens)
                .saturating_add(r.cached_read_tokens)
                .saturating_add(r.cached_write_tokens)
        })
    }

    /// Whether the total accumulated cost has reached the budget.
    pub async fn budget_exceeded(&self) -> bool {
        if self.budget_micros == 0 {
            return false;
        }
        self.total_cost_micros().await >= self.budget_micros
    }

/// Whether the total accumulated cost has reached
        /// `NEAR_BUDGET_FRACTION` of the budget.
        pub async fn is_near_budget(&self) -> bool {
            if self.budget_micros == 0 {
                return false;
            }
            let total = self.total_cost_micros().await;
            let threshold = {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let v = (self.budget_micros as f64 * NEAR_BUDGET_FRACTION).clamp(0.0, u64::MAX as f64) as u64;
                v
            };
            total >= threshold && total < self.budget_micros
        }

    /// Remaining budget in micro-USD. Returns `u64::MAX` when the
    /// budget is unlimited.
    pub async fn remaining_micros(&self) -> u64 {
        if self.budget_micros == 0 {
            return u64::MAX;
        }
        self.budget_micros
            .saturating_sub(self.total_cost_micros().await)
    }

    pub async fn snapshot(&self, provider: ProviderKind, model_id: &str) -> CostSnapshot {
        let key = CostKey::new(provider, model_id);
        let g = self.inner.lock().await;
        match g.models.get(&key) {
            Some(r) => CostSnapshot {
                key,
                calls: r.calls,
                failures: r.failures,
                input_tokens: r.input_tokens,
                output_tokens: r.output_tokens,
                cached_read_tokens: r.cached_read_tokens,
                cached_write_tokens: r.cached_write_tokens,
                cost_micros: r.cost_micros,
            },
            None => CostSnapshot {
                key,
                calls: 0,
                failures: 0,
                input_tokens: 0,
                output_tokens: 0,
                cached_read_tokens: 0,
                cached_write_tokens: 0,
                cost_micros: 0,
            },
        }
    }

    /// Every tracked `(provider, model)` with its cumulative totals.
    /// Sorted by cost descending, then key ascending.
    pub async fn all_models(&self) -> Vec<CostSnapshot> {
        let g = self.inner.lock().await;
        let mut out: Vec<CostSnapshot> = g
            .models
            .iter()
            .map(|(k, r)| CostSnapshot {
                key: k.clone(),
                calls: r.calls,
                failures: r.failures,
                input_tokens: r.input_tokens,
                output_tokens: r.output_tokens,
                cached_read_tokens: r.cached_read_tokens,
                cached_write_tokens: r.cached_write_tokens,
                cost_micros: r.cost_micros,
            })
            .collect();
        out.sort_by(|a, b| {
            b.cost_micros
                .cmp(&a.cost_micros)
                .then_with(|| a.key.cmp(&b.key))
        });
        out
    }

    /// Every tracked label with its cumulative totals. Sorted by cost
    /// descending, then label ascending.
    pub async fn all_labels(&self) -> Vec<LabelSnapshot> {
        let g = self.inner.lock().await;
        let mut out: Vec<LabelSnapshot> = g
            .labels
            .iter()
            .map(|(l, r)| LabelSnapshot {
                label: l.clone(),
                calls: r.calls,
                cost_micros: r.cost_micros,
                input_tokens: r.input_tokens,
                output_tokens: r.output_tokens,
            })
            .collect();
        out.sort_by(|a, b| {
            b.cost_micros
                .cmp(&a.cost_micros)
                .then_with(|| a.label.cmp(&b.label))
        });
        out
    }

    pub async fn label_cost_micros(&self, label: &str) -> u64 {
        let g = self.inner.lock().await;
        g.labels.get(label).map(|r| r.cost_micros).unwrap_or(0)
    }

    pub async fn clear(&self) {
        let mut g = self.inner.lock().await;
        g.models.clear();
        g.labels.clear();
        g.patches.clear();
    }

    // ------------------------------------------------------------------
    // Projection
    // ------------------------------------------------------------------

    /// Project the cost of a call given the current observed averages
    /// for the model. Returns 0 when the model has no observations.
    pub async fn project_cost_micros(
        &self,
        provider: ProviderKind,
        model_id: &str,
        input_tokens: u64,
        output_tokens: u64,
        profile: &CostProfile,
    ) -> u64 {
        let s = self.snapshot(provider, model_id).await;
        if s.calls == 0 {
            // No observations: use the profile directly.
            return profile
                .cost_for(input_tokens, output_tokens, 0, 0)
                .min(HARD_MAX_COST_MICROS);
        }
        // Use the profile, not the historical average, because the
        // profile is the source of truth for pricing. Historical data
        // is used only to sanity-check that the model is used.
        profile
            .cost_for(input_tokens, output_tokens, 0, 0)
            .min(HARD_MAX_COST_MICROS)
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    pub async fn render(&self) -> String {
        let total = self.total_cost_micros().await;
        let calls = self.total_calls().await;
        let tokens = self.total_tokens().await;
        let mut out = String::new();
        out.push_str(&format!(
            "model cost: {} calls, {} tokens, {} micros ({} USD)\n",
            calls,
            tokens,
            total,
            total as f64 / 1_000_000.0,
        ));
        if self.budget_micros > 0 {
            let remaining = self.remaining_micros().await;
            out.push_str(&format!(
                "  budget: {} micros, {} remaining ({:.1}% used)\n",
                self.budget_micros,
                remaining,
                (total as f64 / self.budget_micros as f64) * 100.0,
            ));
        }
        let models = self.all_models().await;
        if models.is_empty() {
            out.push_str("  (no tracked models)\n");
        } else {
            for m in models.iter().take(20) {
                out.push_str(&format!(
                    "  {} calls={} fails={} tokens={} cost={}\n",
                    m.key.label(),
                    m.calls,
                    m.failures,
                    m.total_tokens(),
                    m.cost_micros,
                ));
            }
            if models.len() > 20 {
                out.push_str(&format!("  …[{} more]\n", models.len() - 20));
            }
        }
        let labels = self.all_labels().await;
        if !labels.is_empty() {
            out.push_str("  by label:\n");
            for l in labels.iter().take(10) {
                out.push_str(&format!(
                    "    {} calls={} cost={}\n",
                    l.label, l.calls, l.cost_micros,
                ));
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // Persistence
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let g = self.inner.lock().await;
        let state = PersistedCost {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            budget_micros: self.budget_micros,
            models: g
                .models
                .iter()
                .map(|(k, r)| PersistedModel {
                    provider: k.provider,
                    model_id: k.model_id.clone(),
                    calls: r.calls,
                    failures: r.failures,
                    input_tokens: r.input_tokens,
                    output_tokens: r.output_tokens,
                    cached_read_tokens: r.cached_read_tokens,
                    cached_write_tokens: r.cached_write_tokens,
                    cost_micros: r.cost_micros,
                })
                .collect(),
            labels: g
                .labels
                .iter()
                .map(|(l, r)| PersistedLabel {
                    label: l.clone(),
                    calls: r.calls,
                    failures: r.failures,
                    input_tokens: r.input_tokens,
                    output_tokens: r.output_tokens,
                    cost_micros: r.cost_micros,
                })
                .collect(),
            patches: g
                .patches
                .iter()
                .map(|(k, r)| PersistedPatch {
                    provider: k.provider,
                    model_id: k.model_id.clone(),
                    patches: r.patches,
                    accepted: r.accepted,
                    cost_micros: r.cost_micros,
                })
                .collect(),
        };
        drop(g);

        let bytes = serde_json::to_vec_pretty(&state).context("serialize cost")?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedCost =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "cost schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        let inner = Inner {
            models: state
                .models
                .into_iter()
                .take(MAX_MODELS)
                .map(|m| {
                    (
                        CostKey::new(m.provider, m.model_id),
                        ModelRecord {
                            calls: m.calls,
                            failures: m.failures,
                            input_tokens: m.input_tokens,
                            output_tokens: m.output_tokens,
                            cached_read_tokens: m.cached_read_tokens,
                            cached_write_tokens: m.cached_write_tokens,
                            cost_micros: m.cost_micros,
                        },
                    )
                })
                .collect(),
            labels: state
                .labels
                .into_iter()
                .take(MAX_LABELS)
                .map(|l| {
                    (
                        l.label,
                        ModelRecord {
                            calls: l.calls,
                            failures: l.failures,
                            input_tokens: l.input_tokens,
                            output_tokens: l.output_tokens,
                            cached_read_tokens: 0,
                            cached_write_tokens: 0,
                            cost_micros: l.cost_micros,
                        },
                    )
                })
                .collect(),
            patches: state
                .patches
                .into_iter()
                .take(MAX_MODELS)
                .map(|p| {
                    (
                        CostKey::new(p.provider, p.model_id),
                        PatchRecord {
                            patches: p.patches,
                            accepted: p.accepted,
                            cost_micros: p.cost_micros,
                        },
                    )
                })
                .collect(),
        };
        Ok(Some(Self {
            inner: Arc::new(Mutex::new(inner)),
            budget_micros: state.budget_micros,
        }))
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PersistedCost {
    schema: u32,
    saved_at_unix: i64,
    budget_micros: u64,
    models: Vec<PersistedModel>,
    labels: Vec<PersistedLabel>,
    patches: Vec<PersistedPatch>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PersistedModel {
    provider: ProviderKind,
    model_id: String,
    calls: u64,
    failures: u64,
    input_tokens: u64,
    output_tokens: u64,
    cached_read_tokens: u64,
    cached_write_tokens: u64,
    cost_micros: u64,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PersistedLabel {
    label: String,
    calls: u64,
    failures: u64,
    input_tokens: u64,
    output_tokens: u64,
    cost_micros: u64,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct PersistedPatch {
    provider: ProviderKind,
    model_id: String,
    patches: u64,
    accepted: u64,
    cost_micros: u64,
}

// ============================================================================
// HELPERS
// ============================================================================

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

fn now_unix() -> i64 {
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
    use tempfile::tempdir;

    fn pricing() -> CostProfile {
        CostProfile {
            input_micros_per_mtok: 3_000_000,
            output_micros_per_mtok: 15_000_000,
            cached_input_micros_per_mtok: Some(300_000),
            reasoning_micros_per_mtok: None,
        }
    }

    #[tokio::test]
    async fn empty_tracker_reports_zero() {
        let t = ModelCost::new();
        assert_eq!(t.total_cost_micros().await, 0);
        assert_eq!(t.total_calls().await, 0);
        assert_eq!(t.total_tokens().await, 0);
    }

    #[tokio::test]
    async fn record_success_accumulates() {
        let t = ModelCost::new();
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            None,
            1_000_000,
            100_000,
            0,
            0,
        )
        .await;
        // 1M in × 3M / 1M = 3_000_000
        // 100k out × 15M / 1M = 1_500_000
        // total = 4_500_000 micros = $4.50
        assert_eq!(t.total_cost_micros().await, 4_500_000);
        assert_eq!(t.total_calls().await, 1);
        assert_eq!(t.total_tokens().await, 1_100_000);
    }

    #[test]
    fn descriptor_cost_fn_uses_the_registry_and_never_guesses() {
        let f = descriptor_cost_fn();
        use crate::model_fabric::descriptor::ProviderId;

        // Unknown provider → 0 = UNKNOWN, not a guessed price.
        assert_eq!(f("not-a-provider", "not-a-model", 1_000, 1_000, 0, 0), 0);

        // A known registry provider prices a real request. The
        // exact value is asserted against the registry's own
        // descriptor, so this pins the WIRING (registry → cost),
        // not a hardcoded number that could drift.
        let registry = ModelRegistry::builtin();
        let deepseek = registry.by_provider(&ProviderId::new("deepseek"));
        assert!(
            !deepseek.is_empty(),
            "deepseek must have at least one builtin descriptor"
        );
        let d = deepseek[0];
        let got = f("deepseek", d.id.as_str(), 100_000, 50_000, 0, 0);
        let want = d.cost.cost_for(100_000, 50_000, 0, 0);
        assert_eq!(got, want);
        assert!(want > 0, "a priced descriptor must cost something");

        // A cached-read price is CHEAPER than uncached — the whole
        // point of excluding cache hits from the billed input.
        let uncached = f("deepseek", d.id.as_str(), 100_000, 0, 0, 0);
        let cached = f("deepseek", d.id.as_str(), 100_000, 0, 100_000, 0);
        assert!(
            cached <= uncached,
            "cached read must never cost more than uncached"
        );
    }

    #[tokio::test]
    async fn record_failure_accumulates_calls() {
        let t = ModelCost::new();
        t.record_failure(ProviderKind::Cloud, "gpt-4o", None, 0)
            .await;
        assert_eq!(t.total_calls().await, 1);
        let s = t.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.calls, 1);
        assert_eq!(s.failures, 1);
    }

    #[tokio::test]
    async fn budget_exceeded() {
        let t = ModelCost::new().with_budget_micros(1_000_000);
        assert!(!t.budget_exceeded().await);
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            None,
            1_000_000,
            0,
            0,
            0,
        )
        .await;
        // 3_000_000 > 1_000_000
        assert!(t.budget_exceeded().await);
    }

    #[tokio::test]
    async fn unlimited_budget_never_exceeds() {
        let t = ModelCost::new();
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            None,
            u64::MAX / 2,
            0,
            0,
            0,
        )
        .await;
        assert!(!t.budget_exceeded().await);
    }

    #[tokio::test]
    async fn near_budget_detection() {
        let t = ModelCost::new().with_budget_micros(10_000_000);
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            None,
            3_000_000,
            0,
            0,
            0,
        )
        .await;
        // 3_000_000 × 3 / 1M = 9_000_000 micros. 90% of budget.
        assert!(t.is_near_budget().await);
        assert!(!t.budget_exceeded().await);
    }

    #[tokio::test]
    async fn label_tracking() {
        let t = ModelCost::new();
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            Some("task-1"),
            500_000,
            50_000,
            0,
            0,
        )
        .await;
        let l = t.label_cost_micros("task-1").await;
        // 500k × 3M / 1M = 1_500_000
        // 50k × 15M / 1M = 750_000
        // total = 2_250_000
        assert_eq!(l, 2_250_000);
    }

    #[tokio::test]
    async fn all_models_sorted_by_cost() {
        let t = ModelCost::new();
        t.record_success(
            ProviderKind::Cloud,
            "cheap",
            &pricing(),
            None,
            100_000,
            0,
            0,
            0,
        )
        .await;
        t.record_success(
            ProviderKind::Cloud,
            "expensive",
            &pricing(),
            None,
            10_000_000,
            0,
            0,
            0,
        )
        .await;
        let all = t.all_models().await;
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].key.model_id, "expensive");
        assert_eq!(all[1].key.model_id, "cheap");
    }

    #[tokio::test]
    async fn label_bounded() {
        let t = ModelCost::new();
        for i in 0..(MAX_LABELS + 100) {
            t.record_success(
                ProviderKind::Cloud,
                "gpt-4o",
                &pricing(),
                Some(&format!("l{i}")),
                100,
                0,
                0,
                0,
            )
            .await;
        }
        let all = t.all_labels().await;
        assert!(all.len() <= MAX_LABELS);
    }

    #[tokio::test]
    async fn model_bounded() {
        let t = ModelCost::new();
        for i in 0..(MAX_MODELS + 100) {
            t.record_success(
                ProviderKind::Cloud,
                &format!("m{i}"),
                &pricing(),
                None,
                100,
                0,
                0,
                0,
            )
            .await;
        }
        let all = t.all_models().await;
        assert!(all.len() <= MAX_MODELS);
    }

    #[tokio::test]
    async fn render_contains_summary() {
        let t = ModelCost::new().with_budget_micros(100_000_000);
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            Some("task-1"),
            1_000_000,
            100_000,
            0,
            0,
        )
        .await;
        let s = t.render().await;
        assert!(s.contains("model cost"));
        assert!(s.contains("gpt-4o"));
        assert!(s.contains("task-1"));
        assert!(s.contains("budget"));
    }

    #[tokio::test]
    async fn snapshot_cost_per_success() {
        let t = ModelCost::new();
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            None,
            1_000_000,
            0,
            0,
            0,
        )
        .await;
        t.record_failure(ProviderKind::Cloud, "gpt-4o", None, 0)
            .await;
        let s = t.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.calls, 2);
        assert_eq!(s.failures, 1);
        assert_eq!(s.cost_per_success_micros(), 3_000_000);
    }

    #[tokio::test]
    async fn snapshot_empty() {
        let t = ModelCost::new();
        let s = t.snapshot(ProviderKind::Cloud, "missing").await;
        assert_eq!(s.calls, 0);
        assert_eq!(s.cost_micros, 0);
        assert_eq!(s.cost_per_success_micros(), 0);
    }

    #[tokio::test]
    async fn clear_resets() {
        let t = ModelCost::new();
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            None,
            1_000_000,
            0,
            0,
            0,
        )
        .await;
        assert!(t.total_cost_micros().await > 0);
        t.clear().await;
        assert_eq!(t.total_cost_micros().await, 0);
        assert_eq!(t.total_calls().await, 0);
    }

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cost.json");

        let t = ModelCost::new().with_budget_micros(100_000_000);
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            Some("task-1"),
            1_000_000,
            100_000,
            0,
            0,
        )
        .await;
        t.save(&path).await.unwrap();

        let loaded = ModelCost::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.budget_micros(), 100_000_000);
        assert_eq!(
            loaded.total_cost_micros().await,
            t.total_cost_micros().await
        );
        // 1M in @ 3M/MTok = 3_000_000 plus 100k out @ 15M/MTok =
        // 1_500_000: the single record (and its label) costs the
        // full 4_500_000 micros.
        assert_eq!(loaded.label_cost_micros("task-1").await, 4_500_000);
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(ModelCost::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_wrong_schema_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"budget_micros":0,"models":[],"labels":[]}"#,
        )
        .await
        .unwrap();
        assert!(ModelCost::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn concurrent_records_are_safe() {
        let t = Arc::new(ModelCost::new());
        let mut handles = Vec::new();
        for _ in 0..8 {
            let t = t.clone();
            handles.push(tokio::spawn(async move {
                for _ in 0..100 {
                    t.record_success(
                        ProviderKind::Cloud,
                        "gpt-4o",
                        &pricing(),
                        None,
                        100,
                        0,
                        0,
                        0,
                    )
                    .await;
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        let s = t.snapshot(ProviderKind::Cloud, "gpt-4o").await;
        assert_eq!(s.calls, 800);
    }

    #[tokio::test]
    async fn zero_cost_profile_accumulates_zero_cost() {
        let t = ModelCost::new();
        let free = CostProfile::flat(0, 0);
        t.record_success(
            ProviderKind::Local,
            "qwen",
            &free,
            None,
            1_000_000,
            100_000,
            0,
            0,
        )
        .await;
        assert_eq!(t.total_cost_micros().await, 0);
        // But tokens are recorded.
        assert_eq!(t.total_tokens().await, 1_100_000);
    }

    #[tokio::test]
    async fn project_cost_uses_profile() {
        let t = ModelCost::new();
        let projected = t
            .project_cost_micros(
                ProviderKind::Cloud,
                "gpt-4o",
                1_000_000,
                100_000,
                &pricing(),
            )
            .await;
        // 1M in × 3M / 1M + 100k out × 15M / 1M = 3_000_000 + 1_500_000 = 4_500_000
        assert_eq!(projected, 4_500_000);
    }

    #[tokio::test]
    async fn remaining_budget_unlimited() {
        let t = ModelCost::new();
        assert_eq!(t.remaining_micros().await, u64::MAX);
    }

    #[tokio::test]
    async fn remaining_budget_decreases() {
        let t = ModelCost::new().with_budget_micros(10_000_000);
        t.record_success(
            ProviderKind::Cloud,
            "gpt-4o",
            &pricing(),
            None,
            1_000_000,
            0,
            0,
            0,
        )
        .await;
        // 3_000_000 spent.
        assert_eq!(t.remaining_micros().await, 7_000_000);
    }

    #[tokio::test]
    async fn patch_outcome_tracks_acceptance_and_cost() {
        let t = ModelCost::new();
        t.record_patch_outcome(ProviderKind::Cloud, "m", true, 1_000_000)
            .await;
        t.record_patch_outcome(ProviderKind::Cloud, "m", false, 500_000)
            .await;
        t.record_patch_outcome(ProviderKind::Cloud, "m", true, 3_000_000)
            .await;
        let s = t.snapshot_patches(ProviderKind::Cloud, "m").await;
        assert_eq!(s.patches, 3);
        assert_eq!(s.accepted, 2);
        assert_eq!(s.cost_micros, 4_500_000);
        assert_eq!(s.cost_per_accepted_patch_micros(), 2_250_000);
        assert!((s.acceptance_rate() - 2.0 / 3.0).abs() < 1e-6);
        assert_eq!(
            t.cost_per_accepted_patch_micros(ProviderKind::Cloud, "m")
                .await,
            2_250_000
        );
    }

    #[tokio::test]
    async fn patch_snapshot_empty_without_evidence() {
        let t = ModelCost::new();
        let s = t.snapshot_patches(ProviderKind::Cloud, "nope").await;
        assert_eq!(s.patches, 0);
        assert_eq!(s.cost_per_accepted_patch_micros(), 0);
        assert_eq!(
            t.cost_per_accepted_patch_micros(ProviderKind::Cloud, "nope")
                .await,
            0
        );
    }

    #[tokio::test]
    async fn patch_rejections_still_cost() {
        let t = ModelCost::new();
        t.record_patch_outcome(ProviderKind::Cloud, "m", false, 700_000)
            .await;
        let s = t.snapshot_patches(ProviderKind::Cloud, "m").await;
        assert_eq!(s.patches, 1);
        assert_eq!(s.accepted, 0);
        assert_eq!(s.cost_micros, 700_000);
        // No accepted patch: no fabricated average.
        assert_eq!(s.cost_per_accepted_patch_micros(), 0);
    }

    #[tokio::test]
    async fn patch_ledger_survives_save_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("cost.json");
        let t = ModelCost::new();
        t.record_patch_outcome(ProviderKind::Cloud, "m", true, 2_000_000)
            .await;
        t.save(&path).await.unwrap();
        let loaded = ModelCost::load(&path).await.unwrap().unwrap();
        let s = loaded.snapshot_patches(ProviderKind::Cloud, "m").await;
        assert_eq!(s.patches, 1);
        assert_eq!(s.accepted, 1);
        assert_eq!(s.cost_per_accepted_patch_micros(), 2_000_000);
    }

    #[tokio::test]
    async fn patch_ledger_cleared_by_clear() {
        let t = ModelCost::new();
        t.record_patch_outcome(ProviderKind::Cloud, "m", true, 2_000_000)
            .await;
        t.clear().await;
        let s = t.snapshot_patches(ProviderKind::Cloud, "m").await;
        assert_eq!(s.patches, 0);
    }
}
