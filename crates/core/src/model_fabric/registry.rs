// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// The registry holds every model descriptor the fabric knows about.
// Built-in descriptors are curated priors. They are replaced by
// empirical data as the trajectory-learner observes real results.
//
// The registry is immutable after construction. To add or remove a
// model, build a new registry.
//
// Contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; every string is byte-capped.
//   4. Every descriptor is validated on insertion via the validated
//      builder path. The legacy `add()` path is preserved for
//      backward compatibility but `build_validated()` refuses invalid
//      entries fail-closed.
//   5. Fingerprints are domain-separated SHA-256 over canonical
//      (id, provider, descriptor-fingerprint) triples. A single-byte
//      change produces a different fingerprint.
//   6. Snapshots are versioned JSON. Import re-validates every entry.
//   7. Diffs are field-aware via `DescriptorDiff` (added/removed/
//      changed), never just id sets.
//   8. Every bound is a named constant. No magic numbers.
//
// Layout:
//
//     §1  Constants and bounds
//     §2  Registry (stable API + extensions)
//     §3  Validation + fingerprint + snapshot
//     §4  Search / filter / ranking helpers
//     §5  Stats + rendering
//     §6  Diff + merge
//     §7  Builder (stable API + validated path)
//     §8  Built-in descriptors (curated priors)
//     §9  Registry audit (append-only change log for evidence)
//     §10 Structured query (serializable filter + deterministic sort)
//     §11 Tests

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::descriptor::{
    Capability, CostProfile, DataClass, DescriptorDiff, LatencyClass, LatencyProfile,
    ModelDescriptor, ModelId, ProviderId, ReasoningLevel, ReliabilityProfile,
};

// ============================================================================
// §1 CONSTANTS AND BOUNDS
// ============================================================================

/// Maximum models per registry.
pub const MAX_REGISTRY_MODELS: usize = 1_024;

/// Maximum providers reported in stats rendering.
pub const MAX_STATS_PROVIDERS: usize = 64;

/// Maximum entries in a diff listing.
pub const MAX_DIFF_ENTRIES: usize = 256;

/// Maximum bytes of an exported snapshot.
pub const MAX_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes of a rendered registry.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Registry snapshot schema version.
pub const REGISTRY_SCHEMA: u32 = 1;

/// Domain separator for registry fingerprints.
pub const REGISTRY_FP_DOMAIN: &[u8] = b"milo-model-registry-v1\x00";

// ============================================================================
// §2 REGISTRY (STABLE API + EXTENSIONS)
// ============================================================================

/// Immutable registry.
#[derive(Debug, Clone)]
pub struct ModelRegistry {
    by_id: BTreeMap<ModelId, ModelDescriptor>,
}

impl ModelRegistry {
    /// An empty registry. Useful only for tests and for callers that
    /// want to build their own registry from scratch.
    pub fn empty() -> Self {
        Self {
            by_id: BTreeMap::new(),
        }
    }

    /// The curated default registry.
    ///
    /// Kept intentionally small: only the top coding models from public
    /// benchmarks, DeepSeek V4 Flash as the default flagship, and the top
    /// five free open-source models. Everything else is removed so the
    /// surface stays minimal and every shown model is one that is actually
    /// worth running.
    pub fn builtin() -> Self {
        let mut b = ModelRegistryBuilder::new();
        register_deepseek(&mut b);
        register_qwen(&mut b);
        register_ollama(&mut b);
        b.build()
    }

    /// Build from an explicit descriptor list, validating every entry.
    /// Fail-closed: the first invalid descriptor aborts with its reason.
    pub fn from_descriptors(descriptors: Vec<ModelDescriptor>) -> Result<Self, String> {
        let mut b = ModelRegistryBuilder::new();
        for d in descriptors {
            b.try_add(d)?;
        }
        b.build_validated()
    }

    pub fn get(&self, id: &ModelId) -> Option<&ModelDescriptor> {
        self.by_id.get(id)
    }

    pub fn contains(&self, id: &ModelId) -> bool {
        self.by_id.contains_key(id)
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&ModelId, &ModelDescriptor)> {
        self.by_id.iter()
    }

    pub fn ids(&self) -> Vec<&ModelId> {
        self.by_id.keys().collect()
    }

    /// Every model from a given provider.
    pub fn by_provider(&self, provider: &ProviderId) -> Vec<&ModelDescriptor> {
        self.by_id
            .values()
            .filter(|d| &d.provider == provider)
            .collect()
    }

    /// Distinct provider ids, ascending.
    pub fn providers(&self) -> Vec<ProviderId> {
        let mut set = BTreeSet::new();
        for d in self.by_id.values() {
            set.insert(d.provider.clone());
        }
        set.into_iter().collect()
    }

    pub fn provider_count(&self) -> usize {
        let mut set = BTreeSet::new();
        for d in self.by_id.values() {
            set.insert(d.provider.clone());
        }
        set.len()
    }

    // ---- Validation / fingerprint / snapshot ----

    /// Validate every descriptor plus registry-level invariants
    /// (cap, non-empty, unique (provider,id) mapping consistency).
    pub fn validate(&self) -> Result<(), String> {
        if self.by_id.len() > MAX_REGISTRY_MODELS {
            return Err(format!(
                "registry holds {} models, cap is {MAX_REGISTRY_MODELS}",
                self.by_id.len()
            ));
        }
        for (id, d) in self.by_id.iter() {
            if id != &d.id {
                return Err(format!(
                    "map key {} mismatches descriptor id {}",
                    id.as_str(),
                    d.id.as_str()
                ));
            }
            d.validate()
                .map_err(|e| format!("model {}: {e}", id.as_str()))?;
        }
        Ok(())
    }

    /// Domain-separated fingerprint over sorted
    /// (id, provider, descriptor-fingerprint) triples.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(REGISTRY_FP_DOMAIN);
        h.update(b"registry\x00");
        h.update((self.by_id.len() as u64).to_le_bytes());
        for (id, d) in self.by_id.iter() {
            h.update(id.as_str().as_bytes());
            h.update(b"\x00");
            h.update(d.provider.as_str().as_bytes());
            h.update(b"\x00");
            h.update(d.fingerprint().as_bytes());
            h.update(b"\x00");
        }
        hex::encode(h.finalize())
    }

    /// Versioned snapshot for persistence / evidence.
    pub fn snapshot(&self) -> RegistrySnapshot {
        RegistrySnapshot {
            schema: REGISTRY_SCHEMA,
            models: self.by_id.values().cloned().collect(),
            fingerprint: self.fingerprint(),
        }
    }

    /// Export as bounded JSON.
    pub fn export_json(&self) -> Result<String, String> {
        let snap = self.snapshot();
        let s = serde_json::to_string(&snap).map_err(|e| format!("serialize: {e}"))?;
        if s.len() > MAX_SNAPSHOT_BYTES {
            return Err("snapshot exceeds cap".into());
        }
        Ok(s)
    }

    /// Import from JSON produced by `export_json`. Re-validates every
    /// entry and refuses schema mismatches fail-closed.
    pub fn import_json(s: &str) -> Result<Self, String> {
        if s.len() > MAX_SNAPSHOT_BYTES {
            return Err("snapshot exceeds cap".into());
        }
        let snap: RegistrySnapshot =
            serde_json::from_str(s).map_err(|e| format!("parse snapshot: {e}"))?;
        if snap.schema != REGISTRY_SCHEMA {
            return Err(format!(
                "unsupported snapshot schema {} (expected {REGISTRY_SCHEMA})",
                snap.schema
            ));
        }
        let reg = Self::from_descriptors(snap.models)?;
        // Fingerprint check is advisory: warn via mismatch error so a
        // tampered file cannot silently load.
        if reg.fingerprint() != snap.fingerprint {
            return Err("snapshot fingerprint mismatch (tampered or reordered)".into());
        }
        Ok(reg)
    }

    // ---- Search / filter helpers ----

    /// Every descriptor satisfying all `required` capabilities
    /// (implication-aware), ascending by id.
    pub fn with_capabilities(&self, required: &[Capability]) -> Vec<&ModelDescriptor> {
        let mut out: Vec<&ModelDescriptor> = self
            .by_id
            .values()
            .filter(|d| d.satisfies(required))
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Every descriptor with at least `min` context window.
    pub fn with_min_context(&self, min: u32) -> Vec<&ModelDescriptor> {
        let mut out: Vec<&ModelDescriptor> = self
            .by_id
            .values()
            .filter(|d| d.context_window >= min)
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Cheapest model (by input+output rate) satisfying `required`.
    pub fn cheapest(&self, required: &[Capability]) -> Option<&ModelDescriptor> {
        self.with_capabilities(required).into_iter().min_by(|a, b| {
            let ac = a
                .cost
                .input_micros_per_mtok
                .saturating_add(a.cost.output_micros_per_mtok);
            let bc = b
                .cost
                .input_micros_per_mtok
                .saturating_add(b.cost.output_micros_per_mtok);
            ac.cmp(&bc)
        })
    }

    /// Fastest model (by latency class, then total p50) satisfying `required`.
    pub fn fastest(&self, required: &[Capability]) -> Option<&ModelDescriptor> {
        self.with_capabilities(required).into_iter().min_by(|a, b| {
            a.latency
                .class
                .rank()
                .cmp(&b.latency.class.rank())
                .then_with(|| a.latency.total_ms_p50.cmp(&b.latency.total_ms_p50))
        })
    }

    /// Highest average quality satisfying `required`.
    pub fn highest_quality(&self, required: &[Capability]) -> Option<&ModelDescriptor> {
        self.with_capabilities(required).into_iter().max_by(|a, b| {
            a.quality_avg()
                .total_cmp(&b.quality_avg())
                .then_with(|| a.id.cmp(&b.id))
        })
    }

    /// Free (zero-cost) models, ascending by id.
    pub fn free_models(&self) -> Vec<&ModelDescriptor> {
        let mut out: Vec<&ModelDescriptor> =
            self.by_id.values().filter(|d| d.cost.is_free()).collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Models supporting at least `level` reasoning.
    pub fn with_reasoning(&self, level: ReasoningLevel) -> Vec<&ModelDescriptor> {
        let mut out: Vec<&ModelDescriptor> = self
            .by_id
            .values()
            .filter(|d| d.supports_reasoning(level))
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Models in a latency class at most `max`.
    pub fn within_latency(&self, max: LatencyClass) -> Vec<&ModelDescriptor> {
        let mut out: Vec<&ModelDescriptor> = self
            .by_id
            .values()
            .filter(|d| d.latency.class.within(max))
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }
}

// ============================================================================
// §3 SNAPSHOT TYPE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrySnapshot {
    pub schema: u32,
    pub models: Vec<ModelDescriptor>,
    pub fingerprint: String,
}

impl RegistrySnapshot {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != REGISTRY_SCHEMA {
            return Err(format!("unsupported schema {}", self.schema));
        }
        if self.models.len() > MAX_REGISTRY_MODELS {
            return Err("snapshot holds too many models".into());
        }
        for m in &self.models {
            m.validate()
                .map_err(|e| format!("model {}: {e}", m.id.as_str()))?;
        }
        Ok(())
    }
}

// ============================================================================
// §4 STATS + RENDERING
// ============================================================================

/// Per-provider counts plus global quality/cost extremes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryStats {
    pub models: usize,
    pub providers: usize,
    pub per_provider: BTreeMap<String, usize>,
    pub with_vision: usize,
    pub with_tools: usize,
    pub with_reasoning: usize,
    pub free_count: usize,
    pub max_context: u32,
    pub min_input_rate: u64,
    pub fingerprint: String,
}

impl RegistryStats {
    pub fn render(&self) -> String {
        let mut out = format!(
            "registry: {} model(s), {} provider(s) fp={}\n",
            self.models,
            self.providers,
            self.fingerprint
                .get(..self.fingerprint.len().min(16))
                .unwrap_or_default()
        );
        for (p, n) in self.per_provider.iter() {
            out.push_str(&format!("  {p}: {n}\n"));
        }
        out.push_str(&format!(
            "  vision={} tools={} reasoning={} free={} max_ctx={} min_in_rate={}\n",
            self.with_vision,
            self.with_tools,
            self.with_reasoning,
            self.free_count,
            self.max_context,
            self.min_input_rate
        ));
        truncate(out, MAX_RENDER_BYTES)
    }
}

impl ModelRegistry {
    /// Compute stats for dashboards, evidence, and logs.
    pub fn stats(&self) -> RegistryStats {
        let mut per_provider: BTreeMap<String, usize> = BTreeMap::new();
        let mut with_vision = 0usize;
        let mut with_tools = 0usize;
        let mut with_reasoning = 0usize;
        let mut free_count = 0usize;
        let mut max_context = 0u32;
        let mut min_input_rate = u64::MAX;
        for d in self.by_id.values() {
            *per_provider
                .entry(d.provider.as_str().to_string())
                .or_insert(0) += 1;
            if d.has(Capability::Vision) {
                with_vision += 1;
            }
            if d.has(Capability::Tools) {
                with_tools += 1;
            }
            if d.has(Capability::DeepReasoning) {
                with_reasoning += 1;
            }
            if d.cost.is_free() {
                free_count += 1;
            }
            max_context = max_context.max(d.context_window);
            min_input_rate = min_input_rate.min(d.cost.input_micros_per_mtok);
        }
        if self.by_id.is_empty() {
            min_input_rate = 0;
        }
        RegistryStats {
            models: self.by_id.len(),
            providers: per_provider.len(),
            per_provider,
            with_vision,
            with_tools,
            with_reasoning,
            free_count,
            max_context,
            min_input_rate,
            fingerprint: self.fingerprint(),
        }
    }

    /// Human-readable multi-line rendering (bounded).
    pub fn render(&self) -> String {
        let stats = self.stats();
        let mut out = stats.render();
        out.push_str("models:\n");
        for (id, d) in self.by_id.iter() {
            out.push_str(&format!(
                "  {} q={:.2} {}\n",
                id.as_str(),
                d.quality_avg(),
                d.cost.render()
            ));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("  …[truncated]\n");
                break;
            }
        }
        truncate(out, MAX_RENDER_BYTES)
    }

    /// Compact JSON array for UIs (bounded entries).
    pub fn to_compact_json(&self) -> serde_json::Value {
        let models: Vec<serde_json::Value> = self
            .by_id
            .values()
            .map(ModelDescriptor::to_compact_json)
            .collect();
        serde_json::json!({
            "schema": REGISTRY_SCHEMA,
            "models": models.len(),
            "providers": self.provider_count(),
            "fingerprint": self.fingerprint().get(..16).unwrap_or_default(),
            "entries": models,
        })
    }
}

// ============================================================================
// §5 DIFF + MERGE
// ============================================================================

/// One registry-level change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryChange {
    pub kind: String,
    pub id: String,
    pub detail: String,
    pub breaking: bool,
}

/// Field-aware diff between two registries.
pub fn diff_registries(a: &ModelRegistry, b: &ModelRegistry) -> Vec<RegistryChange> {
    let mut out = Vec::new();
    for (id, da) in a.iter() {
        match b.get(id) {
            None => {
                if out.len() < MAX_DIFF_ENTRIES {
                    out.push(RegistryChange {
                        kind: "removed".into(),
                        id: id.as_str().to_string(),
                        detail: format!("{} removed", da.qualified()),
                        breaking: true,
                    });
                }
            }
            Some(db) => {
                let dd = DescriptorDiff::diff(da, db);
                if !dd.is_empty() && out.len() < MAX_DIFF_ENTRIES {
                    out.push(RegistryChange {
                        kind: "changed".into(),
                        id: id.as_str().to_string(),
                        detail: dd.render(),
                        breaking: dd.breaking,
                    });
                }
            }
        }
    }
    for (id, db) in b.iter() {
        if !a.contains(id) && out.len() < MAX_DIFF_ENTRIES {
            out.push(RegistryChange {
                kind: "added".into(),
                id: id.as_str().to_string(),
                detail: format!("{} added", db.qualified()),
                breaking: false,
            });
        }
    }
    out
}

pub fn render_diff(changes: &[RegistryChange]) -> String {
    if changes.is_empty() {
        return "registry diff: no changes".into();
    }
    let mut out = format!("registry diff: {} change(s)\n", changes.len());
    for c in changes.iter().take(MAX_DIFF_ENTRIES) {
        out.push_str(&format!(
            "  [{}] {}{}: {}\n",
            c.kind,
            c.id,
            if c.breaking { " BREAKING" } else { "" },
            truncate(c.detail.clone(), 512)
        ));
    }
    truncate(out, 8192)
}

impl ModelRegistry {
    /// Merge `other` into `self`, returning a new registry.
    /// On id collision, `prefer_other` decides the winner. The merged
    /// registry is validated before return.
    pub fn merged(&self, other: &Self, prefer_other: bool) -> Result<Self, String> {
        let mut b = ModelRegistryBuilder::new();
        for d in self.by_id.values() {
            b.try_add(d.clone())?;
        }
        for d in other.by_id.values() {
            if b.contains(d.id.as_str()) && !prefer_other {
                continue;
            }
            b.insert_or_replace(d.clone())?;
        }
        b.build_validated()
    }

    /// Filter to a new registry satisfying `predicate`.
    pub fn filtered(&self, predicate: impl Fn(&ModelDescriptor) -> bool) -> Result<Self, String> {
        let mut b = ModelRegistryBuilder::new();
        for d in self.by_id.values().filter(|d| predicate(d)) {
            b.try_add(d.clone())?;
        }
        b.build_validated()
    }
}

// ============================================================================
// §6 BUILDER (STABLE API + VALIDATED PATH)
// ============================================================================

#[derive(Debug, Default)]
pub struct ModelRegistryBuilder {
    by_id: BTreeMap<ModelId, ModelDescriptor>,
}

impl ModelRegistryBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Legacy insert: no validation, last-write-wins. Preserved so
    /// existing call sites (`register_*` below, external tests) keep
    /// compiling. Prefer `try_add` for new code.
    pub fn add(&mut self, d: ModelDescriptor) {
        self.by_id.insert(d.id.clone(), d);
    }

    /// Validated insert. Rejects invalid descriptors, over-cap
    /// registries, and id collisions across providers.
    pub fn try_add(&mut self, d: ModelDescriptor) -> Result<(), String> {
        d.validate()
            .map_err(|e| format!("model {}: {e}", d.id.as_str()))?;
        if self.by_id.len() >= MAX_REGISTRY_MODELS && !self.by_id.contains_key(&d.id) {
            return Err(format!("registry cap {MAX_REGISTRY_MODELS} reached"));
        }
        if let Some(existing) = self.by_id.get(&d.id) {
            if existing.provider != d.provider {
                return Err(format!(
                    "model id {} already registered for provider {}",
                    d.id.as_str(),
                    existing.provider.as_str()
                ));
            }
        }
        self.by_id.insert(d.id.clone(), d);
        Ok(())
    }

    /// Insert or replace unconditionally (validated). Used by merge.
    pub fn insert_or_replace(&mut self, d: ModelDescriptor) -> Result<(), String> {
        d.validate()
            .map_err(|e| format!("model {}: {e}", d.id.as_str()))?;
        if self.by_id.len() >= MAX_REGISTRY_MODELS && !self.by_id.contains_key(&d.id) {
            return Err(format!("registry cap {MAX_REGISTRY_MODELS} reached"));
        }
        self.by_id.insert(d.id.clone(), d);
        Ok(())
    }

    pub fn remove(&mut self, id: &ModelId) -> bool {
        self.by_id.remove(id).is_some()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.by_id.contains_key(&ModelId::new(id))
    }

    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn build(self) -> ModelRegistry {
        ModelRegistry { by_id: self.by_id }
    }

    /// Validated build. Refuses empty registries? No — empty is legal
    /// (tests, custom builds). Refuses invalid entries and over-cap.
    pub fn build_validated(self) -> Result<ModelRegistry, String> {
        let reg = ModelRegistry { by_id: self.by_id };
        reg.validate()?;
        Ok(reg)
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

// ============================================================================
// §7 BUILT-IN DESCRIPTORS
// ============================================================================
//
// All numeric values (costs, latencies, scores) are curated priors
// based on public pricing pages and independent benchmarks at time of
// writing. They are meant to be replaced by empirical observations.

fn base(
    provider: &str,
    model: &str,
    display: &str,
    context: u32,
    output: u32,
    caps: &[Capability],
    reasoning: &[ReasoningLevel],
    input_micros: u64,
    output_micros: u64,
    cached_input_micros: Option<u64>,
    latency: LatencyProfile,
    coding: f32,
    reasoning_score: f32,
    security: f32,
) -> ModelDescriptor {
    // Secret containment by construction: only provably local
    // transports may receive secrets. Every cloud/hosted provider —
    // including a user-configured non-loopback free gateway — is
    // Internal. Operators with a trusted local gateway override the
    // descriptor explicitly.
    let max_data_class = match provider {
        "ollama" | "local" => DataClass::Secret,
        _ => DataClass::Internal,
    };
    ModelDescriptor {
        id: ModelId::new(model),
        provider: ProviderId::new(provider),
        display_name: display.into(),
        context_window: context,
        max_output: output,
        capabilities: caps.to_vec(),
        reasoning_levels: reasoning.to_vec(),
        accepts_images: caps.contains(&Capability::Vision),
        accepts_audio: caps.contains(&Capability::AudioInput),
        accepts_video: caps.contains(&Capability::Video),
        cost: CostProfile {
            input_micros_per_mtok: input_micros,
            output_micros_per_mtok: output_micros,
            cached_input_micros_per_mtok: cached_input_micros,
            reasoning_micros_per_mtok: None,
        },
        latency,
        reliability: ReliabilityProfile::unknown(),
        coding_score: coding.clamp(0.0, 1.0),
        reasoning_score: reasoning_score.clamp(0.0, 1.0),
        security_score: security.clamp(0.0, 1.0),
        max_data_class,
        notes: String::new(),
    }
}

#[allow(dead_code)]
fn register_openai(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    let all = [
        Text,
        Vision,
        Tools,
        ParallelTools,
        StructuredOutput,
        WebSearch,
        DeepReasoning,
        PromptCaching,
        Streaming,
        Deterministic,
    ];
    let reasoning = [
        ReasoningLevel::None,
        ReasoningLevel::Low,
        ReasoningLevel::Balanced,
        ReasoningLevel::Deep,
        ReasoningLevel::Maximum,
    ];

    b.add(base(
        "openai",
        "gpt-5.6",
        "GPT-5.6",
        1_000_000,
        128_000,
        &all,
        &reasoning,
        // Placeholder pricing. Real numbers come from the pricing page.
        2_500_000,
        10_000_000,
        Some(1_250_000),
        LatencyProfile::new(700, 2_000, 8_000, LatencyClass::Standard),
        0.97,
        0.97,
        0.94,
    ));

    b.add(base(
        "openai",
        "gpt-5.6-mini",
        "GPT-5.6 mini",
        400_000,
        32_000,
        &all,
        &reasoning,
        250_000,
        1_500_000,
        Some(125_000),
        LatencyProfile::new(300, 800, 3_000, LatencyClass::Fast),
        0.90,
        0.88,
        0.88,
    ));

    b.add(base(
        "openai",
        "o4",
        "o4 (reasoning)",
        200_000,
        100_000,
        &[
            Text,
            Vision,
            Tools,
            StructuredOutput,
            DeepReasoning,
            PromptCaching,
            Streaming,
        ],
        &[
            ReasoningLevel::Balanced,
            ReasoningLevel::Deep,
            ReasoningLevel::Maximum,
        ],
        5_000_000,
        20_000_000,
        Some(2_500_000),
        LatencyProfile::new(3_000, 8_000, 45_000, LatencyClass::Slow),
        0.94,
        0.99,
        0.95,
    ));
}

#[allow(dead_code)]
fn register_anthropic(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    let caps = [
        Text,
        Vision,
        Tools,
        ParallelTools,
        StructuredOutput,
        DeepReasoning,
        PromptCaching,
        Streaming,
    ];
    let reasoning = [
        ReasoningLevel::None,
        ReasoningLevel::Low,
        ReasoningLevel::Balanced,
        ReasoningLevel::Deep,
        ReasoningLevel::Maximum,
    ];

    b.add(base(
        "anthropic",
        "claude-opus-4.6",
        "Claude Opus 4.6",
        500_000,
        64_000,
        &caps,
        &reasoning,
        5_000_000,
        25_000_000,
        Some(500_000),
        LatencyProfile::new(1_500, 4_000, 20_000, LatencyClass::Standard),
        0.98,
        0.97,
        0.97,
    ));

    b.add(base(
        "anthropic",
        "claude-sonnet-4.6",
        "Claude Sonnet 4.6",
        500_000,
        64_000,
        &caps,
        &reasoning,
        1_500_000,
        7_500_000,
        Some(150_000),
        LatencyProfile::new(800, 2_500, 10_000, LatencyClass::Fast),
        0.96,
        0.94,
        0.95,
    ));

    b.add(base(
        "anthropic",
        "claude-haiku-4.6",
        "Claude Haiku 4.6",
        200_000,
        32_000,
        &caps,
        &[
            ReasoningLevel::None,
            ReasoningLevel::Low,
            ReasoningLevel::Balanced,
        ],
        400_000,
        2_000_000,
        Some(40_000),
        LatencyProfile::new(300, 800, 2_500, LatencyClass::Instant),
        0.88,
        0.85,
        0.90,
    ));
}

#[allow(dead_code)]
fn register_google(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    let caps = [
        Text,
        Vision,
        AudioInput,
        AudioOutput,
        Video,
        Tools,
        ParallelTools,
        StructuredOutput,
        WebSearch,
        CodeExecution,
        ComputerUse,
        DeepReasoning,
        PromptCaching,
        Streaming,
    ];
    let reasoning = [
        ReasoningLevel::None,
        ReasoningLevel::Low,
        ReasoningLevel::Balanced,
        ReasoningLevel::Deep,
        ReasoningLevel::Maximum,
    ];

    b.add(base(
        "google",
        "gemini-3-pro",
        "Gemini 3 Pro",
        2_000_000,
        128_000,
        &caps,
        &reasoning,
        1_250_000,
        5_000_000,
        Some(312_500),
        LatencyProfile::new(1_000, 3_000, 12_000, LatencyClass::Standard),
        0.95,
        0.96,
        0.93,
    ));

    b.add(base(
        "google",
        "gemini-3-flash",
        "Gemini 3 Flash",
        1_000_000,
        65_000,
        &caps,
        &reasoning,
        150_000,
        600_000,
        Some(37_500),
        LatencyProfile::new(250, 700, 2_500, LatencyClass::Instant),
        0.90,
        0.89,
        0.90,
    ));
}

#[allow(dead_code)]
fn register_deepseek(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    // DeepSeek V4 Flash — the flagship the installation runs by default.
    // Documented DeepSeek API id, OpenAI-compatible transport.
    b.add(base(
        "deepseek",
        "deepseek-v4-flash",
        "DeepSeek V4 Flash",
        400_000,
        32_000,
        &[Text, Tools, StructuredOutput, PromptCaching, Streaming],
        &[
            ReasoningLevel::None,
            ReasoningLevel::Low,
            ReasoningLevel::Balanced,
        ],
        70_000,
        280_000,
        Some(7_000),
        LatencyProfile::new(200, 600, 1_500, LatencyClass::Instant),
        0.87,
        0.85,
        0.85,
    ));
}

#[allow(dead_code)]
fn register_spark(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    // Muse Spark 1.3 — OpenAI-compatible `/chat/completions` transport.
    // Canonical provider id `spark`. Text + tools + structured output.
    // Vision is NOT claimed: the compat transport is text-only in this
    // revision and drops non-text parts with an explicit note.
    b.add(base(
        "spark",
        "muse-spark-1.3",
        "Muse Spark 1.3",
        128_000,
        16_000,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        500_000,
        2_000_000,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.85,
        0.85,
        0.85,
    ));
}

#[allow(dead_code)]
fn register_moonshot(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    // Moonshot/Kimi K2.6 — OpenAI-compatible `/chat/completions`.
    // Canonical provider id `moonshot`.
    b.add(base(
        "moonshot",
        "kimi-k2.6",
        "Kimi K2.6",
        256_000,
        32_000,
        &[Text, Tools, StructuredOutput, PromptCaching, Streaming],
        &[ReasoningLevel::None, ReasoningLevel::Low],
        600_000,
        2_400_000,
        Some(150_000),
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.88,
        0.86,
        0.86,
    ));
}

#[allow(dead_code)]
fn register_free_gateway(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    // Free-model gateway — OpenAI-compatible `/chat/completions`
    // against a caller-configured URL (loopback by default).
    // Canonical provider id `free`. Zero cost, local-first; the
    // gateway decides the real model, so scores are conservative
    // priors and the context window is the safe minimum.
    b.add(base(
        "free",
        "free-default",
        "Free Gateway (default)",
        32_000,
        8_000,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 2_000, 12_000, LatencyClass::Standard),
        0.75,
        0.72,
        0.75,
    ));
}

#[allow(dead_code)]
fn register_xai(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    let caps = [
        Text,
        Vision,
        Tools,
        StructuredOutput,
        WebSearch,
        DeepReasoning,
        PromptCaching,
        Streaming,
    ];
    b.add(base(
        "xai",
        "grok-4",
        "Grok 4",
        500_000,
        64_000,
        &caps,
        &[
            ReasoningLevel::None,
            ReasoningLevel::Low,
            ReasoningLevel::Balanced,
            ReasoningLevel::Deep,
            ReasoningLevel::Maximum,
        ],
        3_000_000,
        15_000_000,
        Some(750_000),
        LatencyProfile::new(900, 2_500, 12_000, LatencyClass::Standard),
        0.92,
        0.94,
        0.90,
    ));
}

#[allow(dead_code)]
fn register_mistral(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "mistral",
        "mistral-large-3",
        "Mistral Large 3",
        256_000,
        32_000,
        &[
            Text,
            Tools,
            ParallelTools,
            StructuredOutput,
            PromptCaching,
            Streaming,
        ],
        &[
            ReasoningLevel::None,
            ReasoningLevel::Low,
            ReasoningLevel::Balanced,
        ],
        2_000_000,
        6_000_000,
        Some(500_000),
        LatencyProfile::new(600, 1_800, 6_000, LatencyClass::Fast),
        0.88,
        0.86,
        0.87,
    ));
    b.add(base(
        "mistral",
        "codestral-2",
        "Codestral 2",
        256_000,
        32_000,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        300_000,
        900_000,
        None,
        LatencyProfile::new(400, 1_200, 3_500, LatencyClass::Fast),
        0.91,
        0.82,
        0.85,
    ));
}

#[allow(dead_code)]
fn register_qwen(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    // Qwen2.5-Coder-32B — top open-source coding model from public
    // benchmarks (LiveCodeBench, BigCodeBench).
    b.add(base(
        "qwen",
        "qwen2.5-coder-32b",
        "Qwen2.5 Coder 32B",
        128_000,
        32_000,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        300_000,
        900_000,
        None,
        LatencyProfile::new(400, 1_200, 4_000, LatencyClass::Fast),
        0.89,
        0.86,
        0.87,
    ));
    // Qwen2.5-Coder-7B — top free open-source coding model.
    b.add(base(
        "qwen",
        "qwen2.5-coder-7b",
        "Qwen2.5 Coder 7B",
        128_000,
        16_000,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(300, 800, 2_500, LatencyClass::Instant),
        0.82,
        0.80,
        0.81,
    ));
}

#[allow(dead_code)]
fn register_ollama(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    // Top five free open-source local models (zero cost, run locally).
    // Coding-capable where benchmarks show it.
    b.add(base(
        "ollama",
        "qwen2.5-coder:7b",
        "Qwen2.5 Coder 7B (local)",
        128_000,
        16_000,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(300, 800, 2_500, LatencyClass::Instant),
        0.82,
        0.80,
        0.81,
    ));
    b.add(base(
        "ollama",
        "llama3.2:3b",
        "Llama 3.2 3B (local)",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(200, 600, 1_500, LatencyClass::Instant),
        0.76,
        0.73,
        0.77,
    ));
    b.add(base(
        "ollama",
        "gemma2:2b",
        "Gemma 2 2B (local)",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(200, 500, 1_200, LatencyClass::Instant),
        0.74,
        0.71,
        0.79,
    ));
    b.add(base(
        "ollama",
        "phi3.5:3.8b",
        "Phi 3.5 Mini (local)",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(200, 600, 1_400, LatencyClass::Instant),
        0.75,
        0.72,
        0.76,
    ));
    b.add(base(
        "ollama",
        "smollm2:1.7b",
        "SmolLM2 1.7B (local)",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(100, 300, 800, LatencyClass::Instant),
        0.72,
        0.69,
        0.75,
    ));
    // Top-tier free open-source models — Nemotron family & fine-tunes
    b.add(base(
        "ollama",
        "nemotron3:8b",
        "Nemotron 3 Ultra 8B (local)",
        128_000,
        16_000,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None, ReasoningLevel::Low, ReasoningLevel::Balanced],
        0,
        0,
        None,
        LatencyProfile::new(300, 800, 2_500, LatencyClass::Instant),
        0.89,
        0.88,
        0.87,
    ));
    b.add(base(
        "ollama",
        "nemotron3:flint",
        "Nemotron Flint 8B (local)",
        128_000,
        16_000,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None, ReasoningLevel::Low, ReasoningLevel::Balanced],
        0,
        0,
        None,
        LatencyProfile::new(300, 800, 2_500, LatencyClass::Instant),
        0.90,
        0.89,
        0.88,
    ));
    b.add(base(
        "ollama",
        "muse:ember",
        "Muse Ember 8B (local)",
        128_000,
        16_000,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None, ReasoningLevel::Low, ReasoningLevel::Balanced],
        0,
        0,
        None,
        LatencyProfile::new(300, 800, 2_500, LatencyClass::Instant),
        0.88,
        0.87,
        0.86,
    ));
    b.add(base(
        "ollama",
        "iceman:8b",
        "Iceman 8B (local)",
        128_000,
        16_000,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None, ReasoningLevel::Low, ReasoningLevel::Balanced],
        0,
        0,
        None,
        LatencyProfile::new(300, 800, 2_500, LatencyClass::Instant),
        0.88,
        0.87,
        0.86,
    ));
}

// ============================================================================
// 20 additional providers (P2) — curated priors, NOT live-tested.
// ============================================================================

#[allow(dead_code)]
fn register_opencode_zen(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "opencode-zen",
        "open-code-zen",
        "OpenCode Zen",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.80,
        0.78,
        0.79,
    ));
}

#[allow(dead_code)]
fn register_openrouter(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "openrouter",
        "openrouter-auto",
        "OpenRouter (auto)",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.80,
        0.78,
        0.79,
    ));
}

#[allow(dead_code)]
fn register_google_ai(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    // Google AI Studio (Gemini) — wire protocol is NOT OpenAI-compatible.
    // Bound through OpenAiCompat where the documented shape allows;
    // no live verification. Vision and tool calling are claimed
    // conservatively.
    b.add(base(
        "google-ai",
        "google-ai-auto",
        "Google AI Studio",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.80,
        0.78,
        0.79,
    ));
}

#[allow(dead_code)]
fn register_groq(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "groq",
        "groq-auto",
        "Groq",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(200, 600, 1_500, LatencyClass::Instant),
        0.82,
        0.80,
        0.81,
    ));
}

#[allow(dead_code)]
fn register_cloudflare(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "cloudflare",
        "cloudflare-auto",
        "Cloudflare Workers AI",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.78,
        0.76,
        0.77,
    ));
}

#[allow(dead_code)]
fn register_nvidia_nim(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "nvidia-nim",
        "nvidia-nim-auto",
        "NVIDIA NIM",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.81,
        0.79,
        0.80,
    ));
}

#[allow(dead_code)]
fn register_huggingface(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "huggingface",
        "huggingface-auto",
        "Hugging Face Inference",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.79,
        0.77,
        0.78,
    ));
}

#[allow(dead_code)]
fn register_sambanova(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "sambanova",
        "sambanova-auto",
        "SambaNova Cloud",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(200, 600, 1_500, LatencyClass::Instant),
        0.83,
        0.81,
        0.82,
    ));
}

#[allow(dead_code)]
fn register_mistral_dedicated(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "mistral",
        "mistral-auto",
        "Mistral AI",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.85,
        0.83,
        0.84,
    ));
}

#[allow(dead_code)]
fn register_z_ai(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "z-ai",
        "z-ai-auto",
        "Z.AI",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.80,
        0.78,
        0.79,
    ));
}

#[allow(dead_code)]
fn register_minimax(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "minimax",
        "minimax-auto",
        "MiniMax",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.79,
        0.77,
        0.78,
    ));
}

#[allow(dead_code)]
fn register_deepinfra(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "deepinfra",
        "deepinfra-auto",
        "DeepInfra",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.80,
        0.78,
        0.79,
    ));
}

#[allow(dead_code)]
fn register_cerebras(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "cerebras",
        "cerebras-auto",
        "Cerebras",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(100, 300, 800, LatencyClass::Instant),
        0.82,
        0.80,
        0.81,
    ));
}

#[allow(dead_code)]
fn register_together_ai(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "together-ai",
        "together-ai-auto",
        "Together AI",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.81,
        0.79,
        0.80,
    ));
}

#[allow(dead_code)]
fn register_fireworks_ai(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "fireworks-ai",
        "fireworks-ai-auto",
        "Fireworks AI",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.81,
        0.79,
        0.80,
    ));
}

#[allow(dead_code)]
fn register_nebius(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "nebius",
        "nebius-auto",
        "Nebius AI Studio",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.80,
        0.78,
        0.79,
    ));
}

#[allow(dead_code)]
fn register_novita_ai(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "novita-ai",
        "novita-ai-auto",
        "Novita AI",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.79,
        0.77,
        0.78,
    ));
}

#[allow(dead_code)]
fn register_replicate(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "replicate",
        "replicate-auto",
        "Replicate",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(1_000, 3_000, 12_000, LatencyClass::Standard),
        0.78,
        0.76,
        0.77,
    ));
}

#[allow(dead_code)]
fn register_lepton_ai(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "lepton-ai",
        "lepton-ai-auto",
        "Lepton AI",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
        0.79,
        0.77,
        0.78,
    ));
}

#[allow(dead_code)]
fn register_ollama_cloud(b: &mut ModelRegistryBuilder) {
    use Capability::*;
    b.add(base(
        "ollama",
        "ollama-auto",
        "Ollama (remote)",
        128_000,
        8_192,
        &[Text, Tools, StructuredOutput, Streaming, Deterministic],
        &[ReasoningLevel::None],
        0,
        0,
        None,
        LatencyProfile::new(500, 1_500, 20_000, LatencyClass::Standard),
        0.80,
        0.78,
        0.79,
    ));
}

// ============================================================================
// §8 STRUCTURED QUERY
// ============================================================================
//
// A structured, serializable filter over the registry. Where the
// ad-hoc helpers (`with_capabilities`, `cheapest`, `fastest`) answer
// one question each, a `RegistryQuery` combines allow/deny provider
// lists, AND/OR capability sets, context/output minima, cost caps,
// quality floors, free-only mode, deterministic sort orders, and a
// bounded limit in a single pass.
//
// The query is pure: same registry + same query ⇒ byte-identical
// result order. It never mutates the registry.

/// Maximum AND-capabilities per query.
pub const MAX_QUERY_ALL_CAPS: usize = 24;

/// Maximum OR-capabilities per query.
pub const MAX_QUERY_ANY_CAPS: usize = 24;

/// Maximum providers in query allow/deny lists.
pub const MAX_QUERY_PROVIDERS: usize = 64;

/// Maximum results returned by a query.
pub const MAX_QUERY_LIMIT: usize = 512;

/// Default query limit when the caller passes 0.
pub const DEFAULT_QUERY_LIMIT: usize = 128;

/// Deterministic result ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuerySort {
    /// Model id ascending (stable default).
    IdAsc,
    /// Average quality descending, id ascending on ties.
    QualityDesc,
    /// Cheapest input+output rate first.
    CheapestFirst,
    /// Fastest latency class first, then lowest total p50.
    FastestFirst,
    /// Largest context window first.
    MaxContext,
}

impl QuerySort {
    pub fn label(self) -> &'static str {
        match self {
            Self::IdAsc => "id_asc",
            Self::QualityDesc => "quality_desc",
            Self::CheapestFirst => "cheapest_first",
            Self::FastestFirst => "fastest_first",
            Self::MaxContext => "max_context",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "id_asc" | "id" | "name" => Some(Self::IdAsc),
            "quality_desc" | "quality" | "best" => Some(Self::QualityDesc),
            "cheapest_first" | "cheapest" | "cheap" | "cost" => Some(Self::CheapestFirst),
            "fastest_first" | "fastest" | "fast" | "latency" => Some(Self::FastestFirst),
            "max_context" | "context" | "longest" => Some(Self::MaxContext),
            _ => None,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::IdAsc,
            Self::QualityDesc,
            Self::CheapestFirst,
            Self::FastestFirst,
            Self::MaxContext,
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryQuery {
    /// Every capability here must hold (AND, implication-aware).
    pub all_capabilities: Vec<Capability>,
    /// At least one must hold when non-empty (OR).
    pub any_capabilities: Vec<Capability>,
    /// Restrict to these providers when `Some`.
    pub allowed_providers: Option<Vec<ProviderId>>,
    /// Always excluded.
    pub denied_providers: Vec<ProviderId>,
    /// Minimum context window.
    pub min_context: u32,
    /// Minimum max-output.
    pub min_output: u32,
    /// Maximum input rate (micro-USD per Mtok).
    pub max_input_rate: Option<u64>,
    /// Minimum average quality in [0,1].
    pub min_quality: Option<f32>,
    /// When true, only zero-cost models match.
    pub free_only: bool,
    /// Result ordering.
    pub sort: QuerySort,
    /// Maximum results. Clamped to [`MAX_QUERY_LIMIT`].
    pub limit: usize,
}

impl Default for RegistryQuery {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryQuery {
    pub fn new() -> Self {
        Self {
            all_capabilities: Vec::new(),
            any_capabilities: Vec::new(),
            allowed_providers: None,
            denied_providers: Vec::new(),
            min_context: 0,
            min_output: 0,
            max_input_rate: None,
            min_quality: None,
            free_only: false,
            sort: QuerySort::IdAsc,
            limit: DEFAULT_QUERY_LIMIT,
        }
    }

    pub fn require(mut self, c: Capability) -> Self {
        if !self.all_capabilities.contains(&c) && self.all_capabilities.len() < MAX_QUERY_ALL_CAPS {
            self.all_capabilities.push(c);
        }
        self
    }

    pub fn require_any(mut self, c: Capability) -> Self {
        if !self.any_capabilities.contains(&c) && self.any_capabilities.len() < MAX_QUERY_ANY_CAPS {
            self.any_capabilities.push(c);
        }
        self
    }

    pub fn allow_provider(mut self, p: ProviderId) -> Self {
        match &mut self.allowed_providers {
            Some(v) => {
                if !v.contains(&p) && v.len() < MAX_QUERY_PROVIDERS {
                    v.push(p);
                }
            }
            None => {
                self.allowed_providers = Some(vec![p]);
            }
        }
        self
    }

    pub fn deny_provider(mut self, p: ProviderId) -> Self {
        if !self.denied_providers.contains(&p) && self.denied_providers.len() < MAX_QUERY_PROVIDERS
        {
            self.denied_providers.push(p);
        }
        self
    }

    pub fn min_context(mut self, n: u32) -> Self {
        self.min_context = n;
        self
    }

    pub fn min_output(mut self, n: u32) -> Self {
        self.min_output = n;
        self
    }

    pub fn max_input_rate(mut self, r: u64) -> Self {
        self.max_input_rate = Some(r);
        self
    }

    pub fn min_quality(mut self, q: f32) -> Self {
        self.min_quality = Some(q.clamp(0.0, 1.0));
        self
    }

    pub fn free_only(mut self, on: bool) -> Self {
        self.free_only = on;
        self
    }

    pub fn sort(mut self, s: QuerySort) -> Self {
        self.sort = s;
        self
    }

    pub fn limit(mut self, n: usize) -> Self {
        self.limit = n.clamp(1, MAX_QUERY_LIMIT);
        self
    }

    /// Validate the query shape itself (not against a registry).
    /// Allow ∩ deny intersection is refused explicitly: it can never
    /// match and is always a caller bug.
    pub fn validate(&self) -> Result<(), String> {
        if self.all_capabilities.len() > MAX_QUERY_ALL_CAPS {
            return Err("too many AND capabilities".into());
        }
        if self.any_capabilities.len() > MAX_QUERY_ANY_CAPS {
            return Err("too many OR capabilities".into());
        }
        if let Some(allowed) = &self.allowed_providers {
            if allowed.len() > MAX_QUERY_PROVIDERS {
                return Err("allowlist too long".into());
            }
            for p in &self.denied_providers {
                if allowed.contains(p) {
                    return Err(format!("provider {p} is both allowed and denied"));
                }
            }
        }
        if self.denied_providers.len() > MAX_QUERY_PROVIDERS {
            return Err("denylist too long".into());
        }
        if let Some(q) = self.min_quality {
            if !q.is_finite() || !(0.0..=1.0).contains(&q) {
                return Err("min_quality out of [0,1]".into());
            }
        }
        if self.limit == 0 || self.limit > MAX_QUERY_LIMIT {
            return Err(format!("limit out of [1,{MAX_QUERY_LIMIT}]"));
        }
        Ok(())
    }

    /// Whether `d` matches every filter.
    pub fn matches(&self, d: &ModelDescriptor) -> bool {
        if self.denied_providers.contains(&d.provider) {
            return false;
        }
        if let Some(allowed) = &self.allowed_providers {
            if !allowed.contains(&d.provider) {
                return false;
            }
        }
        let have = d.capability_set();
        if !have.satisfies_all(&self.all_capabilities) {
            return false;
        }
        if !self.any_capabilities.is_empty() && !self.any_capabilities.iter().any(|c| d.has(*c)) {
            return false;
        }
        if d.context_window < self.min_context {
            return false;
        }
        if d.max_output < self.min_output {
            return false;
        }
        if let Some(cap) = self.max_input_rate {
            if d.cost.input_micros_per_mtok > cap {
                return false;
            }
        }
        if let Some(q) = self.min_quality {
            if d.quality_avg() < q {
                return false;
            }
        }
        if self.free_only && !d.cost.is_free() {
            return false;
        }
        true
    }

    /// Execute against `registry`. Invalid queries fail with their
    /// reason; valid queries return a deterministically ordered,
    /// bounded result (possibly empty — emptiness is a valid answer,
    /// not an error).
    pub fn execute<'a>(
        &self,
        registry: &'a ModelRegistry,
    ) -> Result<Vec<&'a ModelDescriptor>, String> {
        self.validate()?;
        let mut out: Vec<&ModelDescriptor> = registry
            .by_id
            .values()
            .filter(|d| self.matches(d))
            .collect();
        match self.sort {
            QuerySort::IdAsc => out.sort_by(|a, b| a.id.cmp(&b.id)),
            QuerySort::QualityDesc => out.sort_by(|a, b| {
                b.quality_avg()
                    .total_cmp(&a.quality_avg())
                    .then_with(|| a.id.cmp(&b.id))
            }),
            QuerySort::CheapestFirst => out.sort_by(|a, b| {
                let ac = a
                    .cost
                    .input_micros_per_mtok
                    .saturating_add(a.cost.output_micros_per_mtok);
                let bc = b
                    .cost
                    .input_micros_per_mtok
                    .saturating_add(b.cost.output_micros_per_mtok);
                ac.cmp(&bc).then_with(|| a.id.cmp(&b.id))
            }),
            QuerySort::FastestFirst => out.sort_by(|a, b| {
                a.latency
                    .class
                    .rank()
                    .cmp(&b.latency.class.rank())
                    .then_with(|| a.latency.total_ms_p50.cmp(&b.latency.total_ms_p50))
                    .then_with(|| a.id.cmp(&b.id))
            }),
            QuerySort::MaxContext => out.sort_by(|a, b| {
                b.context_window
                    .cmp(&a.context_window)
                    .then_with(|| a.id.cmp(&b.id))
            }),
        }
        out.truncate(self.limit.min(MAX_QUERY_LIMIT));
        Ok(out)
    }

    pub fn render(&self) -> String {
        let mut out = format!("query sort={} limit={}", self.sort.label(), self.limit);
        if !self.all_capabilities.is_empty() {
            let mut caps: Vec<&str> = self
                .all_capabilities
                .iter()
                .map(Capability::label)
                .collect();
            caps.sort_unstable();
            out.push_str(&format!(" all=[{}]", caps.join(",")));
        }
        if !self.any_capabilities.is_empty() {
            let mut caps: Vec<&str> = self
                .any_capabilities
                .iter()
                .map(Capability::label)
                .collect();
            caps.sort_unstable();
            out.push_str(&format!(" any=[{}]", caps.join(",")));
        }
        if let Some(v) = &self.allowed_providers {
            out.push_str(&format!(" allow={}", v.len()));
        }
        if !self.denied_providers.is_empty() {
            out.push_str(&format!(" deny={}", self.denied_providers.len()));
        }
        if self.min_context > 0 {
            out.push_str(&format!(" ctx>={}", self.min_context));
        }
        if self.free_only {
            out.push_str(" free-only");
        }
        truncate(out, 1024)
    }
}

// ============================================================================
// §9 REGISTRY AUDIT (APPEND-ONLY CHANGE LOG FOR EVIDENCE)
// ============================================================================
//
// Every mutation to a managed registry copy is recorded here: what
// changed, when (wall-clock, informational only — excluded from the
// chain hash so two identical mutations hash identically), and the
// resulting registry fingerprint. The chain hash covers
// (prev_hash, kind, id, detail, registry_fingerprint), so a tampered
// entry breaks verification. Bounded: the log keeps the last
// [`MAX_AUDIT_ENTRIES`] entries and drops the oldest first.

/// Maximum audit entries retained.
pub const MAX_AUDIT_ENTRIES: usize = 1_024;

/// Maximum bytes of an audit detail string.
pub const MAX_AUDIT_DETAIL_BYTES: usize = 1_024;

/// Domain separator for audit chain hashes.
pub const AUDIT_FP_DOMAIN: &[u8] = b"milo-registry-audit-v1\x00";

/// One audited mutation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Monotonic sequence number (starts at 1).
    pub seq: u64,
    /// Wall-clock seconds since epoch (informational, not hashed).
    pub at_unix: i64,
    /// `add`, `replace`, `remove`, or `import`.
    pub kind: String,
    /// Model id affected.
    pub id: String,
    /// Human-readable detail (bounded).
    pub detail: String,
    /// Registry fingerprint *after* this mutation.
    pub registry_fingerprint: String,
    /// Previous chain hash (`GENESIS` for seq 1).
    pub prev_hash: String,
    /// This entry's chain hash.
    pub entry_hash: String,
}

impl AuditEntry {
    pub fn render(&self) -> String {
        truncate(
            format!(
                "#{} [{}] {}: {} fp={}",
                self.seq,
                self.kind,
                self.id,
                self.detail,
                self.registry_fingerprint
                    .get(..self.registry_fingerprint.len().min(16))
                    .unwrap_or_default()
            ),
            512,
        )
    }
}

/// Append-only audit log for one managed registry copy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryAudit {
    entries: Vec<AuditEntry>,
    next_seq: u64,
    head_hash: String,
}

impl RegistryAudit {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 1,
            head_hash: "GENESIS".to_string(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    fn push(&mut self, kind: &str, id: &str, detail: String, registry_fp: &str) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let prev = self.head_hash.clone();
        let entry_hash = audit_hash(seq, kind, id, &detail, registry_fp, &prev);
        self.entries.push(AuditEntry {
            seq,
            at_unix: now_unix(),
            kind: truncate(kind.to_string(), 32),
            id: truncate(id.to_string(), 128),
            detail: truncate(detail, MAX_AUDIT_DETAIL_BYTES),
            registry_fingerprint: registry_fp.to_string(),
            prev_hash: prev,
            entry_hash: entry_hash.clone(),
        });
        self.head_hash = entry_hash;
        while self.entries.len() > MAX_AUDIT_ENTRIES {
            self.entries.remove(0);
        }
    }

    pub fn record_add(&mut self, id: &str, detail: String, registry_fp: &str) {
        self.push("add", id, detail, registry_fp);
    }

    pub fn record_replace(&mut self, id: &str, detail: String, registry_fp: &str) {
        self.push("replace", id, detail, registry_fp);
    }

    pub fn record_remove(&mut self, id: &str, detail: String, registry_fp: &str) {
        self.push("remove", id, detail, registry_fp);
    }

    pub fn record_import(&mut self, detail: String, registry_fp: &str) {
        self.push("import", "-", detail, registry_fp);
    }

    /// Verify the chain: every retained entry links to its
    /// predecessor and its hash recomputes. Returns the first bad
    /// seq, if any.
    ///
    /// When the log was truncated (oldest entries dropped past
    /// [`MAX_AUDIT_ENTRIES`]), the first retained entry's `prev_hash`
    /// points at a dropped entry. That is expected: verification
    /// then starts from the first retained entry as a checkpoint
    /// (its own hash must still recompute, and every later link must
    /// hold). Only a log whose first retained entry has `seq == 1`
    /// is required to link back to `GENESIS`.
    pub fn verify(&self) -> Result<(), String> {
        let mut prev: Option<String> = None;
        for (i, e) in self.entries.iter().enumerate() {
            if i == 0 {
                if e.seq == 1 && e.prev_hash != "GENESIS" {
                    return Err(format!("audit seq {}: prev link broken", e.seq));
                }
                // Truncated log: first retained entry is the
                // checkpoint; its prev points at dropped history.
            } else if let Some(p) = &prev {
                if &e.prev_hash != p {
                    return Err(format!("audit seq {}: prev link broken", e.seq));
                }
            }
            let recomputed = audit_hash(
                e.seq,
                &e.kind,
                &e.id,
                &e.detail,
                &e.registry_fingerprint,
                &e.prev_hash,
            );
            if recomputed != e.entry_hash {
                return Err(format!("audit seq {}: hash mismatch (tampered)", e.seq));
            }
            prev = Some(e.entry_hash.clone());
        }
        if self.entries.last().map(|e| e.entry_hash.as_str()) != Some(self.head_hash.as_str())
            && !(self.entries.is_empty() && self.head_hash == "GENESIS")
        {
            // Head tracks the last entry; an empty log has GENESIS.
            if !self.entries.is_empty() {
                return Err("audit head mismatch".into());
            }
        }
        Ok(())
    }

    pub fn render(&self, limit: usize) -> String {
        let mut out = format!(
            "registry audit: {} entr(ies), head={}\n",
            self.entries.len(),
            self.head_hash
                .get(..self.head_hash.len().min(16))
                .unwrap_or_default()
        );
        let n = limit.clamp(1, 64);
        let start = self.entries.len().saturating_sub(n);
        for e in self.entries.iter().skip(start) {
            out.push_str(&format!("  {}\n", e.render()));
            if out.len() > 8192 {
                out.push_str("  …[truncated]\n");
                break;
            }
        }
        truncate(out, 8192)
    }
}

fn audit_hash(
    seq: u64,
    kind: &str,
    id: &str,
    detail: &str,
    registry_fp: &str,
    prev: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(AUDIT_FP_DOMAIN);
    h.update(seq.to_le_bytes());
    h.update(kind.as_bytes());
    h.update(b"\x00");
    h.update(id.as_bytes());
    h.update(b"\x00");
    h.update(detail.as_bytes());
    h.update(b"\x00");
    h.update(registry_fp.as_bytes());
    h.update(b"\x00");
    h.update(prev.as_bytes());
    hex::encode(h.finalize())
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn builtin_registry_is_not_empty() {
        let r = ModelRegistry::builtin();
        assert!(
            r.len() >= 8,
            "expected at least 8 builtin models, got {}",
            r.len()
        );
    }

    #[test]
    fn builtin_contains_major_providers() {
        let r = ModelRegistry::builtin();
        let providers: BTreeSet<_> = r.iter().map(|(_, d)| d.provider.as_str()).collect();
        for p in ["deepseek", "qwen", "ollama"] {
            assert!(providers.contains(p), "missing provider {p}");
        }
    }

    #[test]
    fn lookup_by_id() {
        let r = ModelRegistry::builtin();
        let d = r.get(&ModelId::new("deepseek-v4-flash")).unwrap();
        assert_eq!(d.provider.as_str(), "deepseek");
    }

    #[test]
    fn by_provider_returns_all() {
        let r = ModelRegistry::builtin();
        let qwen = r.by_provider(&ProviderId::new("qwen"));
        assert!(qwen.len() >= 2);
    }

    #[test]
    fn scores_are_clamped() {
        let r = ModelRegistry::builtin();
        for (_, d) in r.iter() {
            assert!(d.coding_score >= 0.0 && d.coding_score <= 1.0);
            assert!(d.reasoning_score >= 0.0 && d.reasoning_score <= 1.0);
            assert!(d.security_score >= 0.0 && d.security_score <= 1.0);
        }
    }

    #[test]
    fn every_descriptor_has_streaming() {
        let r = ModelRegistry::builtin();
        for (id, d) in r.iter() {
            assert!(
                d.has(Capability::Streaming),
                "model {id} must have Streaming capability"
            );
        }
    }

    #[test]
    fn builtin_validates() {
        let r = ModelRegistry::builtin();
        assert!(r.validate().is_ok());
    }

    #[test]
    fn fingerprint_stable_and_sized() {
        let r = ModelRegistry::builtin();
        let a = r.fingerprint();
        let b = ModelRegistry::builtin().fingerprint();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn fingerprint_changes_on_remove() {
        let r = ModelRegistry::builtin();
        let a = r.fingerprint();
        let filtered = r
            .filtered(|d| d.id.as_str() != "deepseek-v4-flash")
            .expect("filters");
        assert_ne!(a, filtered.fingerprint());
        assert_eq!(filtered.len(), r.len() - 1);
    }

    #[test]
    fn snapshot_round_trips() {
        let r = ModelRegistry::builtin();
        let s = r.export_json().expect("exports");
        let back = ModelRegistry::import_json(&s).expect("imports");
        assert_eq!(back.fingerprint(), r.fingerprint());
        assert_eq!(back.len(), r.len());
    }

    #[test]
    fn snapshot_rejects_tampered_fingerprint() {
        let r = ModelRegistry::builtin();
        let mut s = r.export_json().expect("exports");
        // Flip one hex char in the fingerprint tail.
        let tail = s.rfind("\"fingerprint\":\"").expect("has fp");
        let start = tail + "\"fingerprint\":\"".len();
        let mut chars: Vec<char> = s.chars().collect();
        if let Some(c) = chars.get_mut(start) {
            *c = if *c == 'a' { 'b' } else { 'a' };
        }
        s = chars.into_iter().collect();
        assert!(ModelRegistry::import_json(&s).is_err());
    }

    #[test]
    fn snapshot_rejects_wrong_schema() {
        let bad = r#"{"schema":999,"models":[],"fingerprint":"00"}"#;
        assert!(ModelRegistry::import_json(bad).is_err());
    }

    #[test]
    fn search_helpers_cover_builtin() {
        let r = ModelRegistry::builtin();
        assert!(!r.with_capabilities(&[Capability::Tools]).is_empty());
        assert!(!r.with_min_context(100_000).is_empty());
        assert!(r.cheapest(&[Capability::Tools]).is_some());
        assert!(r.fastest(&[Capability::Tools]).is_some());
        assert!(r.highest_quality(&[Capability::Tools]).is_some());
        assert!(!r.free_models().is_empty());
        assert!(!r.with_reasoning(ReasoningLevel::None).is_empty());
        assert!(!r.within_latency(LatencyClass::Batch).is_empty());
        assert_eq!(r.provider_count(), r.providers().len());
        assert!(!r.stats().render().is_empty());
        assert!(!r.render().is_empty());
        assert!(!r.to_compact_json().is_null());
    }

    #[test]
    fn diff_detects_add_remove() {
        let a = ModelRegistry::builtin();
        let b = a
            .filtered(|d| d.id.as_str() != "deepseek-v4-flash")
            .expect("filters");
        let changes = diff_registries(&a, &b);
        assert!(changes
            .iter()
            .any(|c| c.kind == "removed" && c.id == "deepseek-v4-flash"));
        assert!(!render_diff(&changes).is_empty());
        assert_eq!(render_diff(&[]), "registry diff: no changes");
    }

    #[test]
    fn merge_prefers_other_when_asked() {
        let a = ModelRegistry::builtin();
        let mut b_builder = ModelRegistryBuilder::new();
        for (_, d) in a.iter() {
            b_builder.try_add(d.clone()).expect("adds");
        }
        let mut changed = a
            .get(&ModelId::new("deepseek-v4-flash"))
            .expect("present")
            .clone();
        changed.display_name = "DeepSeek V4 Flash (edited)".into();
        b_builder.insert_or_replace(changed).expect("replaces");
        let b = b_builder.build_validated().expect("valid");
        let merged = a.merged(&b, true).expect("merges");
        assert_eq!(
            merged
                .get(&ModelId::new("deepseek-v4-flash"))
                .expect("present")
                .display_name,
            "DeepSeek V4 Flash (edited)"
        );
    }

    #[test]
    fn builder_rejects_invalid_descriptor() {
        let mut b = ModelRegistryBuilder::new();
        let mut bad = ModelRegistry::builtin()
            .get(&ModelId::new("deepseek-v4-flash"))
            .expect("present")
            .clone();
        bad.capabilities.clear();
        assert!(b.try_add(bad).is_err());
    }

    #[test]
    fn builder_rejects_cross_provider_id_collision() {
        let mut d1 = ModelRegistry::builtin()
            .get(&ModelId::new("deepseek-v4-flash"))
            .expect("present")
            .clone();
        d1.provider = ProviderId::new("other");
        // Same id, different provider: first insert ok into empty
        // builder only if we bypass collision — try_add must refuse
        // the second one.
        let mut d2 = d1.clone();
        d2.display_name = "other".into();
        let mut bb = ModelRegistryBuilder::new();
        // Insert the canonical one first via legacy add.
        bb.add(
            ModelRegistry::builtin()
                .get(&ModelId::new("deepseek-v4-flash"))
                .expect("present")
                .clone(),
        );
        assert!(bb.try_add(d1).is_err());
    }

    #[test]
    fn empty_registry_stats_sane() {
        let r = ModelRegistry::empty();
        assert!(r.is_empty());
        assert!(r.validate().is_ok());
        assert_eq!(r.stats().models, 0);
        assert!(r.cheapest(&[Capability::Text]).is_none());
    }

    #[test]
    fn query_matches_and_sorts() {
        let r = ModelRegistry::builtin();
        let q = RegistryQuery::new()
            .require(Capability::Tools)
            .min_context(32_000)
            .sort(QuerySort::CheapestFirst)
            .limit(8);
        assert!(q.validate().is_ok());
        let hits = q.execute(&r).expect("executes");
        assert!(!hits.is_empty());
        assert!(hits.len() <= 8);
        for d in &hits {
            assert!(d.has(Capability::Tools));
            assert!(d.context_window >= 32_000);
        }
        assert!(!q.render().is_empty());
    }

    #[test]
    fn query_or_semantics() {
        let r = ModelRegistry::builtin();
        let q = RegistryQuery::new()
            .require_any(Capability::Tools)
            .require_any(Capability::StructuredOutput);
        let hits = q.execute(&r).expect("executes");
        assert!(!hits.is_empty());
        for d in &hits {
            assert!(d.has(Capability::Tools) || d.has(Capability::StructuredOutput));
        }
    }

    #[test]
    fn query_free_only_returns_free() {
        let r = ModelRegistry::builtin();
        let q = RegistryQuery::new().free_only(true);
        let hits = q.execute(&r).expect("executes");
        assert!(!hits.is_empty());
        for d in &hits {
            assert!(d.cost.is_free());
        }
    }

    #[test]
    fn query_allow_deny_conflict_is_invalid() {
        let q = RegistryQuery::new()
            .allow_provider(ProviderId::new("openai"))
            .deny_provider(ProviderId::new("openai"));
        assert!(q.validate().is_err());
        assert!(q.execute(&ModelRegistry::builtin()).is_err());
    }

    #[test]
    fn query_sort_parses() {
        assert_eq!(QuerySort::parse("cheap"), Some(QuerySort::CheapestFirst));
        assert_eq!(QuerySort::parse("fast"), Some(QuerySort::FastestFirst));
        assert_eq!(QuerySort::parse("quality"), Some(QuerySort::QualityDesc));
        assert_eq!(QuerySort::parse("context"), Some(QuerySort::MaxContext));
        assert!(QuerySort::parse("nope").is_none());
        assert_eq!(QuerySort::all().len(), 5);
    }

    #[test]
    fn query_result_order_deterministic() {
        let r = ModelRegistry::builtin();
        let q = RegistryQuery::new()
            .require(Capability::Tools)
            .sort(QuerySort::QualityDesc);
        let a: Vec<String> = q
            .execute(&r)
            .expect("executes")
            .iter()
            .map(|d| d.id.as_str().to_string())
            .collect();
        let b: Vec<String> = q
            .execute(&r)
            .expect("executes")
            .iter()
            .map(|d| d.id.as_str().to_string())
            .collect();
        assert_eq!(a, b);
    }

    #[test]
    fn audit_records_and_verifies() {
        let r = ModelRegistry::builtin();
        let fp = r.fingerprint();
        let mut audit = RegistryAudit::new();
        assert!(audit.is_empty());
        audit.record_add("gpt-5.6", "seeded from builtin".into(), &fp);
        audit.record_replace("gpt-5.6", "score refresh".into(), &fp);
        assert_eq!(audit.len(), 2);
        assert!(audit.verify().is_ok());
        assert!(!audit.head_hash().is_empty());
        assert!(audit.render(10).contains("gpt-5.6"));
    }

    #[test]
    fn audit_detects_tamper() {
        let r = ModelRegistry::builtin();
        let fp = r.fingerprint();
        let mut audit = RegistryAudit::new();
        audit.record_add("m", "first".into(), &fp);
        audit.entries[0].detail = "tampered".into();
        assert!(audit.verify().is_err());
    }

    #[test]
    fn audit_chain_links_entries() {
        let r = ModelRegistry::builtin();
        let fp = r.fingerprint();
        let mut audit = RegistryAudit::new();
        audit.record_add("a", "one".into(), &fp);
        audit.record_add("b", "two".into(), &fp);
        assert_eq!(audit.entries()[1].prev_hash, audit.entries()[0].entry_hash);
        assert!(audit.verify().is_ok());
    }

    #[test]
    fn audit_bounds_entries() {
        let mut audit = RegistryAudit::new();
        for i in 0..(MAX_AUDIT_ENTRIES + 50) {
            audit.record_add("m", format!("entry {i}"), "fp");
        }
        assert_eq!(audit.len(), MAX_AUDIT_ENTRIES);
        assert!(audit.verify().is_ok());
    }
}
