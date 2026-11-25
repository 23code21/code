// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model adapters — the canonical transport boundary.
//
// Every provider implements [`ModelAdapter`]. The trait is narrow by
// design: `complete` for a single response, `stream` for deltas,
// `provider` + `descriptor` for identity. Everything else — retry,
// fallback, routing, authorization, budgeting — lives above the
// trait. An adapter never retries, never authorizes, never logs
// bodies, never invents a model.
//
// Contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; every string is byte-capped.
//   4. `stream` emits exactly one `Done` chunk before `None`.
//   5. Adapters never inspect caller identity; authorization is the
//      caller's responsibility.
//   6. Adapters never log request bodies or API keys.
//   7. Adapters never retry. The retry layer above owns that.
//   8. `AdapterMap` is keyed by (provider, model). `get(provider)`
//      returns the provider default; `get_model` binds a concrete
//      model. A matching descriptor without an adapter is
//      `NoAdapter` — never a silent downgrade.
//   9. Request validation is explicit via `validate_request`.
//      Adapters also validate defensively; the helper exists so
//      callers fail fast before opening a socket.
//  10. Health is advisory. `AdapterHealth` tracks consecutive
//      failures and latency; the router decides what to do with it.
//  11. Every bound is a named constant. No magic numbers.
//
// Layout:
//
//     §1  Constants and bounds
//     §2  Stream alias + trait (stable API)
//     §3  Request validation
//     §4  Adapter health (consecutive failures, latency, circuit hint)
//     §5  Adapter stats (saturating counters)
//     §6  AdapterMap (model-level map + provider default)
//     §7  RequestRunner (shared HTTP client + helpers)
//     §8  MockAdapter (hermetic, test-only transport)
//     §9  WithTimeout wrapper (deadline without changing inner adapter)
//     §10 Tests

use anyhow::Result;
use futures::Stream;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::canonical::{
    CanonicalRequest, CanonicalResponse, CanonicalStreamChunk, CanonicalUsage, FinishReason,
    ReasoningLevel,
};
use super::descriptor::{Capability, ModelDescriptor, ModelId, ProviderId};
use super::error::{FabricError, FabricResult};

// ============================================================================
// §1 CONSTANTS AND BOUNDS
// ============================================================================

/// Maximum tool definitions validated per request.
pub const MAX_TOOLS_PER_REQUEST: usize = 128;

/// Maximum stop sequences validated per request.
pub const MAX_STOP_SEQUENCES: usize = 16;

/// Maximum messages validated per request.
pub const MAX_MESSAGES_PER_REQUEST: usize = 512;

/// Maximum estimated input tokens accepted by validation.
/// Requests above this are refused before any socket opens, even if
/// the descriptor claims a larger window — a defense against
/// accidental multi-megabyte prompts.
pub const HARD_MAX_INPUT_TOKENS: u64 = 2_000_000;

/// Maximum output tokens accepted by validation.
pub const HARD_MAX_OUTPUT_TOKENS: u32 = 256_000;

/// Maximum metadata entries accepted by validation.
pub const MAX_METADATA_ENTRIES: usize = 32;

/// Maximum bytes of a metadata key/value pair.
pub const MAX_METADATA_KV_BYTES: usize = 512;

/// Default consecutive-failure threshold before health reports
/// unhealthy.
pub const DEFAULT_UNHEALTHY_THRESHOLD: u32 = 3;

/// Hard cap on the unhealthy threshold.
pub const HARD_UNHEALTHY_THRESHOLD: u32 = 64;

/// Maximum latency samples retained per health tracker.
pub const MAX_LATENCY_SAMPLES: usize = 64;

/// Maximum adapters in a map.
pub const MAX_ADAPTERS: usize = 1_024;

/// Default request timeout for `WithTimeout`.
pub const DEFAULT_ADAPTER_TIMEOUT_SECS: u64 = 600;

/// Hard cap for adapter timeouts.
pub const HARD_ADAPTER_TIMEOUT_SECS: u64 = 3_600;

/// Maximum bytes of a rendered map / health string.
pub const MAX_RENDER_BYTES: usize = 8 * 1024;

// ============================================================================
// §2 STREAM ALIAS + TRAIT (STABLE API)
// ============================================================================

/// Boxed stream of canonical chunks.
pub type ModelAdapterStream =
    Pin<Box<dyn Stream<Item = FabricResult<CanonicalStreamChunk>> + Send>>;

/// The trait every provider implements.
///
/// Contract:
///
///   * `complete` performs a single non-streaming request. Adapters
///     that only support streaming implement this in terms of the
///     streaming path.
///   * `stream` returns a stream of canonical chunks. The stream MUST
///     emit exactly one `Done` chunk before returning `None`.
///   * `descriptor` returns the descriptor this adapter is bound to.
///   * Adapters never inspect the caller's identity; authorization is
///     the caller's responsibility.
///   * Adapters never log request bodies. They may log headers and
///     the request id.
///   * Adapters never retry. The retry layer above the fabric does.
#[async_trait::async_trait]
pub trait ModelAdapter: Send + Sync {
    /// The provider id this adapter serves.
    fn provider(&self) -> &ProviderId;

    /// The descriptor for the model this adapter is bound to.
    fn descriptor(&self) -> &ModelDescriptor;

    /// The base URL this adapter sends to, when it has one.
    ///
    /// Added for the R1 production path: `crate::llm::Provider::Fabric`
    /// decides metering locality from this value, exactly as the
    /// hand-written OpenAI-compat transport decides it from its own
    /// `base_url` field. Guessing locality from the provider id would
    /// be wrong twice — a `free` gateway may be loopback by default
    /// and repointed at a remote host by configuration, and an Ollama
    /// host may be either.
    ///
    /// The default is `None`, which every caller must read as
    /// "unknown", never as "local": an adapter that cannot state its
    /// endpoint is treated as remote by the metering rule, because
    /// under-reporting a local model costs precision while
    /// under-reporting a remote one pays a provider bill out of the
    /// free tier.
    ///
    /// This is a reporting hook, not a security control. Whether an
    /// empty key is accepted is decided inside the adapter that owns
    /// the URL.
    fn endpoint(&self) -> Option<&str> {
        None
    }

    /// Non-streaming completion.
    async fn complete(&self, request: &CanonicalRequest) -> FabricResult<CanonicalResponse>;

    /// Streaming completion.
    async fn stream(&self, request: CanonicalRequest) -> FabricResult<ModelAdapterStream>;
}

// ============================================================================
// §3 REQUEST VALIDATION
// ============================================================================

/// Why a request was refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationFailure {
    EmptyMessages,
    TooManyMessages { count: usize },
    MissingTextCapability,
    MissingToolsCapability,
    MissingStructuredOutputCapability,
    UnsupportedReasoningLevel { level: String },
    ContextExceeded { estimated: u64, window: u32 },
    OutputExceeded { requested: u32, max: u32 },
    TooManyTools { count: usize },
    TooManyStops { count: usize },
    BadTemperature,
    BadTopP,
    TooMuchMetadata { count: usize },
}

impl ValidationFailure {
    pub fn label(&self) -> &'static str {
        match self {
            Self::EmptyMessages => "empty_messages",
            Self::TooManyMessages { .. } => "too_many_messages",
            Self::MissingTextCapability => "missing_text",
            Self::MissingToolsCapability => "missing_tools",
            Self::MissingStructuredOutputCapability => "missing_structured_output",
            Self::UnsupportedReasoningLevel { .. } => "unsupported_reasoning",
            Self::ContextExceeded { .. } => "context_exceeded",
            Self::OutputExceeded { .. } => "output_exceeded",
            Self::TooManyTools { .. } => "too_many_tools",
            Self::TooManyStops { .. } => "too_many_stops",
            Self::BadTemperature => "bad_temperature",
            Self::BadTopP => "bad_top_p",
            Self::TooMuchMetadata { .. } => "too_much_metadata",
        }
    }

    fn reason(&self) -> String {
        match self {
            Self::EmptyMessages => "request has no messages".into(),
            Self::TooManyMessages { count } => {
                format!("{count} messages exceeds cap {MAX_MESSAGES_PER_REQUEST}")
            }
            Self::MissingTextCapability => "descriptor lacks Text capability".into(),
            Self::MissingToolsCapability => "request uses tools but descriptor lacks Tools".into(),
            Self::MissingStructuredOutputCapability => {
                "request uses structured output but descriptor lacks StructuredOutput".into()
            }
            Self::UnsupportedReasoningLevel { level } => {
                format!("descriptor does not support reasoning level {level}")
            }
            Self::ContextExceeded { estimated, window } => {
                format!("estimated {estimated} tokens exceeds window {window}")
            }
            Self::OutputExceeded { requested, max } => {
                format!("requested {requested} output tokens exceeds max {max}")
            }
            Self::TooManyTools { count } => {
                format!("{count} tools exceeds cap {MAX_TOOLS_PER_REQUEST}")
            }
            Self::TooManyStops { count } => {
                format!("{count} stop sequences exceeds cap {MAX_STOP_SEQUENCES}")
            }
            Self::BadTemperature => "temperature is NaN or infinite".into(),
            Self::BadTopP => "top_p is NaN or infinite".into(),
            Self::TooMuchMetadata { count } => {
                format!("{count} metadata entries exceeds cap {MAX_METADATA_ENTRIES}")
            }
        }
    }
}

/// Validate `request` against `descriptor` without performing I/O.
///
/// Returns `Ok(())` when the adapter would accept the shape, or a
/// typed `InvalidRequest` otherwise. Adapters call this defensively;
/// callers call it to fail fast before a socket opens.
pub fn validate_request(
    descriptor: &ModelDescriptor,
    request: &CanonicalRequest,
) -> FabricResult<()> {
    if let Some(f) = first_validation_failure(descriptor, request) {
        return Err(FabricError::InvalidRequest {
            reason: truncate(f.reason(), 512),
        });
    }
    Ok(())
}

/// The first validation failure, if any. `None` means valid.
pub fn first_validation_failure(
    descriptor: &ModelDescriptor,
    request: &CanonicalRequest,
) -> Option<ValidationFailure> {
    if request.messages.is_empty() {
        return Some(ValidationFailure::EmptyMessages);
    }
    if request.messages.len() > MAX_MESSAGES_PER_REQUEST {
        return Some(ValidationFailure::TooManyMessages {
            count: request.messages.len(),
        });
    }
    if !descriptor.has(Capability::Text) {
        return Some(ValidationFailure::MissingTextCapability);
    }
    if !request.tools.is_empty() && !descriptor.has(Capability::Tools) {
        return Some(ValidationFailure::MissingToolsCapability);
    }
    if request.structured_output.is_some() && !descriptor.has(Capability::StructuredOutput) {
        return Some(ValidationFailure::MissingStructuredOutputCapability);
    }
    if request.reasoning != ReasoningLevel::None
        && !descriptor.supports_reasoning(request.reasoning)
    {
        return Some(ValidationFailure::UnsupportedReasoningLevel {
            level: request.reasoning.label().to_string(),
        });
    }
    let estimated = request.estimated_input_tokens();
    if estimated > descriptor.context_window as u64 || estimated > HARD_MAX_INPUT_TOKENS {
        return Some(ValidationFailure::ContextExceeded {
            estimated,
            window: descriptor.context_window,
        });
    }
    if let Some(m) = request.max_output_tokens {
        if m > descriptor.max_output || m > HARD_MAX_OUTPUT_TOKENS {
            return Some(ValidationFailure::OutputExceeded {
                requested: m,
                max: descriptor.max_output,
            });
        }
    }
    if request.tools.len() > MAX_TOOLS_PER_REQUEST {
        return Some(ValidationFailure::TooManyTools {
            count: request.tools.len(),
        });
    }
    if request.stop.len() > MAX_STOP_SEQUENCES {
        return Some(ValidationFailure::TooManyStops {
            count: request.stop.len(),
        });
    }
    if let Some(t) = request.temperature {
        if !t.is_finite() {
            return Some(ValidationFailure::BadTemperature);
        }
    }
    if let Some(p) = request.top_p {
        if !p.is_finite() {
            return Some(ValidationFailure::BadTopP);
        }
    }
    if request.metadata.len() > MAX_METADATA_ENTRIES {
        return Some(ValidationFailure::TooMuchMetadata {
            count: request.metadata.len(),
        });
    }
    None
}

/// Validate and return all failures (bounded). Useful for UIs that
/// render every problem, not just the first.
pub fn all_validation_failures(
    descriptor: &ModelDescriptor,
    request: &CanonicalRequest,
) -> Vec<ValidationFailure> {
    let mut out = Vec::new();
    // Reuse the single-failure walk but continue past non-fatal
    // shape issues. Bounded: at most 16 entries.
    if request.messages.is_empty() {
        out.push(ValidationFailure::EmptyMessages);
    }
    if request.messages.len() > MAX_MESSAGES_PER_REQUEST {
        out.push(ValidationFailure::TooManyMessages {
            count: request.messages.len(),
        });
    }
    if !descriptor.has(Capability::Text) {
        out.push(ValidationFailure::MissingTextCapability);
    }
    if !request.tools.is_empty() && !descriptor.has(Capability::Tools) {
        out.push(ValidationFailure::MissingToolsCapability);
    }
    if request.structured_output.is_some() && !descriptor.has(Capability::StructuredOutput) {
        out.push(ValidationFailure::MissingStructuredOutputCapability);
    }
    if request.reasoning != ReasoningLevel::None
        && !descriptor.supports_reasoning(request.reasoning)
    {
        out.push(ValidationFailure::UnsupportedReasoningLevel {
            level: request.reasoning.label().to_string(),
        });
    }
    let estimated = request.estimated_input_tokens();
    if estimated > descriptor.context_window as u64 || estimated > HARD_MAX_INPUT_TOKENS {
        out.push(ValidationFailure::ContextExceeded {
            estimated,
            window: descriptor.context_window,
        });
    }
    if let Some(m) = request.max_output_tokens {
        if m > descriptor.max_output || m > HARD_MAX_OUTPUT_TOKENS {
            out.push(ValidationFailure::OutputExceeded {
                requested: m,
                max: descriptor.max_output,
            });
        }
    }
    if request.tools.len() > MAX_TOOLS_PER_REQUEST {
        out.push(ValidationFailure::TooManyTools {
            count: request.tools.len(),
        });
    }
    if request.stop.len() > MAX_STOP_SEQUENCES {
        out.push(ValidationFailure::TooManyStops {
            count: request.stop.len(),
        });
    }
    if let Some(t) = request.temperature {
        if !t.is_finite() {
            out.push(ValidationFailure::BadTemperature);
        }
    }
    if let Some(p) = request.top_p {
        if !p.is_finite() {
            out.push(ValidationFailure::BadTopP);
        }
    }
    if request.metadata.len() > MAX_METADATA_ENTRIES {
        out.push(ValidationFailure::TooMuchMetadata {
            count: request.metadata.len(),
        });
    }
    out.truncate(16);
    out
}

// ============================================================================
// §4 ADAPTER HEALTH
// ============================================================================

/// Advisory health for one adapter. The router reads this; the
/// adapter itself never changes behavior based on it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterHealth {
    pub provider: String,
    pub model: String,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub total_requests: u64,
    pub total_failures: u64,
    pub total_retriable: u64,
    pub unhealthy_threshold: u32,
    pub last_error_kind: Option<String>,
    pub last_latency_ms: Option<u64>,
    pub latency_p50_ms: Option<u64>,
    latency_samples: Vec<u64>,
}

impl AdapterHealth {
    pub fn new(provider: &str, model: &str) -> Self {
        Self {
            provider: truncate(provider.to_string(), 64),
            model: truncate(model.to_string(), 128),
            consecutive_failures: 0,
            consecutive_successes: 0,
            total_requests: 0,
            total_failures: 0,
            total_retriable: 0,
            unhealthy_threshold: DEFAULT_UNHEALTHY_THRESHOLD,
            last_error_kind: None,
            last_latency_ms: None,
            latency_p50_ms: None,
            latency_samples: Vec::new(),
        }
    }

    pub fn with_threshold(mut self, n: u32) -> Self {
        self.unhealthy_threshold = n.clamp(1, HARD_UNHEALTHY_THRESHOLD);
        self
    }

    pub fn is_healthy(&self) -> bool {
        self.consecutive_failures < self.unhealthy_threshold
    }

    pub fn failure_rate(&self) -> f64 {
        if self.total_requests == 0 {
            0.0
        } else {
            self.total_failures as f64 / self.total_requests as f64
        }
    }

    pub fn record_success(&mut self, latency: Duration) {
        self.total_requests = self.total_requests.saturating_add(1);
        self.consecutive_failures = 0;
        self.consecutive_successes = self.consecutive_successes.saturating_add(1);
        let ms = u64::try_from(latency.as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        self.last_latency_ms = Some(ms);
        if self.latency_samples.len() >= MAX_LATENCY_SAMPLES {
            self.latency_samples.remove(0);
        }
        self.latency_samples.push(ms);
        self.latency_p50_ms = Some(percentile(&self.latency_samples, 50));
    }

    pub fn record_failure(&mut self, err: &FabricError) {
        self.total_requests = self.total_requests.saturating_add(1);
        self.total_failures = self.total_failures.saturating_add(1);
        if err.is_retriable() {
            self.total_retriable = self.total_retriable.saturating_add(1);
        }
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.consecutive_successes = 0;
        self.last_error_kind = Some(err.kind().label().to_string());
    }

    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
        self.consecutive_successes = 0;
        self.last_error_kind = None;
    }

    pub fn render(&self) -> String {
        truncate(
            format!(
                "{}:{} healthy={} fails={} rate={:.3} p50={}ms last_err={}",
                self.provider,
                self.model,
                self.is_healthy(),
                self.consecutive_failures,
                self.failure_rate(),
                self.latency_p50_ms.unwrap_or(0),
                self.last_error_kind.as_deref().unwrap_or("-"),
            ),
            512,
        )
    }
}

fn percentile(samples: &[u64], pct: u32) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = ((pct as usize)
        .saturating_mul(sorted.len())
        .saturating_sub(1))
        / 100;
    sorted[idx.min(sorted.len().saturating_sub(1))]
}

// ============================================================================
// §5 ADAPTER STATS
// ============================================================================

/// Process-wide saturating counters per (provider, model).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdapterStats {
    entries: BTreeMap<(String, String), StatEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatEntry {
    pub requests: u64,
    pub successes: u64,
    pub failures: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_latency_ms: u64,
}

impl StatEntry {
    pub fn avg_latency_ms(&self) -> u64 {
        if self.requests == 0 {
            0
        } else {
            self.total_latency_ms / self.requests
        }
    }

    pub fn success_rate(&self) -> f64 {
        if self.requests == 0 {
            0.0
        } else {
            self.successes as f64 / self.requests as f64
        }
    }
}

impl AdapterStats {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(
        &mut self,
        provider: &str,
        model: &str,
        ok: bool,
        usage: Option<&CanonicalUsage>,
        latency: Duration,
    ) {
        if self.entries.len() >= MAX_ADAPTERS
            && !self
                .entries
                .contains_key(&(provider.to_string(), model.to_string()))
        {
            return;
        }
        let e = self
            .entries
            .entry((
                truncate(provider.to_string(), 64),
                truncate(model.to_string(), 128),
            ))
            .or_default();
        e.requests = e.requests.saturating_add(1);
        if ok {
            e.successes = e.successes.saturating_add(1);
        } else {
            e.failures = e.failures.saturating_add(1);
        }
        if let Some(u) = usage {
            e.input_tokens = e.input_tokens.saturating_add(u.input_tokens);
            e.output_tokens = e.output_tokens.saturating_add(u.output_tokens);
        }
        e.total_latency_ms = e.total_latency_ms.saturating_add(
            u64::try_from(latency.as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX),
        );
    }

    pub fn get(&self, provider: &str, model: &str) -> Option<&StatEntry> {
        self.entries.get(&(provider.to_string(), model.to_string()))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "adapter stats: {} entr(ies)\n",
            self.entries.len()
        ));
        for ((p, m), e) in self.entries.iter().take(32) {
            out.push_str(&format!(
                "  {p}:{m} req={} ok={} rate={:.3} avg={}ms in={} out={}\n",
                e.requests,
                e.successes,
                e.success_rate(),
                e.avg_latency_ms(),
                e.input_tokens,
                e.output_tokens,
            ));
            if out.len() > MAX_RENDER_BYTES {
                break;
            }
        }
        truncate(out, MAX_RENDER_BYTES)
    }
}

// ============================================================================
// §6 ADAPTER MAP
// ============================================================================

/// Map of (provider, model) → adapter, plus a default model per
/// provider.
///
/// Rationale: several registry models share a provider id
/// (`deepseek-v4` and `deepseek-v4-flash` are both `deepseek`).
/// A provider-only map can hold just one of them; the last insert
/// wins and the other model silently resolves to the wrong adapter.
/// This map stores every adapter by (provider, model) and keeps an
/// explicit default per provider, so `get(provider)` is defined and
/// `get_model(provider, model)` is exact.
#[derive(Default, Clone)]
pub struct AdapterMap {
    by_model: BTreeMap<(ProviderId, ModelId), Arc<dyn ModelAdapter>>,
    default_for_provider: BTreeMap<ProviderId, ModelId>,
}

// Manual: the map holds `Arc<dyn ModelAdapter>`, so `derive` cannot work and
// printing the adapters would leak routing internals. The shape is what a
// debugger actually needs here.
impl std::fmt::Debug for AdapterMap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdapterMap")
            .field("models", &self.by_model.len())
            .field("providers", &self.default_for_provider.len())
            .finish()
    }
}

impl AdapterMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert an adapter. Keyed by (provider, model). The inserted
    /// model becomes the provider default (last insert wins for the
    /// default; the map itself never loses an adapter).
    pub fn insert(&mut self, adapter: Arc<dyn ModelAdapter>) {
        let p = adapter.provider().clone();
        let m = adapter.descriptor().id.clone();
        self.by_model.insert((p.clone(), m.clone()), adapter);
        self.default_for_provider.insert(p, m);
        // Bound the map: evict lexicographically-first non-default
        // entries beyond the cap. Deterministic.
        while self.by_model.len() > MAX_ADAPTERS {
            let victim = self
                .by_model
                .keys()
                .find(|(p, m)| self.default_for_provider.get(p) != Some(m))
                .cloned();
            match victim {
                Some(k) => {
                    self.by_model.remove(&k);
                }
                None => break,
            }
        }
    }

    /// Insert with an explicit default flag. When `as_default` is
    /// false, the provider default is left untouched.
    pub fn insert_with_default(&mut self, adapter: Arc<dyn ModelAdapter>, as_default: bool) {
        let p = adapter.provider().clone();
        let m = adapter.descriptor().id.clone();
        self.by_model.insert((p.clone(), m.clone()), adapter);
        if as_default || !self.default_for_provider.contains_key(&p) {
            self.default_for_provider.insert(p, m);
        }
    }

    /// Provider default (stable API). `None` when no adapter for the
    /// provider is registered.
    pub fn get(&self, provider: &ProviderId) -> Option<&Arc<dyn ModelAdapter>> {
        let m = self.default_for_provider.get(provider)?;
        self.by_model.get(&(provider.clone(), m.clone()))
    }

    /// Exact (provider, model) lookup.
    pub fn get_model(
        &self,
        provider: &ProviderId,
        model: &ModelId,
    ) -> Option<&Arc<dyn ModelAdapter>> {
        self.by_model.get(&(provider.clone(), model.clone()))
    }

    pub fn contains_provider(&self, provider: &ProviderId) -> bool {
        self.default_for_provider.contains_key(provider)
    }

    pub fn contains_model(&self, provider: &ProviderId, model: &ModelId) -> bool {
        self.by_model
            .contains_key(&(provider.clone(), model.clone()))
    }

    pub fn remove_model(&mut self, provider: &ProviderId, model: &ModelId) -> bool {
        let removed = self
            .by_model
            .remove(&(provider.clone(), model.clone()))
            .is_some();
        if removed {
            // If the removed model was the default, promote the
            // lexicographically-first remaining model for the
            // provider, or drop the provider entry.
            if self.default_for_provider.get(provider) == Some(model) {
                let next = self
                    .by_model
                    .keys()
                    .filter(|(p, _)| p == provider)
                    .map(|(_, m)| m.clone())
                    .next();
                match next {
                    Some(n) => {
                        self.default_for_provider.insert(provider.clone(), n);
                    }
                    None => {
                        self.default_for_provider.remove(provider);
                    }
                }
            }
        }
        removed
    }

    pub fn len(&self) -> usize {
        self.by_model.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_model.is_empty()
    }

    pub fn provider_count(&self) -> usize {
        self.default_for_provider.len()
    }

    /// Distinct provider ids (defaults). Stable API surface kept:
    /// callers that iterated providers keep working.
    pub fn providers(&self) -> Vec<&ProviderId> {
        self.default_for_provider.keys().collect()
    }

    /// Every (provider, model) pair, in ascending order.
    pub fn models(&self) -> Vec<(&ProviderId, &ModelId)> {
        self.by_model.keys().map(|(p, m)| (p, m)).collect()
    }

    pub fn models_for_provider(&self, provider: &ProviderId) -> Vec<&ModelId> {
        self.by_model
            .keys()
            .filter(|(p, _)| p == provider)
            .map(|(_, m)| m)
            .collect()
    }

    pub fn default_model_for(&self, provider: &ProviderId) -> Option<&ModelId> {
        self.default_for_provider.get(provider)
    }

    /// Consistency check: every default points at a live adapter, and
    /// every adapter's own provider/model matches its key.
    pub fn validate(&self) -> Result<(), String> {
        for (p, m) in self.default_for_provider.iter() {
            if !self.by_model.contains_key(&(p.clone(), m.clone())) {
                return Err(format!("default {p}:{} has no adapter", m.as_str()));
            }
        }
        for ((kp, km), a) in self.by_model.iter() {
            if a.provider() != kp {
                return Err("adapter provider mismatches map key".into());
            }
            if &a.descriptor().id != km {
                return Err("adapter model mismatches map key".into());
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "adapters: {} adapter(s), {} provider(s)\n",
            self.by_model.len(),
            self.default_for_provider.len()
        ));
        let mut seen: BTreeSet<ProviderId> = BTreeSet::new();
        for (p, m) in self.by_model.keys() {
            let def = self.default_for_provider.get(p) == Some(m);
            out.push_str(&format!(
                "  {p}:{}{}\n",
                m.as_str(),
                if def { " (default)" } else { "" }
            ));
            seen.insert(p.clone());
            if out.len() > MAX_RENDER_BYTES {
                break;
            }
        }
        truncate(out, MAX_RENDER_BYTES)
    }
}

// ============================================================================
// §7 REQUEST RUNNER
// ============================================================================

/// A single SSE parser + request runner that every adapter builds on.
/// Kept here so adapter files stay small.
#[derive(Debug)]
pub struct RequestRunner;

impl RequestRunner {
    /// Default HTTP client. Configured with sensible timeouts.
    pub fn client() -> Result<reqwest::Client> {
        Self::client_with_timeout(Duration::from_secs(600))
    }

    /// HTTP client with an explicit total timeout.
    pub fn client_with_timeout(timeout: Duration) -> Result<reqwest::Client> {
        let secs = timeout.as_secs().clamp(1, HARD_ADAPTER_TIMEOUT_SECS);
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(secs))
            .pool_idle_timeout(Duration::from_secs(90))
            .http2_adaptive_window(true)
            .build()
            .map_err(|e| anyhow::anyhow!("http client: {e}"))
    }

    /// Validate a base URL without opening a socket.
    /// `http(s)://` only, no whitespace, no embedded credentials.
    pub fn validate_base_url(url: &str, max_bytes: usize) -> Result<(), FabricError> {
        if url.len() > max_bytes {
            return Err(FabricError::invalid_request("base url exceeds cap"));
        }
        let t = url.trim();
        if t.is_empty() {
            return Err(FabricError::invalid_request("base url must be non-empty"));
        }
        if t.contains('\n') || t.contains('\r') || t.contains(' ') {
            return Err(FabricError::invalid_request("base url contains whitespace"));
        }
        let lower = t.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return Err(FabricError::invalid_request(
                "base url must start with http:// or https://",
            ));
        }
        if let Some(pos) = t.find("://") {
            let after = t.get(pos + 3..).unwrap_or_default();
            let host = after.split('/').next().unwrap_or(after);
            if host.contains('@') {
                return Err(FabricError::invalid_request(
                    "base url must not embed credentials",
                ));
            }
        }
        Ok(())
    }

    /// True for loopback hosts where an empty key means local models.
    pub fn is_loopback(url: &str) -> bool {
        let lower = url.to_ascii_lowercase();
        lower.contains("://localhost")
            || lower.contains("://127.0.0.1")
            || lower.contains("://[::1]")
            || lower.contains("://0.0.0.0")
    }
}

// ============================================================================
// §8 MOCK ADAPTER (HERMETIC, TEST-ONLY TRANSPORT)
// ============================================================================

/// In-memory adapter. No network. Returns a canned response for
/// `complete` and a deterministic chunk sequence for `stream`.
/// Used by unit tests and by dry-run paths that need a live
/// `ModelAdapter` without credentials.
#[derive(Debug)]
pub struct MockAdapter {
    descriptor: ModelDescriptor,
    text: String,
    latency: Duration,
}

impl MockAdapter {
    pub fn new(descriptor: ModelDescriptor) -> Self {
        Self {
            descriptor,
            text: "mock response".into(),
            latency: Duration::from_millis(0),
        }
    }

    pub fn with_text(mut self, t: impl Into<String>) -> Self {
        self.text = truncate(t.into(), 64 * 1024);
        self
    }

    pub fn with_latency(mut self, d: Duration) -> Self {
        self.latency = d.min(Duration::from_secs(60));
        self
    }
}

#[async_trait::async_trait]
impl ModelAdapter for MockAdapter {
    fn provider(&self) -> &ProviderId {
        &self.descriptor.provider
    }

    fn descriptor(&self) -> &ModelDescriptor {
        &self.descriptor
    }

    // No endpoint: this transport has no socket. The default `None`
    // already means "unknown", and callers read that as remote — which
    // is the correct reading for a scripted provider.

    async fn complete(&self, request: &CanonicalRequest) -> FabricResult<CanonicalResponse> {
        validate_request(&self.descriptor, request)?;
        if !self.latency.is_zero() {
            tokio::time::sleep(self.latency).await;
        }
        Ok(CanonicalResponse {
            text: self.text.clone(),
            tool_calls: Vec::new(),
            finish_reason: FinishReason::Stop,
            usage: CanonicalUsage::empty(),
            extra: BTreeMap::new(),
        })
    }

    async fn stream(&self, request: CanonicalRequest) -> FabricResult<ModelAdapterStream> {
        validate_request(&self.descriptor, &request)?;
        let text = self.text.clone();
        let latency = self.latency;
        let stream = async_stream::try_stream! {
            if !latency.is_zero() {
                tokio::time::sleep(latency).await;
            }
            if !text.is_empty() {
                // Split deterministically in halves so chunk
                // reassembly is exercised.
                let mid = text.len() / 2;
                let (a, b) = text.split_at(mid.min(text.len()));
                if !a.is_empty() {
                    yield CanonicalStreamChunk::TextDelta { text: a.to_string() };
                }
                if !b.is_empty() {
                    yield CanonicalStreamChunk::TextDelta { text: b.to_string() };
                }
            }
            yield CanonicalStreamChunk::Done { finish_reason: FinishReason::Stop };
        };
        Ok(Box::pin(stream))
    }
}

// ============================================================================
// §9 TIMEOUT WRAPPER
// ============================================================================

/// Deadline wrapper around any adapter. The inner adapter is
/// untouched; this layer applies a wall-clock timeout to `complete`
/// and to stream construction (not to the stream body — the caller
/// owns consumption deadlines via its own `select!`).
pub struct WithTimeout {
    inner: Arc<dyn ModelAdapter>,
    timeout: Duration,
}

impl std::fmt::Debug for WithTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WithTimeout")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl WithTimeout {
    pub fn new(inner: Arc<dyn ModelAdapter>, timeout: Duration) -> Self {
        let secs = timeout.as_secs().clamp(1, HARD_ADAPTER_TIMEOUT_SECS);
        Self {
            inner,
            timeout: Duration::from_secs(secs),
        }
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn inner(&self) -> &Arc<dyn ModelAdapter> {
        &self.inner
    }
}

#[async_trait::async_trait]
impl ModelAdapter for WithTimeout {
    fn provider(&self) -> &ProviderId {
        self.inner.provider()
    }

    fn descriptor(&self) -> &ModelDescriptor {
        self.inner.descriptor()
    }

    fn endpoint(&self) -> Option<&str> {
        self.inner.endpoint()
    }

    async fn complete(&self, request: &CanonicalRequest) -> FabricResult<CanonicalResponse> {
        match tokio::time::timeout(self.timeout, self.inner.complete(request)).await {
            Ok(r) => r,
            Err(_) => Err(FabricError::Bounded {
                reason: format!("adapter timed out after {}s", self.timeout.as_secs()),
            }),
        }
    }

    async fn stream(&self, request: CanonicalRequest) -> FabricResult<ModelAdapterStream> {
        match tokio::time::timeout(self.timeout, self.inner.stream(request)).await {
            Ok(r) => r,
            Err(_) => Err(FabricError::Bounded {
                reason: format!(
                    "adapter stream setup timed out after {}s",
                    self.timeout.as_secs()
                ),
            }),
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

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

/// Measure an adapter call. Returns (result, elapsed).
pub async fn timed_complete(
    adapter: &Arc<dyn ModelAdapter>,
    request: &CanonicalRequest,
) -> (FabricResult<CanonicalResponse>, Duration) {
    let start = Instant::now();
    let r = adapter.complete(request).await;
    (r, start.elapsed())
}

// ============================================================================
// §10 TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::model_fabric::canonical::{CanonicalMessage, CanonicalTool};
    use crate::model_fabric::descriptor::{
        CostProfile, DataClass, LatencyClass, LatencyProfile, ReliabilityProfile,
    };

    fn descriptor() -> ModelDescriptor {
        ModelDescriptor {
            id: ModelId::new("test-model"),
            provider: ProviderId::new("test"),
            display_name: "Test".into(),
            context_window: 32_000,
            max_output: 8_000,
            capabilities: vec![Capability::Text, Capability::Tools, Capability::Streaming],
            reasoning_levels: vec![ReasoningLevel::None],
            accepts_images: false,
            accepts_audio: false,
            accepts_video: false,
            cost: CostProfile::flat(1_000, 3_000),
            latency: LatencyProfile::new(200, 600, 1_500, LatencyClass::Fast),
            reliability: ReliabilityProfile::unknown(),
            coding_score: 0.5,
            reasoning_score: 0.5,
            security_score: 0.5,
            max_data_class: DataClass::Internal,
            notes: String::new(),
        }
    }

    fn req_simple() -> CanonicalRequest {
        CanonicalRequest::new(vec![CanonicalMessage::user("hi")])
    }

    #[test]
    fn validate_accepts_simple_request() {
        assert!(validate_request(&descriptor(), &req_simple()).is_ok());
        assert!(first_validation_failure(&descriptor(), &req_simple()).is_none());
    }

    #[test]
    fn validate_rejects_empty_messages() {
        let r = CanonicalRequest::new(vec![]);
        let e = validate_request(&descriptor(), &r).unwrap_err();
        assert!(e.to_string().contains("no messages"));
    }

    #[test]
    fn validate_rejects_tools_without_capability() {
        let mut d = descriptor();
        d.capabilities.retain(|c| *c != Capability::Tools);
        let mut r = req_simple();
        r.tools.push(CanonicalTool::new(
            "t",
            "d",
            serde_json::json!({"type": "object"}),
        ));
        assert!(validate_request(&d, &r).is_err());
    }

    #[test]
    fn validate_rejects_context_overflow() {
        let d = descriptor();
        let big = "x".repeat(200_000);
        let r = CanonicalRequest::new(vec![CanonicalMessage::user(big)]);
        let f = first_validation_failure(&d, &r).expect("fails");
        assert_eq!(f.label(), "context_exceeded");
    }

    #[test]
    fn validate_rejects_bad_temperature() {
        let mut r = req_simple();
        r.temperature = Some(f32::NAN);
        assert!(validate_request(&descriptor(), &r).is_err());
    }

    #[test]
    fn validation_labels_stable() {
        assert_eq!(ValidationFailure::EmptyMessages.label(), "empty_messages");
    }

    #[test]
    fn all_failures_bounded() {
        let d = descriptor();
        let r = CanonicalRequest::new(vec![]);
        let v = all_validation_failures(&d, &r);
        assert!(!v.is_empty());
        assert!(v.len() <= 16);
    }

    #[test]
    fn health_tracks_failures() {
        let mut h = AdapterHealth::new("p", "m");
        assert!(h.is_healthy());
        h.record_failure(&FabricError::transport("down"));
        h.record_failure(&FabricError::transport("down"));
        h.record_failure(&FabricError::transport("down"));
        assert!(!h.is_healthy());
        h.record_success(Duration::from_millis(10));
        assert!(h.is_healthy());
        assert!(h.render().contains("p:m"));
    }

    #[test]
    fn stats_record_and_render() {
        let mut s = AdapterStats::new();
        assert!(s.is_empty());
        s.record("p", "m", true, None, Duration::from_millis(5));
        s.record("p", "m", false, None, Duration::from_millis(7));
        let e = s.get("p", "m").expect("entry");
        assert_eq!(e.requests, 2);
        assert!((e.success_rate() - 0.5).abs() < 1e-9);
        assert!(s.render().contains("p:m"));
    }

    #[test]
    fn map_stores_two_models_same_provider() {
        let mut map = AdapterMap::new();
        assert!(map.is_empty());
        let mut d1 = descriptor();
        d1.id = ModelId::new("m1");
        let mut d2 = descriptor();
        d2.id = ModelId::new("m2");
        map.insert(Arc::new(MockAdapter::new(d1)));
        map.insert(Arc::new(MockAdapter::new(d2)));
        // Both adapters retained; default is the last insert.
        assert_eq!(map.len(), 2);
        assert_eq!(map.provider_count(), 1);
        assert!(map.get(&ProviderId::new("test")).is_some());
        assert!(map
            .get_model(&ProviderId::new("test"), &ModelId::new("m1"))
            .is_some());
        assert!(map
            .get_model(&ProviderId::new("test"), &ModelId::new("m2"))
            .is_some());
        assert_eq!(
            map.default_model_for(&ProviderId::new("test"))
                .map(|m| m.as_str()),
            Some("m2")
        );
        assert!(map.validate().is_ok());
        assert_eq!(map.models_for_provider(&ProviderId::new("test")).len(), 2);
        assert!(map.render().contains("m1"));
    }

    #[test]
    fn map_remove_promotes_next_default() {
        let mut map = AdapterMap::new();
        let mut d1 = descriptor();
        d1.id = ModelId::new("a");
        let mut d2 = descriptor();
        d2.id = ModelId::new("b");
        map.insert(Arc::new(MockAdapter::new(d1)));
        map.insert(Arc::new(MockAdapter::new(d2)));
        assert!(map.remove_model(&ProviderId::new("test"), &ModelId::new("b")));
        assert_eq!(
            map.default_model_for(&ProviderId::new("test"))
                .map(|m| m.as_str()),
            Some("a")
        );
        assert!(map.remove_model(&ProviderId::new("test"), &ModelId::new("a")));
        assert!(map.is_empty());
    }

    #[test]
    fn runner_validates_base_url() {
        assert!(RequestRunner::validate_base_url("https://api.example.com/v1", 2048).is_ok());
        assert!(RequestRunner::validate_base_url("ftp://x", 2048).is_err());
        assert!(RequestRunner::validate_base_url("https://u:p@h/v1", 2048).is_err());
        assert!(RequestRunner::is_loopback("http://127.0.0.1:11434/v1"));
        assert!(!RequestRunner::is_loopback("https://api.example.com/v1"));
    }

    #[tokio::test]
    async fn mock_complete_and_stream() {
        let a = MockAdapter::new(descriptor()).with_text("hello world");
        let r = a.complete(&req_simple()).await.expect("completes");
        assert_eq!(r.text, "hello world");
        let s = a.stream(req_simple()).await.expect("streams");
        let chunks: Vec<_> = futures::StreamExt::collect::<Vec<_>>(s).await;
        // Two text deltas + one Done.
        assert_eq!(chunks.len(), 3);
    }

    #[tokio::test]
    async fn mock_rejects_tools_without_capability() {
        let mut d = descriptor();
        d.capabilities.retain(|c| *c != Capability::Tools);
        let a = MockAdapter::new(d);
        let mut r = req_simple();
        r.tools.push(CanonicalTool::new(
            "t",
            "d",
            serde_json::json!({"type": "object"}),
        ));
        assert!(a.complete(&r).await.is_err());
    }

    #[tokio::test]
    async fn timeout_wrapper_times_out() {
        let inner: Arc<dyn ModelAdapter> =
            Arc::new(MockAdapter::new(descriptor()).with_latency(Duration::from_secs(5)));
        let w = WithTimeout::new(inner, Duration::from_secs(1));
        assert!(w.complete(&req_simple()).await.is_err());
    }

    #[tokio::test]
    async fn timed_complete_measures() {
        let a: Arc<dyn ModelAdapter> = Arc::new(MockAdapter::new(descriptor()));
        let (r, d) = timed_complete(&a, &req_simple()).await;
        assert!(r.is_ok());
        assert!(d.as_millis() < 5_000);
    }
}
