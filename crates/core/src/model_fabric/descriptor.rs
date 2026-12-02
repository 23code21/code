// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model descriptor. Every field is public, every field is bounded,
// every field is meant to be inspected by the selector and by the
// router. There are no hidden defaults — if a descriptor is missing a
// field, that field is `None`, not a guess.
//
// This module is the canonical vocabulary for what a model *is*:
// its identity, its capabilities, its cost, its latency, its
// reliability, and its quality. The registry (`registry.rs`) stores
// descriptors; the selector (`selector.rs`) ranks them; the adapter
// layer (`adapter.rs`, `adapters/`) binds them to transports.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; every string is byte-capped.
//   4. Scores are always in `[0, 1]`. NaN becomes `0.0`.
//   5. Deterministic: same inputs produce byte-identical fingerprints
//      and renders.
//   6. Validation is explicit via `validate()`. A descriptor that
//      fails validation is refused by the registry builder, never
//      silently repaired.
//   7. Fingerprints are domain-separated SHA-256 over canonical
//      fields. A single-byte change produces a different fingerprint.
//   8. Every bound is a named constant. No magic numbers.
//
// Layout:
//
//     §1  Constants and bounds
//     §2  ProviderId / ModelId (identity + validation)
//     §3  Capability (vocabulary + parsing + implication)
//     §4  CapabilitySet (validated set algebra)
//     §5  LatencyClass + LatencyProfile (ranking + estimation)
//     §6  CostProfile (validation + estimation + comparison)
//     §7  ReliabilityProfile (observations + Wilson bound)
//     §8  ModelDescriptor (validation + fingerprint + scoring)
//     §9  DescriptorBuilder (fluent, validated construction)
//     §10 DescriptorDiff (field-level comparison)
//     §11 Compatibility report (requirements checking)
//     §12 Rendering (human + compact + JSON)
//     §13 Tests

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;

// ============================================================================
// §1 CONSTANTS AND BOUNDS
// ============================================================================

/// Maximum bytes of a provider id.
pub const MAX_PROVIDER_ID_BYTES: usize = 64;

/// Maximum bytes of a model id.
pub const MAX_MODEL_ID_BYTES: usize = 128;

/// Maximum bytes of a display name.
pub const MAX_DISPLAY_NAME_BYTES: usize = 256;

/// Maximum capabilities per descriptor.
pub const MAX_CAPABILITIES: usize = 32;

/// Maximum reasoning levels per descriptor.
pub const MAX_REASONING_LEVELS: usize = 8;

/// Maximum bytes of descriptor notes.
pub const MAX_NOTES_BYTES: usize = 4 * 1024;

/// Maximum context window accepted (16M tokens).
pub const MAX_CONTEXT_WINDOW: u32 = 16_000_000;

/// Maximum output tokens accepted (1M).
pub const MAX_OUTPUT_TOKENS: u32 = 1_000_000;

/// Minimum context window for a usable chat model.
pub const MIN_CONTEXT_WINDOW: u32 = 1_024;

/// Minimum output tokens for a usable chat model.
pub const MIN_OUTPUT_TOKENS: u32 = 256;

/// Domain separator for descriptor fingerprints.
pub const FINGERPRINT_DOMAIN: &[u8] = b"milo-model-descriptor-v1\x00";

/// Schema version for serialized descriptors.
pub const DESCRIPTOR_SCHEMA: u32 = 1;

// ============================================================================
// §2 PROVIDER ID / MODEL ID
// ============================================================================

/// Stable provider id. Used as a map key and in error messages.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderId(String);

impl ProviderId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(truncate(s.into(), MAX_PROVIDER_ID_BYTES))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the id uses only safe characters.
    /// Allowed: `[a-z0-9_-]`, lowercase. Uppercase is accepted but
    /// normalized by `normalized()`.
    pub fn is_valid(&self) -> bool {
        is_valid_provider_str(&self.0)
    }

    /// Lowercase normalized form.
    pub fn normalized(&self) -> Self {
        Self(truncate(self.0.to_ascii_lowercase(), MAX_PROVIDER_ID_BYTES))
    }

    /// Validation for registry insertion.
    pub fn validate(&self) -> Result<(), String> {
        if self.0.trim().is_empty() {
            return Err("provider id is empty".into());
        }
        if self.0.len() > MAX_PROVIDER_ID_BYTES {
            return Err(format!("provider id exceeds {MAX_PROVIDER_ID_BYTES} bytes"));
        }
        if self.0.chars().any(char::is_control) {
            return Err("provider id contains control characters".into());
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(FINGERPRINT_DOMAIN);
        h.update(b"provider\x00");
        h.update(self.0.as_bytes());
        hex::encode(h.finalize())
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_valid_provider_str(s: &str) -> bool {
    if s.trim().is_empty() {
        return false;
    }
    s.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

/// Stable model id, e.g. "gpt-5.6", "claude-opus-4.6".
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModelId(String);

impl ModelId {
    pub fn new(s: impl Into<String>) -> Self {
        Self(truncate(s.into(), MAX_MODEL_ID_BYTES))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_valid(&self) -> bool {
        is_valid_model_str(&self.0)
    }

    pub fn normalized(&self) -> Self {
        Self(truncate(self.0.to_ascii_lowercase(), MAX_MODEL_ID_BYTES))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.0.trim().is_empty() {
            return Err("model id is empty".into());
        }
        if self.0.len() > MAX_MODEL_ID_BYTES {
            return Err(format!("model id exceeds {MAX_MODEL_ID_BYTES} bytes"));
        }
        if self.0.chars().any(char::is_control) {
            return Err("model id contains control characters".into());
        }
        Ok(())
    }

    /// `provider:model` qualified name.
    pub fn qualified(&self, provider: &ProviderId) -> String {
        format!("{}:{}", provider.as_str(), self.as_str())
    }

    pub fn fingerprint(&self, provider: &ProviderId) -> String {
        let mut h = Sha256::new();
        h.update(FINGERPRINT_DOMAIN);
        h.update(b"model\x00");
        h.update(provider.as_str().as_bytes());
        h.update(b"\x00");
        h.update(self.0.as_bytes());
        hex::encode(h.finalize())
    }
}

impl fmt::Display for ModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn is_valid_model_str(s: &str) -> bool {
    if s.trim().is_empty() {
        return false;
    }
    s.chars().all(|c| {
        c.is_ascii_lowercase()
            || c.is_ascii_uppercase()
            || c.is_ascii_digit()
            || c == '_'
            || c == '-'
            || c == '.'
            || c == ':'
    })
}

// ============================================================================
// §3 CAPABILITY
// ============================================================================

/// A capability a caller can require. The set is intentionally small
/// and orthogonal. Providers that have sub-capabilities (e.g. tools
/// that can be called in parallel) are modeled by a separate
/// `Capability` variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Basic text in / text out.
    Text,
    /// Multimodal image input.
    Vision,
    /// Multimodal audio input.
    AudioInput,
    /// Audio output (speech).
    AudioOutput,
    /// Video input.
    Video,
    /// Tool / function calling.
    Tools,
    /// Parallel tool calls within a single turn.
    ParallelTools,
    /// Structured output enforced by the provider (JSON schema).
    StructuredOutput,
    /// Provider-side search (web).
    WebSearch,
    /// Provider-side code execution sandbox.
    CodeExecution,
    /// Computer-use / OS automation.
    ComputerUse,
    /// Long-running deep reasoning (extended thinking).
    DeepReasoning,
    /// Prompt caching (cost reduction on repeated prefixes).
    PromptCaching,
    /// Batch API (asynchronous bulk).
    Batch,
    /// Streaming responses.
    Streaming,
    /// Deterministic temperature = 0 mode (best-effort).
    Deterministic,
}

impl Capability {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Vision => "vision",
            Self::AudioInput => "audio_input",
            Self::AudioOutput => "audio_output",
            Self::Video => "video",
            Self::Tools => "tools",
            Self::ParallelTools => "parallel_tools",
            Self::StructuredOutput => "structured_output",
            Self::WebSearch => "web_search",
            Self::CodeExecution => "code_execution",
            Self::ComputerUse => "computer_use",
            Self::DeepReasoning => "deep_reasoning",
            Self::PromptCaching => "prompt_caching",
            Self::Batch => "batch",
            Self::Streaming => "streaming",
            Self::Deterministic => "deterministic",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Text,
            Self::Vision,
            Self::AudioInput,
            Self::AudioOutput,
            Self::Video,
            Self::Tools,
            Self::ParallelTools,
            Self::StructuredOutput,
            Self::WebSearch,
            Self::CodeExecution,
            Self::ComputerUse,
            Self::DeepReasoning,
            Self::PromptCaching,
            Self::Batch,
            Self::Streaming,
            Self::Deterministic,
        ]
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "text" => Some(Self::Text),
            "vision" | "image" | "images" => Some(Self::Vision),
            "audio_input" | "audio-in" | "audioin" => Some(Self::AudioInput),
            "audio_output" | "audio-out" | "tts" | "speech" => Some(Self::AudioOutput),
            "video" => Some(Self::Video),
            "tools" | "tool" | "function_calling" | "function-calling" => Some(Self::Tools),
            "parallel_tools" | "parallel-tools" | "parallel" => Some(Self::ParallelTools),
            "structured_output" | "structured-output" | "json_mode" | "json-mode" => {
                Some(Self::StructuredOutput)
            }
            "web_search" | "web-search" | "search" | "websearch" => Some(Self::WebSearch),
            "code_execution" | "code-execution" | "codeexec" => Some(Self::CodeExecution),
            "computer_use" | "computer-use" | "computeruse" => Some(Self::ComputerUse),
            "deep_reasoning" | "deep-reasoning" | "reasoning" | "thinking" => {
                Some(Self::DeepReasoning)
            }
            "prompt_caching" | "prompt-caching" | "caching" | "cache" => Some(Self::PromptCaching),
            "batch" => Some(Self::Batch),
            "streaming" | "stream" | "sse" => Some(Self::Streaming),
            "deterministic" | "temperature_zero" | "temp0" => Some(Self::Deterministic),
            _ => None,
        }
    }

    /// Capabilities this capability implies. E.g. `ParallelTools`
    /// implies `Tools`; `ComputerUse` implies `Tools` + `Vision`.
    pub fn implies(&self) -> &'static [Self] {
        match self {
            Self::ParallelTools => &[Self::Tools],
            Self::ComputerUse => &[Self::Tools, Self::Vision],
            Self::CodeExecution => &[Self::Tools],
            Self::AudioOutput => &[Self::Text],
            Self::Video => &[Self::Vision],
            Self::Text
            | Self::Vision
            | Self::AudioInput
            | Self::Tools
            | Self::StructuredOutput
            | Self::WebSearch
            | Self::DeepReasoning
            | Self::PromptCaching
            | Self::Batch
            | Self::Streaming
            | Self::Deterministic => &[],
        }
    }

    /// Whether `have` satisfies a requirement of `self`, including
    /// implication (e.g. having `ParallelTools` satisfies `Tools`).
    pub fn satisfied_by(&self, have: &[Self]) -> bool {
        if have.contains(self) {
            return true;
        }
        // Reverse implication: a capability that implies `self`
        // satisfies the requirement.
        for h in have {
            if h.implies().contains(self) {
                return true;
            }
        }
        false
    }

    /// Human description.
    pub fn description(&self) -> &'static str {
        match self {
            Self::Text => "basic text in / text out",
            Self::Vision => "image input",
            Self::AudioInput => "audio input",
            Self::AudioOutput => "speech output",
            Self::Video => "video input",
            Self::Tools => "tool / function calling",
            Self::ParallelTools => "parallel tool calls in one turn",
            Self::StructuredOutput => "provider-enforced structured output",
            Self::WebSearch => "provider-side web search",
            Self::CodeExecution => "provider-side code execution",
            Self::ComputerUse => "computer-use / OS automation",
            Self::DeepReasoning => "extended reasoning mode",
            Self::PromptCaching => "prompt caching for repeated prefixes",
            Self::Batch => "asynchronous batch API",
            Self::Streaming => "streaming responses",
            Self::Deterministic => "deterministic temperature-0 mode",
        }
    }

    /// Rough cost weight for ranking: expensive capabilities score
    /// higher (they are rarer).
    pub fn rarity_weight(&self) -> f32 {
        match self {
            Self::Text => 0.0,
            Self::Streaming => 0.0,
            Self::Tools => 0.1,
            Self::StructuredOutput => 0.1,
            Self::Deterministic => 0.05,
            Self::PromptCaching => 0.1,
            Self::ParallelTools => 0.2,
            Self::DeepReasoning => 0.25,
            Self::Vision => 0.25,
            Self::WebSearch => 0.2,
            Self::Batch => 0.15,
            Self::CodeExecution => 0.3,
            Self::AudioInput => 0.25,
            Self::AudioOutput => 0.3,
            Self::Video => 0.35,
            Self::ComputerUse => 0.5,
        }
    }

    /// Whether the capability affects modality routing.
    pub fn is_modality(&self) -> bool {
        matches!(
            self,
            Self::Vision | Self::AudioInput | Self::AudioOutput | Self::Video
        )
    }

    /// Whether the capability affects tool routing.
    pub fn is_tooling(&self) -> bool {
        matches!(
            self,
            Self::Tools
                | Self::ParallelTools
                | Self::StructuredOutput
                | Self::CodeExecution
                | Self::ComputerUse
        )
    }
}

/// Parse a comma/space-separated capability list. Unknown tokens are
/// collected as errors, not silently dropped.
pub fn parse_capability_list(s: &str) -> (Vec<Capability>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for tok in s.split([',', ' ', '\t', '\n', '|']) {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        match Capability::parse(t) {
            Some(c) => {
                if !ok.contains(&c) {
                    ok.push(c);
                }
            }
            None => bad.push(truncate(t.to_string(), 64)),
        }
        if ok.len() >= MAX_CAPABILITIES {
            break;
        }
    }
    (ok, bad)
}

// ============================================================================
// §4 CAPABILITY SET
// ============================================================================

/// Validated, deduplicated capability set with set algebra.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilitySet {
    caps: BTreeSet<Capability>,
}

impl CapabilitySet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_slice(caps: &[Capability]) -> Self {
        let mut s = Self::new();
        for c in caps.iter().take(MAX_CAPABILITIES) {
            s.caps.insert(*c);
        }
        s
    }

    pub fn insert(&mut self, c: Capability) -> bool {
        if self.caps.len() >= MAX_CAPABILITIES && !self.caps.contains(&c) {
            return false;
        }
        self.caps.insert(c)
    }

    pub fn contains(&self, c: Capability) -> bool {
        self.caps.contains(&c)
    }

    pub fn len(&self) -> usize {
        self.caps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.caps.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.caps.iter()
    }

    pub fn as_vec(&self) -> Vec<Capability> {
        self.caps.iter().copied().collect()
    }

    /// Missing requirements (with implication honored).
    pub fn missing(&self, required: &[Capability]) -> Vec<Capability> {
        let have: Vec<Capability> = self.as_vec();
        required
            .iter()
            .filter(|r| !r.satisfied_by(&have))
            .copied()
            .collect()
    }

    pub fn satisfies_all(&self, required: &[Capability]) -> bool {
        self.missing(required).is_empty()
    }

    pub fn union(&self, other: &Self) -> Self {
        let mut out = self.clone();
        for c in other.iter() {
            out.insert(*c);
        }
        out
    }

    pub fn intersection(&self, other: &Self) -> Self {
        Self {
            caps: self.caps.intersection(&other.caps).copied().collect(),
        }
    }

    pub fn labels(&self) -> Vec<&'static str> {
        self.caps.iter().map(Capability::label).collect()
    }

    pub fn render(&self) -> String {
        let mut v: Vec<&str> = self.labels();
        v.sort_unstable();
        truncate(v.join(","), 512)
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(FINGERPRINT_DOMAIN);
        h.update(b"capset\x00");
        for c in self.caps.iter() {
            h.update(c.label().as_bytes());
            h.update(b"\x00");
        }
        hex::encode(h.finalize())
    }
}

// ============================================================================
// §5 LATENCY CLASS + PROFILE
// ============================================================================

/// Coarse latency class. The selector compares these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyClass {
    /// < 300 ms typical first token, < 2 s full response.
    Instant,
    /// < 1 s typical first token, < 8 s full response.
    Fast,
    /// < 3 s typical first token, < 30 s full response.
    Standard,
    /// > 3 s typical first token, > 30 s full response.
    Slow,
    /// Provider-side batch. Minutes to hours.
    Batch,
}

impl LatencyClass {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Instant => "instant",
            Self::Fast => "fast",
            Self::Standard => "standard",
            Self::Slow => "slow",
            Self::Batch => "batch",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Instant,
            Self::Fast,
            Self::Standard,
            Self::Slow,
            Self::Batch,
        ]
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "instant" | "realtime" | "real-time" => Some(Self::Instant),
            "fast" => Some(Self::Fast),
            "standard" | "normal" | "medium" => Some(Self::Standard),
            "slow" => Some(Self::Slow),
            "batch" => Some(Self::Batch),
            _ => None,
        }
    }

    /// Numeric rank for scoring (lower is faster).
    pub fn rank(&self) -> u8 {
        match self {
            Self::Instant => 0,
            Self::Fast => 1,
            Self::Standard => 2,
            Self::Slow => 3,
            Self::Batch => 4,
        }
    }

    /// Whether `self` is at most as slow as `limit`.
    pub fn within(&self, limit: Self) -> bool {
        self.rank() <= limit.rank()
    }

    /// Penalty points for preferring `preferred` but getting `self`.
    pub fn penalty_vs(&self, preferred: Self) -> f32 {
        if *self == preferred {
            return 0.0;
        }
        match (*self, preferred) {
            (Self::Instant, _) => 0.0,
            (Self::Fast, Self::Standard) => 2.0,
            (Self::Fast, Self::Slow) => 4.0,
            (Self::Fast, Self::Batch) => 20.0,
            (Self::Standard, Self::Fast) => 8.0,
            (Self::Standard, Self::Instant) => 12.0,
            (Self::Standard, Self::Slow) => 4.0,
            (Self::Slow, _) => 20.0,
            (Self::Batch, _) => 100.0,
            _ => 5.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct LatencyProfile {
    /// Typical time to first token, in milliseconds.
    pub ttft_ms_p50: u32,
    /// Typical time to first token, in milliseconds.
    pub ttft_ms_p90: u32,
    /// Typical total response time for a 1k-token output, in ms.
    pub total_ms_p50: u32,
    pub class: LatencyClass,
}

impl LatencyProfile {
    pub const fn new(
        ttft_ms_p50: u32,
        ttft_ms_p90: u32,
        total_ms_p50: u32,
        class: LatencyClass,
    ) -> Self {
        Self {
            ttft_ms_p50,
            ttft_ms_p90,
            total_ms_p50,
            class,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.ttft_ms_p50 > self.ttft_ms_p90 {
            return Err("ttft p50 exceeds p90".into());
        }
        if self.total_ms_p50 < self.ttft_ms_p50 {
            return Err("total p50 below ttft p50".into());
        }
        if self.ttft_ms_p50 > 3_600_000 || self.total_ms_p50 > 3_600_000 {
            return Err("latency exceeds 1h; use Batch class".into());
        }
        Ok(())
    }

    /// Estimate total response ms for `output_tokens`.
    pub fn estimate_total_ms(&self, output_tokens: u32) -> u64 {
        // Linear in output tokens beyond the 1k baseline, plus TTFT.
        let per_1k = self
            .total_ms_p50
            .saturating_sub(self.ttft_ms_p50.min(self.total_ms_p50));
        let chunks = (output_tokens as u64).saturating_add(999) / 1_000;
        (self.ttft_ms_p50 as u64).saturating_add((per_1k as u64).saturating_mul(chunks.max(1)))
    }

    /// Score in [0,1]: 1.0 is fastest.
    pub fn speed_score(&self) -> f32 {
        let t = self.total_ms_p50 as f32;
        // 500ms → ~1.0, 2s → ~0.8, 8s → ~0.5, 30s → ~0.2.
        (1_000.0 / (1_000.0 + t)).clamp(0.0, 1.0) * 0.7
            + match self.class {
                LatencyClass::Instant => 0.3,
                LatencyClass::Fast => 0.22,
                LatencyClass::Standard => 0.12,
                LatencyClass::Slow => 0.04,
                LatencyClass::Batch => 0.0,
            }
    }

    pub fn render(&self) -> String {
        format!(
            "{} ttft={}/{}ms total1k={}ms",
            self.class.label(),
            self.ttft_ms_p50,
            self.ttft_ms_p90,
            self.total_ms_p50
        )
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(FINGERPRINT_DOMAIN);
        h.update(b"latency\x00");
        h.update(self.ttft_ms_p50.to_le_bytes());
        h.update(self.ttft_ms_p90.to_le_bytes());
        h.update(self.total_ms_p50.to_le_bytes());
        h.update(self.class.label().as_bytes());
        hex::encode(h.finalize())
    }
}

// ============================================================================
// §6 COST PROFILE
// ============================================================================

/// Cost profile in micro-USD per million tokens. Providers that charge
/// per image, per tool call, or per minute are represented with a
/// flat-rate approximation and a note.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CostProfile {
    /// Input cost, micro-USD per million input tokens.
    pub input_micros_per_mtok: u64,
    /// Output cost, micro-USD per million output tokens.
    pub output_micros_per_mtok: u64,
    /// Cached input cost, micro-USD per million input tokens.
    /// `None` means the provider does not offer caching.
    pub cached_input_micros_per_mtok: Option<u64>,
    /// Reasoning cost, micro-USD per million reasoning tokens,
    /// if billed separately.
    pub reasoning_micros_per_mtok: Option<u64>,
}

impl CostProfile {
    pub const fn flat(input_micros_per_mtok: u64, output_micros_per_mtok: u64) -> Self {
        Self {
            input_micros_per_mtok,
            output_micros_per_mtok,
            cached_input_micros_per_mtok: None,
            reasoning_micros_per_mtok: None,
        }
    }

    pub fn free() -> Self {
        Self {
            input_micros_per_mtok: 0,
            output_micros_per_mtok: 0,
            cached_input_micros_per_mtok: Some(0),
            reasoning_micros_per_mtok: Some(0),
        }
    }

    pub fn is_free(&self) -> bool {
        self.input_micros_per_mtok == 0 && self.output_micros_per_mtok == 0
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.input_micros_per_mtok > 1_000_000_000 {
            return Err("input cost exceeds $1000/Mtok".into());
        }
        if self.output_micros_per_mtok > 1_000_000_000 {
            return Err("output cost exceeds $1000/Mtok".into());
        }
        if let Some(c) = self.cached_input_micros_per_mtok {
            if c > self.input_micros_per_mtok {
                return Err("cached input cost exceeds uncached".into());
            }
        }
        Ok(())
    }

    pub fn cost_for(
        &self,
        input_tokens: u64,
        output_tokens: u64,
        cached_read_tokens: u64,
        _cached_write_tokens: u64,
    ) -> u64 {
        let cached = cached_read_tokens.min(input_tokens);
        let uncached = input_tokens.saturating_sub(cached);

        let input_cost = uncached
            .saturating_mul(self.input_micros_per_mtok)
            .saturating_div(1_000_000);

        let cached_cost = self
            .cached_input_micros_per_mtok
            .unwrap_or(self.input_micros_per_mtok)
            .saturating_mul(cached)
            .saturating_div(1_000_000);

        let output_cost = output_tokens
            .saturating_mul(self.output_micros_per_mtok)
            .saturating_div(1_000_000);

        input_cost
            .saturating_add(cached_cost)
            .saturating_add(output_cost)
    }

    /// Full cost including separately-billed reasoning tokens.
    pub fn cost_for_full(
        &self,
        input_tokens: u64,
        output_tokens: u64,
        reasoning_tokens: u64,
        cached_read_tokens: u64,
    ) -> u64 {
        let base = self.cost_for(input_tokens, output_tokens, cached_read_tokens, 0);
        let rate = self
            .reasoning_micros_per_mtok
            .unwrap_or(self.output_micros_per_mtok);
        base.saturating_add(
            reasoning_tokens
                .saturating_mul(rate)
                .saturating_div(1_000_000),
        )
    }

    /// Effective input rate accounting for expected cache hit ratio.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    pub fn effective_input_rate(&self, hit_ratio: f32) -> u64 {
        let h = hit_ratio.clamp(0.0, 1.0) as f64;
        let cached = self
            .cached_input_micros_per_mtok
            .unwrap_or(self.input_micros_per_mtok) as f64;
        let plain = self.input_micros_per_mtok as f64;
        let val = (plain * (1.0 - h) + cached * h).clamp(0.0, u64::MAX as f64);
        val as u64
    }

    /// Cheapness score in [0,1]: 1.0 is free.
    pub fn cheapness(&self) -> f32 {
        let units = (self.input_micros_per_mtok + self.output_micros_per_mtok) as f32;
        (-(units / 5_000_000.0)).exp().clamp(0.0, 1.0)
    }

    pub fn render(&self) -> String {
        let mut s = format!(
            "in=${:.2}/M out=${:.2}/M",
            self.input_micros_per_mtok as f64 / 1_000_000.0,
            self.output_micros_per_mtok as f64 / 1_000_000.0
        );
        if let Some(c) = self.cached_input_micros_per_mtok {
            s.push_str(&format!(" cached=${:.2}/M", c as f64 / 1_000_000.0));
        }
        if let Some(r) = self.reasoning_micros_per_mtok {
            s.push_str(&format!(" reason=${:.2}/M", r as f64 / 1_000_000.0));
        }
        s
    }
}

// ============================================================================
// §7 RELIABILITY PROFILE
// ============================================================================

/// Reliability profile. Populated from real observations. Starts at
/// `Unknown` and is updated by the runtime.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ReliabilityProfile {
    /// Number of observations this profile is based on.
    pub samples: u32,
    /// Fraction of calls that succeeded, in [0, 1].
    pub success_rate: f32,
    /// Fraction of calls that failed with a retriable error, in [0, 1].
    pub retriable_rate: f32,
    /// Fraction of calls that returned a malformed body, in [0, 1].
    pub malformed_rate: f32,
}

impl ReliabilityProfile {
    pub const fn unknown() -> Self {
        Self {
            samples: 0,
            success_rate: 0.0,
            retriable_rate: 0.0,
            malformed_rate: 0.0,
        }
    }

    pub fn perfect(samples: u32) -> Self {
        Self {
            samples,
            success_rate: 1.0,
            retriable_rate: 0.0,
            malformed_rate: 0.0,
        }
    }

    /// Fold one observation into the profile (saturating, bounded).
    pub fn record(&mut self, ok: bool, retriable: bool, malformed: bool) {
        let n = self.samples.saturating_add(1);
        // Incremental mean with saturation guard at 1M samples.
        if self.samples >= 1_000_000 {
            return;
        }
        let w = 1.0 / n as f32;
        let ok_f = if ok { 1.0 } else { 0.0 };
        let ret_f = if retriable { 1.0 } else { 0.0 };
        let mal_f = if malformed { 1.0 } else { 0.0 };
        self.success_rate = (self.success_rate * (1.0 - w) + ok_f * w).clamp(0.0, 1.0);
        self.retriable_rate = (self.retriable_rate * (1.0 - w) + ret_f * w).clamp(0.0, 1.0);
        self.malformed_rate = (self.malformed_rate * (1.0 - w) + mal_f * w).clamp(0.0, 1.0);
        self.samples = n;
    }

    /// Wilson score lower bound for the success rate at ~95%.
    /// 0.0 when there are no samples.
    #[allow(clippy::cast_possible_truncation)]
    pub fn wilson_lower(&self) -> f32 {
        if self.samples == 0 {
            return 0.0;
        }
        let n = self.samples as f64;
        let p = self.success_rate.clamp(0.0, 1.0) as f64;
        let z = 1.96;
        let denom = 1.0 + z * z / n;
        let center = p + z * z / (2.0 * n);
        let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
        let val = ((center - margin) / denom).clamp(0.0, 1.0);
        val as f32
    }

    /// Trust score in [0,1]: Wilson bound blended with sample mass.
    pub fn trust(&self) -> f32 {
        if self.samples == 0 {
            return 0.5;
        }
        let w = wilson_to_f32(self);
        let mass = ((self.samples as f32) / (self.samples as f32 + 20.0)).clamp(0.0, 1.0);
        (w * 0.7 + self.success_rate.clamp(0.0, 1.0) * 0.3) * (0.5 + 0.5 * mass)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(0.0..=1.0).contains(&self.success_rate) {
            return Err("success_rate out of [0,1]".into());
        }
        if !(0.0..=1.0).contains(&self.retriable_rate) {
            return Err("retriable_rate out of [0,1]".into());
        }
        if !(0.0..=1.0).contains(&self.malformed_rate) {
            return Err("malformed_rate out of [0,1]".into());
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        if self.samples == 0 {
            return "reliability: unknown (no samples)".into();
        }
        format!(
            "reliability: n={} ok={:.2} retriable={:.2} malformed={:.2} wilson={:.2}",
            self.samples,
            self.success_rate,
            self.retriable_rate,
            self.malformed_rate,
            self.wilson_lower()
        )
    }
}

fn wilson_to_f32(p: &ReliabilityProfile) -> f32 {
    p.wilson_lower()
}

// ============================================================================
// §7b DATA CLASS (secret containment at the routing layer)
// ============================================================================
//
// The maximum data sensitivity a model may receive. Ordering is
// Public < Internal < Secret: a model rated Internal may receive
// Public and Internal content, never Secrets. Secrets stay on
// Secret-rated transports (local / loopback models) unless an
// operator explicitly re-rates a descriptor.
//
// The safe default is Internal: a descriptor author who forgets the
// field (serde default) gets cloud-safe behavior, never secret
// exfiltration. Cloud providers in the builtin registry are Internal;
// only provably local providers are Secret.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum DataClass {
    Public,
    #[default]
    Internal,
    Secret,
}

impl DataClass {
    pub fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Secret => "secret",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "public" => Some(Self::Public),
            "internal" | "intern" | "private" => Some(Self::Internal),
            "secret" | "sensitive" | "confidential" => Some(Self::Secret),
            _ => None,
        }
    }
}

// ============================================================================
// §8 MODEL DESCRIPTOR
// ============================================================================

/// A single model's full descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelDescriptor {
    pub id: ModelId,
    pub provider: ProviderId,

    /// Human-readable display name.
    pub display_name: String,

    /// Total context window in tokens.
    pub context_window: u32,
    /// Maximum output tokens per response.
    pub max_output: u32,

    /// Capabilities this model supports natively.
    pub capabilities: Vec<Capability>,

    /// If true, the model has a `DeepReasoning` mode the caller can
    /// dial. Reasoning level is expressed via `ReasoningLevel`.
    pub reasoning_levels: Vec<ReasoningLevel>,

    /// Input/output modality hints. Redundant with capabilities but
    /// kept separate for renderers that want a quick modality read.
    pub accepts_images: bool,
    pub accepts_audio: bool,
    pub accepts_video: bool,

    /// Cost, latency, reliability.
    pub cost: CostProfile,
    pub latency: LatencyProfile,
    pub reliability: ReliabilityProfile,

    /// Quality scores in [0, 1]. These are Milo's own empirical scores,
    /// not benchmark scores. They start as a curated prior and are
    /// updated by the trajectory-learner.
    pub coding_score: f32,
    pub reasoning_score: f32,
    pub security_score: f32,

    /// Maximum data sensitivity this model may receive. Serde-default
    /// is Internal (fail-closed for secrets). See `DataClass`.
    #[serde(default)]
    pub max_data_class: DataClass,

    /// Free-form notes for the human.
    pub notes: String,
}

impl ModelDescriptor {
    pub fn has(&self, cap: Capability) -> bool {
        self.capabilities.contains(&cap)
    }

    pub fn supports_reasoning(&self, level: ReasoningLevel) -> bool {
        self.reasoning_levels.contains(&level)
    }

    /// Average of the three quality scores.
    pub fn quality_avg(&self) -> f32 {
        ((self.coding_score + self.reasoning_score + self.security_score) / 3.0).clamp(0.0, 1.0)
    }

    /// Minimum of the three quality scores (bottleneck view).
    pub fn quality_min(&self) -> f32 {
        self.coding_score
            .min(self.reasoning_score)
            .min(self.security_score)
            .clamp(0.0, 1.0)
    }

    /// Whether content of the given sensitivity may be sent to this
    /// model. Ordering: Public < Internal < Secret.
    pub fn allows_data(&self, class: DataClass) -> bool {
        class <= self.max_data_class
    }

    /// `provider:model` qualified name.
    pub fn qualified(&self) -> String {
        format!("{}:{}", self.provider.as_str(), self.id.as_str())
    }

    /// Capability set view (deduplicated).
    pub fn capability_set(&self) -> CapabilitySet {
        CapabilitySet::from_slice(&self.capabilities)
    }

    /// Missing capabilities from `required` (implication-aware).
    pub fn missing(&self, required: &[Capability]) -> Vec<Capability> {
        self.capability_set().missing(required)
    }

    pub fn satisfies(&self, required: &[Capability]) -> bool {
        self.missing(required).is_empty()
    }

    /// Whether the modality hints agree with the capability list.
    /// A descriptor that claims `accepts_images` without `Vision`
    /// (or vice versa) fails validation.
    pub fn modality_consistent(&self) -> bool {
        let has_vision = self.has(Capability::Vision);
        let has_audio_in = self.has(Capability::AudioInput);
        let has_video = self.has(Capability::Video);
        // `accepts_video` implies video capability; `accepts_images`
        // implies vision; `accepts_audio` implies audio input.
        // The reverse (capability without hint) is tolerated for
        // forward-compat, but hint-without-capability is an error.
        if self.accepts_images && !has_vision {
            return false;
        }
        if self.accepts_audio && !has_audio_in {
            return false;
        }
        if self.accepts_video && !has_video {
            return false;
        }
        true
    }

    /// Full validation for registry insertion.
    pub fn validate(&self) -> Result<(), String> {
        self.id.validate()?;
        self.provider.validate()?;
        if self.display_name.trim().is_empty() {
            return Err("display_name is empty".into());
        }
        if self.display_name.len() > MAX_DISPLAY_NAME_BYTES {
            return Err("display_name too long".into());
        }
        if self.context_window < MIN_CONTEXT_WINDOW || self.context_window > MAX_CONTEXT_WINDOW {
            return Err(format!(
                "context_window {} out of [{MIN_CONTEXT_WINDOW},{MAX_CONTEXT_WINDOW}]",
                self.context_window
            ));
        }
        if self.max_output < MIN_OUTPUT_TOKENS || self.max_output > MAX_OUTPUT_TOKENS {
            return Err(format!(
                "max_output {} out of [{MIN_OUTPUT_TOKENS},{MAX_OUTPUT_TOKENS}]",
                self.max_output
            ));
        }
        if self.capabilities.is_empty() {
            return Err("capabilities is empty".into());
        }
        if self.capabilities.len() > MAX_CAPABILITIES {
            return Err("too many capabilities".into());
        }
        if !self.capabilities.contains(&Capability::Text) {
            return Err("capabilities must include Text".into());
        }
        if !self.capabilities.contains(&Capability::Streaming) {
            return Err("capabilities must include Streaming".into());
        }
        // Dedupe check.
        {
            let mut seen = BTreeSet::new();
            for c in &self.capabilities {
                if !seen.insert(*c) {
                    return Err(format!("duplicate capability {}", c.label()));
                }
            }
        }
        if self.reasoning_levels.is_empty() {
            return Err("reasoning_levels is empty".into());
        }
        if self.reasoning_levels.len() > MAX_REASONING_LEVELS {
            return Err("too many reasoning levels".into());
        }
        if self.has(Capability::DeepReasoning) && self.reasoning_levels.len() < 2 {
            return Err("DeepReasoning requires at least 2 reasoning levels".into());
        }
        if !self.modality_consistent() {
            return Err("modality hints disagree with capabilities".into());
        }
        for s in [self.coding_score, self.reasoning_score, self.security_score] {
            if !s.is_finite() || !(0.0..=1.0).contains(&s) {
                return Err("quality score out of [0,1]".into());
            }
        }
        self.cost.validate()?;
        self.latency.validate()?;
        self.reliability.validate()?;
        if self.notes.len() > MAX_NOTES_BYTES {
            return Err("notes too long".into());
        }
        if self.notes.chars().any(|c| c == '\0') {
            return Err("notes contains NUL".into());
        }
        Ok(())
    }

    /// Domain-separated fingerprint over canonical fields.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(FINGERPRINT_DOMAIN);
        h.update(b"descriptor\x00");
        h.update(self.provider.as_str().as_bytes());
        h.update(b"\x00");
        h.update(self.id.as_str().as_bytes());
        h.update(b"\x00");
        h.update(self.display_name.as_bytes());
        h.update(b"\x00");
        h.update(self.context_window.to_le_bytes());
        h.update(self.max_output.to_le_bytes());
        let mut caps: Vec<&str> = self.capabilities.iter().map(Capability::label).collect();
        caps.sort_unstable();
        for c in caps {
            h.update(c.as_bytes());
            h.update(b"\x00");
        }
        let mut lvls: Vec<u8> = self.reasoning_levels.iter().map(|r| *r as u8).collect();
        lvls.sort_unstable();
        h.update(&lvls);
        h.update(b"\x00");
        h.update(self.cost.input_micros_per_mtok.to_le_bytes());
        h.update(self.cost.output_micros_per_mtok.to_le_bytes());
        h.update(self.latency.ttft_ms_p50.to_le_bytes());
        h.update(self.latency.total_ms_p50.to_le_bytes());
        h.update(self.latency.class.label().as_bytes());
        h.update(b"\x00");
        h.update(self.max_data_class.label().as_bytes());
        hex::encode(h.finalize())
    }

    /// Estimate cost for a (input, output, cached) shape.
    pub fn estimate_cost(&self, input: u64, output: u64, cached: u64) -> u64 {
        self.cost.cost_for(input, output, cached, 0)
    }

    /// Estimate total latency for an output shape.
    pub fn estimate_latency_ms(&self, output_tokens: u32) -> u64 {
        self.latency.estimate_total_ms(output_tokens)
    }

    /// One-line human summary.
    pub fn summary(&self) -> String {
        truncate(
            format!(
                "{} ({}) ctx={} out={} q={:.2} {} {}",
                self.display_name,
                self.qualified(),
                self.context_window,
                self.max_output,
                self.quality_avg(),
                self.cost.render(),
                self.latency.render(),
            ),
            512,
        )
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "model {} ({})\n",
            self.display_name,
            self.qualified()
        ));
        out.push_str(&format!(
            "  context={} max_output={}\n",
            self.context_window, self.max_output
        ));
        let mut caps: Vec<&str> = self.capabilities.iter().map(Capability::label).collect();
        caps.sort_unstable();
        out.push_str(&format!("  caps: {}\n", caps.join(",")));
        let lvls: Vec<&str> = self
            .reasoning_levels
            .iter()
            .map(ReasoningLevel::label)
            .collect();
        out.push_str(&format!("  reasoning: {}\n", lvls.join(",")));
        out.push_str(&format!(
            "  quality: coding={:.2} reasoning={:.2} security={:.2} avg={:.2}\n",
            self.coding_score,
            self.reasoning_score,
            self.security_score,
            self.quality_avg()
        ));
        out.push_str(&format!("  cost: {}\n", self.cost.render()));
        out.push_str(&format!("  latency: {}\n", self.latency.render()));
        out.push_str(&format!("  {}\n", self.reliability.render()));
        if !self.notes.is_empty() {
            out.push_str(&format!("  notes: {}\n", truncate(self.notes.clone(), 256)));
        }
        out.push_str(&format!(
            "  fp: {}\n",
            self.fingerprint().get(..16).unwrap_or_default()
        ));
        truncate(out, 4 * 1024)
    }

    /// Compact JSON for UIs (bounded, redacted notes).
    pub fn to_compact_json(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": DESCRIPTOR_SCHEMA,
            "id": self.id.as_str(),
            "provider": self.provider.as_str(),
            "qualified": self.qualified(),
            "display": truncate(self.display_name.clone(), 128),
            "context": self.context_window,
            "max_output": self.max_output,
            "caps": self.capabilities.iter().map(Capability::label).collect::<Vec<_>>(),
            "quality": {
                "coding": self.coding_score,
                "reasoning": self.reasoning_score,
                "security": self.security_score,
                "avg": self.quality_avg(),
            },
            "cost": {
                "in_mtok": self.cost.input_micros_per_mtok,
                "out_mtok": self.cost.output_micros_per_mtok,
            },
            "latency_class": self.latency.class.label(),
            "fp": self.fingerprint().get(..16).unwrap_or_default(),
        })
    }
}

/// Normalize a score into [0,1]; NaN becomes 0.0.
pub fn clamp_score(s: f32) -> f32 {
    if !s.is_finite() {
        return 0.0;
    }
    s.clamp(0.0, 1.0)
}

/// Blend three quality scores with weights that sum to 1.
pub fn blend_scores(coding: f32, reasoning: f32, security: f32, wc: f32, wr: f32, ws: f32) -> f32 {
    let sum = (wc + wr + ws).max(f32::MIN_POSITIVE);
    (clamp_score(coding) * wc + clamp_score(reasoning) * wr + clamp_score(security) * ws) / sum
}

// ============================================================================
// §9 DESCRIPTOR BUILDER
// ============================================================================

/// Fluent, validated descriptor construction. Every setter is
/// bounded; `build()` runs full validation.
#[derive(Debug, Clone)]
pub struct DescriptorBuilder {
    id: Option<ModelId>,
    provider: Option<ProviderId>,
    display_name: Option<String>,
    context_window: u32,
    max_output: u32,
    capabilities: BTreeSet<Capability>,
    reasoning_levels: BTreeSet<ReasoningLevel>,
    accepts_images: bool,
    accepts_audio: bool,
    accepts_video: bool,
    cost: CostProfile,
    latency: Option<LatencyProfile>,
    reliability: ReliabilityProfile,
    coding_score: f32,
    reasoning_score: f32,
    security_score: f32,
    max_data_class: DataClass,
    notes: String,
}

impl DescriptorBuilder {
    pub fn new(id: &str, provider: &str) -> Self {
        Self {
            id: Some(ModelId::new(id)),
            provider: Some(ProviderId::new(provider)),
            display_name: None,
            context_window: 32_000,
            max_output: 8_000,
            capabilities: BTreeSet::from([Capability::Text, Capability::Streaming]),
            reasoning_levels: BTreeSet::from([ReasoningLevel::None]),
            accepts_images: false,
            accepts_audio: false,
            accepts_video: false,
            cost: CostProfile::flat(1_000_000, 3_000_000),
            latency: None,
            reliability: ReliabilityProfile::unknown(),
            coding_score: 0.5,
            reasoning_score: 0.5,
            security_score: 0.5,
            max_data_class: DataClass::Internal,
            notes: String::new(),
        }
    }

    pub fn display(mut self, s: impl Into<String>) -> Self {
        self.display_name = Some(truncate(s.into(), MAX_DISPLAY_NAME_BYTES));
        self
    }

    pub fn context(mut self, ctx: u32, out: u32) -> Self {
        self.context_window = ctx.clamp(1, MAX_CONTEXT_WINDOW);
        self.max_output = out.clamp(1, MAX_OUTPUT_TOKENS);
        self
    }

    pub fn capability(mut self, c: Capability) -> Self {
        if self.capabilities.len() < MAX_CAPABILITIES {
            self.capabilities.insert(c);
        }
        self
    }

    pub fn capabilities(mut self, caps: &[Capability]) -> Self {
        for c in caps.iter().take(MAX_CAPABILITIES) {
            self.capabilities.insert(*c);
        }
        self
    }

    pub fn reasoning(mut self, r: ReasoningLevel) -> Self {
        if self.reasoning_levels.len() < MAX_REASONING_LEVELS {
            self.reasoning_levels.insert(r);
        }
        self
    }

    pub fn modality(mut self, images: bool, audio: bool, video: bool) -> Self {
        self.accepts_images = images;
        self.accepts_audio = audio;
        self.accepts_video = video;
        if images {
            self.capabilities.insert(Capability::Vision);
        }
        if audio {
            self.capabilities.insert(Capability::AudioInput);
        }
        if video {
            self.capabilities.insert(Capability::Video);
        }
        self
    }

    pub fn cost(mut self, c: CostProfile) -> Self {
        self.cost = c;
        self
    }

    pub fn latency(mut self, l: LatencyProfile) -> Self {
        self.latency = Some(l);
        self
    }

    pub fn scores(mut self, coding: f32, reasoning: f32, security: f32) -> Self {
        self.coding_score = clamp_score(coding);
        self.reasoning_score = clamp_score(reasoning);
        self.security_score = clamp_score(security);
        self
    }

    pub fn notes(mut self, s: impl Into<String>) -> Self {
        self.notes = truncate(s.into(), MAX_NOTES_BYTES);
        self
    }

    /// Maximum data sensitivity this model may receive. Defaults to
    /// Internal; set Secret only for provably local transports.
    pub fn max_data_class(mut self, c: DataClass) -> Self {
        self.max_data_class = c;
        self
    }

    pub fn build(self) -> Result<ModelDescriptor, String> {
        let id = self.id.ok_or_else(|| "missing id".to_string())?;
        let provider = self
            .provider
            .ok_or_else(|| "missing provider".to_string())?;
        let latency = self.latency.ok_or_else(|| "missing latency".to_string())?;
        let d = ModelDescriptor {
            display_name: self.display_name.unwrap_or_else(|| id.as_str().to_string()),
            id,
            provider,
            context_window: self.context_window,
            max_output: self.max_output,
            capabilities: self.capabilities.into_iter().collect(),
            reasoning_levels: self.reasoning_levels.into_iter().collect(),
            accepts_images: self.accepts_images,
            accepts_audio: self.accepts_audio,
            accepts_video: self.accepts_video,
            cost: self.cost,
            latency,
            reliability: self.reliability,
            coding_score: self.coding_score,
            reasoning_score: self.reasoning_score,
            security_score: self.security_score,
            max_data_class: self.max_data_class,
            notes: self.notes,
        };
        d.validate()?;
        Ok(d)
    }
}

// ============================================================================
// §10 DESCRIPTOR DIFF
// ============================================================================

/// Field-level diff between two descriptors of the same id.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DescriptorDiff {
    pub id: String,
    pub provider: String,
    pub changes: Vec<String>,
    pub breaking: bool,
}

impl DescriptorDiff {
    pub fn diff(a: &ModelDescriptor, b: &ModelDescriptor) -> Self {
        let mut changes = Vec::new();
        let mut breaking = false;
        if a.provider != b.provider {
            changes.push(format!("provider {} → {}", a.provider, b.provider));
            breaking = true;
        }
        if a.context_window != b.context_window {
            changes.push(format!(
                "context {} → {}",
                a.context_window, b.context_window
            ));
            if b.context_window < a.context_window {
                breaking = true;
            }
        }
        if a.max_output != b.max_output {
            changes.push(format!("max_output {} → {}", a.max_output, b.max_output));
            if b.max_output < a.max_output {
                breaking = true;
            }
        }
        {
            let am: BTreeSet<_> = a.capabilities.iter().collect();
            let bm: BTreeSet<_> = b.capabilities.iter().collect();
            for c in am.difference(&bm) {
                changes.push(format!("removed cap {}", c.label()));
                breaking = true;
            }
            for c in bm.difference(&am) {
                changes.push(format!("added cap {}", c.label()));
            }
        }
        {
            let ar: BTreeSet<_> = a.reasoning_levels.iter().collect();
            let br: BTreeSet<_> = b.reasoning_levels.iter().collect();
            for r in ar.difference(&br) {
                changes.push(format!("removed reasoning {}", r.label()));
                breaking = true;
            }
            for r in br.difference(&ar) {
                changes.push(format!("added reasoning {}", r.label()));
            }
        }
        if (a.coding_score - b.coding_score).abs() > 0.001
            || (a.reasoning_score - b.reasoning_score).abs() > 0.001
            || (a.security_score - b.security_score).abs() > 0.001
        {
            changes.push(format!(
                "scores {:.2}/{:.2}/{:.2} → {:.2}/{:.2}/{:.2}",
                a.coding_score,
                a.reasoning_score,
                a.security_score,
                b.coding_score,
                b.reasoning_score,
                b.security_score
            ));
        }
        if a.cost != b.cost {
            changes.push(format!("cost {} → {}", a.cost.render(), b.cost.render()));
        }
        if a.latency.class != b.latency.class {
            changes.push(format!(
                "latency {} → {}",
                a.latency.class.label(),
                b.latency.class.label()
            ));
        }
        if a.max_data_class != b.max_data_class {
            changes.push(format!(
                "data class {} → {}",
                a.max_data_class.label(),
                b.max_data_class.label()
            ));
            if (b.max_data_class as u8) < (a.max_data_class as u8) {
                breaking = true;
            }
        }
        changes.truncate(32);
        Self {
            id: a.id.as_str().to_string(),
            provider: a.provider.as_str().to_string(),
            changes,
            breaking,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub fn render(&self) -> String {
        if self.changes.is_empty() {
            return format!("{}: no changes", self.id);
        }
        let mut out = format!(
            "{}: {} change(s){}\n",
            self.id,
            self.changes.len(),
            if self.breaking { " BREAKING" } else { "" }
        );
        for c in &self.changes {
            out.push_str(&format!("  - {c}\n"));
        }
        truncate(out, 2048)
    }
}

// ============================================================================
// §11 COMPATIBILITY REPORT
// ============================================================================

/// Requirements a caller checks against a descriptor.
#[derive(Debug, Clone, Default)]
pub struct DescriptorRequirements {
    pub required_caps: Vec<Capability>,
    pub min_context: u32,
    pub min_output: u32,
    pub min_reasoning: Option<ReasoningLevel>,
    pub max_latency: Option<LatencyClass>,
    pub max_input_micros: Option<u64>,
    pub min_quality: Option<f32>,
    /// Sensitivity of the content the caller intends to send. When
    /// set, a model that does not allow the class is a hard blocker.
    pub content_class: Option<DataClass>,
}

impl DescriptorRequirements {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn require(mut self, c: Capability) -> Self {
        if !self.required_caps.contains(&c) {
            self.required_caps.push(c);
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

    pub fn check(&self, d: &ModelDescriptor) -> CompatibilityReport {
        let mut blockers = Vec::new();
        let mut warnings = Vec::new();
        let missing = d.missing(&self.required_caps);
        if !missing.is_empty() {
            let labels: Vec<&str> = missing.iter().map(Capability::label).collect();
            blockers.push(format!("missing capabilities: {}", labels.join(",")));
        }
        if d.context_window < self.min_context {
            blockers.push(format!(
                "context {} < required {}",
                d.context_window, self.min_context
            ));
        }
        if d.max_output < self.min_output {
            blockers.push(format!(
                "max_output {} < required {}",
                d.max_output, self.min_output
            ));
        }
        if let Some(lvl) = self.min_reasoning {
            if !d.supports_reasoning(lvl) {
                blockers.push(format!("no reasoning level {}", lvl.label()));
            }
        }
        if let Some(max) = self.max_latency {
            if !d.latency.class.within(max) {
                warnings.push(format!(
                    "latency {} slower than {}",
                    d.latency.class.label(),
                    max.label()
                ));
            }
        }
        if let Some(cap) = self.max_input_micros {
            if d.cost.input_micros_per_mtok > cap {
                warnings.push(format!(
                    "input cost exceeds cap ({})",
                    d.cost.input_micros_per_mtok
                ));
            }
        }
        if let Some(q) = self.min_quality {
            if d.quality_avg() < q {
                warnings.push(format!("quality {:.2} below {:.2}", d.quality_avg(), q));
            }
        }
        if let Some(class) = self.content_class {
            if !d.allows_data(class) {
                blockers.push(format!(
                    "data class '{}' not allowed by {} (max '{}')",
                    class.label(),
                    d.qualified(),
                    d.max_data_class.label()
                ));
            }
        }
        blockers.truncate(16);
        warnings.truncate(16);
        CompatibilityReport {
            qualified: d.qualified(),
            compatible: blockers.is_empty(),
            blockers,
            warnings,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatibilityReport {
    pub qualified: String,
    pub compatible: bool,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
}

impl CompatibilityReport {
    pub fn render(&self) -> String {
        let mut out = format!(
            "{}: {}\n",
            self.qualified,
            if self.compatible {
                "compatible"
            } else {
                "INCOMPATIBLE"
            }
        );
        for b in &self.blockers {
            out.push_str(&format!("  block: {b}\n"));
        }
        for w in &self.warnings {
            out.push_str(&format!("  warn: {w}\n"));
        }
        truncate(out, 2048)
    }
}

// ============================================================================
// §12 HELPERS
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

/// Canonical registry key for (provider, model).
pub fn registry_key(provider: &ProviderId, model: &ModelId) -> String {
    format!("{}:{}", provider.as_str(), model.as_str())
}

/// Split a `provider:model` key back into parts.
pub fn split_registry_key(key: &str) -> Option<(String, String)> {
    let (p, m) = key.split_once(':')?;
    if p.trim().is_empty() || m.trim().is_empty() {
        return None;
    }
    Some((p.to_string(), m.to_string()))
}

// ============================================================================
// §13 REASONING LEVEL (kept API + extensions)
// ============================================================================

/// Reasoning level, provider-agnostic. Each adapter maps this to the
/// provider's native parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningLevel {
    /// No extended reasoning. Fastest, cheapest.
    None,
    /// Minimal reasoning. Provider-specific default for "low".
    Low,
    /// Balanced. Provider-specific default for "medium".
    Balanced,
    /// Deep reasoning. Provider-specific default for "high".
    Deep,
    /// Maximum reasoning. Provider-specific default for "xhigh".
    Maximum,
}

impl ReasoningLevel {
    pub fn label(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Balanced => "balanced",
            Self::Deep => "deep",
            Self::Maximum => "maximum",
        }
    }

    /// All levels ordered from cheapest to most expensive.
    pub fn all() -> &'static [Self] {
        &[
            Self::None,
            Self::Low,
            Self::Balanced,
            Self::Deep,
            Self::Maximum,
        ]
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "0" => Some(Self::None),
            "low" | "minimal" | "1" => Some(Self::Low),
            "balanced" | "medium" | "med" | "2" => Some(Self::Balanced),
            "deep" | "high" | "3" => Some(Self::Deep),
            "maximum" | "max" | "xhigh" | "4" => Some(Self::Maximum),
            _ => None,
        }
    }

    /// Relative cost multiplier (1.0 = baseline).
    pub fn cost_multiplier(&self) -> f32 {
        match self {
            Self::None => 1.0,
            Self::Low => 1.25,
            Self::Balanced => 1.6,
            Self::Deep => 2.2,
            Self::Maximum => 3.0,
        }
    }

    /// Relative latency multiplier.
    pub fn latency_multiplier(&self) -> f32 {
        match self {
            Self::None => 1.0,
            Self::Low => 1.5,
            Self::Balanced => 2.0,
            Self::Deep => 3.0,
            Self::Maximum => 4.5,
        }
    }

    /// Whether `self` is at least `other`.
    pub fn at_least(&self, other: Self) -> bool {
        *self >= other
    }
}

// ============================================================================
// §14 TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn descriptor() -> ModelDescriptor {
        ModelDescriptor {
            id: ModelId::new("test"),
            provider: ProviderId::new("test"),
            display_name: "Test".into(),
            context_window: 128_000,
            max_output: 8_192,
            capabilities: vec![Capability::Text, Capability::Tools, Capability::Streaming],
            reasoning_levels: vec![ReasoningLevel::None],
            accepts_images: false,
            accepts_audio: false,
            accepts_video: false,
            cost: CostProfile::flat(1_000, 3_000),
            latency: LatencyProfile::new(500, 1_500, 5_000, LatencyClass::Fast),
            reliability: ReliabilityProfile::unknown(),
            coding_score: 0.5,
            reasoning_score: 0.5,
            security_score: 0.5,
            max_data_class: DataClass::Internal,
            notes: String::new(),
        }
    }

    #[test]
    fn data_class_allows_up_to_rating() {
        let mut d = descriptor();
        assert!(d.allows_data(DataClass::Public));
        assert!(d.allows_data(DataClass::Internal));
        assert!(!d.allows_data(DataClass::Secret));
        d.max_data_class = DataClass::Secret;
        assert!(d.allows_data(DataClass::Secret));
    }

    #[test]
    fn data_class_defaults_to_internal() {
        assert_eq!(DataClass::default(), DataClass::Internal);
        // Old payloads without the field still parse (fail-closed default).
        let v: ModelDescriptor =
            serde_json::from_str(r#"{"id":"m","provider":"p","display_name":"M","context_window":32000,"max_output":8000,"capabilities":["text","streaming"],"reasoning_levels":["none"],"accepts_images":false,"accepts_audio":false,"accepts_video":false,"cost":{"input_micros_per_mtok":1000,"output_micros_per_mtok":3000,"cached_input_micros_per_mtok":null,"reasoning_micros_per_mtok":null},"latency":{"ttft_ms_p50":500,"ttft_ms_p90":1500,"total_ms_p50":5000,"class":"fast"},"reliability":{"samples":0,"success_rate":0.0,"retriable_rate":0.0,"malformed_rate":0.0},"coding_score":0.5,"reasoning_score":0.5,"security_score":0.5,"notes":""}"#)
                .expect("legacy descriptor parses");
        assert_eq!(v.max_data_class, DataClass::Internal);
    }

    #[test]
    fn data_class_narrowing_is_breaking_in_diff() {
        let mut b = descriptor();
        b.max_data_class = DataClass::Secret;
        let widened = DescriptorDiff::diff(&descriptor(), &b);
        assert!(widened.changes.iter().any(|c| c.contains("data class")));
        assert!(!widened.breaking);
        let narrowed = DescriptorDiff::diff(&b, &descriptor());
        assert!(narrowed.breaking);
    }

    #[test]
    fn requirements_content_class_blocks_secrets() {
        let req = DescriptorRequirements {
            content_class: Some(DataClass::Secret),
            ..DescriptorRequirements::new()
        };
        let r = req.check(&descriptor());
        assert!(!r.compatible);
        assert!(r.blockers.iter().any(|b| b.contains("data class")));
        let ok_req = DescriptorRequirements {
            content_class: Some(DataClass::Internal),
            ..DescriptorRequirements::new()
        };
        assert!(ok_req.check(&descriptor()).compatible);
    }

    #[test]
    fn capability_labels_are_stable() {
        assert_eq!(Capability::Tools.label(), "tools");
        assert_eq!(Capability::ComputerUse.label(), "computer_use");
    }

    #[test]
    fn reasoning_level_ordering() {
        assert!(ReasoningLevel::None < ReasoningLevel::Low);
        assert!(ReasoningLevel::Low < ReasoningLevel::Balanced);
        assert!(ReasoningLevel::Balanced < ReasoningLevel::Deep);
        assert!(ReasoningLevel::Deep < ReasoningLevel::Maximum);
    }

    #[test]
    fn descriptor_has_capability() {
        let d = descriptor();
        assert!(d.has(Capability::Tools));
        assert!(!d.has(Capability::Vision));
    }

    #[test]
    fn provider_id_truncates_and_validates() {
        let p = ProviderId::new("x".repeat(1000));
        assert!(p.len() <= MAX_PROVIDER_ID_BYTES);
        assert!(ProviderId::new("").validate().is_err());
        assert!(ProviderId::new("deepseek").validate().is_ok());
        assert!(ProviderId::new("deepseek").is_valid());
    }

    #[test]
    fn model_id_qualified_and_validates() {
        let m = ModelId::new("deepseek-v4-flash");
        assert!(m.validate().is_ok());
        assert_eq!(
            m.qualified(&ProviderId::new("deepseek")),
            "deepseek:deepseek-v4-flash"
        );
        assert!(ModelId::new("").validate().is_err());
    }

    #[test]
    fn capability_parse_round_trips() {
        for c in Capability::all() {
            assert_eq!(Capability::parse(c.label()), Some(*c));
        }
        assert_eq!(
            Capability::parse("function_calling"),
            Some(Capability::Tools)
        );
        assert!(Capability::parse("nope").is_none());
    }

    #[test]
    fn capability_implication_parallel_implies_tools() {
        assert!(Capability::ParallelTools
            .implies()
            .contains(&Capability::Tools));
        let have = vec![Capability::ParallelTools];
        assert!(Capability::Tools.satisfied_by(&have));
        assert!(!Capability::Vision.satisfied_by(&have));
    }

    #[test]
    fn capability_set_missing_and_union() {
        let s = CapabilitySet::from_slice(&[Capability::Text, Capability::Tools]);
        assert!(s.missing(&[Capability::Tools]).is_empty());
        assert_eq!(s.missing(&[Capability::Vision]), vec![Capability::Vision]);
        let t = CapabilitySet::from_slice(&[Capability::Vision]);
        assert_eq!(s.union(&t).len(), 3);
        assert_eq!(s.intersection(&t).len(), 0);
    }

    #[test]
    fn latency_class_rank_and_penalty() {
        assert!(LatencyClass::Fast.within(LatencyClass::Standard));
        assert!(!LatencyClass::Slow.within(LatencyClass::Fast));
        assert_eq!(LatencyClass::Fast.penalty_vs(LatencyClass::Fast), 0.0);
        assert!(LatencyClass::Slow.penalty_vs(LatencyClass::Fast) > 0.0);
        assert_eq!(LatencyClass::parse("fast"), Some(LatencyClass::Fast));
    }

    #[test]
    fn latency_estimate_grows_with_output() {
        let l = LatencyProfile::new(200, 600, 1_500, LatencyClass::Fast);
        assert!(l.estimate_total_ms(4_000) > l.estimate_total_ms(1_000));
        assert!(l.validate().is_ok());
        assert!(l.speed_score() > 0.0);
    }

    #[test]
    fn cost_profile_free_and_estimate() {
        let c = CostProfile::free();
        assert!(c.is_free());
        assert_eq!(c.cost_for(1_000, 1_000, 0, 0), 0);
        let p = CostProfile::flat(1_000_000, 2_000_000);
        assert!(p.cost_for(1_000_000, 1_000_000, 0, 0) > 0);
        assert!(p.validate().is_ok());
        assert!(c.cheapness() > p.cheapness());
    }

    #[test]
    fn cost_cached_cheaper_than_uncached() {
        let c = CostProfile {
            input_micros_per_mtok: 1_000_000,
            output_micros_per_mtok: 2_000_000,
            cached_input_micros_per_mtok: Some(100_000),
            reasoning_micros_per_mtok: None,
        };
        let a = c.cost_for(10_000, 0, 10_000, 0);
        let b = c.cost_for(10_000, 0, 0, 0);
        assert!(a < b);
    }

    #[test]
    fn reliability_record_and_wilson() {
        let mut r = ReliabilityProfile::unknown();
        assert_eq!(r.wilson_lower(), 0.0);
        for _ in 0..10 {
            r.record(true, false, false);
        }
        assert!(r.success_rate > 0.9);
        assert!(r.wilson_lower() > 0.5);
        assert!(r.trust() > 0.0);
        assert!(r.validate().is_ok());
    }

    #[test]
    fn descriptor_validates() {
        assert!(descriptor().validate().is_ok());
    }

    #[test]
    fn descriptor_rejects_missing_text() {
        let mut d = descriptor();
        d.capabilities.retain(|c| *c != Capability::Text);
        assert!(d.validate().is_err());
    }

    #[test]
    fn descriptor_rejects_duplicate_caps() {
        let mut d = descriptor();
        d.capabilities.push(Capability::Text);
        assert!(d.validate().is_err());
    }

    #[test]
    fn descriptor_rejects_bad_scores() {
        let mut d = descriptor();
        d.coding_score = 5.0;
        assert!(d.validate().is_err());
    }

    #[test]
    fn descriptor_modality_consistency() {
        let mut d = descriptor();
        d.accepts_images = true;
        assert!(!d.modality_consistent());
        assert!(d.validate().is_err());
    }

    #[test]
    fn descriptor_fingerprint_stable() {
        let a = descriptor().fingerprint();
        let b = descriptor().fingerprint();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn descriptor_fingerprint_changes_with_field() {
        let mut d = descriptor();
        let a = d.fingerprint();
        d.context_window = 64_000;
        assert_ne!(a, d.fingerprint());
    }

    #[test]
    fn builder_builds_valid_descriptor() {
        let d = DescriptorBuilder::new("m", "p")
            .display("M")
            .context(64_000, 8_000)
            .capability(Capability::Tools)
            .latency(LatencyProfile::new(200, 500, 1_500, LatencyClass::Fast))
            .scores(0.8, 0.7, 0.9)
            .build()
            .expect("builds");
        assert!(d.validate().is_ok());
        assert_eq!(d.quality_avg(), (0.8 + 0.7 + 0.9) / 3.0);
    }

    #[test]
    fn builder_requires_latency() {
        assert!(DescriptorBuilder::new("m", "p").build().is_err());
    }

    #[test]
    fn diff_detects_breaking_cap_removal() {
        let a = descriptor();
        let mut b = descriptor();
        b.capabilities.retain(|c| *c != Capability::Tools);
        // b is invalid as a registry entry, but diff is structural.
        let diff = DescriptorDiff::diff(&a, &b);
        assert!(diff.breaking);
        assert!(!diff.is_empty());
        assert!(diff.render().contains("removed cap"));
    }

    #[test]
    fn requirements_check_blocks_missing_cap() {
        let req = DescriptorRequirements::new()
            .require(Capability::Vision)
            .min_context(1_000);
        let rep = req.check(&descriptor());
        assert!(!rep.compatible);
        assert!(!rep.blockers.is_empty());
    }

    #[test]
    fn requirements_check_passes_for_match() {
        let req = DescriptorRequirements::new()
            .require(Capability::Tools)
            .min_context(1_000);
        let rep = req.check(&descriptor());
        assert!(rep.compatible);
    }

    #[test]
    fn clamp_and_blend_scores() {
        assert_eq!(clamp_score(f32::NAN), 0.0);
        assert_eq!(clamp_score(5.0), 1.0);
        let b = blend_scores(1.0, 0.0, 0.0, 1.0, 1.0, 1.0);
        assert!((b - 1.0 / 3.0).abs() < 1e-6);
    }

    #[test]
    fn registry_key_round_trips() {
        let k = registry_key(&ProviderId::new("p"), &ModelId::new("m"));
        assert_eq!(k, "p:m");
        let (p, m) = split_registry_key(&k).expect("splits");
        assert_eq!((p.as_str(), m.as_str()), ("p", "m"));
        assert!(split_registry_key("nope").is_none());
    }

    #[test]
    fn reasoning_parse_and_multipliers() {
        assert_eq!(ReasoningLevel::parse("high"), Some(ReasoningLevel::Deep));
        assert!(ReasoningLevel::Deep.cost_multiplier() > ReasoningLevel::None.cost_multiplier());
        assert!(ReasoningLevel::Maximum.at_least(ReasoningLevel::Deep));
    }

    #[test]
    fn compact_json_shape() {
        let v = descriptor().to_compact_json();
        assert_eq!(v["id"], "test");
        assert_eq!(v["provider"], "test");
    }

    #[test]
    fn render_contains_sections() {
        let s = descriptor().render();
        assert!(s.contains("context="));
        assert!(s.contains("cost:"));
        assert!(s.contains("latency:"));
    }

    #[test]
    fn capability_rarity_ordering() {
        assert!(Capability::ComputerUse.rarity_weight() > Capability::Text.rarity_weight());
    }

    #[test]
    fn parse_capability_list_collects_errors() {
        let (ok, bad) = parse_capability_list("tools, vision, nope");
        assert!(ok.contains(&Capability::Tools));
        assert_eq!(bad, vec!["nope".to_string()]);
    }
}
