// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Capabilities.
//
// The canonical vocabulary for what a model can do and what a task
// requires. Every other module that talks about capabilities
// (profiles, router, registry, council, benchmark) consumes the
// types defined here.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Every score is in [0, 1]. Every weight sum is normalized.
//   6. Deterministic: same inputs produce byte-identical output.
//   7. Mission-bound: content-hashed. A profile built for mission A
//      cannot be reused in mission B without failing verification.
//   8. Ticket-aware: when a `TicketConsumer` is attached, every
//      profile and match operation is authorized.
//   9. The catalogue is closed. New capabilities are added here, not
//      assembled by callers.
//  10. The matcher returns a reason for every miss. The matcher never
//      silently succeeds.
//  11. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const CAPABILITIES_VERSION: &str = "milo-model-capabilities-v1";

/// Maximum number of capabilities in a single `CapabilitySet`.
pub const MAX_CAPABILITIES_PER_SET: usize = 32;

/// Maximum number of entries in a `CapabilityProfile`.
pub const MAX_ENTRIES_PER_PROFILE: usize = 32;

/// Maximum number of model profiles in a `CapabilityRegistry`.
pub const DEFAULT_MAX_PROFILES: usize = 512;

/// Hard cap on profiles.
pub const HARD_MAX_PROFILES: usize = 8_192;

/// Maximum bytes of a model id.
pub const MAX_MODEL_ID_BYTES: usize = 128;

/// Maximum bytes of a provider label.
pub const MAX_PROVIDER_LABEL_BYTES: usize = 64;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a matcher reason.
pub const MAX_REASON_BYTES: usize = 512;

/// Maximum number of match details in a result.
pub const MAX_MATCH_DETAILS: usize = 32;

/// Maximum bytes of a rendered result.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum number of warnings.
pub const MAX_WARNINGS: usize = 16;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

// ============================================================================
// CAPABILITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Produces working code from a description.
    Coding,
    /// Reasons about structure, tradeoffs, invariants.
    Reasoning,
    /// Produces a multi-step plan.
    Planning,
    /// Reviews code for correctness and style.
    CodeReview,
    /// Identifies vulnerabilities, injection, auth failures.
    SecurityAnalysis,
    /// Emits structured tool calls.
    ToolCalling,
    /// Reads images, diagrams, screenshots.
    Vision,
    /// Emits schema-valid JSON.
    StructuredOutput,
    /// Follows instructions precisely, no drift.
    InstructionFollowing,
    /// Handles very long inputs (> 100k tokens).
    LongContext,
    /// Drives a browser through a tool protocol.
    ComputerUse,
    /// Performs mathematical reasoning.
    Math,
    /// Translates between human languages.
    Translation,
    /// Produces faithful summaries.
    Summarization,
    /// Retrieves relevant facts from a corpus.
    Retrieval,
    /// Produces embeddings.
    Embedding,
}

impl Capability {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Coding => "coding",
            Self::Reasoning => "reasoning",
            Self::Planning => "planning",
            Self::CodeReview => "code_review",
            Self::SecurityAnalysis => "security_analysis",
            Self::ToolCalling => "tool_calling",
            Self::Vision => "vision",
            Self::StructuredOutput => "structured_output",
            Self::InstructionFollowing => "instruction_following",
            Self::LongContext => "long_context",
            Self::ComputerUse => "computer_use",
            Self::Math => "math",
            Self::Translation => "translation",
            Self::Summarization => "summarization",
            Self::Retrieval => "retrieval",
            Self::Embedding => "embedding",
        }
    }

    /// The capability category. Used for reporting and for coarse
    /// scoping in policies.
    pub fn category(&self) -> CapabilityCategory {
        match self {
            Self::Coding | Self::CodeReview => CapabilityCategory::Code,
            Self::Reasoning | Self::Planning | Self::Math => CapabilityCategory::Reasoning,
            Self::SecurityAnalysis => CapabilityCategory::Security,
            Self::ToolCalling | Self::StructuredOutput | Self::InstructionFollowing => {
                CapabilityCategory::Protocol
            }
            Self::Vision | Self::ComputerUse => CapabilityCategory::Perception,
            Self::LongContext => CapabilityCategory::Context,
            Self::Translation | Self::Summarization | Self::Retrieval | Self::Embedding => {
                CapabilityCategory::Language
            }
        }
    }

    /// All capabilities in a stable order.
    pub fn all() -> &'static [Self] {
        &[
            Self::Coding,
            Self::Reasoning,
            Self::Planning,
            Self::CodeReview,
            Self::SecurityAnalysis,
            Self::ToolCalling,
            Self::Vision,
            Self::StructuredOutput,
            Self::InstructionFollowing,
            Self::LongContext,
            Self::ComputerUse,
            Self::Math,
            Self::Translation,
            Self::Summarization,
            Self::Retrieval,
            Self::Embedding,
        ]
    }
}

// ============================================================================
// CAPABILITY CATEGORY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityCategory {
    Code,
    Reasoning,
    Security,
    Protocol,
    Perception,
    Context,
    Language,
}

impl CapabilityCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Reasoning => "reasoning",
            Self::Security => "security",
            Self::Protocol => "protocol",
            Self::Perception => "perception",
            Self::Context => "context",
            Self::Language => "language",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Code,
            Self::Reasoning,
            Self::Security,
            Self::Protocol,
            Self::Perception,
            Self::Context,
            Self::Language,
        ]
    }
}

// ============================================================================
// PROVIDER KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// A local model served by llama.cpp, ollama, vllm on localhost.
    Local,
    /// A cloud model served by DeepSeek, Anthropic, OpenAI, etc.
    Cloud,
    /// A mock provider used in tests. Never hits the network.
    Mock,
    /// A composite provider that routes internally.
    Hybrid,
}

impl ProviderKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Cloud => "cloud",
            Self::Mock => "mock",
            Self::Hybrid => "hybrid",
        }
    }

    /// Whether the provider may make network calls.
    pub fn is_networked(&self) -> bool {
        matches!(self, Self::Cloud | Self::Hybrid)
    }

    /// Whether the provider is trusted to handle secrets.
    pub fn is_secret_capable(&self) -> bool {
        matches!(self, Self::Local | Self::Mock)
    }

    pub fn all() -> &'static [Self] {
        &[Self::Local, Self::Cloud, Self::Mock, Self::Hybrid]
    }
}

// ============================================================================
// CAPABILITY SCORE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CapabilityScore {
    /// Score in [0, 1]. Higher is better.
    pub score: f32,
    /// Confidence in [0, 1]. Higher means the score is more
    /// trustworthy. A score of 0.9 with confidence 0.1 is a guess.
    pub confidence: f32,
}

impl CapabilityScore {
    pub fn new(score: f32, confidence: f32) -> Result<Self> {
        if !score.is_finite() || score < 0.0 || score > 1.0 {
            return Err(anyhow!("capability score out of range: {score}"));
        }
        if !confidence.is_finite() || confidence < 0.0 || confidence > 1.0 {
            return Err(anyhow!("capability confidence out of range: {confidence}"));
        }
        Ok(Self { score, confidence })
    }

    /// A score with confidence 1.0. Used when the caller is certain.
    pub fn certain(score: f32) -> Result<Self> {
        Self::new(score, 1.0)
    }

    /// The effective score: `score * confidence`. Used when a caller
    /// wants to penalize low-confidence claims.
    pub fn effective(&self) -> f32 {
        (self.score * self.confidence).clamp(0.0, 1.0)
    }

    /// Whether this score satisfies the given minimum.
    pub fn satisfies(&self, min: f32) -> bool {
        self.score >= min
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-capability-score-v1\x00");
        h.update(self.score.to_le_bytes());
        h.update(self.confidence.to_le_bytes());
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!("{:.2} (conf {:.2})", self.score, self.confidence)
    }
}

impl Default for CapabilityScore {
    fn default() -> Self {
        Self {
            score: 0.0,
            confidence: 0.0,
        }
    }
}

// ============================================================================
// CAPABILITY PROFILE
// ============================================================================

/// A per-model declaration of capability. The map is bounded, and
/// every entry is validated. A model that does not declare a
/// capability is treated as not having it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityProfile {
    pub model_id: String,
    pub provider_kind: ProviderKind,
    pub provider_label: String,
    pub model_label: String,
    /// Per-capability scores. Missing entries mean "not supported".
    pub scores: BTreeMap<Capability, CapabilityScore>,
    /// The mission this profile is bound to. `None` means unbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
}

impl CapabilityProfile {
    pub fn new(
        model_id: impl Into<String>,
        provider_kind: ProviderKind,
        provider_label: impl Into<String>,
        model_label: impl Into<String>,
    ) -> Result<Self> {
        let model_id = truncate_string(model_id.into(), MAX_MODEL_ID_BYTES);
        if model_id.trim().is_empty() {
            return Err(anyhow!("model_id is empty"));
        }
        if !is_valid_model_id(&model_id) {
            return Err(anyhow!("model_id '{model_id}' has invalid characters"));
        }
        Ok(Self {
            model_id,
            provider_kind,
            provider_label: truncate_string(provider_label.into(), MAX_PROVIDER_LABEL_BYTES),
            model_label: truncate_string(model_label.into(), MAX_PROVIDER_LABEL_BYTES),
            scores: BTreeMap::new(),
            mission_hash: None,
        })
    }

    /// Declare a capability with a score and full confidence.
    pub fn with_capability(mut self, c: Capability, score: f32) -> Result<Self> {
        if self.scores.len() >= MAX_ENTRIES_PER_PROFILE && !self.scores.contains_key(&c) {
            return Err(anyhow!(
                "capability profile '{}' is full ({} entries)",
                self.model_id,
                self.scores.len()
            ));
        }
        let s = CapabilityScore::certain(score)?;
        self.scores.insert(c, s);
        Ok(self)
    }

    /// Declare a capability with a score and confidence.
    pub fn with_capability_scored(
        mut self,
        c: Capability,
        score: f32,
        confidence: f32,
    ) -> Result<Self> {
        if self.scores.len() >= MAX_ENTRIES_PER_PROFILE && !self.scores.contains_key(&c) {
            return Err(anyhow!(
                "capability profile '{}' is full ({} entries)",
                self.model_id,
                self.scores.len()
            ));
        }
        let s = CapabilityScore::new(score, confidence)?;
        self.scores.insert(c, s);
        Ok(self)
    }

    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn bind_mission(&mut self, hash: impl Into<String>) {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
    }

    /// Whether this profile declares the given capability with a
    /// positive score.
    pub fn has(&self, c: Capability) -> bool {
        self.scores.get(&c).map(|s| s.score > 0.0).unwrap_or(false)
    }

    /// The declared score for a capability. Missing capabilities
    /// return `None`.
    pub fn score_of(&self, c: Capability) -> Option<CapabilityScore> {
        self.scores.get(&c).copied()
    }

    /// The raw score for a capability, defaulting to 0.0.
    pub fn raw_score(&self, c: Capability) -> f32 {
        self.scores.get(&c).map(|s| s.score).unwrap_or(0.0)
    }

    /// The effective score (score × confidence) for a capability.
    pub fn effective_score(&self, c: Capability) -> f32 {
        self.scores
            .get(&c)
            .map(CapabilityScore::effective)
            .unwrap_or(0.0)
    }

    /// The set of capabilities this profile declares with a positive
    /// score.
    pub fn declared_capabilities(&self) -> Vec<Capability> {
        let mut out: Vec<Capability> = self
            .scores
            .iter()
            .filter(|(_, s)| s.score > 0.0)
            .map(|(c, _)| *c)
            .collect();
        out.sort();
        out
    }

    /// The number of declared capabilities.
    pub fn capability_count(&self) -> usize {
        self.declared_capabilities().len()
    }

    /// The average score across the declared capabilities. Returns
    /// 0.0 if nothing is declared.
    pub fn average_score(&self) -> f32 {
        if self.scores.is_empty() {
            return 0.0;
        }
        let sum: f32 = self.scores.values().map(|s| s.score).sum();
        (sum / self.scores.len() as f32).clamp(0.0, 1.0)
    }

    pub fn validate(&self) -> Result<()> {
        if self.model_id.trim().is_empty() {
            return Err(anyhow!("model_id is empty"));
        }
        if self.model_id.len() > MAX_MODEL_ID_BYTES {
            return Err(anyhow!("model_id too long"));
        }
        if !is_valid_model_id(&self.model_id) {
            return Err(anyhow!("model_id has invalid characters"));
        }
        if self.provider_label.len() > MAX_PROVIDER_LABEL_BYTES {
            return Err(anyhow!("provider_label too long"));
        }
        if self.model_label.len() > MAX_PROVIDER_LABEL_BYTES {
            return Err(anyhow!("model_label too long"));
        }
        if self.scores.len() > MAX_ENTRIES_PER_PROFILE {
            return Err(anyhow!(
                "capability profile has {} entries, cap is {}",
                self.scores.len(),
                MAX_ENTRIES_PER_PROFILE
            ));
        }
        for (c, s) in &self.scores {
            let _ = c; // Keyed by Capability, always valid.
            if !s.score.is_finite() || s.score < 0.0 || s.score > 1.0 {
                return Err(anyhow!("score for {} out of range: {}", c.label(), s.score));
            }
            if !s.confidence.is_finite() || s.confidence < 0.0 || s.confidence > 1.0 {
                return Err(anyhow!(
                    "confidence for {} out of range: {}",
                    c.label(),
                    s.confidence
                ));
            }
        }
        if let Some(m) = &self.mission_hash {
            if m.trim().is_empty() {
                return Err(anyhow!("mission_hash must be non-empty if set"));
            }
            if m.len() > MAX_MISSION_HASH_BYTES {
                return Err(anyhow!("mission_hash too long"));
            }
            if m.chars().any(char::is_control) {
                return Err(anyhow!("mission_hash contains control characters"));
            }
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-capability-profile-v1\x00");
        h.update(self.model_id.as_bytes());
        h.update(b"\x00");
        h.update(self.provider_kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.provider_label.as_bytes());
        h.update(b"\x00");
        h.update(self.model_label.as_bytes());
        h.update(b"\x00");
        // Sort by capability for determinism.
        for (c, s) in &self.scores {
            h.update(c.label().as_bytes());
            h.update(b"\x00");
            h.update(s.score.to_le_bytes());
            h.update(s.confidence.to_le_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x00");
        if let Some(m) = &self.mission_hash {
            h.update(m.as_bytes());
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "{} ({}:{}) [{}]\n",
            self.model_id,
            self.provider_label,
            self.model_label,
            self.provider_kind.label()
        ));
        for (c, s) in &self.scores {
            out.push_str(&format!("  {} = {}\n", c.label(), s.render()));
        }
        out
    }
}

// ============================================================================
// CAPABILITY SET (task requirements)
// ============================================================================

/// A task's capability requirements. Each required capability has an
/// optional minimum score. Capabilities not in the set are not
/// required.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapabilitySet {
    /// Per-capability minimum score. A capability with a minimum of
    /// 0.0 is required to be declared but the score does not matter.
    pub minimums: BTreeMap<Capability, f32>,
    /// Capabilities that must not be declared on the matched model.
    /// Used to exclude models that would, e.g., route through the
    /// network for a secret-sensitive task.
    pub forbidden: BTreeMap<Capability, String>,
    /// Whether the profile must declare every capability in the set.
    /// If false, a missing capability is a soft miss.
    pub strict: bool,
}

impl CapabilitySet {
    pub fn new() -> Self {
        Self {
            minimums: BTreeMap::new(),
            forbidden: BTreeMap::new(),
            strict: true,
        }
    }

    pub fn with_min(mut self, c: Capability, min: f32) -> Result<Self> {
        if self.minimums.len() >= MAX_CAPABILITIES_PER_SET && !self.minimums.contains_key(&c) {
            return Err(anyhow!(
                "capability set is full ({} entries)",
                self.minimums.len()
            ));
        }
        if !min.is_finite() || min < 0.0 || min > 1.0 {
            return Err(anyhow!("minimum for {} out of range: {}", c.label(), min));
        }
        self.minimums.insert(c, min);
        Ok(self)
    }

    pub fn with_required(self, c: Capability) -> Result<Self> {
        self.with_min(c, 0.0)
    }

    pub fn with_forbidden(mut self, c: Capability, reason: impl Into<String>) -> Result<Self> {
        if self.forbidden.len() >= MAX_CAPABILITIES_PER_SET && !self.forbidden.contains_key(&c) {
            return Err(anyhow!(
                "capability set is full ({} forbidden entries)",
                self.forbidden.len()
            ));
        }
        let reason = truncate_string(reason.into(), MAX_REASON_BYTES);
        if reason.is_empty() {
            return Err(anyhow!("forbidden reason is empty"));
        }
        self.forbidden.insert(c, reason);
        Ok(self)
    }

    pub fn with_strict(mut self, on: bool) -> Self {
        self.strict = on;
        self
    }

    /// The minimum score for a capability. Returns `None` if the
    /// capability is not in the set.
    pub fn min_of(&self, c: Capability) -> Option<f32> {
        self.minimums.get(&c).copied()
    }

    /// Whether the set requires the given capability.
    pub fn requires(&self, c: Capability) -> bool {
        self.minimums.contains_key(&c)
    }

    /// Whether the set forbids the given capability.
    pub fn forbids(&self, c: Capability) -> bool {
        self.forbidden.contains_key(&c)
    }

    /// The number of required capabilities.
    pub fn required_count(&self) -> usize {
        self.minimums.len()
    }

    /// The number of forbidden capabilities.
    pub fn forbidden_count(&self) -> usize {
        self.forbidden.len()
    }

    pub fn is_empty(&self) -> bool {
        self.minimums.is_empty() && self.forbidden.is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        if self.minimums.len() > MAX_CAPABILITIES_PER_SET {
            return Err(anyhow!("too many required capabilities"));
        }
        if self.forbidden.len() > MAX_CAPABILITIES_PER_SET {
            return Err(anyhow!("too many forbidden capabilities"));
        }
        for (c, m) in &self.minimums {
            if !m.is_finite() || *m < 0.0 || *m > 1.0 {
                return Err(anyhow!("minimum for {} out of range: {}", c.label(), m));
            }
        }
        for (c, r) in &self.forbidden {
            if r.is_empty() || r.len() > MAX_REASON_BYTES {
                return Err(anyhow!(
                    "forbidden reason for {} length out of range",
                    c.label()
                ));
            }
        }
        // A capability cannot be both required and forbidden.
        for c in self.minimums.keys() {
            if self.forbidden.contains_key(c) {
                return Err(anyhow!(
                    "capability {} is both required and forbidden",
                    c.label()
                ));
            }
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-capability-set-v1\x00");
        h.update([self.strict as u8]);
        h.update(b"\x00");
        for (c, m) in &self.minimums {
            h.update(c.label().as_bytes());
            h.update(b"\x00");
            h.update(m.to_le_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x02");
        for (c, r) in &self.forbidden {
            h.update(c.label().as_bytes());
            h.update(b"\x00");
            h.update(r.as_bytes());
            h.update(b"\x03");
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "capability set (strict={}): {} required, {} forbidden\n",
            self.strict,
            self.minimums.len(),
            self.forbidden.len(),
        ));
        for (c, m) in &self.minimums {
            out.push_str(&format!("  requires {} >= {:.2}\n", c.label(), m));
        }
        for (c, r) in &self.forbidden {
            out.push_str(&format!("  forbids {} ({})\n", c.label(), r));
        }
        out
    }
}

// ============================================================================
// MATCH RESULT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchStatus {
    /// Every requirement is satisfied.
    Match,
    /// Some requirements are satisfied, some are not, but the set is
    /// not strict.
    Partial,
    /// One or more requirements failed and the set is strict, or a
    /// forbidden capability is present.
    Miss,
}

impl MatchStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Partial => "partial",
            Self::Miss => "miss",
        }
    }

    pub fn is_match(&self) -> bool {
        matches!(self, Self::Match)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchDetail {
    pub capability: Capability,
    pub required_min: f32,
    /// The score the profile declared, or `None` if absent.
    pub declared: Option<f32>,
    pub satisfied: bool,
    pub reason: String,
}

impl MatchDetail {
    pub fn render(&self) -> String {
        let declared = self
            .declared
            .map(|s| format!("{s:.2}"))
            .unwrap_or_else(|| "(absent)".into());
        format!(
            "{}: required >= {:.2}, declared {}, {}{}",
            self.capability.label(),
            self.required_min,
            declared,
            if self.satisfied { "OK" } else { "MISS" },
            if self.reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", self.reason)
            }
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchResult {
    pub status: MatchStatus,
    /// Per-capability detail. Bounded.
    pub details: Vec<MatchDetail>,
    /// Aggregate score in [0, 1]: the fraction of requirements
    /// satisfied, weighted by their minimums.
    pub score: f32,
    /// The number of requirements satisfied.
    pub satisfied_count: usize,
    /// The number of requirements missed.
    pub missed_count: usize,
    pub reason: String,
}

impl MatchResult {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "match {} (score {:.3}, {}/{} satisfied)\n",
            self.status.label(),
            self.score,
            self.satisfied_count,
            self.satisfied_count + self.missed_count,
        ));
        if !self.reason.is_empty() {
            out.push_str(&format!("  reason: {}\n", self.reason));
        }
        for d in &self.details {
            out.push_str(&format!("  {}\n", d.render()));
        }
        out
    }
}

// ============================================================================
// MATCHER
// ============================================================================

/// Deterministic matcher. Given a `CapabilityProfile` and a
/// `CapabilitySet`, produce a `MatchResult`.
///
/// The matcher never lies. It reports every miss, and it never
/// upgrades a miss to a match.
pub fn match_profile(profile: &CapabilityProfile, set: &CapabilitySet) -> Result<MatchResult> {
    profile.validate()?;
    set.validate()?;

    let mut details: Vec<MatchDetail> = Vec::new();
    let mut satisfied_count = 0usize;
    let mut missed_count = 0usize;
    let mut weighted_sum = 0.0f32;
    let mut total_weight = 0.0f32;

    // 1. Required capabilities.
    for (c, min) in &set.minimums {
        let declared = profile.score_of(*c);
        let declared_score = declared.map(|s| s.score);
        let satisfied = declared_score.map(|s| s >= *min).unwrap_or(false);

        // Weight each requirement equally for the aggregate score.
        let weight = 1.0f32;
        total_weight += weight;
        if satisfied {
            satisfied_count += 1;
            weighted_sum += weight;
        } else {
            missed_count += 1;
        }

        let reason = if !satisfied {
            match declared_score {
                None => format!("capability '{}' is not declared", c.label()),
                Some(s) => format!("score {s:.2} is below the required minimum {min:.2}"),
            }
        } else {
            String::new()
        };

        if details.len() < MAX_MATCH_DETAILS {
            details.push(MatchDetail {
                capability: *c,
                required_min: *min,
                declared: declared_score,
                satisfied,
                reason: truncate_string(reason, MAX_REASON_BYTES),
            });
        }
    }

    // 2. Forbidden capabilities.
    let mut forbidden_hit: Option<(Capability, String)> = None;
    for (c, reason) in &set.forbidden {
        if profile.has(*c) {
            forbidden_hit = Some((*c, reason.clone()));
            break;
        }
    }

    // 3. Determine status.
    let status = if forbidden_hit.is_some() {
        MatchStatus::Miss
    } else if missed_count == 0 {
        MatchStatus::Match
    } else if set.strict {
        MatchStatus::Miss
    } else {
        MatchStatus::Partial
    };

    let score = if total_weight <= 0.0 {
        if status == MatchStatus::Match {
            1.0
        } else {
            0.0
        }
    } else {
        (weighted_sum / total_weight).clamp(0.0, 1.0)
    };

    let reason = match (&status, &forbidden_hit) {
        (MatchStatus::Match, _) => {
            format!("all {satisfied_count} requirement(s) satisfied")
        }
        (_, Some((c, r))) => format!("forbidden capability '{}' is present: {}", c.label(), r),
        (MatchStatus::Partial, _) => format!(
            "{} of {} requirement(s) satisfied; set is non-strict",
            satisfied_count,
            satisfied_count + missed_count
        ),
        (MatchStatus::Miss, _) => format!(
            "{} of {} requirement(s) satisfied; strict set",
            satisfied_count,
            satisfied_count + missed_count
        ),
    };

    Ok(MatchResult {
        status,
        details,
        score,
        satisfied_count,
        missed_count,
        reason: truncate_string(reason, MAX_REASON_BYTES),
    })
}

/// Whether a profile satisfies a set. Convenience wrapper.
pub fn satisfies(profile: &CapabilityProfile, set: &CapabilitySet) -> Result<bool> {
    Ok(match_profile(profile, set)?.status.is_match())
}

// ============================================================================
// CAPABILITY REGISTRY
// ============================================================================

/// A bounded, mission-bound registry of capability profiles.
#[derive(Debug)]
pub struct CapabilityRegistry {
    inner: Mutex<BTreeMap<String, CapabilityProfile>>,
    max_profiles: usize,
    consumer: Option<Arc<TicketConsumer>>,
    bound_mission: Option<String>,
    write_lock: Mutex<()>,
}

impl CapabilityRegistry {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(BTreeMap::new()),
            max_profiles: DEFAULT_MAX_PROFILES,
            consumer: None,
            bound_mission: None,
            write_lock: Mutex::new(()),
        }
    }

    pub fn with_max_profiles(mut self, n: usize) -> Self {
        self.max_profiles = n.clamp(1, HARD_MAX_PROFILES);
        self
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn with_bound_mission(mut self, mission_hash: impl Into<String>) -> Result<Self> {
        let m = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if m.trim().is_empty() {
            return Err(anyhow!("bound mission hash is empty"));
        }
        if m.chars().any(char::is_control) {
            return Err(anyhow!("bound mission hash contains control chars"));
        }
        self.bound_mission = Some(m);
        Ok(self)
    }

    pub fn is_mission_bound(&self) -> bool {
        self.bound_mission.is_some()
    }

    pub fn bound_mission(&self) -> Option<&str> {
        self.bound_mission.as_deref()
    }

    pub fn is_enforcing_tickets(&self) -> bool {
        self.consumer.is_some()
    }

    async fn authorize(&self, op: &str, detail: &str) -> Result<()> {
        let Some(c) = &self.consumer else {
            return Ok(());
        };
        let action = RequestedAction::RunCommand {
            cmd: "capability".into(),
            args: vec![op.into(), detail.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize capability {op}: {e:#}"))?;
        Ok(())
    }

    fn check_mission(&self, profile: &CapabilityProfile) -> Result<()> {
        if let Some(bound) = &self.bound_mission {
            match &profile.mission_hash {
                Some(m) if m == bound => Ok(()),
                Some(m) => Err(anyhow!(
                    "profile mission '{}' does not match registry binding '{}'",
                    m.get(..16.min(m.len())).unwrap_or_default(),
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                )),
                None => Err(anyhow!(
                    "registry is bound to mission '{}' but profile has no binding",
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                )),
            }
        } else {
            Ok(())
        }
    }

    pub async fn register(&self, profile: CapabilityProfile) -> Result<()> {
        profile.validate()?;
        self.check_mission(&profile)?;
        self.authorize("register", &profile.model_id).await?;

        let _guard = self.write_lock.lock().await;
        let mut g = self.inner.lock().await;
        if g.len() >= self.max_profiles && !g.contains_key(&profile.model_id) {
            return Err(anyhow!(
                "capability registry at capacity ({} profiles)",
                g.len()
            ));
        }
        g.insert(profile.model_id.clone(), profile);
        Ok(())
    }

    pub async fn unregister(&self, model_id: &str) -> bool {
        let _guard = self.write_lock.lock().await;
        let mut g = self.inner.lock().await;
        g.remove(model_id).is_some()
    }

    pub async fn get(&self, model_id: &str) -> Option<CapabilityProfile> {
        self.inner.lock().await.get(model_id).cloned()
    }

    pub async fn len(&self) -> usize {
        self.inner.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.is_empty()
    }

    pub async fn list(&self) -> Vec<CapabilityProfile> {
        let g = self.inner.lock().await;
        let mut out: Vec<CapabilityProfile> = g.values().cloned().collect();
        out.sort_by(|a, b| a.model_id.cmp(&b.model_id));
        out
    }

    /// Match a set against every registered profile. Returns
    /// `(model_id, MatchResult)` pairs, sorted by score descending
    /// then by model id ascending. Deterministic.
    pub async fn match_all(&self, set: &CapabilitySet) -> Result<Vec<(String, MatchResult)>> {
        set.validate()?;
        self.authorize("match", set.fingerprint().get(..16).unwrap_or_default())
            .await?;

        let profiles = self.list().await;
        let mut out: Vec<(String, MatchResult)> = Vec::with_capacity(profiles.len());
        for p in profiles {
            let m = match_profile(&p, set)?;
            out.push((p.model_id, m));
        }
        out.sort_by(|a, b| b.1.score.total_cmp(&a.1.score).then_with(|| a.0.cmp(&b.0)));
        Ok(out)
    }

    /// Return only profiles that fully match a set. Sorted by score
    /// descending, then by id ascending.
    pub async fn matching(&self, set: &CapabilitySet) -> Result<Vec<String>> {
        let all = self.match_all(set).await?;
        Ok(all
            .into_iter()
            .filter(|(_, m)| m.status.is_match())
            .map(|(id, _)| id)
            .collect())
    }

    pub async fn content_hash(&self) -> String {
        let profiles = self.list().await;
        compute_registry_hash(self.bound_mission.as_deref(), &profiles)
    }

    pub async fn verify(&self, expected: &str) -> Result<()> {
        let actual = self.content_hash().await;
        if actual != expected {
            return Err(anyhow!(
                "registry content hash mismatch: expected {} != actual {}",
                expected.get(..16.min(expected.len())).unwrap_or_default(),
                actual.get(..16.min(actual.len())).unwrap_or_default()
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let profiles = self.list().await;
        let state = PersistedRegistry {
            schema: SCHEMA_VERSION,
            version: CAPABILITIES_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_registry_hash(self.bound_mission.as_deref(), &profiles),
            saved_at_unix: now_unix(),
            profiles,
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize registry")?;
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
        let state: PersistedRegistry =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "registry schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.version != CAPABILITIES_VERSION {
            return Err(anyhow!(
                "registry version mismatch: file={} expected={}",
                state.version,
                CAPABILITIES_VERSION
            ));
        }
        let reg = if let Some(m) = state.bound_mission.clone() {
            Self::new().with_bound_mission(m)?
        } else {
            Self::new()
        };
        for p in state.profiles.iter().take(HARD_MAX_PROFILES) {
            p.validate()?;
        }
        let expected = compute_registry_hash(reg.bound_mission.as_deref(), &state.profiles);
        if expected != state.content_hash {
            return Err(anyhow!("registry content hash mismatch"));
        }
        {
            let mut g = reg.inner.lock().await;
            for p in state.profiles {
                g.insert(p.model_id.clone(), p);
            }
        }
        Ok(Some(reg))
    }

    pub async fn export_json(&self) -> Result<String> {
        let profiles = self.list().await;
        let state = PersistedRegistry {
            schema: SCHEMA_VERSION,
            version: CAPABILITIES_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_registry_hash(self.bound_mission.as_deref(), &profiles),
            saved_at_unix: now_unix(),
            profiles,
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

impl Default for CapabilityRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedRegistry {
    schema: u32,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    content_hash: String,
    saved_at_unix: i64,
    profiles: Vec<CapabilityProfile>,
}

// ============================================================================
// HASHING
// ============================================================================

fn compute_registry_hash(bound_mission: Option<&str>, profiles: &[CapabilityProfile]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-capability-registry-content-v1\x00");
    match bound_mission {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    let mut fps: Vec<String> = profiles
        .iter()
        .map(CapabilityProfile::fingerprint)
        .collect();
    fps.sort();
    for fp in fps {
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

// ============================================================================
// HELPERS
// ============================================================================

fn is_valid_model_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_MODEL_ID_BYTES {
        return false;
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == '_') {
        return false;
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == ':') {
            return false;
        }
    }
    true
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

// Suppress unused-import warnings under narrow cfg.
#[allow(dead_code)]
fn _keep(_: BTreeMap<String, String>) {}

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
    use crate::execution_ticket::{
        expand_test_hash, Capability as TicketCapability, ExecutionLedger, TicketConsumerConfig,
        TicketIssuer, TicketIssuerConfig,
    };
    use tempfile::tempdir;

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<TicketCapability>,
    ) -> Arc<TicketConsumer> {
        // `expand_test_hash`: the issuer fail-closes on short labels.
        let mission_hash = expand_test_hash(mission_hash);
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_hash.clone(),
            expand_test_hash("caps-test-planning"),
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger,
                "caps-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("caps-step", "caps", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    // ---------------------------------------------------------------
    // Capability
    // ---------------------------------------------------------------

    #[test]
    fn capability_labels() {
        assert_eq!(Capability::Coding.label(), "coding");
        assert_eq!(Capability::SecurityAnalysis.label(), "security_analysis");
        assert_eq!(Capability::ToolCalling.label(), "tool_calling");
        assert_eq!(Capability::ComputerUse.label(), "computer_use");
    }

    #[test]
    fn capability_categories() {
        assert_eq!(Capability::Coding.category(), CapabilityCategory::Code);
        assert_eq!(
            Capability::SecurityAnalysis.category(),
            CapabilityCategory::Security
        );
        assert_eq!(
            Capability::ToolCalling.category(),
            CapabilityCategory::Protocol
        );
        assert_eq!(
            Capability::Vision.category(),
            CapabilityCategory::Perception
        );
        assert_eq!(
            Capability::LongContext.category(),
            CapabilityCategory::Context
        );
    }

    #[test]
    fn capability_all_is_exhaustive() {
        let all = Capability::all();
        assert_eq!(all.len(), 16);
        assert!(all.contains(&Capability::Coding));
        assert!(all.contains(&Capability::Embedding));
    }

    #[test]
    fn category_all_is_exhaustive() {
        assert_eq!(CapabilityCategory::all().len(), 7);
    }

    // ---------------------------------------------------------------
    // ProviderKind
    // ---------------------------------------------------------------

    #[test]
    fn provider_kind_labels() {
        assert_eq!(ProviderKind::Local.label(), "local");
        assert_eq!(ProviderKind::Cloud.label(), "cloud");
        assert_eq!(ProviderKind::Mock.label(), "mock");
        assert_eq!(ProviderKind::Hybrid.label(), "hybrid");
    }

    #[test]
    fn provider_kind_classification() {
        assert!(!ProviderKind::Local.is_networked());
        assert!(ProviderKind::Cloud.is_networked());
        assert!(ProviderKind::Hybrid.is_networked());
        assert!(ProviderKind::Local.is_secret_capable());
        assert!(!ProviderKind::Cloud.is_secret_capable());
    }

    #[test]
    fn provider_kind_all_is_exhaustive() {
        assert_eq!(ProviderKind::all().len(), 4);
    }

    // ---------------------------------------------------------------
    // CapabilityScore
    // ---------------------------------------------------------------

    #[test]
    fn score_new_validates() {
        assert!(CapabilityScore::new(0.5, 0.9).is_ok());
        assert!(CapabilityScore::new(-0.1, 0.5).is_err());
        assert!(CapabilityScore::new(1.1, 0.5).is_err());
        assert!(CapabilityScore::new(0.5, -0.1).is_err());
        assert!(CapabilityScore::new(0.5, 1.1).is_err());
        assert!(CapabilityScore::new(f32::NAN, 0.5).is_err());
    }

    #[test]
    fn score_certain() {
        let s = CapabilityScore::certain(0.8).unwrap();
        assert_eq!(s.score, 0.8);
        assert_eq!(s.confidence, 1.0);
    }

    #[test]
    fn score_effective() {
        let s = CapabilityScore::new(0.8, 0.5).unwrap();
        assert!((s.effective() - 0.4).abs() < 1e-6);
    }

    #[test]
    fn score_satisfies() {
        let s = CapabilityScore::certain(0.8).unwrap();
        assert!(s.satisfies(0.7));
        assert!(!s.satisfies(0.9));
    }

    #[test]
    fn score_fingerprint_deterministic() {
        let s1 = CapabilityScore::new(0.5, 0.9).unwrap();
        let s2 = CapabilityScore::new(0.5, 0.9).unwrap();
        assert_eq!(s1.fingerprint(), s2.fingerprint());
    }

    // ---------------------------------------------------------------
    // CapabilityProfile
    // ---------------------------------------------------------------

    #[test]
    fn profile_new_validates() {
        assert!(CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l").is_ok());
    }

    #[test]
    fn profile_rejects_empty_id() {
        assert!(CapabilityProfile::new("", ProviderKind::Cloud, "p", "l").is_err());
    }

    #[test]
    fn profile_rejects_bad_id() {
        assert!(CapabilityProfile::new("/etc/passwd", ProviderKind::Cloud, "p", "l").is_err());
    }

    #[test]
    fn profile_with_capability() {
        let p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        assert!(p.has(Capability::Coding));
        assert_eq!(p.raw_score(Capability::Coding), 0.9);
    }

    #[test]
    fn profile_with_capability_scored() {
        let p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability_scored(Capability::Coding, 0.9, 0.5)
            .unwrap();
        assert_eq!(p.effective_score(Capability::Coding), 0.45);
    }

    #[test]
    fn profile_bounded() {
        let mut p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l").unwrap();
        for c in Capability::all() {
            if let Ok(next) = p.clone().with_capability(*c, 0.5) {
                p = next;
            }
        }
        assert!(p.scores.len() <= MAX_ENTRIES_PER_PROFILE);
    }

    #[test]
    fn profile_declared_capabilities_sorted() {
        let p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::SecurityAnalysis, 0.9)
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let caps = p.declared_capabilities();
        assert!(caps.len() >= 2);
        // Should be sorted.
        for i in 1..caps.len() {
            assert!(caps[i - 1] < caps[i]);
        }
    }

    #[test]
    fn profile_average_score() {
        let p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.8)
            .unwrap()
            .with_capability(Capability::Reasoning, 0.6)
            .unwrap();
        assert!((p.average_score() - 0.7).abs() < 1e-6);
    }

    #[test]
    fn profile_fingerprint_is_deterministic() {
        let p1 = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let p2 = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        assert_eq!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn profile_fingerprint_changes_with_mission() {
        let p1 = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let p2 = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap()
            .with_mission("m");
        assert_ne!(p1.fingerprint(), p2.fingerprint());
    }

    // ---------------------------------------------------------------
    // CapabilitySet
    // ---------------------------------------------------------------

    #[test]
    fn set_new_validates() {
        let s = CapabilitySet::new();
        assert!(s.validate().is_ok());
        assert!(s.is_empty());
    }

    #[test]
    fn set_with_min_validates() {
        let s = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        assert!(s.validate().is_ok());
        assert!(s.requires(Capability::Coding));
    }

    #[test]
    fn set_rejects_bad_min() {
        let r = CapabilitySet::new().with_min(Capability::Coding, 1.5);
        assert!(r.is_err());
        let r = CapabilitySet::new().with_min(Capability::Coding, -0.1);
        assert!(r.is_err());
    }

    #[test]
    fn set_rejects_both_required_and_forbidden() {
        let s = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap()
            .with_forbidden(Capability::Coding, "why not")
            .unwrap();
        assert!(s.validate().is_err());
    }

    #[test]
    fn set_bounded() {
        let mut s = CapabilitySet::new();
        for c in Capability::all() {
            if let Ok(next) = s.clone().with_min(*c, 0.5) {
                s = next;
            }
        }
        // Just 16 capabilities, cap is 32, so all fit.
        assert!(s.required_count() <= MAX_CAPABILITIES_PER_SET);
    }

    #[test]
    fn set_fingerprint_is_deterministic() {
        let s1 = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        let s2 = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        assert_eq!(s1.fingerprint(), s2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Matcher
    // ---------------------------------------------------------------

    #[test]
    fn match_perfect() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap()
            .with_capability(Capability::Reasoning, 0.8)
            .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap()
            .with_min(Capability::Reasoning, 0.5)
            .unwrap();
        let m = match_profile(&profile, &set).unwrap();
        assert_eq!(m.status, MatchStatus::Match);
        assert_eq!(m.satisfied_count, 2);
        assert_eq!(m.missed_count, 0);
        assert!((m.score - 1.0).abs() < 1e-6);
    }

    #[test]
    fn match_missing_capability_strict_is_miss() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap()
            .with_min(Capability::Reasoning, 0.5)
            .unwrap();
        let m = match_profile(&profile, &set).unwrap();
        assert_eq!(m.status, MatchStatus::Miss);
        assert_eq!(m.satisfied_count, 1);
        assert_eq!(m.missed_count, 1);
    }

    #[test]
    fn match_missing_capability_non_strict_is_partial() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap()
            .with_min(Capability::Reasoning, 0.5)
            .unwrap()
            .with_strict(false);
        let m = match_profile(&profile, &set).unwrap();
        assert_eq!(m.status, MatchStatus::Partial);
    }

    #[test]
    fn match_low_score_is_miss() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.3)
            .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        let m = match_profile(&profile, &set).unwrap();
        assert_eq!(m.status, MatchStatus::Miss);
        assert!(m
            .details
            .iter()
            .any(|d| !d.satisfied && d.reason.contains("below")));
    }

    #[test]
    fn match_forbidden_capability_is_miss() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap()
            .with_capability(Capability::Vision, 0.5)
            .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap()
            .with_forbidden(Capability::Vision, "no vision allowed")
            .unwrap();
        let m = match_profile(&profile, &set).unwrap();
        assert_eq!(m.status, MatchStatus::Miss);
        assert!(m.reason.contains("forbidden"));
    }

    #[test]
    fn match_empty_set_is_match() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let set = CapabilitySet::new();
        let m = match_profile(&profile, &set).unwrap();
        assert_eq!(m.status, MatchStatus::Match);
        assert_eq!(m.score, 1.0);
    }

    #[test]
    fn satisfies_convenience() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        assert!(satisfies(&profile, &set).unwrap());
    }

    #[test]
    fn match_is_deterministic() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        let m1 = match_profile(&profile, &set).unwrap();
        let m2 = match_profile(&profile, &set).unwrap();
        assert_eq!(m1.status, m2.status);
        assert_eq!(m1.score, m2.score);
        assert_eq!(m1.details.len(), m2.details.len());
    }

    // ---------------------------------------------------------------
    // Registry
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_register_and_get() {
        let r = CapabilityRegistry::new();
        let p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        r.register(p).await.unwrap();
        assert_eq!(r.len().await, 1);
        assert!(r.get("m1").await.is_some());
    }

    #[tokio::test]
    async fn registry_unregister() {
        let r = CapabilityRegistry::new();
        let p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l").unwrap();
        r.register(p).await.unwrap();
        assert!(r.unregister("m1").await);
        assert_eq!(r.len().await, 0);
    }

    #[tokio::test]
    async fn registry_rejects_bad_profile() {
        let r = CapabilityRegistry::new();
        let mut p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l").unwrap();
        p.model_id = "/etc/passwd".into();
        assert!(r.register(p).await.is_err());
    }

    #[tokio::test]
    async fn registry_bounded() {
        let r = CapabilityRegistry::new().with_max_profiles(3);
        for i in 0..5 {
            let p = CapabilityProfile::new(format!("m{i}"), ProviderKind::Cloud, "p", "l").unwrap();
            let _ = r.register(p).await;
        }
        assert!(r.len().await <= 3);
    }

    #[tokio::test]
    async fn registry_match_all_is_deterministic() {
        let r = CapabilityRegistry::new();
        r.register(
            CapabilityProfile::new("b", ProviderKind::Cloud, "p", "l")
                .unwrap()
                .with_capability(Capability::Coding, 0.9)
                .unwrap(),
        )
        .await
        .unwrap();
        r.register(
            CapabilityProfile::new("a", ProviderKind::Cloud, "p", "l")
                .unwrap()
                .with_capability(Capability::Coding, 0.9)
                .unwrap(),
        )
        .await
        .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        let m1 = r.match_all(&set).await.unwrap();
        let m2 = r.match_all(&set).await.unwrap();
        assert_eq!(m1.len(), m2.len());
        for (a, b) in m1.iter().zip(m2.iter()) {
            assert_eq!(a.0, b.0);
        }
    }

    #[tokio::test]
    async fn registry_matching_returns_only_matches() {
        let r = CapabilityRegistry::new();
        r.register(
            CapabilityProfile::new("has_coding", ProviderKind::Cloud, "p", "l")
                .unwrap()
                .with_capability(Capability::Coding, 0.9)
                .unwrap(),
        )
        .await
        .unwrap();
        r.register(
            CapabilityProfile::new("no_coding", ProviderKind::Cloud, "p", "l")
                .unwrap()
                .with_capability(Capability::Reasoning, 0.9)
                .unwrap(),
        )
        .await
        .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        let matches = r.matching(&set).await.unwrap();
        assert_eq!(matches, vec!["has_coding".to_string()]);
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_rejects_wrong_mission() {
        let r = CapabilityRegistry::new().with_bound_mission("m1").unwrap();
        let p = CapabilityProfile::new("m", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_mission("m2");
        assert!(r.register(p).await.is_err());
    }

    #[tokio::test]
    async fn registry_accepts_matching_mission() {
        let r = CapabilityRegistry::new().with_bound_mission("m1").unwrap();
        let p = CapabilityProfile::new("m", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_mission("m1");
        r.register(p).await.unwrap();
    }

    #[tokio::test]
    async fn registry_rejects_unbound_profile_when_bound() {
        let r = CapabilityRegistry::new().with_bound_mission("m1").unwrap();
        let p = CapabilityProfile::new("m", ProviderKind::Cloud, "p", "l").unwrap();
        assert!(r.register(p).await.is_err());
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_register_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![TicketCapability::read_file("**")]).await;
        let r = CapabilityRegistry::new().with_consumer(consumer);
        let p = CapabilityProfile::new("m", ProviderKind::Cloud, "p", "l").unwrap();
        assert!(r.register(p).await.is_err());
    }

    #[tokio::test]
    async fn registry_register_allowed_with_capability() {
        let consumer = mk_consumer_with_caps(
            "m",
            vec![TicketCapability::run_command("capability register *")],
        )
        .await;
        let r = CapabilityRegistry::new().with_consumer(consumer);
        let p = CapabilityProfile::new("m", ProviderKind::Cloud, "p", "l").unwrap();
        r.register(p).await.unwrap();
    }

    #[tokio::test]
    async fn registry_match_refused_without_capability() {
        let consumer = mk_consumer_with_caps(
            "m",
            vec![TicketCapability::run_command("capability register *")],
        )
        .await;
        let r = CapabilityRegistry::new().with_consumer(consumer);
        let set = CapabilitySet::new();
        assert!(r.match_all(&set).await.is_err());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("caps.json");
        let r = CapabilityRegistry::new().with_bound_mission("m").unwrap();
        r.register(
            CapabilityProfile::new("a", ProviderKind::Cloud, "p", "l")
                .unwrap()
                .with_capability(Capability::Coding, 0.9)
                .unwrap()
                .with_mission("m"),
        )
        .await
        .unwrap();
        r.save_to(&path).await.unwrap();
        let loaded = CapabilityRegistry::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len().await, 1);
        assert_eq!(loaded.bound_mission(), Some("m"));
    }

    #[tokio::test]
    async fn registry_load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("caps.json");
        assert!(CapabilityRegistry::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn registry_load_tampered_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("caps.json");
        let r = CapabilityRegistry::new();
        r.register(CapabilityProfile::new("a", ProviderKind::Cloud, "p", "l").unwrap())
            .await
            .unwrap();
        r.save_to(&path).await.unwrap();
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["content_hash"] = serde_json::Value::String("0".repeat(64));
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(CapabilityRegistry::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn profile_render_contains_capabilities() {
        let p = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let s = p.render();
        assert!(s.contains("m1"));
        assert!(s.contains("coding"));
    }

    #[test]
    fn set_render_contains_requirements() {
        let s = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap()
            .render();
        assert!(s.contains("requires coding"));
    }

    #[test]
    fn match_render_contains_status() {
        let profile = CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
            .unwrap()
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        let m = match_profile(&profile, &set).unwrap();
        let s = m.render();
        assert!(s.contains("match match"));
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn is_valid_model_id_works() {
        assert!(is_valid_model_id("claude-opus"));
        assert!(is_valid_model_id("deepseek:chat"));
        assert!(is_valid_model_id("m1"));
        assert!(!is_valid_model_id(""));
        assert!(!is_valid_model_id("/etc/passwd"));
        assert!(!is_valid_model_id("a b"));
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
