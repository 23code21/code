// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Router.
//
// HONESTY BOUNDARY (added 17.10.2026) - READ BEFORE THE CLAIMS BELOW.
//
// No model is ever routed by this module, because `ModelRouter` is
// only ever constructed by `model_fallback` - and `model_fallback` has
// ZERO callers.
//
// Verified directly, not inferred:
//
//   * Every non-comment reference to the TYPE `ModelRouter` outside this
//     file is in `model_fallback.rs`: its `use crate::model_router::`
//     import, two field types, one constructor parameter and one getter.
//     Everything else
//     in `model_router.rs` is this file's own `mod tests`.
//   * `crates/cli/src` and `apps/desktop/src-tauri/src` contain **zero**
//     occurrences of `ModelRouter`, `model_router`, or `.route(`.
//
// PRECISE SCOPE - the MODULE is used, the routing ENGINE is not. Two
// other files import this module's data types: `model_profiles.rs`
// takes `Risk`, `TaskKind` and `TaskProfile`, and `model_registry.rs`
// takes `ModelDescriptor`. `model_registry.rs` even documents a
// conversion "to a `ModelDescriptor` suitable for `ModelRouter`". So
// this module's vocabulary IS consumed elsewhere. What is unreachable
// is the ENGINE: nothing outside this file constructs a `ModelRouter`,
// so no `route()` call, no scoring, no ranking and no selection ever
// happens. Read "unwired" below as "the router does not run", not as
// "nothing imports from this file".
//   * `ModelRouter::route` has exactly two call sites in the whole
//     workspace, and both are inside `model_fallback.rs`.
//
// So the chain is:
//
//     live path          -> explicit model id from CLI/config
//     model_fallback     -> ZERO callers          (never constructed)
//       └─ model_router  -> only reachable from the above
//     model_policy       -> ZERO callers          (never consulted)
//
// None of these three runs. What the system actually does is take an
// explicitly configured model id and build an `llm::Provider` from it.
// There is no task-profile-driven selection, no scoring, no ranking,
// and no re-routing.
//
// "policy-driven: hard filters (capability, cost, latency, denial)
// exclude candidates before ranking" describes this module's own
// `RouterConfig` filters. It does NOT mean `crate::model_policy` is
// consulted - that module has zero callers too, and this router does
// not reference it. Two different things are both called "policy";
// only the local one exists, and neither runs.
//
// The properties claimed below - determinism, mission binding,
// ticket awareness, explainability - are real properties of the code
// and are exercised by this file's own tests. They are simply never
// reached in production.
// Given a `TaskProfile`, this module is DESIGNED to pick the best
// registered model to do it. Per the boundary above it never runs, so no
// selection happens. When it IS wired, the router is:
//
//   * deterministic: the same profile against the same catalog
//     produces the same decision.
//   * mission-bound: a route decision carries the mission hash under
//     which it was made.
//   * ticket-aware: when a `TicketConsumer` is attached, every route,
//     record, and health-check is authorized.
//   * policy-driven: hard filters (capability, cost, latency,
//     denial) exclude candidates before ranking.
//   * explicable: the decision carries the full score breakdown.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: same profile + same catalog + same history ⇒
//      byte-identical decision.
//   6. Mission-bound: a `Router` bound to a mission refuses to
//      route for a different mission.
//   7. Ticket-aware: every route and record is authorized.
//   8. The router never executes code and never makes network calls.
//   9. Every score is in [0, 1] and every weight sum is normalized
//      to 1.
//  10. A candidate that fails any hard filter is excluded, with the
//      reason recorded.
//  11. `record_attempt` is bounded. Health is a rolling window.
//  12. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.
//  13. The router never invents a model. It only selects from the
//      catalog.
//  14. `target_model` on a `TaskProfile` is a hint, not a bypass. A
//      hinted model that fails a hard filter is still excluded.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const ROUTER_VERSION: &str = "milo-model-router-v1";

/// Maximum number of registered models.
pub const DEFAULT_MAX_MODELS: usize = 256;

/// Hard cap on models.
pub const HARD_MAX_MODELS: usize = 4_096;

/// Maximum number of attempts retained per model.
pub const DEFAULT_MAX_ATTEMPTS_PER_MODEL: usize = 128;

/// Hard cap on attempts per model.
pub const HARD_MAX_ATTEMPTS_PER_MODEL: usize = 4_096;

/// Maximum number of denials in the policy.
pub const MAX_DENY_RULES: usize = 256;

/// Maximum number of allow rules.
pub const MAX_ALLOW_RULES: usize = 256;

/// Maximum number of required-approval rules.
pub const MAX_APPROVAL_RULES: usize = 256;

/// Maximum bytes of a model id.
pub const MAX_MODEL_ID_BYTES: usize = 128;

/// Maximum bytes of a provider label.
pub const MAX_PROVIDER_LABEL_BYTES: usize = 64;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a rejection reason.
pub const MAX_REASON_BYTES: usize = 512;

/// Maximum bytes of a rendered decision.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum number of candidate scores retained in a decision.
pub const MAX_CANDIDATES_IN_DECISION: usize = 32;

/// Maximum number of rejection records retained in a decision.
pub const MAX_REJECTIONS_IN_DECISION: usize = 64;

/// Maximum number of warnings.
pub const MAX_WARNINGS: usize = 16;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

/// Rolling window size for health tracking.
pub const HEALTH_WINDOW: usize = 32;

/// Failure rate above which a model is considered unhealthy.
pub const UNHEALTHY_FAILURE_RATE: f32 = 0.5;

/// Minimum attempts before a model's failure rate is trusted.
pub const HEALTH_MIN_ATTEMPTS: usize = 3;

// ============================================================================
// TASK KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Feature,
    Bug,
    Refactor,
    Test,
    Security,
    Documentation,
    Performance,
    Migration,
    Infrastructure,
    Browser,
    Review,
    Unknown,
}

impl TaskKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Feature => "feature",
            Self::Bug => "bug",
            Self::Refactor => "refactor",
            Self::Test => "test",
            Self::Security => "security",
            Self::Documentation => "documentation",
            Self::Performance => "performance",
            Self::Migration => "migration",
            Self::Infrastructure => "infrastructure",
            Self::Browser => "browser",
            Self::Review => "review",
            Self::Unknown => "unknown",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Feature,
            Self::Bug,
            Self::Refactor,
            Self::Test,
            Self::Security,
            Self::Documentation,
            Self::Performance,
            Self::Migration,
            Self::Infrastructure,
            Self::Browser,
            Self::Review,
            Self::Unknown,
        ]
    }

    /// A coarse weight used to bias routing for this task kind.
    /// Higher = wants a stronger model.
    pub fn weight(&self) -> f32 {
        match self {
            Self::Security => 1.0,
            Self::Migration => 0.9,
            Self::Infrastructure => 0.9,
            Self::Performance => 0.8,
            Self::Bug => 0.7,
            Self::Feature => 0.7,
            Self::Refactor => 0.6,
            Self::Review => 0.7,
            Self::Browser => 0.6,
            Self::Test => 0.5,
            Self::Documentation => 0.4,
            Self::Unknown => 0.5,
        }
    }
}

// ============================================================================
// PIPELINE STAGE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStage {
    Discovery,
    Planning,
    Architecture,
    Implementation,
    Testing,
    Verification,
    SecurityReview,
    FinalReview,
    Documentation,
    Browser,
}

impl PipelineStage {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::Planning => "planning",
            Self::Architecture => "architecture",
            Self::Implementation => "implementation",
            Self::Testing => "testing",
            Self::Verification => "verification",
            Self::SecurityReview => "security_review",
            Self::FinalReview => "final_review",
            Self::Documentation => "documentation",
            Self::Browser => "browser",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Discovery,
            Self::Planning,
            Self::Architecture,
            Self::Implementation,
            Self::Testing,
            Self::Verification,
            Self::SecurityReview,
            Self::FinalReview,
            Self::Documentation,
            Self::Browser,
        ]
    }

    /// Base complexity floor for this stage.
    pub fn min_complexity(&self) -> Complexity {
        match self {
            Self::Discovery => Complexity::Simple,
            Self::Planning => Complexity::Moderate,
            Self::Architecture => Complexity::Complex,
            Self::Implementation => Complexity::Moderate,
            Self::Testing => Complexity::Simple,
            Self::Verification => Complexity::Complex,
            Self::SecurityReview => Complexity::Expert,
            Self::FinalReview => Complexity::Complex,
            Self::Documentation => Complexity::Simple,
            Self::Browser => Complexity::Moderate,
        }
    }
}

// ============================================================================
// COMPLEXITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Complexity {
    Trivial,
    Simple,
    Moderate,
    Complex,
    Expert,
}

impl Complexity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Trivial => "trivial",
            Self::Simple => "simple",
            Self::Moderate => "moderate",
            Self::Complex => "complex",
            Self::Expert => "expert",
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Trivial => 0,
            Self::Simple => 1,
            Self::Moderate => 2,
            Self::Complex => 3,
            Self::Expert => 4,
        }
    }

    /// The minimum score a model must have to satisfy this
    /// complexity.
    pub fn min_capability_score(&self) -> f32 {
        match self {
            Self::Trivial => 0.0,
            Self::Simple => 0.2,
            Self::Moderate => 0.4,
            Self::Complex => 0.65,
            Self::Expert => 0.85,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Trivial,
            Self::Simple,
            Self::Moderate,
            Self::Complex,
            Self::Expert,
        ]
    }
}

// ============================================================================
// RISK
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    Low,
    Medium,
    High,
    Critical,
}

impl Risk {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }

    /// The minimum trust score a model must have to be considered for
    /// this risk tier.
    pub fn min_trust(&self) -> f32 {
        match self {
            Self::Low => 0.0,
            Self::Medium => 0.3,
            Self::High => 0.6,
            Self::Critical => 0.85,
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::Low, Self::Medium, Self::High, Self::Critical]
    }
}

// ============================================================================
// LATENCY REQUIREMENT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyRequirement {
    Any,
    Background,
    Batch,
    Responsive,
    Interactive,
}

impl LatencyRequirement {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Background => "background",
            Self::Batch => "batch",
            Self::Responsive => "responsive",
            Self::Interactive => "interactive",
        }
    }

    /// The maximum p95 in milliseconds this requirement permits.
    /// `None` means "no limit".
    pub fn max_p95_ms(&self) -> Option<u64> {
        match self {
            Self::Any => None,
            Self::Background => Some(120_000),
            Self::Batch => Some(60_000),
            Self::Responsive => Some(10_000),
            Self::Interactive => Some(3_000),
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Any => 0,
            Self::Background => 1,
            Self::Batch => 2,
            Self::Responsive => 3,
            Self::Interactive => 4,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Any,
            Self::Background,
            Self::Batch,
            Self::Responsive,
            Self::Interactive,
        ]
    }
}

// ============================================================================
// COST BUDGET
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostBudget {
    /// Max input price per million tokens, in micro-USD. `0` means
    /// "no limit".
    pub max_input_micros_per_million: u64,
    /// Max output price per million tokens, in micro-USD. `0` means
    /// "no limit".
    pub max_output_micros_per_million: u64,
}

impl Default for CostBudget {
    fn default() -> Self {
        Self::unlimited()
    }
}

impl CostBudget {
    pub fn unlimited() -> Self {
        Self {
            max_input_micros_per_million: 0,
            max_output_micros_per_million: 0,
        }
    }

    pub fn any_limit(&self) -> bool {
        self.max_input_micros_per_million > 0 || self.max_output_micros_per_million > 0
    }

    pub fn validate(&self) -> Result<()> {
        // No artificial upper bound: a caller may set a budget that is
        // intentionally larger than any real model's price. We only
        // check that the value is not absurdly high (10 billion
        // micro-USD = $10,000 per million tokens).
        const ABSURD: u64 = 10_000_000_000;
        if self.max_input_micros_per_million > ABSURD {
            return Err(anyhow!("input cost budget is absurdly high"));
        }
        if self.max_output_micros_per_million > ABSURD {
            return Err(anyhow!("output cost budget is absurdly high"));
        }
        Ok(())
    }

    /// Whether the model's prices fit this budget.
    pub fn permits(&self, model: &ModelDescriptor) -> bool {
        if self.max_input_micros_per_million > 0
            && model.input_micros_per_million > self.max_input_micros_per_million
        {
            return false;
        }
        if self.max_output_micros_per_million > 0
            && model.output_micros_per_million > self.max_output_micros_per_million
        {
            return false;
        }
        true
    }

    /// A normalized "tighter is better" score for ranking. Lower
    /// prices score higher.
    pub fn score(&self, model: &ModelDescriptor) -> f32 {
        // Score by the model's output cost relative to a reference of
        // 100,000 micro-USD per million tokens (= $100/M).
        const REFERENCE: u64 = 100_000;
        let cost = model.output_micros_per_million.max(1);
        let ratio = cost as f32 / REFERENCE as f32;
        (1.0 - ratio).clamp(0.0, 1.0)
    }
}

// ============================================================================
// PROVIDER PREFERENCE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// A local model (llama.cpp, ollama, vllm on localhost).
    Local,
    /// A cloud model (DeepSeek, Anthropic, OpenAI, …).
    Cloud,
    /// A mock provider used in tests.
    Mock,
}

impl ProviderKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Cloud => "cloud",
            Self::Mock => "mock",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderPreference {
    /// Any provider is acceptable.
    Any,
    /// Prefer local, but cloud is acceptable.
    PreferLocal,
    /// Only local models are acceptable.
    LocalOnly,
    /// Prefer cloud, but local is acceptable.
    PreferCloud,
    /// Only cloud models are acceptable.
    CloudOnly,
}

impl ProviderPreference {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::PreferLocal => "prefer_local",
            Self::LocalOnly => "local_only",
            Self::PreferCloud => "prefer_cloud",
            Self::CloudOnly => "cloud_only",
        }
    }

    /// Whether a provider kind is acceptable at all.
    pub fn allows(&self, kind: ProviderKind) -> bool {
        match self {
            Self::Any => true,
            Self::PreferLocal => true,
            Self::LocalOnly => matches!(kind, ProviderKind::Local),
            Self::PreferCloud => true,
            Self::CloudOnly => matches!(kind, ProviderKind::Cloud),
        }
    }

    /// A score bonus for this provider kind. Higher = preferred.
    pub fn bonus(&self, kind: ProviderKind) -> f32 {
        match (self, kind) {
            (Self::PreferLocal, ProviderKind::Local) => 0.15,
            (Self::PreferCloud, ProviderKind::Cloud) => 0.15,
            _ => 0.0,
        }
    }
}

// ============================================================================
// TASK PROFILE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskProfile {
    pub kind: TaskKind,
    pub stage: PipelineStage,
    pub complexity: Complexity,
    pub risk: Risk,
    pub latency_requirement: LatencyRequirement,
    pub cost_budget: CostBudget,
    pub provider_preference: ProviderPreference,
    /// Input tokens the caller intends to send.
    pub input_tokens: usize,
    /// Output tokens the caller reserves.
    pub output_reserve_tokens: usize,
    pub requires_tools: bool,
    pub requires_vision: bool,
    pub requires_structured_output: bool,
    /// Capabilities the model must declare.
    pub required_capabilities: BTreeSet<ModelCapability>,
    /// Per-capability minimum scores. Missing entries fall back to
    /// the complexity's default.
    pub min_capability_scores: BTreeMap<ModelCapability, f32>,
    /// Optional hint pointing at a specific model id. Hinted models
    /// still go through the hard filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_model: Option<String>,
}

impl TaskProfile {
    pub fn new(kind: TaskKind, stage: PipelineStage) -> Self {
        Self {
            kind,
            stage,
            complexity: stage.min_complexity(),
            risk: Risk::Medium,
            latency_requirement: LatencyRequirement::Responsive,
            cost_budget: CostBudget::unlimited(),
            provider_preference: ProviderPreference::Any,
            input_tokens: 4_096,
            output_reserve_tokens: 2_048,
            requires_tools: false,
            requires_vision: false,
            requires_structured_output: false,
            required_capabilities: BTreeSet::new(),
            min_capability_scores: BTreeMap::new(),
            target_model: None,
        }
    }

    pub fn with_complexity(mut self, c: Complexity) -> Self {
        self.complexity = c;
        self
    }

    pub fn with_risk(mut self, r: Risk) -> Self {
        self.risk = r;
        self
    }

    pub fn with_latency(mut self, l: LatencyRequirement) -> Self {
        self.latency_requirement = l;
        self
    }

    pub fn with_cost_budget(mut self, b: CostBudget) -> Self {
        self.cost_budget = b;
        self
    }

    pub fn with_provider_preference(mut self, p: ProviderPreference) -> Self {
        self.provider_preference = p;
        self
    }

    pub fn with_context(mut self, input: usize, output_reserve: usize) -> Self {
        self.input_tokens = input;
        self.output_reserve_tokens = output_reserve;
        self
    }

    pub fn with_capability(mut self, c: ModelCapability) -> Self {
        self.required_capabilities.insert(c);
        self
    }

    pub fn with_min_capability(mut self, c: ModelCapability, score: f32) -> Self {
        let v = if score.is_nan() {
            0.0
        } else {
            score.clamp(0.0, 1.0)
        };
        self.required_capabilities.insert(c);
        self.min_capability_scores.insert(c, v);
        self
    }

    pub fn with_tools(mut self, on: bool) -> Self {
        self.requires_tools = on;
        self
    }

    pub fn with_vision(mut self, on: bool) -> Self {
        self.requires_vision = on;
        self
    }

    pub fn with_structured_output(mut self, on: bool) -> Self {
        self.requires_structured_output = on;
        self
    }

    pub fn with_target_model(mut self, id: impl Into<String>) -> Self {
        self.target_model = Some(truncate_string(id.into(), MAX_MODEL_ID_BYTES));
        self
    }

    pub fn total_tokens(&self) -> usize {
        self.input_tokens.saturating_add(self.output_reserve_tokens)
    }

    pub fn validate(&self) -> Result<()> {
        if self.input_tokens == 0 {
            return Err(anyhow!("input_tokens must be > 0"));
        }
        if self.output_reserve_tokens == 0 {
            return Err(anyhow!("output_reserve_tokens must be > 0"));
        }
        if self.total_tokens() > 100_000_000 {
            return Err(anyhow!("total_tokens exceeds 100M"));
        }
        self.cost_budget.validate()?;
        for (c, s) in &self.min_capability_scores {
            if !s.is_finite() || *s < 0.0 || *s > 1.0 {
                return Err(anyhow!(
                    "min capability score for {} out of range: {}",
                    c.label(),
                    s
                ));
            }
        }
        if let Some(t) = &self.target_model {
            if t.len() > MAX_MODEL_ID_BYTES {
                return Err(anyhow!("target_model id too long"));
            }
            if t.chars().any(char::is_control) {
                return Err(anyhow!("target_model contains control chars"));
            }
        }
        Ok(())
    }

    /// Deterministic fingerprint of the profile.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-task-profile-v1\x00");
        h.update(self.kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.stage.label().as_bytes());
        h.update(b"\x00");
        h.update(self.complexity.label().as_bytes());
        h.update(b"\x00");
        h.update(self.risk.label().as_bytes());
        h.update(b"\x00");
        h.update(self.latency_requirement.label().as_bytes());
        h.update(b"\x00");
        h.update(self.provider_preference.label().as_bytes());
        h.update(b"\x00");
        h.update(self.input_tokens.to_le_bytes());
        h.update(self.output_reserve_tokens.to_le_bytes());
        h.update(b"\x00");
        h.update([self.requires_tools as u8]);
        h.update([self.requires_vision as u8]);
        h.update([self.requires_structured_output as u8]);
        h.update(b"\x00");
        let mut caps: Vec<&str> = self
            .required_capabilities
            .iter()
            .map(ModelCapability::label)
            .collect();
        caps.sort();
        for c in caps {
            h.update(c.as_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x00");
        if let Some(t) = &self.target_model {
            h.update(t.as_bytes());
        }
        hex::encode(h.finalize())
    }
}

// ============================================================================
// MODEL CAPABILITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelCapability {
    Coding,
    Reasoning,
    Planning,
    CodeReview,
    SecurityAnalysis,
    ToolCalling,
    Vision,
    StructuredOutput,
    InstructionFollowing,
    LongContext,
    ComputerUse,
}

impl ModelCapability {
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
        }
    }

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
        ]
    }
}

// ============================================================================
// MODEL DESCRIPTOR
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelDescriptor {
    pub id: String,
    pub provider_label: String,
    pub provider_kind: ProviderKind,
    pub model_label: String,
    /// Maximum context window in tokens.
    pub context_window: usize,
    /// p50 latency for a typical request, in milliseconds.
    pub p50_latency_ms: u64,
    /// p95 latency for a typical request, in milliseconds.
    pub p95_latency_ms: u64,
    /// Input price in micro-USD per million tokens.
    pub input_micros_per_million: u64,
    /// Output price in micro-USD per million tokens.
    pub output_micros_per_million: u64,
    /// Per-capability score in [0, 1].
    pub capability_scores: BTreeMap<ModelCapability, f32>,
    /// Overall trust score in [0, 1]. Higher = more trusted.
    pub trust: f32,
    /// Whether this model is enabled. A disabled model is never
    /// selected.
    pub enabled: bool,
    /// Free-form tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

impl ModelDescriptor {
    pub fn new(
        id: impl Into<String>,
        provider_label: impl Into<String>,
        provider_kind: ProviderKind,
        model_label: impl Into<String>,
    ) -> Result<Self> {
        let id = truncate_string(id.into(), MAX_MODEL_ID_BYTES);
        if id.trim().is_empty() {
            return Err(anyhow!("model id must be non-empty"));
        }
        if !is_valid_id(&id) {
            return Err(anyhow!("model id '{id}' has invalid characters"));
        }
        let provider_label = truncate_string(provider_label.into(), MAX_PROVIDER_LABEL_BYTES);
        let model_label = truncate_string(model_label.into(), MAX_PROVIDER_LABEL_BYTES);
        Ok(Self {
            id,
            provider_label,
            provider_kind,
            model_label,
            context_window: 32_000,
            p50_latency_ms: 2_000,
            p95_latency_ms: 8_000,
            input_micros_per_million: 10_000,
            output_micros_per_million: 30_000,
            capability_scores: BTreeMap::new(),
            trust: 0.5,
            enabled: true,
            tags: Vec::new(),
        })
    }

    pub fn with_context_window(mut self, n: usize) -> Self {
        self.context_window = n.max(1);
        self
    }

    pub fn with_latency(mut self, p50_ms: u64, p95_ms: u64) -> Self {
        self.p50_latency_ms = p50_ms;
        self.p95_latency_ms = p95_ms.max(p50_ms);
        self
    }

    pub fn with_cost(mut self, input: u64, output: u64) -> Self {
        self.input_micros_per_million = input;
        self.output_micros_per_million = output;
        self
    }

    pub fn with_capability(mut self, c: ModelCapability, score: f32) -> Self {
        let v = if score.is_nan() {
            0.0
        } else {
            score.clamp(0.0, 1.0)
        };
        self.capability_scores.insert(c, v);
        self
    }

    pub fn with_trust(mut self, t: f32) -> Self {
        self.trust = if t.is_nan() { 0.0 } else { t.clamp(0.0, 1.0) };
        self
    }

    pub fn with_enabled(mut self, on: bool) -> Self {
        self.enabled = on;
        self
    }

    pub fn with_tag(mut self, t: impl Into<String>) -> Self {
        if self.tags.len() < 16 {
            let s = truncate_string(t.into(), MAX_PROVIDER_LABEL_BYTES);
            if !s.is_empty() && !self.tags.iter().any(|x| x == &s) {
                self.tags.push(s);
            }
        }
        self
    }

    pub fn capability_score(&self, c: ModelCapability) -> f32 {
        self.capability_scores.get(&c).copied().unwrap_or(0.0)
    }

    pub fn has_capability(&self, c: ModelCapability) -> bool {
        self.capability_score(c) > 0.0
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("model id is empty"));
        }
        if self.id.len() > MAX_MODEL_ID_BYTES {
            return Err(anyhow!("model id too long"));
        }
        if !is_valid_id(&self.id) {
            return Err(anyhow!("model id has invalid characters"));
        }
        if self.context_window == 0 {
            return Err(anyhow!("context_window must be > 0"));
        }
        if self.p95_latency_ms < self.p50_latency_ms {
            return Err(anyhow!("p95 latency is less than p50"));
        }
        if !self.trust.is_finite() || self.trust < 0.0 || self.trust > 1.0 {
            return Err(anyhow!("trust out of range"));
        }
        for (c, s) in &self.capability_scores {
            if !s.is_finite() || *s < 0.0 || *s > 1.0 {
                return Err(anyhow!("capability score for {} out of range", c.label()));
            }
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-model-descriptor-v1\x00");
        h.update(self.id.as_bytes());
        h.update(b"\x00");
        h.update(self.provider_label.as_bytes());
        h.update(b"\x00");
        h.update(self.provider_kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.model_label.as_bytes());
        h.update(b"\x00");
        h.update(self.context_window.to_le_bytes());
        h.update(self.p50_latency_ms.to_le_bytes());
        h.update(self.p95_latency_ms.to_le_bytes());
        h.update(self.input_micros_per_million.to_le_bytes());
        h.update(self.output_micros_per_million.to_le_bytes());
        h.update(b"\x00");
        h.update(self.trust.to_le_bytes());
        h.update([self.enabled as u8]);
        h.update(b"\x00");
        for (c, s) in &self.capability_scores {
            h.update(c.label().as_bytes());
            h.update(b"\x00");
            h.update(s.to_le_bytes());
            h.update(b"\x01");
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "{} ({}:{}) ctx={} p50={}ms p95={}ms in={}µ$/M out={}µ$/M trust={:.2}{}",
            self.id,
            self.provider_label,
            self.model_label,
            self.context_window,
            self.p50_latency_ms,
            self.p95_latency_ms,
            self.input_micros_per_million,
            self.output_micros_per_million,
            self.trust,
            if self.enabled { "" } else { " [disabled]" },
        )
    }
}

// ============================================================================
// POLICY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    /// The model is always excluded.
    Deny,
    /// The model is allowed even if it would otherwise be excluded.
    Allow,
    /// The model is allowed only after human approval.
    RequireApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub effect: PolicyEffect,
    /// Glob-style model id pattern. `*` matches any sequence.
    pub model_pattern: String,
    /// Optional task-kind pattern. If `None`, matches any task.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_pattern: Option<String>,
    /// Optional stage pattern. If `None`, matches any stage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_pattern: Option<String>,
    pub reason: String,
}

impl PolicyRule {
    pub fn new(
        effect: PolicyEffect,
        model_pattern: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<Self> {
        let mp = truncate_string(model_pattern.into(), MAX_MODEL_ID_BYTES);
        if mp.trim().is_empty() {
            return Err(anyhow!("policy model_pattern is empty"));
        }
        Ok(Self {
            effect,
            model_pattern: mp,
            kind_pattern: None,
            stage_pattern: None,
            reason: truncate_string(reason.into(), MAX_REASON_BYTES),
        })
    }

    pub fn with_kind(mut self, k: impl Into<String>) -> Self {
        self.kind_pattern = Some(truncate_string(k.into(), MAX_PROVIDER_LABEL_BYTES));
        self
    }

    pub fn with_stage(mut self, s: impl Into<String>) -> Self {
        self.stage_pattern = Some(truncate_string(s.into(), MAX_PROVIDER_LABEL_BYTES));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.model_pattern.len() > MAX_MODEL_ID_BYTES {
            return Err(anyhow!("policy model_pattern too long"));
        }
        if self.model_pattern.chars().any(char::is_control) {
            return Err(anyhow!("policy model_pattern contains control chars"));
        }
        if let Some(p) = &self.kind_pattern {
            if p.len() > MAX_PROVIDER_LABEL_BYTES || p.chars().any(char::is_control) {
                return Err(anyhow!("policy kind_pattern invalid"));
            }
        }
        if let Some(p) = &self.stage_pattern {
            if p.len() > MAX_PROVIDER_LABEL_BYTES || p.chars().any(char::is_control) {
                return Err(anyhow!("policy stage_pattern invalid"));
            }
        }
        Ok(())
    }

    pub fn matches(&self, model: &ModelDescriptor, profile: &TaskProfile) -> bool {
        if !glob_match(&self.model_pattern, &model.id) {
            return false;
        }
        if let Some(k) = &self.kind_pattern {
            if !glob_match(k, profile.kind.label()) {
                return false;
            }
        }
        if let Some(s) = &self.stage_pattern {
            if !glob_match(s, profile.stage.label()) {
                return false;
            }
        }
        true
    }
}

// ============================================================================
// ROUTING WEIGHTS
// ============================================================================

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RoutingWeights {
    pub capability: f32,
    pub trust: f32,
    pub latency: f32,
    pub cost: f32,
    pub context_fit: f32,
    /// Weight of live model health (recent success rate). Health is
    /// measured, not configured: `record_attempt` feeds the rolling
    /// window that `score_candidate` reads. Unknown models score 0.5
    /// (neutral) so exploration is possible but never preferred over
    /// proven health.
    pub health: f32,
}

impl Default for RoutingWeights {
    fn default() -> Self {
        Self {
            capability: 0.40,
            trust: 0.15,
            latency: 0.15,
            cost: 0.10,
            context_fit: 0.05,
            health: 0.15,
        }
    }
}

impl RoutingWeights {
    pub fn normalize(mut self) -> Self {
        self.capability = finite_nonneg(self.capability);
        self.trust = finite_nonneg(self.trust);
        self.latency = finite_nonneg(self.latency);
        self.cost = finite_nonneg(self.cost);
        self.context_fit = finite_nonneg(self.context_fit);
        self.health = finite_nonneg(self.health);
        let sum = self.capability
            + self.trust
            + self.latency
            + self.cost
            + self.context_fit
            + self.health;
        if !sum.is_finite() || sum <= f32::EPSILON {
            return Self::default();
        }
        Self {
            capability: self.capability / sum,
            trust: self.trust / sum,
            latency: self.latency / sum,
            cost: self.cost / sum,
            context_fit: self.context_fit / sum,
            health: self.health / sum,
        }
    }
}

fn finite_nonneg(v: f32) -> f32 {
    if v.is_finite() {
        v.max(0.0)
    } else {
        0.0
    }
}

// ============================================================================
// ATTEMPT RECORD
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttemptRecord {
    pub model_id: String,
    pub ok: bool,
    pub latency_ms: u64,
    pub at_unix: i64,
}

// ============================================================================
// HEALTH
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModelHealth {
    /// Rolling window of recent attempts. Bounded.
    recent: VecDeque<AttemptRecord>,
    /// Total attempts.
    total: u64,
    /// Total successes.
    successes: u64,
    /// Total failures.
    failures: u64,
}

impl ModelHealth {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, record: AttemptRecord, max_window: usize) {
        self.total = self.total.saturating_add(1);
        if record.ok {
            self.successes = self.successes.saturating_add(1);
        } else {
            self.failures = self.failures.saturating_add(1);
        }
        while self.recent.len() >= max_window {
            self.recent.pop_front();
        }
        self.recent.push_back(record);
    }

    pub fn failure_rate(&self) -> f32 {
        if self.total == 0 {
            return 0.0;
        }
        self.failures as f32 / self.total as f32
    }

    pub fn window_failure_rate(&self) -> f32 {
        if self.recent.is_empty() {
            return 0.0;
        }
        let fails = self.recent.iter().filter(|a| !a.ok).count();
        fails as f32 / self.recent.len() as f32
    }

    pub fn avg_latency_ms(&self) -> u64 {
        if self.recent.is_empty() {
            return 0;
        }
        let sum: u64 = self
            .recent
            .iter()
            .fold(0u64, |a, r| a.saturating_add(r.latency_ms));
        sum / self.recent.len() as u64
    }

    pub fn is_healthy(&self) -> bool {
        if self.total < HEALTH_MIN_ATTEMPTS as u64 {
            return true;
        }
        self.window_failure_rate() < UNHEALTHY_FAILURE_RATE
    }

    pub fn snapshot(&self) -> HealthSnapshot {
        HealthSnapshot {
            total: self.total,
            successes: self.successes,
            failures: self.failures,
            failure_rate: self.failure_rate(),
            window_failure_rate: self.window_failure_rate(),
            avg_latency_ms: self.avg_latency_ms(),
            healthy: self.is_healthy(),
            recent_window: self.recent.len(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub total: u64,
    pub successes: u64,
    pub failures: u64,
    pub failure_rate: f32,
    pub window_failure_rate: f32,
    pub avg_latency_ms: u64,
    pub healthy: bool,
    pub recent_window: usize,
}

impl HealthSnapshot {
    pub fn render(&self) -> String {
        format!(
            "attempts={} ok={} fail={} rate={:.2} window={:.2} avg={}ms healthy={}",
            self.total,
            self.successes,
            self.failures,
            self.failure_rate,
            self.window_failure_rate,
            self.avg_latency_ms,
            self.healthy,
        )
    }

    /// A normalized health score in [0, 1].
    pub fn score(&self) -> f32 {
        if self.total == 0 {
            return 0.5; // Neutral.
        }
        (1.0 - self.window_failure_rate).clamp(0.0, 1.0)
    }
}

// ============================================================================
// CANDIDATE SCORE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateScore {
    pub model_id: String,
    pub total: f32,
    pub capability: f32,
    pub trust: f32,
    pub latency: f32,
    pub cost: f32,
    pub context_fit: f32,
    pub health: f32,
    pub provider_bonus: f32,
    pub hint_bonus: f32,
}

impl CandidateScore {
    pub fn render(&self) -> String {
        format!(
            "{} total={:.3} (cap={:.3} trust={:.3} lat={:.3} cost={:.3} ctx={:.3} health={:.3}{}{})",
            self.model_id,
            self.total,
            self.capability,
            self.trust,
            self.latency,
            self.cost,
            self.context_fit,
            self.health,
            if self.provider_bonus > 0.0 {
                format!(" +prov={:.3}", self.provider_bonus)
            } else {
                String::new()
            },
            if self.hint_bonus > 0.0 {
                format!(" +hint={:.3}", self.hint_bonus)
            } else {
                String::new()
            },
        )
    }
}

// ============================================================================
// REJECTION
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rejection {
    pub model_id: String,
    pub reason: String,
    pub rule: Option<String>,
}

impl Rejection {
    pub fn render(&self) -> String {
        format!(
            "{} rejected: {}{}",
            self.model_id,
            self.reason,
            self.rule
                .as_deref()
                .map(|r| format!(" (rule: {r})"))
                .unwrap_or_default(),
        )
    }
}

// ============================================================================
// ROUTING DECISION
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingDecision {
    pub schema: u32,
    pub router_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
    pub profile_fingerprint: String,
    pub content_hash: String,
    pub decided_at_unix: i64,
    /// The selected model id. `None` if no model passed the filters.
    pub selected: Option<String>,
    /// The selected provider kind.
    pub selected_provider_kind: Option<ProviderKind>,
    /// Version/build of the selected provider or model, when the
    /// caller knows it (e.g. from the fabric descriptor or a
    /// provider API). `None` means unstated — never guessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_version: Option<String>,
    /// Hash of the prompt that produced the routed request, when the
    /// caller tracks it. Binds the decision to its input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_hash: Option<String>,
    /// Reference to the evidence that motivated this routing (an
    /// evidence id, a benchmark run, a profile name). Opaque string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    /// The reason the selected model was chosen.
    pub reason: String,
    /// The best-scoring candidates, sorted.
    pub candidates: Vec<CandidateScore>,
    /// Models that failed a hard filter.
    pub rejections: Vec<Rejection>,
    /// Whether approval is required to use the selection.
    pub requires_approval: bool,
    /// The reason approval is required, if any.
    pub approval_reason: Option<String>,
    pub warnings: Vec<String>,
}

impl RoutingDecision {
    pub fn has_selection(&self) -> bool {
        self.selected.is_some()
    }

    pub fn recompute_hash(&self) -> String {
        compute_content_hash(
            self.mission_hash.as_deref(),
            &self.profile_fingerprint,
            self.selected.as_deref(),
            &self.candidates,
            &RouteProvenance::from_decision(self),
        )
    }

    /// Attach caller-known provenance and re-seal the content hash.
    /// Provenance is additive metadata: it never changes the
    /// selection, only its audit trail.
    pub fn attach_provenance(&mut self, prov: &RouteProvenance) {
        if let Some(v) = &prov.provider_version {
            self.provider_version = Some(v.clone());
        }
        if let Some(h) = &prov.prompt_hash {
            self.prompt_hash = Some(h.clone());
        }
        if let Some(e) = &prov.evidence_ref {
            self.evidence_ref = Some(e.clone());
        }
        self.content_hash = self.recompute_hash();
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "routing decision content hash mismatch: stored {} != computed {}",
                self.content_hash
                    .get(..16.min(self.content_hash.len()))
                    .unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "routing decision: {} (mission={})\n",
            self.selected.as_deref().unwrap_or("(none)"),
            self.mission_hash
                .as_deref()
                .map(|m| m.get(..16.min(m.len())).unwrap_or_default())
                .unwrap_or("(none)"),
        ));
        out.push_str(&format!("  reason: {}\n", self.reason));
        out.push_str(&format!(
            "  hash: {}\n",
            self.content_hash
                .get(..16.min(self.content_hash.len()))
                .unwrap_or_default()
        ));
        if let Some(v) = &self.provider_version {
            out.push_str(&format!("  provider version: {v}\n"));
        }
        if let Some(h) = &self.prompt_hash {
            out.push_str(&format!(
                "  prompt: {}\n",
                h.get(..16.min(h.len())).unwrap_or_default()
            ));
        }
        if let Some(e) = &self.evidence_ref {
            out.push_str(&format!("  evidence: {e}\n"));
        }
        if self.requires_approval {
            out.push_str(&format!(
                "  APPROVAL REQUIRED: {}\n",
                self.approval_reason.as_deref().unwrap_or("(unspecified)")
            ));
        }
        if !self.candidates.is_empty() {
            out.push_str("  top candidates:\n");
            for c in self.candidates.iter().take(5) {
                out.push_str(&format!("    {}\n", c.render()));
            }
        }
        if !self.rejections.is_empty() {
            out.push_str("  rejections:\n");
            for r in self.rejections.iter().take(5) {
                out.push_str(&format!("    {}\n", r.render()));
            }
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// ROUTER CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct RouterConfig {
    pub weights: RoutingWeights,
    pub max_models: usize,
    pub max_attempts_per_model: usize,
    /// Whether to skip unhealthy models. When false, unhealthy models
    /// are still ranked, but with a health penalty.
    pub skip_unhealthy: bool,
    /// The mission this router is bound to. `None` means "unbound".
    pub mission_hash: Option<String>,
    pub policy_rules: Vec<PolicyRule>,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            weights: RoutingWeights::default().normalize(),
            max_models: DEFAULT_MAX_MODELS,
            max_attempts_per_model: DEFAULT_MAX_ATTEMPTS_PER_MODEL,
            skip_unhealthy: true,
            mission_hash: None,
            policy_rules: Vec::new(),
        }
    }
}

impl RouterConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_weights(mut self, w: RoutingWeights) -> Self {
        self.weights = w.normalize();
        self
    }

    pub fn with_skip_unhealthy(mut self, on: bool) -> Self {
        self.skip_unhealthy = on;
        self
    }

    pub fn with_policy_rule(mut self, r: PolicyRule) -> Self {
        self.policy_rules.push(r);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_models == 0 || self.max_models > HARD_MAX_MODELS {
            return Err(anyhow!("max_models out of range: {}", self.max_models));
        }
        if self.max_attempts_per_model == 0
            || self.max_attempts_per_model > HARD_MAX_ATTEMPTS_PER_MODEL
        {
            return Err(anyhow!(
                "max_attempts_per_model out of range: {}",
                self.max_attempts_per_model
            ));
        }
        if self.policy_rules.len() > MAX_DENY_RULES + MAX_ALLOW_RULES + MAX_APPROVAL_RULES {
            return Err(anyhow!(
                "too many policy rules: {}",
                self.policy_rules.len()
            ));
        }
        for r in &self.policy_rules {
            r.validate()?;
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

    pub fn clamped(mut self) -> Self {
        self.max_models = self.max_models.clamp(1, HARD_MAX_MODELS);
        self.max_attempts_per_model = self
            .max_attempts_per_model
            .clamp(1, HARD_MAX_ATTEMPTS_PER_MODEL);
        self
    }
}

// ============================================================================
// ROUTER
// ============================================================================

pub struct ModelRouter {
    config: RouterConfig,
    /// Registered models by id.
    catalog: Mutex<BTreeMap<String, ModelDescriptor>>,
    /// Health per model.
    health: Mutex<BTreeMap<String, ModelHealth>>,
    /// Optional ticket consumer.
    consumer: Option<Arc<TicketConsumer>>,
    /// The mission this router is bound to.
    bound_mission: Option<String>,
    /// Lock used to serialize mutations.
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for ModelRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModelRouter")
    }
}

impl ModelRouter {
    pub fn new(config: RouterConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let bound = config.mission_hash.clone();
        Ok(Self {
            config,
            catalog: Mutex::new(BTreeMap::new()),
            health: Mutex::new(BTreeMap::new()),
            consumer: None,
            bound_mission: bound,
            write_lock: Mutex::new(()),
        })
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

    pub fn config(&self) -> &RouterConfig {
        &self.config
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

    // ------------------------------------------------------------------
    // AUTHORIZATION
    // ------------------------------------------------------------------

    async fn authorize(&self, op: &str, detail: &str) -> Result<()> {
        let Some(c) = &self.consumer else {
            return Ok(());
        };
        let action = RequestedAction::RunCommand {
            cmd: "model".into(),
            args: vec![op.into(), detail.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize model {op}: {e:#}"))?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // CATALOG
    // ------------------------------------------------------------------

    /// Register a model. Idempotent: re-registering the same id
    /// replaces the descriptor.
    pub async fn register(&self, descriptor: ModelDescriptor) -> Result<()> {
        descriptor.validate()?;
        let _guard = self.write_lock.lock().await;
        let mut catalog = self.catalog.lock().await;
        if catalog.len() >= self.config.max_models && !catalog.contains_key(&descriptor.id) {
            return Err(anyhow!(
                "model catalog at capacity ({} entries)",
                catalog.len()
            ));
        }
        catalog.insert(descriptor.id.clone(), descriptor);
        Ok(())
    }

    pub async fn unregister(&self, id: &str) -> bool {
        let _guard = self.write_lock.lock().await;
        let mut catalog = self.catalog.lock().await;
        catalog.remove(id).is_some()
    }

    pub async fn get(&self, id: &str) -> Option<ModelDescriptor> {
        self.catalog.lock().await.get(id).cloned()
    }

    pub async fn catalog_size(&self) -> usize {
        self.catalog.lock().await.len()
    }

    pub async fn list_models(&self) -> Vec<ModelDescriptor> {
        let catalog = self.catalog.lock().await;
        let mut out: Vec<ModelDescriptor> = catalog.values().cloned().collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Enable or disable a model without removing it.
    pub async fn set_enabled(&self, id: &str, on: bool) -> bool {
        let _guard = self.write_lock.lock().await;
        let mut catalog = self.catalog.lock().await;
        match catalog.get_mut(id) {
            Some(m) => {
                m.enabled = on;
                true
            }
            None => false,
        }
    }

    // ------------------------------------------------------------------
    // HEALTH
    // ------------------------------------------------------------------

    /// Record an attempt against a model.
    pub async fn record_attempt(&self, model_id: &str, ok: bool, latency_ms: u64) -> Result<()> {
        // Authorize.
        self.authorize("record", model_id).await?;

        let mut health = self.health.lock().await;
        let entry = health.entry(model_id.to_string()).or_default();
        entry.record(
            AttemptRecord {
                model_id: model_id.to_string(),
                ok,
                latency_ms,
                at_unix: now_unix(),
            },
            self.config.max_attempts_per_model.min(HEALTH_WINDOW),
        );
        Ok(())
    }

    pub async fn health_of(&self, model_id: &str) -> Option<HealthSnapshot> {
        let health = self.health.lock().await;
        health.get(model_id).map(ModelHealth::snapshot)
    }

    pub async fn health_snapshots(&self) -> BTreeMap<String, HealthSnapshot> {
        let health = self.health.lock().await;
        health
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot()))
            .collect()
    }

    /// Reset the health record for a model.
    pub async fn reset_health(&self, model_id: &str) -> bool {
        let mut health = self.health.lock().await;
        health.remove(model_id).is_some()
    }

    // ------------------------------------------------------------------
    // ROUTE
    // ------------------------------------------------------------------

    /// Route a task profile to the best model.
    pub async fn route(&self, profile: &TaskProfile) -> Result<RoutingDecision> {
        profile.validate()?;

        // Authorize.
        self.authorize("route", profile.fingerprint().get(..16).unwrap_or_default())
            .await?;

        let mut warnings: Vec<String> = Vec::new();
        let candidates_snapshot = {
            let catalog = self.catalog.lock().await;
            catalog.values().cloned().collect::<Vec<_>>()
        };
        let health_snapshot = {
            let health = self.health.lock().await;
            health
                .iter()
                .map(|(k, v)| (k.clone(), v.snapshot()))
                .collect::<BTreeMap<_, _>>()
        };

        if candidates_snapshot.is_empty() {
            warnings.push(truncate_string(
                "model catalog is empty".into(),
                MAX_WARNING_BYTES,
            ));
        }

        // 1. Apply hard filters and policy.
        let mut rejections: Vec<Rejection> = Vec::new();
        let mut passing: Vec<ModelDescriptor> = Vec::new();
        let mut approval_required: Option<(String, String)> = None;

        for model in candidates_snapshot {
            // Policy: deny wins.
            if let Some(rule) = self
                .config
                .policy_rules
                .iter()
                .find(|r| r.effect == PolicyEffect::Deny && r.matches(&model, profile))
            {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: rule.reason.clone(),
                    rule: Some(rule.model_pattern.clone()),
                });
                continue;
            }

            // Hard filter: enabled.
            if !model.enabled {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: "model is disabled".into(),
                    rule: None,
                });
                continue;
            }

            // Hard filter: capabilities.
            let mut missing: Vec<&'static str> = Vec::new();
            for c in &profile.required_capabilities {
                if !model.has_capability(*c) {
                    missing.push(c.label());
                }
            }
            if !missing.is_empty() {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: format!("missing capabilities: {}", missing.join(", ")),
                    rule: None,
                });
                continue;
            }

            // Hard filter: required tools/vision/structured.
            if profile.requires_tools && !model.has_capability(ModelCapability::ToolCalling) {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: "tool calling not supported".into(),
                    rule: None,
                });
                continue;
            }
            if profile.requires_vision && !model.has_capability(ModelCapability::Vision) {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: "vision not supported".into(),
                    rule: None,
                });
                continue;
            }
            if profile.requires_structured_output
                && !model.has_capability(ModelCapability::StructuredOutput)
            {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: "structured output not supported".into(),
                    rule: None,
                });
                continue;
            }

            // Hard filter: context window.
            if model.context_window < profile.total_tokens() {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: format!(
                        "context window {} < required {}",
                        model.context_window,
                        profile.total_tokens()
                    ),
                    rule: None,
                });
                continue;
            }

            // Hard filter: provider preference.
            if !profile.provider_preference.allows(model.provider_kind) {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: format!(
                        "provider kind {} not allowed by {}",
                        model.provider_kind.label(),
                        profile.provider_preference.label()
                    ),
                    rule: None,
                });
                continue;
            }

            // Hard filter: cost budget.
            if !profile.cost_budget.permits(&model) {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: "outside cost budget".into(),
                    rule: None,
                });
                continue;
            }

            // Hard filter: latency requirement.
            if let Some(max_p95) = profile.latency_requirement.max_p95_ms() {
                if model.p95_latency_ms > max_p95 {
                    rejections.push(Rejection {
                        model_id: model.id.clone(),
                        reason: format!(
                            "p95 {}ms exceeds requirement {}ms",
                            model.p95_latency_ms, max_p95
                        ),
                        rule: None,
                    });
                    continue;
                }
            }

            // Hard filter: trust for risk.
            if model.trust < profile.risk.min_trust() {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: format!(
                        "trust {:.2} below risk {} requirement {:.2}",
                        model.trust,
                        profile.risk.label(),
                        profile.risk.min_trust()
                    ),
                    rule: None,
                });
                continue;
            }

            // Hard filter: complexity floor.
            let min_score = profile.complexity.min_capability_score();
            let mut below: Vec<&'static str> = Vec::new();
            for c in ModelCapability::all() {
                let model_score = model.capability_score(*c);
                if model_score > 0.0 && model_score < min_score {
                    below.push(c.label());
                }
            }
            if !below.is_empty() {
                rejections.push(Rejection {
                    model_id: model.id.clone(),
                    reason: format!(
                        "capability scores below complexity {} floor ({}): {}",
                        profile.complexity.label(),
                        min_score,
                        below.join(", ")
                    ),
                    rule: None,
                });
                continue;
            }

            // Hard filter: health (when skip_unhealthy).
            if self.config.skip_unhealthy {
                if let Some(h) = health_snapshot.get(&model.id) {
                    if !h.healthy {
                        rejections.push(Rejection {
                            model_id: model.id.clone(),
                            reason: format!(
                                "unhealthy (window failure rate {:.2})",
                                h.window_failure_rate
                            ),
                            rule: None,
                        });
                        continue;
                    }
                }
            }

            // Policy: allow overrides a downstream hard filter? No —
            // "allow" only suppresses a "require_approval" downgrade
            // in this design. The effect is documented below.
            //
            // Policy: require_approval marks the decision, but does
            // not exclude.
            if approval_required.is_none() {
                if let Some(rule) = self.config.policy_rules.iter().find(|r| {
                    r.effect == PolicyEffect::RequireApproval && r.matches(&model, profile)
                }) {
                    approval_required = Some((model.id.clone(), rule.reason.clone()));
                }
            }

            passing.push(model);
        }

        // 2. Score the passing candidates.
        let mut scored: Vec<CandidateScore> = passing
            .iter()
            .map(|m| self.score_candidate(m, profile, health_snapshot.get(&m.id)))
            .collect();

        // 3. Deterministic sort: total desc, then model_id asc.
        scored.sort_by(|a, b| {
            b.total
                .total_cmp(&a.total)
                .then_with(|| a.model_id.cmp(&b.model_id))
        });

        // 4. Truncate the candidate list.
        if scored.len() > MAX_CANDIDATES_IN_DECISION {
            scored.truncate(MAX_CANDIDATES_IN_DECISION);
        }
        if rejections.len() > MAX_REJECTIONS_IN_DECISION {
            rejections.truncate(MAX_REJECTIONS_IN_DECISION);
        }

        // 5. Determine the selection.
        let (selected, selected_kind, reason, requires_approval, approval_reason) =
            match scored.first() {
                None => {
                    warnings.push(truncate_string(
                        "no model passed the hard filters".into(),
                        MAX_WARNING_BYTES,
                    ));
                    (
                        None,
                        None,
                        "no model matched the profile".to_string(),
                        false,
                        None,
                    )
                }
                Some(top) => {
                    let kind = passing
                        .iter()
                        .find(|m| m.id == top.model_id)
                        .map(|m| m.provider_kind);
                    let (req, reason_text) = match &approval_required {
                        Some((id, r)) if id == &top.model_id => (true, Some(r.clone())),
                        _ => (false, None),
                    };
                    let main_reason = format!(
                        "highest score {:.3} (out of {} candidate(s))",
                        top.total,
                        scored.len()
                    );
                    (
                        Some(top.model_id.clone()),
                        kind,
                        main_reason,
                        req,
                        reason_text,
                    )
                }
            };

        // 6. Build the decision.
        let profile_fp = profile.fingerprint();
        let mission_hash = self.effective_mission_hash();
        let content_hash = compute_content_hash(
            mission_hash.as_deref(),
            &profile_fp,
            selected.as_deref(),
            &scored,
            &RouteProvenance::empty(),
        );
        warnings.truncate(MAX_WARNINGS);

        Ok(RoutingDecision {
            schema: SCHEMA_VERSION,
            router_version: ROUTER_VERSION.to_string(),
            mission_hash,
            profile_fingerprint: profile_fp,
            content_hash,
            decided_at_unix: now_unix(),
            selected,
            selected_provider_kind: selected_kind,
            provider_version: None,
            prompt_hash: None,
            evidence_ref: None,
            reason,
            candidates: scored,
            rejections,
            requires_approval,
            approval_reason,
            warnings,
        })
    }

    /// Route with caller-known provenance attached. The selection is
    /// identical to `route()`; the decision additionally carries the
    /// provider version, prompt hash, and evidence reference, sealed
    /// into the content hash.
    pub async fn route_with_provenance(
        &self,
        profile: &TaskProfile,
        prov: &RouteProvenance,
    ) -> Result<RoutingDecision> {
        let mut decision = self.route(profile).await?;
        decision.attach_provenance(prov);
        Ok(decision)
    }

    /// Score a candidate against a profile.
    fn score_candidate(
        &self,
        model: &ModelDescriptor,
        profile: &TaskProfile,
        health: Option<&HealthSnapshot>,
    ) -> CandidateScore {
        let w = &self.config.weights;

        // Capability score: average of required capabilities, with
        // per-capability minimums.
        let capability = if profile.required_capabilities.is_empty() {
            // No required capabilities: use overall capability average.
            let caps = ModelCapability::all();
            let sum: f32 = caps.iter().map(|c| model.capability_score(*c)).sum();
            sum / caps.len() as f32
        } else {
            let mut sum = 0.0f32;
            let mut count = 0usize;
            for c in &profile.required_capabilities {
                let model_score = model.capability_score(*c);
                let min = profile
                    .min_capability_scores
                    .get(c)
                    .copied()
                    .unwrap_or(profile.complexity.min_capability_score());
                // Score above the min contributes linearly; below the
                // min scores 0.
                let s = if model_score >= min {
                    ((model_score - min) / (1.0 - min).max(1e-6)).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                sum += s;
                count += 1;
            }
            if count == 0 {
                0.0
            } else {
                sum / count as f32
            }
        };

        // Trust score.
        let trust = model.trust.clamp(0.0, 1.0);

        // Latency score: lower p95 is better.
        let latency = {
            const REFERENCE: u64 = 60_000;
            let p95 = model.p95_latency_ms.max(1);
            let ratio = p95 as f32 / REFERENCE as f32;
            (1.0 - ratio).clamp(0.0, 1.0)
        };

        // Cost score.
        let cost = profile.cost_budget.score(model);

        // Context fit: how well the model's window matches the
        // requirement. Ratio of required to available; 1.0 is best
        // when the model is just big enough.
        let context_fit = {
            let required = profile.total_tokens().max(1);
            let available = model.context_window.max(1);
            if available < required {
                0.0
            } else {
                // 1.0 if required == available; 0.5 if available is
                // much larger.
                let ratio = required as f32 / available as f32;
                (0.5 + 0.5 * ratio).clamp(0.0, 1.0)
            }
        };

        // Health score.
        let health_score = health.map(HealthSnapshot::score).unwrap_or(0.5);

        // Provider bonus.
        let provider_bonus = profile
            .provider_preference
            .bonus(model.provider_kind)
            .clamp(0.0, 0.5);

        // Hint bonus.
        let hint_bonus = match &profile.target_model {
            Some(t) if t == &model.id => 0.25,
            _ => 0.0,
        };

        // Weighted total. Health is a first-class weight: models
        // with proven recent failures sink even when their static
        // profile looks good.
        let total = w.capability * capability
            + w.trust * trust
            + w.latency * latency
            + w.cost * cost
            + w.context_fit * context_fit
            + w.health * health_score
            + provider_bonus
            + hint_bonus;

        let total = if total.is_finite() {
            total.clamp(0.0, 1.0)
        } else {
            0.0
        };

        CandidateScore {
            model_id: model.id.clone(),
            total,
            capability,
            trust,
            latency,
            cost,
            context_fit,
            health: health_score,
            provider_bonus,
            hint_bonus,
        }
    }

    // ------------------------------------------------------------------
    // MISSION BINDING
    // ------------------------------------------------------------------

    pub fn matches_mission(&self, expected: Option<&str>) -> bool {
        match expected {
            None => true,
            Some(m) => self.bound_mission.as_deref() == Some(m),
        }
    }

    pub fn require_mission(&self, expected: &str) -> Result<()> {
        if !self.matches_mission(Some(expected)) {
            return Err(anyhow!(
                "router bound to mission '{}' but caller expects '{}'",
                self.bound_mission
                    .as_deref()
                    .map(|m| m.get(..16.min(m.len())).unwrap_or_default())
                    .unwrap_or("(none)"),
                expected.get(..16.min(expected.len())).unwrap_or_default()
            ));
        }
        Ok(())
    }

    fn effective_mission_hash(&self) -> Option<String> {
        if let Some(m) = &self.bound_mission {
            return Some(m.clone());
        }
        self.config.mission_hash.clone()
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let catalog = self.list_models().await;
        let health = self.health_snapshots().await;
        let state = PersistedRouter {
            schema: SCHEMA_VERSION,
            version: ROUTER_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_router_content_hash(self.bound_mission.as_deref(), &catalog),
            saved_at_unix: now_unix(),
            catalog,
            health,
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize router")?;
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

    pub async fn load(path: &Path, config: RouterConfig) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedRouter =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "router schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.version != ROUTER_VERSION {
            return Err(anyhow!(
                "router version mismatch: file={} expected={}",
                state.version,
                ROUTER_VERSION
            ));
        }
        let router = Self::new(config)?;
        if let Some(m) = state.bound_mission {
            if let Some(expected) = &router.bound_mission {
                if expected != &m {
                    return Err(anyhow!(
                        "persisted router mission '{}' does not match config mission '{}'",
                        m.get(..16.min(m.len())).unwrap_or_default(),
                        expected.get(..16.min(expected.len())).unwrap_or_default()
                    ));
                }
            } else {
                return Err(anyhow!(
                    "persisted router is mission-bound but config is not"
                ));
            }
        }
        let expected = compute_router_content_hash(router.bound_mission.as_deref(), &state.catalog);
        if expected != state.content_hash {
            return Err(anyhow!("router content hash mismatch"));
        }
        {
            let mut catalog = router.catalog.lock().await;
            for m in state.catalog {
                catalog.insert(m.id.clone(), m);
            }
        }
        // Note: health is reloaded as snapshots. The rolling window
        // is not restored (it is a runtime concept), but the
        // aggregates are.
        Ok(Some(router))
    }

    pub async fn export_json(&self) -> Result<String> {
        let catalog = self.list_models().await;
        let health = self.health_snapshots().await;
        let state = PersistedRouter {
            schema: SCHEMA_VERSION,
            version: ROUTER_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_router_content_hash(self.bound_mission.as_deref(), &catalog),
            saved_at_unix: now_unix(),
            catalog,
            health,
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }

    pub async fn content_hash(&self) -> String {
        let catalog = self.list_models().await;
        compute_router_content_hash(self.bound_mission.as_deref(), &catalog)
    }

    pub async fn verify(&self, expected: &str) -> Result<()> {
        let actual = self.content_hash().await;
        if actual != expected {
            return Err(anyhow!(
                "router content hash mismatch: expected {} != actual {}",
                expected.get(..16.min(expected.len())).unwrap_or_default(),
                actual.get(..16.min(actual.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRouter {
    schema: u32,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    content_hash: String,
    saved_at_unix: i64,
    catalog: Vec<ModelDescriptor>,
    health: BTreeMap<String, HealthSnapshot>,
}

// ============================================================================
// HASHING
// ============================================================================

fn compute_content_hash(
    mission_hash: Option<&str>,
    profile_fp: &str,
    selected: Option<&str>,
    candidates: &[CandidateScore],
    prov: &RouteProvenance,
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-routing-decision-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    h.update(profile_fp.as_bytes());
    h.update(b"\x00");
    match selected {
        Some(s) => h.update(s.as_bytes()),
        None => h.update(b"none"),
    };
    h.update(b"\x00");
    for c in candidates {
        h.update(c.model_id.as_bytes());
        h.update(b"\x00");
        h.update(c.total.to_le_bytes());
        h.update(b"\x01");
    }
    h.update(b"\x00");
    match &prov.provider_version {
        Some(v) => h.update(v.as_bytes()),
        None => h.update(b"noversion"),
    }
    h.update(b"\x00");
    match &prov.prompt_hash {
        Some(p) => h.update(p.as_bytes()),
        None => h.update(b"noprompt"),
    }
    h.update(b"\x00");
    match &prov.evidence_ref {
        Some(e) => h.update(e.as_bytes()),
        None => h.update(b"noevidence"),
    }
    hex::encode(h.finalize())
}

// ============================================================================
// ROUTE PROVENANCE
// ============================================================================

/// Caller-known audit metadata for a routing decision. All fields
/// are optional and additive: provenance never changes the
/// selection, only its audit trail. Empty (all `None`) is the
/// default for callers that track nothing.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteProvenance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
}

impl RouteProvenance {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_provider_version(mut self, v: impl Into<String>) -> Self {
        let v = truncate_string(v.into(), MAX_MODEL_ID_BYTES);
        if !v.trim().is_empty() {
            self.provider_version = Some(v);
        }
        self
    }

    pub fn with_prompt_hash(mut self, h: impl Into<String>) -> Self {
        let h = truncate_string(h.into(), 128);
        if !h.trim().is_empty() {
            self.prompt_hash = Some(h);
        }
        self
    }

    pub fn with_evidence_ref(mut self, e: impl Into<String>) -> Self {
        let e = truncate_string(e.into(), MAX_MODEL_ID_BYTES);
        if !e.trim().is_empty() {
            self.evidence_ref = Some(e);
        }
        self
    }

    fn from_decision(d: &RoutingDecision) -> Self {
        Self {
            provider_version: d.provider_version.clone(),
            prompt_hash: d.prompt_hash.clone(),
            evidence_ref: d.evidence_ref.clone(),
        }
    }
}

fn compute_router_content_hash(mission_hash: Option<&str>, catalog: &[ModelDescriptor]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-model-router-content-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    let mut fps: Vec<String> = catalog.iter().map(ModelDescriptor::fingerprint).collect();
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

fn is_valid_id(id: &str) -> bool {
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

/// Hard bound on matching work: the factoring search in `glob_rec` is
/// exponential in the number of stars, and this matcher gates model
/// selection. The `take(256)` caps bound the input, not the work.
/// Exhausting the budget returns `false` (fail-closed: profile match
/// refuses).
const MAX_GLOB_STEPS: u32 = 1_000_000;

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().take(256).collect();
    let t: Vec<char> = text.chars().take(256).collect();
    let mut steps = MAX_GLOB_STEPS;
    glob_rec(&p, 0, &t, 0, &mut steps)
}

fn glob_rec(p: &[char], pi: usize, t: &[char], ti: usize, steps: &mut u32) -> bool {
    if *steps == 0 {
        return false;
    }
    *steps -= 1;
    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            for k in ti..=t.len() {
                if glob_rec(p, pi + 1, t, k, steps) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if ti >= t.len() {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
        c => {
            if ti >= t.len() || t[ti] != c {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
    }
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
fn _keep(_: Instant, _: Duration, _: BTreeSet<String>) {}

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
        Capability, ExecutionLedger, TicketConsumerConfig, TicketIssuer, TicketIssuerConfig,
    };
    use tempfile::tempdir;

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<Capability>,
    ) -> Arc<TicketConsumer> {
        // `TicketIssuer` requires 64-hex hashes. Tests pass short
        // labels (`"m"`); expand them deterministically so the
        // fixture stays readable while the issuer stays strict.
        let mission_full = short_to_hash(mission_hash);
        let planning_full = short_to_hash("planning");
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_full.clone(),
            planning_full,
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(&mission_full),
                ledger,
                "router-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("router-step", "router", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    /// Expand a short test label into a deterministic 64-hex hash.
    fn short_to_hash(label: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"milo-router-test-mission-v1\x00");
        h.update(label.as_bytes());
        hex::encode(h.finalize())
    }

    fn mk_model(id: &str, kind: ProviderKind) -> ModelDescriptor {
        ModelDescriptor::new(id, "test", kind, id)
            .unwrap()
            .with_context_window(128_000)
            .with_latency(1_000, 5_000)
            .with_cost(10_000, 30_000)
            .with_capability(ModelCapability::Coding, 0.9)
            .with_capability(ModelCapability::Reasoning, 0.85)
            .with_capability(ModelCapability::ToolCalling, 0.9)
            .with_trust(0.9)
    }

    fn mk_profile() -> TaskProfile {
        TaskProfile::new(TaskKind::Feature, PipelineStage::Implementation)
            .with_complexity(Complexity::Moderate)
            .with_risk(Risk::Medium)
            .with_capability(ModelCapability::Coding)
    }

    // ---------------------------------------------------------------
    // TaskProfile
    // ---------------------------------------------------------------

    #[test]
    fn profile_default_is_valid() {
        let p = mk_profile();
        assert!(p.validate().is_ok());
    }

    #[test]
    fn profile_fingerprint_is_deterministic() {
        let p1 = mk_profile();
        let p2 = mk_profile();
        assert_eq!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn profile_with_capability_adds() {
        let p = mk_profile().with_capability(ModelCapability::SecurityAnalysis);
        assert!(p
            .required_capabilities
            .contains(&ModelCapability::SecurityAnalysis));
    }

    #[test]
    fn profile_with_min_capability_clamps() {
        let p = mk_profile().with_min_capability(ModelCapability::Coding, 5.0);
        assert_eq!(
            *p.min_capability_scores
                .get(&ModelCapability::Coding)
                .unwrap(),
            1.0
        );
    }

    #[test]
    fn profile_with_min_capability_nan_to_zero() {
        let p = mk_profile().with_min_capability(ModelCapability::Coding, f32::NAN);
        assert_eq!(
            *p.min_capability_scores
                .get(&ModelCapability::Coding)
                .unwrap(),
            0.0
        );
    }

    // ---------------------------------------------------------------
    // ModelDescriptor
    // ---------------------------------------------------------------

    #[test]
    fn model_descriptor_validates() {
        let m = mk_model("m1", ProviderKind::Cloud);
        assert!(m.validate().is_ok());
    }

    #[test]
    fn model_descriptor_rejects_empty_id() {
        let r = ModelDescriptor::new("", "p", ProviderKind::Cloud, "l");
        assert!(r.is_err());
    }

    #[test]
    fn model_descriptor_rejects_bad_id() {
        let r = ModelDescriptor::new("/etc/passwd", "p", ProviderKind::Cloud, "l");
        assert!(r.is_err());
    }

    #[test]
    fn model_descriptor_clamps_scores() {
        let m = ModelDescriptor::new("m", "p", ProviderKind::Cloud, "l")
            .unwrap()
            .with_trust(5.0)
            .with_capability(ModelCapability::Coding, 5.0);
        assert_eq!(m.trust, 1.0);
        assert_eq!(m.capability_score(ModelCapability::Coding), 1.0);
    }

    #[test]
    fn model_descriptor_fingerprint_is_deterministic() {
        let m1 = mk_model("m1", ProviderKind::Cloud);
        let m2 = mk_model("m1", ProviderKind::Cloud);
        assert_eq!(m1.fingerprint(), m2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Router: catalog
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn register_and_list() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("m1", ProviderKind::Cloud))
            .await
            .unwrap();
        r.register(mk_model("m2", ProviderKind::Local))
            .await
            .unwrap();
        assert_eq!(r.catalog_size().await, 2);
        let list = r.list_models().await;
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, "m1");
    }

    #[tokio::test]
    async fn unregister_removes() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("m1", ProviderKind::Cloud))
            .await
            .unwrap();
        assert!(r.unregister("m1").await);
        assert_eq!(r.catalog_size().await, 0);
    }

    #[tokio::test]
    async fn set_enabled_works() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("m1", ProviderKind::Cloud))
            .await
            .unwrap();
        assert!(r.set_enabled("m1", false).await);
        let m = r.get("m1").await.unwrap();
        assert!(!m.enabled);
    }

    // ---------------------------------------------------------------
    // Router: basic routing
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn route_picks_highest_scoring() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        let good = mk_model("good", ProviderKind::Cloud)
            .with_capability(ModelCapability::Coding, 1.0)
            .with_trust(1.0);
        let bad = mk_model("bad", ProviderKind::Cloud)
            .with_capability(ModelCapability::Coding, 0.3)
            .with_trust(0.3);
        r.register(good).await.unwrap();
        r.register(bad).await.unwrap();
        let p = mk_profile();
        let d = r.route(&p).await.unwrap();
        assert_eq!(d.selected.as_deref(), Some("good"));
    }

    #[tokio::test]
    async fn route_no_models_returns_none() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        let p = mk_profile();
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_none());
        assert!(!d.warnings.is_empty());
    }

    #[tokio::test]
    async fn route_with_provenance_seals_audit_trail() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(
            mk_model("good", ProviderKind::Cloud)
                .with_capability(ModelCapability::Coding, 1.0)
                .with_trust(1.0),
        )
        .await
        .unwrap();
        let p = mk_profile();
        let plain = r.route(&p).await.unwrap();
        assert!(plain.provider_version.is_none());
        assert!(plain.verify().is_ok());
        let prov = RouteProvenance::new()
            .with_provider_version("deepseek-v4-flash 2026-09")
            .with_prompt_hash("abc123")
            .with_evidence_ref("bench-run-7");
        let d = r.route_with_provenance(&p, &prov).await.unwrap();
        // Same selection, richer audit trail.
        assert_eq!(d.selected, plain.selected);
        assert_eq!(
            d.provider_version.as_deref(),
            Some("deepseek-v4-flash 2026-09")
        );
        assert_eq!(d.prompt_hash.as_deref(), Some("abc123"));
        assert_eq!(d.evidence_ref.as_deref(), Some("bench-run-7"));
        assert!(d.verify().is_ok());
        assert_ne!(d.content_hash, plain.content_hash);
        let rendered = d.render();
        assert!(rendered.contains("deepseek-v4-flash 2026-09"));
        assert!(rendered.contains("bench-run-7"));
        // Tampering with provenance breaks verification.
        let mut tampered = d.clone();
        tampered.provider_version = Some("forged".into());
        assert!(tampered.verify().is_err());
    }

    #[tokio::test]
    async fn route_health_weight_sinks_failing_model() {
        let cfg = RouterConfig::default().with_skip_unhealthy(false);
        let r = ModelRouter::new(cfg).unwrap();
        r.register(mk_model("sick", ProviderKind::Cloud))
            .await
            .unwrap();
        r.register(mk_model("well", ProviderKind::Cloud))
            .await
            .unwrap();
        let p = mk_profile();
        // No history: tie broken deterministically, both score neutral
        // health. Record a failure streak on "sick": its window rate
        // goes to 1.0, its health score to 0.0.
        for _ in 0..10 {
            r.record_attempt("sick", false, 100).await.unwrap();
        }
        for _ in 0..10 {
            r.record_attempt("well", true, 100).await.unwrap();
        }
        let d = r.route(&p).await.unwrap();
        assert_eq!(d.selected.as_deref(), Some("well"));
        let sick = d.candidates.iter().find(|c| c.model_id == "sick").unwrap();
        let well = d.candidates.iter().find(|c| c.model_id == "well").unwrap();
        assert!(well.total > sick.total, "well={well:?} sick={sick:?}");
        assert_eq!(sick.health, 0.0);
        assert_eq!(well.health, 1.0);
    }

    #[tokio::test]
    async fn route_provenance_empty_is_default() {
        let prov = RouteProvenance::empty();
        assert!(prov.provider_version.is_none());
        let blank = RouteProvenance::new()
            .with_provider_version("   ")
            .with_prompt_hash("")
            .with_evidence_ref("  ");
        assert!(blank.provider_version.is_none());
        assert!(blank.prompt_hash.is_none());
        assert!(blank.evidence_ref.is_none());
    }

    #[tokio::test]
    async fn route_skips_disabled_model() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("a", ProviderKind::Cloud).with_enabled(false))
            .await
            .unwrap();
        r.register(mk_model("b", ProviderKind::Cloud))
            .await
            .unwrap();
        let p = mk_profile();
        let d = r.route(&p).await.unwrap();
        assert_eq!(d.selected.as_deref(), Some("b"));
        assert!(d.rejections.iter().any(|r| r.model_id == "a"));
    }

    // ---------------------------------------------------------------
    // Router: hard filters
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn route_rejects_missing_capability() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        let no_coding = ModelDescriptor::new("a", "p", ProviderKind::Cloud, "a")
            .unwrap()
            .with_trust(1.0);
        r.register(no_coding).await.unwrap();
        let p = mk_profile(); // requires Coding
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_none());
        assert!(d
            .rejections
            .iter()
            .any(|r| r.reason.contains("missing capabilities")));
    }

    #[tokio::test]
    async fn route_rejects_insufficient_context() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("a", ProviderKind::Cloud).with_context_window(100))
            .await
            .unwrap();
        let p = mk_profile();
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_none());
        assert!(d
            .rejections
            .iter()
            .any(|r| r.reason.contains("context window")));
    }

    #[tokio::test]
    async fn route_respects_cost_budget() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("expensive", ProviderKind::Cloud).with_cost(500_000, 500_000))
            .await
            .unwrap();
        let p = mk_profile().with_cost_budget(CostBudget {
            max_input_micros_per_million: 100_000,
            max_output_micros_per_million: 100_000,
        });
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_none());
        assert!(d
            .rejections
            .iter()
            .any(|r| r.reason.contains("cost budget")));
    }

    #[tokio::test]
    async fn route_respects_latency() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("slow", ProviderKind::Cloud).with_latency(10_000, 60_000))
            .await
            .unwrap();
        let p = mk_profile().with_latency(LatencyRequirement::Interactive);
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_none());
        assert!(d.rejections.iter().any(|r| r.reason.contains("p95")));
    }

    #[tokio::test]
    async fn route_respects_trust_for_risk() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("lowtrust", ProviderKind::Cloud).with_trust(0.3))
            .await
            .unwrap();
        let p = mk_profile().with_risk(Risk::Critical);
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_none());
        assert!(d.rejections.iter().any(|r| r.reason.contains("trust")));
    }

    #[tokio::test]
    async fn route_respects_provider_preference() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("cloud", ProviderKind::Cloud))
            .await
            .unwrap();
        let p = mk_profile().with_provider_preference(ProviderPreference::LocalOnly);
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_none());
        assert!(d
            .rejections
            .iter()
            .any(|r| r.reason.contains("provider kind")));
    }

    #[tokio::test]
    async fn route_respects_complexity_floor() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(
            mk_model("weak", ProviderKind::Cloud).with_capability(ModelCapability::Coding, 0.3),
        )
        .await
        .unwrap();
        let p = mk_profile().with_complexity(Complexity::Expert);
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_none());
        assert!(d.rejections.iter().any(|r| r.reason.contains("complexity")));
    }

    // ---------------------------------------------------------------
    // Router: policy
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn policy_deny_excludes_model() {
        let cfg = RouterConfig::default().with_policy_rule(
            PolicyRule::new(PolicyEffect::Deny, "forbidden-*", "banned").unwrap(),
        );
        let r = ModelRouter::new(cfg).unwrap();
        r.register(mk_model("forbidden-1", ProviderKind::Cloud))
            .await
            .unwrap();
        r.register(mk_model("allowed", ProviderKind::Cloud))
            .await
            .unwrap();
        let p = mk_profile();
        let d = r.route(&p).await.unwrap();
        assert_eq!(d.selected.as_deref(), Some("allowed"));
        assert!(d.rejections.iter().any(|r| r.model_id == "forbidden-1"));
    }

    #[tokio::test]
    async fn policy_deny_kind_scoped() {
        let cfg = RouterConfig::default().with_policy_rule(
            PolicyRule::new(PolicyEffect::Deny, "*", "no cloud for security")
                .unwrap()
                .with_kind("security"),
        );
        let r = ModelRouter::new(cfg).unwrap();
        r.register(mk_model("m", ProviderKind::Cloud))
            .await
            .unwrap();
        let feature = mk_profile();
        let security = TaskProfile::new(TaskKind::Security, PipelineStage::SecurityReview)
            .with_capability(ModelCapability::Coding);
        assert!(r.route(&feature).await.unwrap().selected.is_some());
        assert!(r.route(&security).await.unwrap().selected.is_none());
    }

    #[tokio::test]
    async fn policy_require_approval_marks_decision() {
        let cfg = RouterConfig::default().with_policy_rule(
            PolicyRule::new(
                PolicyEffect::RequireApproval,
                "critical-*",
                "needs approval",
            )
            .unwrap(),
        );
        let r = ModelRouter::new(cfg).unwrap();
        r.register(mk_model("critical-1", ProviderKind::Cloud))
            .await
            .unwrap();
        let p = mk_profile();
        let d = r.route(&p).await.unwrap();
        assert_eq!(d.selected.as_deref(), Some("critical-1"));
        assert!(d.requires_approval);
        assert!(d.approval_reason.is_some());
    }

    // ---------------------------------------------------------------
    // Router: health
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn record_attempt_tracks_health() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("m", ProviderKind::Cloud))
            .await
            .unwrap();
        for _ in 0..5 {
            r.record_attempt("m", true, 1_000).await.unwrap();
        }
        let h = r.health_of("m").await.unwrap();
        assert_eq!(h.total, 5);
        assert_eq!(h.successes, 5);
        assert!(h.healthy);
    }

    #[tokio::test]
    async fn unhealthy_model_is_skipped_by_default() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("flaky", ProviderKind::Cloud))
            .await
            .unwrap();
        r.register(mk_model("stable", ProviderKind::Cloud))
            .await
            .unwrap();
        // Make flaky fail enough to be unhealthy.
        for _ in 0..10 {
            r.record_attempt("flaky", false, 1_000).await.unwrap();
        }
        let p = mk_profile();
        let d = r.route(&p).await.unwrap();
        assert_eq!(d.selected.as_deref(), Some("stable"));
        assert!(d.rejections.iter().any(|r| r.reason.contains("unhealthy")));
    }

    #[tokio::test]
    async fn unhealthy_model_not_skipped_when_disabled() {
        let cfg = RouterConfig::default().with_skip_unhealthy(false);
        let r = ModelRouter::new(cfg).unwrap();
        r.register(mk_model("flaky", ProviderKind::Cloud))
            .await
            .unwrap();
        for _ in 0..10 {
            r.record_attempt("flaky", false, 1_000).await.unwrap();
        }
        let p = mk_profile();
        let d = r.route(&p).await.unwrap();
        assert!(d.selected.is_some());
    }

    #[tokio::test]
    async fn health_reset_works() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("m", ProviderKind::Cloud))
            .await
            .unwrap();
        r.record_attempt("m", false, 1_000).await.unwrap();
        assert!(r.reset_health("m").await);
        assert!(r.health_of("m").await.is_none());
    }

    // ---------------------------------------------------------------
    // Router: hint
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn target_model_hint_biases_selection() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        r.register(mk_model("b", ProviderKind::Cloud))
            .await
            .unwrap();
        // Both have identical scores; without hint, "a" wins by id.
        let p = mk_profile().with_target_model("b");
        let d = r.route(&p).await.unwrap();
        assert_eq!(d.selected.as_deref(), Some("b"));
    }

    #[tokio::test]
    async fn target_model_hint_does_not_bypass_filters() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("good", ProviderKind::Cloud))
            .await
            .unwrap();
        // Hint a model that does not exist.
        let p = mk_profile().with_target_model("nonexistent");
        let d = r.route(&p).await.unwrap();
        assert_eq!(d.selected.as_deref(), Some("good"));
    }

    // ---------------------------------------------------------------
    // Router: determinism
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn route_is_deterministic() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        r.register(mk_model("b", ProviderKind::Local))
            .await
            .unwrap();
        r.register(mk_model("c", ProviderKind::Cloud))
            .await
            .unwrap();
        let p = mk_profile();
        let d1 = r.route(&p).await.unwrap();
        let d2 = r.route(&p).await.unwrap();
        assert_eq!(d1.selected, d2.selected);
        assert_eq!(d1.content_hash, d2.content_hash);
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn router_with_bound_mission() {
        let r = ModelRouter::new(RouterConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        assert!(r.is_mission_bound());
        assert!(r.require_mission("m1").is_ok());
        assert!(r.require_mission("m2").is_err());
    }

    #[tokio::test]
    async fn route_decision_carries_mission() {
        let r = ModelRouter::new(RouterConfig::default().with_mission("m1")).unwrap();
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        let d = r.route(&mk_profile()).await.unwrap();
        assert_eq!(d.mission_hash.as_deref(), Some("m1"));
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn route_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![Capability::read_file("**")]).await;
        let r = ModelRouter::new(RouterConfig::default().with_mission("m"))
            .unwrap()
            .with_consumer(consumer);
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        let res = r.route(&mk_profile()).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn route_allowed_with_capability() {
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("model route *")]).await;
        let r = ModelRouter::new(RouterConfig::default().with_mission("m"))
            .unwrap()
            .with_consumer(consumer);
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        let d = r.route(&mk_profile()).await.unwrap();
        assert!(d.selected.is_some());
    }

    #[tokio::test]
    async fn record_attempt_refused_without_capability() {
        let consumer =
            mk_consumer_with_caps("m", vec![Capability::run_command("model route *")]).await;
        let r = ModelRouter::new(RouterConfig::default().with_mission("m"))
            .unwrap()
            .with_consumer(consumer);
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        // No `model record` capability → refusal.
        let res = r.record_attempt("a", true, 1_000).await;
        assert!(res.is_err());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("router.json");
        let cfg = RouterConfig::default().with_mission("m");
        let r = ModelRouter::new(cfg.clone()).unwrap();
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        r.register(mk_model("b", ProviderKind::Local))
            .await
            .unwrap();
        r.save_to(&path).await.unwrap();
        let loaded = ModelRouter::load(&path, cfg).await.unwrap().unwrap();
        assert_eq!(loaded.catalog_size().await, 2);
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("router.json");
        let cfg = RouterConfig::default();
        assert!(ModelRouter::load(&path, cfg).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_mission_mismatch_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("router.json");
        let cfg1 = RouterConfig::default().with_mission("m1");
        let r = ModelRouter::new(cfg1).unwrap();
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        r.save_to(&path).await.unwrap();
        let cfg2 = RouterConfig::default().with_mission("m2");
        let res = ModelRouter::load(&path, cfg2).await;
        assert!(res.is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn decision_render_contains_essentials() {
        let r = ModelRouter::new(RouterConfig::default()).unwrap();
        r.register(mk_model("a", ProviderKind::Cloud))
            .await
            .unwrap();
        let d = r.route(&mk_profile()).await.unwrap();
        let s = d.render();
        assert!(s.contains("routing decision"));
        assert!(s.contains("reason"));
    }

    #[tokio::test]
    async fn health_snapshot_render_contains_essentials() {
        let h = HealthSnapshot {
            total: 0,
            successes: 0,
            failures: 0,
            failure_rate: 0.0,
            window_failure_rate: 0.0,
            avg_latency_ms: 0,
            healthy: true,
            recent_window: 0,
        };
        let s = h.render();
        assert!(s.contains("attempts=0"));
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn glob_basic() {
        assert!(glob_match("forbidden-*", "forbidden-1"));
        assert!(!glob_match("forbidden-*", "allowed"));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn glob_rec_is_budgeted() {
        // Exponential factoring: a budget simulation exhausts every
        // smaller cap on this shape (100000/100000 steps used, result
        // False), so without `MAX_GLOB_STEPS` a configured profile
        // pattern would hang model selection instead of refusing
        // (fail-closed).
        let start = Instant::now();
        let pattern = "*c".repeat(20) + "z";
        assert!(!glob_match(&pattern, &"c".repeat(60)));
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "budgeted glob must return promptly, took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn is_valid_id_works() {
        assert!(is_valid_id("claude-opus"));
        assert!(is_valid_id("deepseek:chat"));
        assert!(is_valid_id("m1"));
        assert!(!is_valid_id(""));
        assert!(!is_valid_id("/etc/passwd"));
        assert!(!is_valid_id("a b"));
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn cost_budget_validate() {
        assert!(CostBudget::unlimited().validate().is_ok());
        let c = CostBudget {
            max_input_micros_per_million: u64::MAX,
            max_output_micros_per_million: 0,
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn complexity_min_score_monotone() {
        assert!(
            Complexity::Expert.min_capability_score() > Complexity::Complex.min_capability_score()
        );
        assert!(
            Complexity::Complex.min_capability_score()
                > Complexity::Moderate.min_capability_score()
        );
    }

    #[test]
    fn risk_min_trust_monotone() {
        assert!(Risk::Critical.min_trust() > Risk::High.min_trust());
        assert!(Risk::High.min_trust() > Risk::Medium.min_trust());
    }
}
