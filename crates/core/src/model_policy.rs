// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Policy Engine.
//
// HONESTY BOUNDARY (added 17.10.2026) - READ BEFORE THE CLAIMS BELOW.
//
// This policy engine is never consulted, so it decides nothing. The
// only non-comment reference to it anywhere in the workspace is
// `pub mod model_policy;` (`lib.rs`); the path form
// `model_policy::` returns nothing, and `ModelRouter` - which sounds
// like it would consult a policy - does NOT reference this module at
// all.
//
// So the two properties below are not in force for any model request:
//
//   * contract 6, "mission-bound: a policy store bound to mission A
//     refuses to evaluate for mission B", and
//   * contract 7, "ticket-aware: every evaluation is authorized when a
//     consumer is attached",
//
// and, more visibly, contract 11 - "a missing rule is never a silent
// allow; the default effect is configurable and defaults to
// deny-by-default". There is no deny-by-default in force, because
// nothing evaluates a rule. A model is not being refused for lacking a
// rule; the question is simply never asked.
//
// Do not confuse this with the *other* thing called policy:
// `model_router.rs` has its own `RouterConfig` filters (capability,
// cost, latency, denial) that it applies locally. Those live inside
// the router, they are not this engine, and the router is itself only
// reachable from `model_fallback`, which has zero callers. So that
// chain does not run either - see the HONESTY BOUNDARY in
// `model_router.rs`.
//
// What the system actually does: take an explicitly configured model
// id from the CLI or config and build an `llm::Provider`. No policy
// engine, no routing, no fallback.
//
// The engine below is sound, deterministic and exercised by this
// file's own tests. It is simply not on the path a model request
// takes.
// This module is DESIGNED to be the layer that decides whether a given
// model is allowed to serve a given role, under a given set of
// constraints. Per the boundary above it decides nothing today. Rules
// are declarative and evaluation, when it runs, is deterministic.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: same rules + same query ⇒ byte-identical
//      decision.
//   6. Mission-bound: a policy store bound to mission A refuses to
//      evaluate for mission B.
//   7. Ticket-aware: every evaluation is authorized when a consumer
//      is attached.
//   8. The engine never invents a rule. It only evaluates the ones
//      it was given.
//   9. Rule precedence is total:
//        Deny > RequireApproval > Allow > Default.
//  10. Every decision carries the full list of applied rules so a
//      human can reconstruct it.
//  11. A missing rule is never a silent allow. The default effect is
//      configurable and defaults to deny-by-default.
//  12. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.
//  13. The engine never executes code and never makes network calls.
//  14. Rule ids are unique. Re-registering an id replaces the rule.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::model_capabilities::{Capability, ProviderKind};
use crate::model_fabric::DataClass;
use crate::model_profiles::Role;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const POLICY_VERSION: &str = "milo-model-policy-v1";

/// Maximum number of rules.
pub const DEFAULT_MAX_RULES: usize = 512;

/// Hard cap on rules.
pub const HARD_MAX_RULES: usize = 8_192;

/// Maximum bytes of a rule id.
pub const MAX_RULE_ID_BYTES: usize = 128;

/// Maximum bytes of a rule reason.
pub const MAX_REASON_BYTES: usize = 512;

/// Maximum bytes of a model id (used in selectors).
pub const MAX_MODEL_ID_BYTES: usize = 128;

/// Maximum bytes of a tag (used in selectors).
pub const MAX_TAG_BYTES: usize = 64;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum number of applied-rule entries retained in a decision.
pub const MAX_APPLIED_RULES: usize = 64;

/// Maximum number of warnings.
pub const MAX_WARNINGS: usize = 16;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

/// Maximum bytes of a rendered decision.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum number of decisions retained in a history.
pub const DEFAULT_MAX_HISTORY: usize = 1_024;

/// Hard cap on history.
pub const HARD_MAX_HISTORY: usize = 100_000;

// ============================================================================
// EFFECT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    /// The model is forbidden.
    Deny,
    /// The model requires human approval.
    RequireApproval,
    /// The model is explicitly allowed.
    Allow,
}

impl PolicyEffect {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::RequireApproval => "require_approval",
            Self::Allow => "allow",
        }
    }

    /// Precedence rank. Higher = stronger. Deny is strongest.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Deny => 3,
            Self::RequireApproval => 2,
            Self::Allow => 1,
        }
    }
}

// ============================================================================
// SELECTOR
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "selector_kind", rename_all = "snake_case")]
pub enum RuleSelector {
    /// Matches every model.
    Any,
    /// Matches a specific role.
    Role { role: Role },
    /// Matches a specific provider kind.
    ProviderKind { kind: ProviderKind },
    /// Matches a model that declares the given capability above a
    /// threshold.
    Capability {
        capability: Capability,
        min_score: u16,
    },
    /// Matches a specific model id (exact match).
    ModelId { id: String },
    /// Matches a model tagged with the given tag.
    Tag { tag: String },
    /// Matches secret content addressed to a non-local provider
    /// (Cloud or Hybrid). Local and Mock providers never match:
    /// local models keep secrets on the machine, mock models never
    /// touch the network. The query must state its content class via
    /// `with_content_class`; an unstated class never matches.
    SecretContentToCloud,
}

impl RuleSelector {
    pub fn label(&self) -> String {
        match self {
            Self::Any => "*".into(),
            Self::Role { role } => format!("role:{}", role.label()),
            Self::ProviderKind { kind } => {
                format!("provider:{}", kind.label())
            }
            Self::Capability {
                capability,
                min_score,
            } => {
                // min_score is stored as a u16 representation of f32 in
                // [0, 1000]. `0` means "declared".
                format!(
                    "capability:{}>={:.3}",
                    capability.label(),
                    (*min_score as f32) / 1000.0
                )
            }
            Self::ModelId { id } => format!("model:{id}"),
            Self::Tag { tag } => format!("tag:{tag}"),
            Self::SecretContentToCloud => "secret-content-to-cloud".into(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Any | Self::Role { .. } => Ok(()),
            Self::ProviderKind { .. } => Ok(()),
            Self::SecretContentToCloud => Ok(()),
            Self::Capability { min_score, .. } => {
                if *min_score > 1000 {
                    return Err(anyhow!("capability min_score out of range: {min_score}"));
                }
                Ok(())
            }
            Self::ModelId { id } => {
                if id.trim().is_empty() {
                    return Err(anyhow!("model id in selector is empty"));
                }
                if id.len() > MAX_MODEL_ID_BYTES {
                    return Err(anyhow!("model id in selector is too long"));
                }
                if id.chars().any(char::is_control) {
                    return Err(anyhow!("model id in selector contains control chars"));
                }
                Ok(())
            }
            Self::Tag { tag } => {
                if tag.trim().is_empty() {
                    return Err(anyhow!("tag in selector is empty"));
                }
                if tag.len() > MAX_TAG_BYTES {
                    return Err(anyhow!("tag in selector is too long"));
                }
                if tag.chars().any(char::is_control) {
                    return Err(anyhow!("tag in selector contains control chars"));
                }
                Ok(())
            }
        }
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-rule-selector-v1\x00");
        h.update(self.label().as_bytes());
        hex::encode(h.finalize())
    }

    /// Whether the selector matches the given query.
    pub fn matches(&self, q: &PolicyQuery) -> bool {
        match self {
            Self::Any => true,
            Self::Role { role } => &q.role == role,
            Self::ProviderKind { kind } => &q.provider_kind == kind,
            Self::Capability {
                capability,
                min_score,
            } => {
                let required = (*min_score as f32) / 1000.0;
                q.capability_scores
                    .get(capability)
                    .map(|s| *s >= required)
                    .unwrap_or(false)
            }
            Self::ModelId { id } => &q.model_id == id,
            Self::Tag { tag } => q.tags.iter().any(|t| t == tag),
            Self::SecretContentToCloud => {
                matches!(q.content_class, Some(DataClass::Secret))
                    && matches!(q.provider_kind, ProviderKind::Cloud | ProviderKind::Hybrid)
            }
        }
    }
}

// ============================================================================
// RULE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub effect: PolicyEffect,
    pub selector: RuleSelector,
    pub reason: String,
    /// When true, the rule is disabled and never applied.
    #[serde(default)]
    pub disabled: bool,
    /// Optional priority. Higher priority rules win ties when
    /// precedence is equal. Default 0.
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
}

impl PolicyRule {
    pub fn new(
        id: impl Into<String>,
        effect: PolicyEffect,
        selector: RuleSelector,
        reason: impl Into<String>,
    ) -> Result<Self> {
        let id = truncate_string(id.into(), MAX_RULE_ID_BYTES);
        if id.trim().is_empty() {
            return Err(anyhow!("rule id is empty"));
        }
        if !is_valid_rule_id(&id) {
            return Err(anyhow!("rule id '{id}' has invalid characters"));
        }
        selector.validate()?;
        let reason = truncate_string(reason.into(), MAX_REASON_BYTES);
        if reason.trim().is_empty() {
            return Err(anyhow!("rule reason is empty"));
        }
        Ok(Self {
            id,
            effect,
            selector,
            reason,
            disabled: false,
            priority: 0,
            mission_hash: None,
        })
    }

    pub fn with_priority(mut self, p: i32) -> Self {
        self.priority = p;
        self
    }

    pub fn with_disabled(mut self, on: bool) -> Self {
        self.disabled = on;
        self
    }

    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn is_mission_bound(&self) -> bool {
        self.mission_hash.is_some()
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("rule id is empty"));
        }
        if self.id.len() > MAX_RULE_ID_BYTES {
            return Err(anyhow!("rule id too long"));
        }
        if !is_valid_rule_id(&self.id) {
            return Err(anyhow!("rule id has invalid characters"));
        }
        if self.reason.trim().is_empty() {
            return Err(anyhow!("rule reason is empty"));
        }
        if self.reason.len() > MAX_REASON_BYTES {
            return Err(anyhow!("rule reason too long"));
        }
        self.selector.validate()?;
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
        h.update(b"milo-policy-rule-v1\x00");
        h.update(self.id.as_bytes());
        h.update(b"\x00");
        h.update(self.effect.label().as_bytes());
        h.update(b"\x00");
        h.update(self.selector.fingerprint().as_bytes());
        h.update(b"\x00");
        h.update(self.reason.as_bytes());
        h.update(b"\x00");
        h.update([self.disabled as u8]);
        h.update(self.priority.to_le_bytes());
        h.update(b"\x00");
        if let Some(m) = &self.mission_hash {
            h.update(m.as_bytes());
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "[{}] {} on {}{}{}",
            self.effect.label(),
            self.id,
            self.selector.label(),
            if self.disabled { " (disabled)" } else { "" },
            if self.priority != 0 {
                format!(" priority={}", self.priority)
            } else {
                String::new()
            }
        )
    }
}

// ============================================================================
// QUERY
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyQuery {
    pub model_id: String,
    pub role: Role,
    pub provider_kind: ProviderKind,
    /// Per-capability scores of the model being evaluated. Bounded.
    pub capability_scores: BTreeMap<Capability, f32>,
    pub tags: Vec<String>,
    /// Input price in micro-USD per million tokens.
    pub input_micros_per_million: u64,
    /// Output price in micro-USD per million tokens.
    pub output_micros_per_million: u64,
    /// p95 latency in milliseconds.
    pub p95_latency_ms: u64,
    /// Overall trust in [0, 1].
    pub trust: f32,
    /// Sensitivity of the content the caller intends to send. `None`
    /// means unstated: content-class selectors (e.g.
    /// `SecretContentToCloud`) never match an unstated class. The
    /// fabric selector remains the primary enforcement point; this
    /// policy layer is defense in depth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_class: Option<DataClass>,
    /// The mission hash under which the query is being evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
}

impl PolicyQuery {
    pub fn new(
        model_id: impl Into<String>,
        role: Role,
        provider_kind: ProviderKind,
    ) -> Result<Self> {
        let model_id = truncate_string(model_id.into(), MAX_MODEL_ID_BYTES);
        if model_id.trim().is_empty() {
            return Err(anyhow!("query model_id is empty"));
        }
        if model_id.chars().any(char::is_control) {
            return Err(anyhow!("query model_id contains control chars"));
        }
        Ok(Self {
            model_id,
            role,
            provider_kind,
            capability_scores: BTreeMap::new(),
            tags: Vec::new(),
            input_micros_per_million: 0,
            output_micros_per_million: 0,
            p95_latency_ms: 0,
            trust: 1.0,
            content_class: None,
            mission_hash: None,
        })
    }

    pub fn with_capability(mut self, c: Capability, score: f32) -> Result<Self> {
        let v = if score.is_nan() {
            0.0
        } else {
            score.clamp(0.0, 1.0)
        };
        self.capability_scores.insert(c, v);
        Ok(self)
    }

    pub fn with_tag(mut self, t: impl Into<String>) -> Result<Self> {
        if self.tags.len() >= 16 {
            return Err(anyhow!("too many tags"));
        }
        let s = truncate_string(t.into(), MAX_TAG_BYTES);
        if s.trim().is_empty() {
            return Err(anyhow!("tag is empty"));
        }
        if s.chars().any(char::is_control) {
            return Err(anyhow!("tag contains control chars"));
        }
        if !self.tags.iter().any(|x| x == &s) {
            self.tags.push(s);
        }
        Ok(self)
    }

    pub fn with_cost(mut self, input: u64, output: u64) -> Self {
        self.input_micros_per_million = input;
        self.output_micros_per_million = output;
        self
    }

    pub fn with_latency(mut self, p95_ms: u64) -> Self {
        self.p95_latency_ms = p95_ms;
        self
    }

    pub fn with_trust(mut self, t: f32) -> Self {
        self.trust = if t.is_nan() { 0.0 } else { t.clamp(0.0, 1.0) };
        self
    }

    pub fn with_content_class(mut self, c: DataClass) -> Self {
        self.content_class = Some(c);
        self
    }

    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.model_id.trim().is_empty() {
            return Err(anyhow!("query model_id is empty"));
        }
        if self.model_id.len() > MAX_MODEL_ID_BYTES {
            return Err(anyhow!("query model_id too long"));
        }
        if self.tags.len() > 16 {
            return Err(anyhow!("too many tags"));
        }
        for t in &self.tags {
            if t.len() > MAX_TAG_BYTES {
                return Err(anyhow!("tag too long"));
            }
        }
        if !self.trust.is_finite() || self.trust < 0.0 || self.trust > 1.0 {
            return Err(anyhow!("query trust out of range"));
        }
        for (c, s) in &self.capability_scores {
            if !s.is_finite() || *s < 0.0 || *s > 1.0 {
                return Err(anyhow!("capability score for {} out of range", c.label()));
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
        h.update(b"milo-policy-query-v1\x00");
        h.update(self.model_id.as_bytes());
        h.update(b"\x00");
        h.update(self.role.label().as_bytes());
        h.update(b"\x00");
        h.update(self.provider_kind.label().as_bytes());
        h.update(b"\x00");
        for (c, s) in &self.capability_scores {
            h.update(c.label().as_bytes());
            h.update(b"\x00");
            h.update(s.to_le_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x00");
        let mut tags = self.tags.clone();
        tags.sort();
        for t in &tags {
            h.update(t.as_bytes());
            h.update(b"\x02");
        }
        h.update(b"\x00");
        h.update(self.input_micros_per_million.to_le_bytes());
        h.update(self.output_micros_per_million.to_le_bytes());
        h.update(self.p95_latency_ms.to_le_bytes());
        h.update(self.trust.to_le_bytes());
        h.update([self.content_class.map(|c| c as u8).unwrap_or(u8::MAX)]);
        h.update(b"\x00");
        if let Some(m) = &self.mission_hash {
            h.update(m.as_bytes());
        }
        hex::encode(h.finalize())
    }
}

// ============================================================================
// DECISION OUTCOME
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    /// The model is allowed.
    Allow,
    /// The model requires human approval.
    RequireApproval,
    /// The model is denied.
    Deny,
}

impl DecisionOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::RequireApproval => "require_approval",
            Self::Deny => "deny",
        }
    }

    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny)
    }

    pub fn requires_approval(&self) -> bool {
        matches!(self, Self::RequireApproval)
    }

    fn from_effect(e: PolicyEffect) -> Self {
        match e {
            PolicyEffect::Deny => Self::Deny,
            PolicyEffect::RequireApproval => Self::RequireApproval,
            PolicyEffect::Allow => Self::Allow,
        }
    }
}

// ============================================================================
// APPLIED RULE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppliedRule {
    pub rule_id: String,
    pub effect: PolicyEffect,
    pub selector: String,
    pub reason: String,
    pub priority: i32,
    pub is_default: bool,
}

impl AppliedRule {
    pub fn render(&self) -> String {
        if self.is_default {
            format!(
                "default[{}] {} ({})",
                self.effect.label(),
                self.rule_id,
                self.reason,
            )
        } else {
            format!(
                "rule {} [{}] on {} — {} (priority={})",
                self.rule_id,
                self.effect.label(),
                self.selector,
                self.reason,
                self.priority,
            )
        }
    }
}

// ============================================================================
// DECISION
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub schema: u32,
    pub policy_version: String,
    pub query_fingerprint: String,
    pub content_hash: String,
    pub decided_at_unix: i64,
    pub outcome: DecisionOutcome,
    pub reason: String,
    /// The winning rule, if any. `None` when the default applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_rule: Option<String>,
    /// All rules that matched and contributed to the decision, in
    /// precedence order.
    pub applied_rules: Vec<AppliedRule>,
    pub mission_hash: Option<String>,
    pub warnings: Vec<String>,
}

impl PolicyDecision {
    pub fn recompute_hash(&self) -> String {
        compute_decision_hash(
            self.mission_hash.as_deref(),
            &self.query_fingerprint,
            self.outcome,
            &self.applied_rules,
        )
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "policy decision content hash mismatch: stored {} != computed {}",
                self.content_hash
                    .get(..16.min(self.content_hash.len()))
                    .unwrap_or_default(),
                expected.get(..16.min(expected.len())).unwrap_or_default(),
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "policy decision: {} for query {}\n",
            self.outcome.label(),
            self.query_fingerprint
                .get(..16.min(self.query_fingerprint.len()))
                .unwrap_or_default()
        ));
        out.push_str(&format!("  reason: {}\n", self.reason));
        if let Some(w) = &self.winning_rule {
            out.push_str(&format!("  winning rule: {w}\n"));
        }
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        out.push_str(&format!(
            "  hash: {}\n",
            self.content_hash
                .get(..16.min(self.content_hash.len()))
                .unwrap_or_default()
        ));
        if !self.applied_rules.is_empty() {
            out.push_str("  applied rules:\n");
            for r in self.applied_rules.iter().take(8) {
                out.push_str(&format!("    {}\n", r.render()));
                if out.len() > MAX_RENDER_BYTES {
                    out.push_str("…[render truncated]\n");
                    return out;
                }
            }
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// DEFAULT EFFECT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultEffect {
    /// If no rule matches, allow.
    AllowByDefault,
    /// If no rule matches, deny. Recommended.
    DenyByDefault,
    /// If no rule matches, route to approval.
    RequireApprovalByDefault,
}

impl DefaultEffect {
    pub fn label(&self) -> &'static str {
        match self {
            Self::AllowByDefault => "allow_by_default",
            Self::DenyByDefault => "deny_by_default",
            Self::RequireApprovalByDefault => "require_approval_by_default",
        }
    }

    fn to_outcome(&self) -> DecisionOutcome {
        match self {
            Self::AllowByDefault => DecisionOutcome::Allow,
            Self::DenyByDefault => DecisionOutcome::Deny,
            Self::RequireApprovalByDefault => DecisionOutcome::RequireApproval,
        }
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct PolicyEngineConfig {
    pub default_effect: DefaultEffect,
    pub max_rules: usize,
    pub max_history: usize,
    /// When true, a rule with a mission_hash only applies when the
    /// query's mission_hash matches.
    pub enforce_rule_mission: bool,
    pub mission_hash: Option<String>,
}

impl Default for PolicyEngineConfig {
    fn default() -> Self {
        Self {
            default_effect: DefaultEffect::DenyByDefault,
            max_rules: DEFAULT_MAX_RULES,
            max_history: DEFAULT_MAX_HISTORY,
            enforce_rule_mission: true,
            mission_hash: None,
        }
    }
}

impl PolicyEngineConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_default_effect(mut self, e: DefaultEffect) -> Self {
        self.default_effect = e;
        self
    }

    pub fn with_max_rules(mut self, n: usize) -> Self {
        self.max_rules = n.clamp(1, HARD_MAX_RULES);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_rules == 0 || self.max_rules > HARD_MAX_RULES {
            return Err(anyhow!("max_rules out of range: {}", self.max_rules));
        }
        if self.max_history == 0 || self.max_history > HARD_MAX_HISTORY {
            return Err(anyhow!("max_history out of range: {}", self.max_history));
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
        self.max_rules = self.max_rules.clamp(1, HARD_MAX_RULES);
        self.max_history = self.max_history.clamp(1, HARD_MAX_HISTORY);
        self
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyStats {
    pub rules_total: u64,
    pub evaluations: u64,
    pub allows: u64,
    pub denies: u64,
    pub approvals: u64,
    pub by_effect: BTreeMap<String, u64>,
}

impl PolicyStats {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "policy: {} rule(s), {} evaluation(s)\n",
            self.rules_total, self.evaluations,
        ));
        out.push_str(&format!(
            "  allows={} denies={} approvals={}\n",
            self.allows, self.denies, self.approvals,
        ));
        if !self.by_effect.is_empty() {
            out.push_str("  rules by effect:\n");
            for (k, n) in &self.by_effect {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        out
    }
}

// ============================================================================
// ENGINE
// ============================================================================

pub struct PolicyEngine {
    config: PolicyEngineConfig,
    rules: Mutex<BTreeMap<String, PolicyRule>>,
    history: Mutex<std::collections::VecDeque<PolicyDecision>>,
    stats: Mutex<PolicyStats>,
    consumer: Option<Arc<TicketConsumer>>,
    bound_mission: Option<String>,
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for PolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PolicyEngine")
    }
}

impl PolicyEngine {
    pub fn new(config: PolicyEngineConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let bound = config.mission_hash.clone();
        Ok(Self {
            config,
            rules: Mutex::new(BTreeMap::new()),
            history: Mutex::new(std::collections::VecDeque::new()),
            stats: Mutex::new(PolicyStats::default()),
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

    pub fn config(&self) -> &PolicyEngineConfig {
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
            cmd: "policy".into(),
            args: vec![op.into(), detail.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize policy {op}: {e:#}"))?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // RULE MANAGEMENT
    // ------------------------------------------------------------------

    /// Register a rule. Replaces any existing rule with the same id.
    pub async fn register(&self, rule: PolicyRule) -> Result<()> {
        rule.validate()?;

        // Mission check.
        if let Some(bound) = &self.bound_mission {
            if self.config.enforce_rule_mission {
                match &rule.mission_hash {
                    Some(m) if m == bound => {}
                    Some(m) => {
                        return Err(anyhow!(
                            "rule mission '{}' does not match engine binding '{}'",
                            m.get(..16.min(m.len())).unwrap_or_default(),
                            bound.get(..16.min(bound.len())).unwrap_or_default()
                        ));
                    }
                    None => {
                        // Rules without a mission are allowed if the
                        // config says the mission is optional. We
                        // enforce it here: unbound rules are rejected
                        // when the engine is bound.
                        return Err(anyhow!(
                            "engine is bound to mission '{}' but rule '{}' has no mission",
                            bound.get(..16.min(bound.len())).unwrap_or_default(),
                            rule.id
                        ));
                    }
                }
            }
        }

        self.authorize("register", &rule.id).await?;

        let _guard = self.write_lock.lock().await;
        let mut g = self.rules.lock().await;
        if g.len() >= self.config.max_rules && !g.contains_key(&rule.id) {
            return Err(anyhow!("policy engine at capacity ({} rules)", g.len()));
        }
        g.insert(rule.id.clone(), rule);
        let mut s = self.stats.lock().await;
        s.rules_total = g.len() as u64;
        s.by_effect.clear();
        for r in g.values() {
            *s.by_effect.entry(r.effect.label().to_string()).or_insert(0) += 1;
        }
        Ok(())
    }

    pub async fn unregister(&self, id: &str) -> bool {
        if self.authorize("unregister", id).await.is_err() {
            return false;
        }
        let _guard = self.write_lock.lock().await;
        let mut g = self.rules.lock().await;
        let removed = g.remove(id).is_some();
        if removed {
            let mut s = self.stats.lock().await;
            s.rules_total = g.len() as u64;
            s.by_effect.clear();
            for r in g.values() {
                *s.by_effect.entry(r.effect.label().to_string()).or_insert(0) += 1;
            }
        }
        removed
    }

    pub async fn get_rule(&self, id: &str) -> Option<PolicyRule> {
        self.rules.lock().await.get(id).cloned()
    }

    pub async fn rule_count(&self) -> usize {
        self.rules.lock().await.len()
    }

    pub async fn list_rules(&self) -> Vec<PolicyRule> {
        let g = self.rules.lock().await;
        g.values().cloned().collect()
    }

    /// Enable or disable a rule without removing it.
    pub async fn set_enabled(&self, id: &str, on: bool) -> bool {
        let _guard = self.write_lock.lock().await;
        let mut g = self.rules.lock().await;
        match g.get_mut(id) {
            Some(r) => {
                r.disabled = !on;
                true
            }
            None => false,
        }
    }

    // ------------------------------------------------------------------
    // EVALUATION
    // ------------------------------------------------------------------

    /// Evaluate a query. Deterministic given the same rules and query.
    pub async fn evaluate(&self, query: &PolicyQuery) -> Result<PolicyDecision> {
        query.validate()?;

        // Mission check: if the engine is bound, the query must match.
        if let Some(bound) = &self.bound_mission {
            match &query.mission_hash {
                Some(m) if m == bound => {}
                Some(m) => {
                    return Err(anyhow!(
                        "query mission '{}' does not match engine binding '{}'",
                        m.get(..16.min(m.len())).unwrap_or_default(),
                        bound.get(..16.min(bound.len())).unwrap_or_default()
                    ));
                }
                None => {
                    return Err(anyhow!(
                        "engine is bound to mission '{}' but query has no mission",
                        bound.get(..16.min(bound.len())).unwrap_or_default()
                    ));
                }
            }
        }

        self.authorize(
            "evaluate",
            query.fingerprint().get(..16).unwrap_or_default(),
        )
        .await?;

        let mut warnings: Vec<String> = Vec::new();
        let rules: Vec<PolicyRule> = {
            let g = self.rules.lock().await;
            g.values().cloned().collect()
        };

        // Collect matching rules.
        let mut matched: Vec<PolicyRule> = Vec::new();
        for r in rules {
            if r.disabled {
                continue;
            }
            if self.config.enforce_rule_mission {
                if let Some(rule_m) = &r.mission_hash {
                    match &query.mission_hash {
                        Some(qm) if qm == rule_m => {}
                        _ => continue, // Rule is bound to a different mission.
                    }
                }
            }
            if r.selector.matches(query) {
                matched.push(r);
            }
        }

        // Sort matched rules by (effect rank desc, priority desc,
        // rule_id asc). The first is the winner.
        matched.sort_by(|a, b| {
            b.effect
                .rank()
                .cmp(&a.effect.rank())
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.id.cmp(&b.id))
        });

        // Build the applied rules list.
        let mut applied: Vec<AppliedRule> = matched
            .iter()
            .take(MAX_APPLIED_RULES)
            .map(|r| AppliedRule {
                rule_id: r.id.clone(),
                effect: r.effect,
                selector: r.selector.label(),
                reason: r.reason.clone(),
                priority: r.priority,
                is_default: false,
            })
            .collect();

        // Determine the outcome.
        let (outcome, winning_rule, reason) = match matched.first() {
            Some(top) => {
                let outcome = DecisionOutcome::from_effect(top.effect);
                let reason = format!("rule '{}' ({}): {}", top.id, top.effect.label(), top.reason);
                (outcome, Some(top.id.clone()), reason)
            }
            None => {
                let outcome = self.config.default_effect.to_outcome();
                let reason = format!(
                    "no matching rule; default effect is {}",
                    self.config.default_effect.label()
                );
                applied.push(AppliedRule {
                    rule_id: "default".into(),
                    effect: match self.config.default_effect {
                        DefaultEffect::AllowByDefault => PolicyEffect::Allow,
                        DefaultEffect::DenyByDefault => PolicyEffect::Deny,
                        DefaultEffect::RequireApprovalByDefault => PolicyEffect::RequireApproval,
                    },
                    selector: "*".into(),
                    reason: reason.clone(),
                    priority: 0,
                    is_default: true,
                });
                (outcome, None, reason)
            }
        };

        // Record stats.
        {
            let mut s = self.stats.lock().await;
            s.evaluations = s.evaluations.saturating_add(1);
            match outcome {
                DecisionOutcome::Allow => s.allows = s.allows.saturating_add(1),
                DecisionOutcome::Deny => s.denies = s.denies.saturating_add(1),
                DecisionOutcome::RequireApproval => s.approvals = s.approvals.saturating_add(1),
            }
        }

        // Build the decision.
        let query_fp = query.fingerprint();
        let mission_hash = self.effective_mission_hash(query);
        let content_hash =
            compute_decision_hash(mission_hash.as_deref(), &query_fp, outcome, &applied);
        warnings.truncate(MAX_WARNINGS);

        let decision = PolicyDecision {
            schema: SCHEMA_VERSION,
            policy_version: POLICY_VERSION.to_string(),
            query_fingerprint: query_fp,
            content_hash,
            decided_at_unix: now_unix(),
            outcome,
            reason,
            winning_rule,
            applied_rules: applied,
            mission_hash,
            warnings,
        };

        // Append to history (bounded).
        {
            let mut h = self.history.lock().await;
            while h.len() >= self.config.max_history {
                h.pop_front();
            }
            h.push_back(decision.clone());
        }

        Ok(decision)
    }

    /// Convenience: is a model allowed to serve a role?
    pub async fn is_allowed(
        &self,
        model_id: &str,
        role: Role,
        provider_kind: ProviderKind,
        mission: Option<&str>,
    ) -> Result<bool> {
        let mut q = PolicyQuery::new(model_id, role, provider_kind)?;
        if let Some(m) = mission {
            q = q.with_mission(m);
        }
        Ok(self.evaluate(&q).await?.outcome.is_allow())
    }

    /// Convenience: does the model require approval?
    pub async fn requires_approval(
        &self,
        model_id: &str,
        role: Role,
        provider_kind: ProviderKind,
        mission: Option<&str>,
    ) -> Result<bool> {
        let mut q = PolicyQuery::new(model_id, role, provider_kind)?;
        if let Some(m) = mission {
            q = q.with_mission(m);
        }
        Ok(self.evaluate(&q).await?.outcome.requires_approval())
    }

    // ------------------------------------------------------------------
    // HISTORY
    // ------------------------------------------------------------------

    pub async fn history_len(&self) -> usize {
        self.history.lock().await.len()
    }

    pub async fn history_snapshot(&self) -> Vec<PolicyDecision> {
        let h = self.history.lock().await;
        h.iter().cloned().collect()
    }

    pub async fn clear_history(&self) {
        let mut h = self.history.lock().await;
        h.clear();
    }

    pub async fn stats(&self) -> PolicyStats {
        let g = self.rules.lock().await;
        let mut s = self.stats.lock().await;
        s.rules_total = g.len() as u64;
        s.clone()
    }

    pub async fn content_hash(&self) -> String {
        let rules = self.list_rules().await;
        compute_engine_hash(self.bound_mission.as_deref(), &rules)
    }

    pub async fn verify(&self, expected: &str) -> Result<()> {
        let actual = self.content_hash().await;
        if actual != expected {
            return Err(anyhow!(
                "policy engine content hash mismatch: expected {} != actual {}",
                expected.get(..16.min(expected.len())).unwrap_or_default(),
                actual.get(..16.min(actual.len())).unwrap_or_default()
            ));
        }
        Ok(())
    }

    pub async fn render(&self) -> String {
        let g = self.rules.lock().await;
        let mut out = String::with_capacity(2_048);
        out.push_str(&format!(
            "policy engine: {} rule(s), default={}\n",
            g.len(),
            self.config.default_effect.label(),
        ));
        if let Some(m) = &self.bound_mission {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        for r in g.values() {
            out.push_str(&format!("  {}\n", r.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        out
    }

    fn effective_mission_hash(&self, query: &PolicyQuery) -> Option<String> {
        if let Some(m) = &self.bound_mission {
            return Some(m.clone());
        }
        query.mission_hash.clone()
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let rules = self.list_rules().await;
        let state = PersistedPolicy {
            schema: SCHEMA_VERSION,
            version: POLICY_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            default_effect: self.config.default_effect,
            content_hash: compute_engine_hash(self.bound_mission.as_deref(), &rules),
            saved_at_unix: now_unix(),
            rules,
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize policy")?;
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

    pub async fn load(path: &Path, config: PolicyEngineConfig) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedPolicy =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "policy schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.version != POLICY_VERSION {
            return Err(anyhow!(
                "policy version mismatch: file={} expected={}",
                state.version,
                POLICY_VERSION
            ));
        }
        let engine = Self::new(config)?;
        let expected = compute_engine_hash(engine.bound_mission.as_deref(), &state.rules);
        if expected != state.content_hash {
            return Err(anyhow!("policy content hash mismatch"));
        }
        {
            let mut g = engine.rules.lock().await;
            for r in state.rules {
                r.validate()?;
                g.insert(r.id.clone(), r);
            }
        }
        {
            // Lock order matches every other method here (`rules`
            // before `stats` — see `register`, `unregister`, `stats`).
            // The engine is still local at this point, so there is no
            // concurrent holder yet; the swap keeps the ordering
            // invariant uniform for the tree-wide lock audit.
            let g = engine.rules.lock().await;
            let mut s = engine.stats.lock().await;
            s.rules_total = g.len() as u64;
        }
        Ok(Some(engine))
    }

    pub async fn export_json(&self) -> Result<String> {
        let rules = self.list_rules().await;
        let state = PersistedPolicy {
            schema: SCHEMA_VERSION,
            version: POLICY_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            default_effect: self.config.default_effect,
            content_hash: compute_engine_hash(self.bound_mission.as_deref(), &rules),
            saved_at_unix: now_unix(),
            rules,
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct PersistedPolicy {
    schema: u32,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    default_effect: DefaultEffect,
    content_hash: String,
    saved_at_unix: i64,
    rules: Vec<PolicyRule>,
}

// ============================================================================
// HASHING
// ============================================================================

fn compute_decision_hash(
    mission_hash: Option<&str>,
    query_fingerprint: &str,
    outcome: DecisionOutcome,
    applied_rules: &[AppliedRule],
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-policy-decision-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    h.update(query_fingerprint.as_bytes());
    h.update(b"\x00");
    h.update(outcome.label().as_bytes());
    h.update(b"\x00");
    for r in applied_rules {
        h.update(r.rule_id.as_bytes());
        h.update(b"\x00");
        h.update(r.effect.label().as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

fn compute_engine_hash(bound_mission: Option<&str>, rules: &[PolicyRule]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-policy-engine-content-v1\x00");
    match bound_mission {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    let mut fps: Vec<(String, String)> = rules
        .iter()
        .map(|r| (r.id.clone(), r.fingerprint()))
        .collect();
    fps.sort();
    for (id, fp) in fps {
        h.update(id.as_bytes());
        h.update(b"\x00");
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

// ============================================================================
// HELPERS
// ============================================================================

fn is_valid_rule_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_RULE_ID_BYTES {
        return false;
    }
    let mut chars = id.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == '_' || first == '-') {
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
fn _keep() {}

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
        Capability as TicketCapability, ExecutionLedger, TicketConsumerConfig, TicketIssuer,
        TicketIssuerConfig,
    };
    use tempfile::tempdir;
    use tokio::sync::Mutex as TokioMutex;

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<TicketCapability>,
    ) -> Arc<TicketConsumer> {
        // `TicketIssuer` requires 64-hex hashes. Tests pass short
        // labels (`"m"`); expand them deterministically so the
        // fixture stays readable while the issuer stays strict.
        let mission_full = short_to_hash(mission_hash);
        let planning_full = short_to_hash("planning");
        let ledger = Arc::new(TokioMutex::new(ExecutionLedger::new()));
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
                "policy-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("policy-step", "policy", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    /// Expand a short test label into a deterministic 64-hex hash.
    fn short_to_hash(label: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"milo-policy-test-mission-v1\x00");
        h.update(label.as_bytes());
        hex::encode(h.finalize())
    }

    fn mk_rule(id: &str, effect: PolicyEffect, selector: RuleSelector) -> PolicyRule {
        PolicyRule::new(id, effect, selector, "test rule").unwrap()
    }

    fn mk_query(model: &str, role: Role, kind: ProviderKind) -> PolicyQuery {
        PolicyQuery::new(model, role, kind).unwrap()
    }

    // ---------------------------------------------------------------
    // Effect
    // ---------------------------------------------------------------

    #[test]
    fn effect_labels() {
        assert_eq!(PolicyEffect::Deny.label(), "deny");
        assert_eq!(PolicyEffect::Allow.label(), "allow");
        assert_eq!(PolicyEffect::RequireApproval.label(), "require_approval");
    }

    #[test]
    fn effect_rank_monotone() {
        assert!(PolicyEffect::Deny.rank() > PolicyEffect::RequireApproval.rank());
        assert!(PolicyEffect::RequireApproval.rank() > PolicyEffect::Allow.rank());
    }

    // ---------------------------------------------------------------
    // Selector
    // ---------------------------------------------------------------

    #[test]
    fn selector_any_matches_everything() {
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        assert!(RuleSelector::Any.matches(&q));
    }

    #[test]
    fn selector_role_matches_only_that_role() {
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        assert!(RuleSelector::Role {
            role: Role::Developer
        }
        .matches(&q));
        assert!(!RuleSelector::Role { role: Role::Critic }.matches(&q));
    }

    #[test]
    fn selector_provider_matches() {
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        assert!(RuleSelector::ProviderKind {
            kind: ProviderKind::Cloud
        }
        .matches(&q));
        assert!(!RuleSelector::ProviderKind {
            kind: ProviderKind::Local
        }
        .matches(&q));
    }

    #[test]
    fn selector_capability_matches() {
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud)
            .with_capability(Capability::Coding, 0.9)
            .unwrap();
        // min_score 0.8 stored as 800.
        assert!(RuleSelector::Capability {
            capability: Capability::Coding,
            min_score: 800,
        }
        .matches(&q));
        // min_score 0.95 -> 950, not met.
        assert!(!RuleSelector::Capability {
            capability: Capability::Coding,
            min_score: 950,
        }
        .matches(&q));
    }

    #[test]
    fn selector_model_id_matches() {
        let q = mk_query("claude-opus", Role::Developer, ProviderKind::Cloud);
        assert!(RuleSelector::ModelId {
            id: "claude-opus".into()
        }
        .matches(&q));
        assert!(!RuleSelector::ModelId { id: "other".into() }.matches(&q));
    }

    #[test]
    fn selector_tag_matches() {
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud)
            .with_tag("production")
            .unwrap();
        assert!(RuleSelector::Tag {
            tag: "production".into()
        }
        .matches(&q));
        assert!(!RuleSelector::Tag { tag: "test".into() }.matches(&q));
    }

    #[test]
    fn selector_validates() {
        assert!(RuleSelector::Any.validate().is_ok());
        assert!(RuleSelector::ModelId { id: "".into() }.validate().is_err());
        assert!(RuleSelector::Tag { tag: "".into() }.validate().is_err());
        assert!(RuleSelector::Capability {
            capability: Capability::Coding,
            min_score: 2000,
        }
        .validate()
        .is_err());
    }

    // ---------------------------------------------------------------
    // Rule
    // ---------------------------------------------------------------

    #[test]
    fn rule_new_validates() {
        let r = PolicyRule::new(
            "deny-local",
            PolicyEffect::Deny,
            RuleSelector::ProviderKind {
                kind: ProviderKind::Local,
            },
            "local not allowed",
        );
        assert!(r.is_ok());
    }

    #[test]
    fn rule_rejects_empty_id() {
        let r = PolicyRule::new("", PolicyEffect::Deny, RuleSelector::Any, "reason");
        assert!(r.is_err());
    }

    #[test]
    fn rule_rejects_bad_id() {
        let r = PolicyRule::new(
            "/etc/passwd",
            PolicyEffect::Deny,
            RuleSelector::Any,
            "reason",
        );
        assert!(r.is_err());
    }

    #[test]
    fn rule_rejects_empty_reason() {
        let r = PolicyRule::new("x", PolicyEffect::Deny, RuleSelector::Any, "");
        assert!(r.is_err());
    }

    #[test]
    fn rule_fingerprint_is_deterministic() {
        let r1 = mk_rule(
            "r",
            PolicyEffect::Allow,
            RuleSelector::Role {
                role: Role::Developer,
            },
        );
        let r2 = mk_rule(
            "r",
            PolicyEffect::Allow,
            RuleSelector::Role {
                role: Role::Developer,
            },
        );
        assert_eq!(r1.fingerprint(), r2.fingerprint());
    }

    #[test]
    fn rule_fingerprint_changes_with_priority() {
        let r1 = mk_rule("r", PolicyEffect::Allow, RuleSelector::Any);
        let r2 = mk_rule("r", PolicyEffect::Allow, RuleSelector::Any).with_priority(5);
        assert_ne!(r1.fingerprint(), r2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Query
    // ---------------------------------------------------------------

    #[test]
    fn query_new_validates() {
        assert!(PolicyQuery::new("m", Role::Developer, ProviderKind::Cloud).is_ok());
    }

    #[test]
    fn query_rejects_empty_id() {
        assert!(PolicyQuery::new("", Role::Developer, ProviderKind::Cloud).is_err());
    }

    #[test]
    fn query_fingerprint_is_deterministic() {
        let q1 = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let q2 = mk_query("m", Role::Developer, ProviderKind::Cloud);
        assert_eq!(q1.fingerprint(), q2.fingerprint());
    }

    #[test]
    fn query_with_capability_clamps() {
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud)
            .with_capability(Capability::Coding, 5.0)
            .unwrap();
        assert_eq!(*q.capability_scores.get(&Capability::Coding).unwrap(), 1.0);
    }

    // ---------------------------------------------------------------
    // Engine: basic
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn engine_new_works() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        assert_eq!(e.rule_count().await, 0);
    }

    #[tokio::test]
    async fn engine_register_and_list() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("r1", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        assert_eq!(e.rule_count().await, 1);
        assert!(e.get_rule("r1").await.is_some());
    }

    #[tokio::test]
    async fn engine_register_replaces() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("r1", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.register(mk_rule("r1", PolicyEffect::Deny, RuleSelector::Any))
            .await
            .unwrap();
        assert_eq!(e.rule_count().await, 1);
        assert_eq!(e.get_rule("r1").await.unwrap().effect, PolicyEffect::Deny);
    }

    #[tokio::test]
    async fn engine_unregister() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("r1", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        assert!(e.unregister("r1").await);
        assert_eq!(e.rule_count().await, 0);
    }

    #[tokio::test]
    async fn engine_bounded() {
        let cfg = PolicyEngineConfig::default().with_max_rules(2);
        let e = PolicyEngine::new(cfg).unwrap();
        e.register(mk_rule("r1", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.register(mk_rule("r2", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        assert!(e
            .register(mk_rule("r3", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn engine_disable_rule() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("r1", PolicyEffect::Deny, RuleSelector::Any))
            .await
            .unwrap();
        e.set_enabled("r1", false).await;
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        // Disabled rule should not apply; default deny-by-default wins.
        assert_eq!(d.outcome, DecisionOutcome::Deny);
        assert!(d.winning_rule.is_none());
    }

    // ---------------------------------------------------------------
    // Evaluation: deny by default
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn evaluate_default_deny() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Deny);
        assert!(d.winning_rule.is_none());
        assert!(d.reason.contains("default"));
    }

    #[tokio::test]
    async fn evaluate_default_allow() {
        let cfg = PolicyEngineConfig::default().with_default_effect(DefaultEffect::AllowByDefault);
        let e = PolicyEngine::new(cfg).unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Allow);
    }

    #[tokio::test]
    async fn evaluate_default_approval() {
        let cfg = PolicyEngineConfig::default()
            .with_default_effect(DefaultEffect::RequireApprovalByDefault);
        let e = PolicyEngine::new(cfg).unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        assert_eq!(d.outcome, DecisionOutcome::RequireApproval);
    }

    // ---------------------------------------------------------------
    // Evaluation: rule precedence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn deny_beats_allow() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("allow", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.register(mk_rule("deny", PolicyEffect::Deny, RuleSelector::Any))
            .await
            .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Deny);
        assert_eq!(d.winning_rule.as_deref(), Some("deny"));
    }

    #[tokio::test]
    async fn require_approval_beats_allow() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("allow", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.register(mk_rule(
            "approval",
            PolicyEffect::RequireApproval,
            RuleSelector::Any,
        ))
        .await
        .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        assert_eq!(d.outcome, DecisionOutcome::RequireApproval);
        assert_eq!(d.winning_rule.as_deref(), Some("approval"));
    }

    #[tokio::test]
    async fn priority_breaks_ties() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("low", PolicyEffect::Allow, RuleSelector::Any).with_priority(1))
            .await
            .unwrap();
        e.register(mk_rule("high", PolicyEffect::Allow, RuleSelector::Any).with_priority(5))
            .await
            .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        assert_eq!(d.winning_rule.as_deref(), Some("high"));
    }

    #[tokio::test]
    async fn id_breaks_ties_alphabetically() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("b", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.register(mk_rule("a", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        assert_eq!(d.winning_rule.as_deref(), Some("a"));
    }

    // ---------------------------------------------------------------
    // Evaluation: selectors
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn evaluate_role_selector() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule(
            "allow-dev",
            PolicyEffect::Allow,
            RuleSelector::Role {
                role: Role::Developer,
            },
        ))
        .await
        .unwrap();
        // Developer gets allowed.
        let d = e
            .evaluate(&mk_query("m", Role::Developer, ProviderKind::Cloud))
            .await
            .unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Allow);
        // Critic gets denied by default.
        let d = e
            .evaluate(&mk_query("m", Role::Critic, ProviderKind::Cloud))
            .await
            .unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Deny);
    }

    #[tokio::test]
    async fn evaluate_provider_selector() {
        let e = PolicyEngine::new(
            PolicyEngineConfig::default().with_default_effect(DefaultEffect::AllowByDefault),
        )
        .unwrap();
        e.register(mk_rule(
            "no-local",
            PolicyEffect::Deny,
            RuleSelector::ProviderKind {
                kind: ProviderKind::Local,
            },
        ))
        .await
        .unwrap();
        let d = e
            .evaluate(&mk_query("m", Role::Developer, ProviderKind::Local))
            .await
            .unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Deny);
        let d = e
            .evaluate(&mk_query("m", Role::Developer, ProviderKind::Cloud))
            .await
            .unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Allow);
    }

    #[tokio::test]
    async fn evaluate_model_selector() {
        let e = PolicyEngine::new(
            PolicyEngineConfig::default().with_default_effect(DefaultEffect::AllowByDefault),
        )
        .unwrap();
        e.register(mk_rule(
            "no-gpt",
            PolicyEffect::Deny,
            RuleSelector::ModelId { id: "gpt-4".into() },
        ))
        .await
        .unwrap();
        let d = e
            .evaluate(&mk_query("gpt-4", Role::Developer, ProviderKind::Cloud))
            .await
            .unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Deny);
        let d = e
            .evaluate(&mk_query("claude", Role::Developer, ProviderKind::Cloud))
            .await
            .unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Allow);
    }

    #[tokio::test]
    async fn evaluate_secret_content_to_cloud() {
        use crate::model_fabric::DataClass;
        let e = PolicyEngine::new(
            PolicyEngineConfig::default().with_default_effect(DefaultEffect::AllowByDefault),
        )
        .unwrap();
        e.register(mk_rule(
            "no-secrets-to-cloud",
            PolicyEffect::Deny,
            RuleSelector::SecretContentToCloud,
        ))
        .await
        .unwrap();
        let secret =
            |kind| mk_query("m", Role::Developer, kind).with_content_class(DataClass::Secret);
        // Secrets to cloud/hybrid: denied.
        for kind in [ProviderKind::Cloud, ProviderKind::Hybrid] {
            let d = e.evaluate(&secret(kind)).await.unwrap();
            assert_eq!(d.outcome, DecisionOutcome::Deny, "kind: {kind:?}");
        }
        // Secrets to local/mock: allowed (selector does not match).
        for kind in [ProviderKind::Local, ProviderKind::Mock] {
            let d = e.evaluate(&secret(kind)).await.unwrap();
            assert_eq!(d.outcome, DecisionOutcome::Allow, "kind: {kind:?}");
        }
        // Non-secret content to cloud: allowed.
        let d = e
            .evaluate(
                &mk_query("m", Role::Developer, ProviderKind::Cloud)
                    .with_content_class(DataClass::Internal),
            )
            .await
            .unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Allow);
        // Unstated content class: never matches (documented fail-open
        // of the selector; the fabric hard filter is the enforcement).
        let d = e
            .evaluate(&mk_query("m", Role::Developer, ProviderKind::Cloud))
            .await
            .unwrap();
        assert_eq!(d.outcome, DecisionOutcome::Allow);
    }

    // ---------------------------------------------------------------
    // Evaluation: determinism
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn evaluate_is_deterministic() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("r1", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.register(mk_rule("r2", PolicyEffect::Deny, RuleSelector::Any))
            .await
            .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d1 = e.evaluate(&q).await.unwrap();
        let d2 = e.evaluate(&q).await.unwrap();
        assert_eq!(d1.content_hash, d2.content_hash);
        assert_eq!(d1.winning_rule, d2.winning_rule);
    }

    // ---------------------------------------------------------------
    // Convenience methods
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn is_allowed_convenience() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("r", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        assert!(e
            .is_allowed("m", Role::Developer, ProviderKind::Cloud, None)
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn requires_approval_convenience() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule(
            "r",
            PolicyEffect::RequireApproval,
            RuleSelector::Any,
        ))
        .await
        .unwrap();
        assert!(e
            .requires_approval("m", Role::Developer, ProviderKind::Cloud, None)
            .await
            .unwrap());
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn engine_bound_requires_query_mission() {
        let e = PolicyEngine::new(PolicyEngineConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        assert!(e.evaluate(&q).await.is_err());
    }

    #[tokio::test]
    async fn engine_bound_accepts_matching_query() {
        let e = PolicyEngine::new(PolicyEngineConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud).with_mission("m1");
        assert!(e.evaluate(&q).await.is_ok());
    }

    #[tokio::test]
    async fn engine_bound_rejects_mismatched_query() {
        let e = PolicyEngine::new(PolicyEngineConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud).with_mission("m2");
        assert!(e.evaluate(&q).await.is_err());
    }

    #[tokio::test]
    async fn engine_bound_rejects_unbound_rule() {
        let e = PolicyEngine::new(PolicyEngineConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let r = mk_rule("r", PolicyEffect::Allow, RuleSelector::Any);
        assert!(e.register(r).await.is_err());
    }

    #[tokio::test]
    async fn engine_bound_accepts_matching_rule() {
        let e = PolicyEngine::new(PolicyEngineConfig::default())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        let r = mk_rule("r", PolicyEffect::Allow, RuleSelector::Any).with_mission("m1");
        e.register(r).await.unwrap();
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn register_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![TicketCapability::read_file("**")]).await;
        let e = PolicyEngine::new(PolicyEngineConfig::default())
            .unwrap()
            .with_consumer(consumer);
        let r = mk_rule("r", PolicyEffect::Allow, RuleSelector::Any);
        assert!(e.register(r).await.is_err());
    }

    #[tokio::test]
    async fn register_allowed_with_capability() {
        let consumer = mk_consumer_with_caps(
            "m",
            vec![TicketCapability::run_command("policy register *")],
        )
        .await;
        let e = PolicyEngine::new(PolicyEngineConfig::default())
            .unwrap()
            .with_consumer(consumer);
        let r = mk_rule("r", PolicyEffect::Allow, RuleSelector::Any);
        e.register(r).await.unwrap();
    }

    #[tokio::test]
    async fn evaluate_refused_without_capability() {
        let consumer = mk_consumer_with_caps(
            "m",
            vec![TicketCapability::run_command("policy register *")],
        )
        .await;
        let e = PolicyEngine::new(PolicyEngineConfig::default())
            .unwrap()
            .with_consumer(consumer);
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        assert!(e.evaluate(&q).await.is_err());
    }

    // ---------------------------------------------------------------
    // History
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn history_records_evaluations() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        e.evaluate(&q).await.unwrap();
        e.evaluate(&q).await.unwrap();
        assert_eq!(e.history_len().await, 2);
    }

    #[tokio::test]
    async fn history_is_bounded() {
        let cfg = PolicyEngineConfig {
            max_history: 3,
            ..PolicyEngineConfig::default()
        };
        let e = PolicyEngine::new(cfg).unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        for _ in 0..10 {
            e.evaluate(&q).await.unwrap();
        }
        assert!(e.history_len().await <= 3);
    }

    #[tokio::test]
    async fn clear_history_works() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        e.evaluate(&q).await.unwrap();
        e.clear_history().await;
        assert_eq!(e.history_len().await, 0);
    }

    // ---------------------------------------------------------------
    // Stats
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn stats_track_evaluations() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("allow", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.register(mk_rule("deny", PolicyEffect::Deny, RuleSelector::Any))
            .await
            .unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        e.evaluate(&q).await.unwrap();
        let s = e.stats().await;
        assert_eq!(s.evaluations, 1);
        assert_eq!(s.denies, 1);
        assert_eq!(s.rules_total, 2);
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("policy.json");
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("r1", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.register(mk_rule("r2", PolicyEffect::Deny, RuleSelector::Any))
            .await
            .unwrap();
        e.save_to(&path).await.unwrap();

        let loaded = PolicyEngine::load(&path, PolicyEngineConfig::default())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.rule_count().await, 2);
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        let r = PolicyEngine::load(&path, PolicyEngineConfig::default())
            .await
            .unwrap();
        assert!(r.is_none());
    }

    #[tokio::test]
    async fn load_tampered_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("policy.json");
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        e.register(mk_rule("r1", PolicyEffect::Allow, RuleSelector::Any))
            .await
            .unwrap();
        e.save_to(&path).await.unwrap();
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["content_hash"] = serde_json::Value::String("0".repeat(64));
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(PolicyEngine::load(&path, PolicyEngineConfig::default())
            .await
            .is_err());
    }

    // ---------------------------------------------------------------
    // Decision verification
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn decision_verify_succeeds() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        assert!(d.verify().is_ok());
    }

    #[tokio::test]
    async fn decision_render_contains_essentials() {
        let e = PolicyEngine::new(PolicyEngineConfig::default()).unwrap();
        let q = mk_query("m", Role::Developer, ProviderKind::Cloud);
        let d = e.evaluate(&q).await.unwrap();
        let s = d.render();
        assert!(s.contains("policy decision"));
        assert!(s.contains("deny"));
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn is_valid_rule_id_works() {
        assert!(is_valid_rule_id("deny-local"));
        assert!(is_valid_rule_id("policy:1"));
        assert!(is_valid_rule_id("_private"));
        assert!(!is_valid_rule_id(""));
        assert!(!is_valid_rule_id("/etc/passwd"));
        assert!(!is_valid_rule_id("a b"));
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
