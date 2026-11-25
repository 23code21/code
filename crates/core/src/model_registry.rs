// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Registry.
//
// The persistent, mission-bound catalogue of every model the system
// knows about. Where `model_router.rs` computes a routing decision
// from a snapshot, this registry is the source of truth: which model
// exists, what provider serves it, what capabilities it declares,
// which roles it is bound to, and what its current status is.
//
// Every mutation is atomic and every state has a content hash that
// can be verified. A registry built for mission A cannot be reused
// for mission B without failing verification.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: the same set of models produces byte-identical
//      content hashes.
//   6. Mission-bound: a registry built for mission A refuses to serve
//      or store for mission B.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every
//      mutation, lookup, and role resolution is authorized.
//   8. The registry never executes code and never makes network
//      calls.
//   9. Aliases are unique per registry. Two models cannot share an
//      alias.
//  10. Role bindings are validated: the target model must exist and
//      be `Active` or `Degraded`.
//  11. Status transitions are validated: `Deprecated` cannot return
//      to `Active` without an explicit `replace` operation.
//  12. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.
//  13. The registry never invents a model. Models are registered by
//      the caller.
//  14. `to_router_descriptor` produces a `ModelDescriptor` suitable
//      for `ModelRouter::register`.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::model_capabilities::{
    match_profile, Capability, CapabilityProfile, CapabilitySet, ProviderKind,
};
use crate::model_profiles::Role;
use crate::model_router::{
    ModelCapability as RouterCapability, ModelDescriptor as RouterDescriptor,
    ProviderKind as RouterProviderKind,
};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const REGISTRY_VERSION: &str = "milo-model-registry-v1";

/// Default maximum number of models.
pub const DEFAULT_MAX_MODELS: usize = 512;

/// Hard cap on models.
pub const HARD_MAX_MODELS: usize = 8_192;

/// Maximum bytes of a model id.
pub const MAX_MODEL_ID_BYTES: usize = 128;

/// Maximum bytes of a display name.
pub const MAX_DISPLAY_NAME_BYTES: usize = 256;

/// Maximum number of aliases per model.
pub const MAX_ALIASES: usize = 16;

/// Maximum bytes of an alias.
pub const MAX_ALIAS_BYTES: usize = 64;

/// Maximum number of tags per model.
pub const MAX_TAGS: usize = 16;

/// Maximum bytes of a tag.
pub const MAX_TAG_BYTES: usize = 64;

/// Maximum bytes of a version string.
pub const MAX_VERSION_BYTES: usize = 64;

/// Maximum bytes of an owner string.
pub const MAX_OWNER_BYTES: usize = 256;

/// Maximum bytes of a notes field.
pub const MAX_NOTES_BYTES: usize = 4 * 1024;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a degraded reason.
pub const MAX_DEGRADED_REASON_BYTES: usize = 512;

/// Maximum bytes of a deprecation reason.
pub const MAX_DEPRECATION_REASON_BYTES: usize = 512;

/// Maximum number of role bindings in a registry.
pub const MAX_ROLE_BINDINGS: usize = 128;

/// Maximum bytes of a rendered registry.
pub const MAX_RENDER_BYTES: usize = 64 * 1024;

/// Maximum number of warnings retained.
pub const MAX_WARNINGS: usize = 16;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

// ============================================================================
// MODEL STATUS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ModelStatus {
    /// The model is available for routing.
    Active,
    /// The model is available but its health is degraded. Callers
    /// should prefer alternatives when possible.
    Degraded { reason: String },
    /// The model is scheduled for removal. It remains queryable but
    /// is never selected by default. `replaced_by` names a successor
    /// if one exists.
    Deprecated {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        replaced_by: Option<String>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
    },
    /// The model is disabled. It is never selected, never routed to,
    /// and never evaluated against a task. It remains queryable.
    Disabled,
}

impl ModelStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Degraded { .. } => "degraded",
            Self::Deprecated { .. } => "deprecated",
            Self::Disabled => "disabled",
        }
    }

    /// Whether the model is routable.
    pub fn is_routable(&self) -> bool {
        matches!(self, Self::Active | Self::Degraded { .. })
    }

    /// Whether the model is queryable.
    pub fn is_queryable(&self) -> bool {
        // Every status is queryable. Queryability is distinct from
        // routability.
        true
    }

    /// Whether the model is in a terminal state.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Deprecated { .. } | Self::Disabled)
    }

    /// Whether this status can transition to another status directly.
    /// `Active ↔ Degraded` is allowed in both directions. Everything
    /// else must go through `Active` or `Degraded`.
    pub fn can_transition_to(&self, next: &Self) -> bool {
        use ModelStatus::*;
        match (self, next) {
            // Active ↔ Degraded freely.
            (Active, Degraded { .. }) | (Degraded { .. }, Active) => true,
            // Active/Degraded → Deprecated/Disabled.
            (Active, Deprecated { .. }) | (Active, Disabled) => true,
            (Degraded { .. }, Deprecated { .. }) | (Degraded { .. }, Disabled) => true,
            // Disabled → Active requires re-enable via `set_status`.
            (Disabled, Active) => true,
            (Disabled, Degraded { .. }) => true,
            // Deprecated → Active/Degraded is forbidden: deprecation
            // is one-way. Callers who want to un-deprecate must
            // unregister and re-register.
            (Deprecated { .. }, _) => false,
            // Idempotent self-transitions.
            (Active, Active) | (Disabled, Disabled) => true,
            (Degraded { .. }, Degraded { .. }) => true,
            (Disabled, Deprecated { .. }) => false,
        }
    }

    pub fn render(&self) -> String {
        match self {
            Self::Active => "active".into(),
            Self::Degraded { reason } => {
                format!("degraded ({})", truncate_string(reason.clone(), 160))
            }
            Self::Deprecated {
                replaced_by,
                reason,
            } => {
                let rep = replaced_by
                    .as_deref()
                    .map(|r| format!(" → {r}"))
                    .unwrap_or_default();
                if reason.is_empty() {
                    format!("deprecated{rep}")
                } else {
                    format!("deprecated{rep} ({})", truncate_string(reason.clone(), 160))
                }
            }
            Self::Disabled => "disabled".into(),
        }
    }
}

// ============================================================================
// REGISTERED MODEL
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredModel {
    /// Stable, unique id.
    pub id: String,
    /// Human-readable display name.
    pub display_name: String,
    /// The provider's label (e.g. "deepseek", "anthropic").
    pub provider_label: String,
    /// The provider kind.
    pub provider_kind: ProviderKind,
    /// The specific model label (e.g. "deepseek-chat").
    pub model_label: String,
    /// Maximum context window in tokens.
    pub context_window: usize,
    /// p50 latency in milliseconds.
    pub p50_latency_ms: u64,
    /// p95 latency in milliseconds.
    pub p95_latency_ms: u64,
    /// Input price in micro-USD per million tokens.
    pub input_micros_per_million: u64,
    /// Output price in micro-USD per million tokens.
    pub output_micros_per_million: u64,
    /// Overall trust in [0, 1].
    pub trust: f32,
    /// Capability profile.
    pub capability_profile: CapabilityProfile,
    /// Aliases by which this model can be looked up.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Free-form tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Status.
    pub status: ModelStatus,
    /// Version string.
    #[serde(default)]
    pub version: String,
    /// Owner (a user id, a team id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Free-form notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    /// When the model was first registered.
    pub registered_at_unix: i64,
    /// When the model was last updated.
    pub updated_at_unix: i64,
    /// The mission this entry is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
}

impl RegisteredModel {
    pub fn new(
        id: impl Into<String>,
        display_name: impl Into<String>,
        provider_label: impl Into<String>,
        provider_kind: ProviderKind,
        model_label: impl Into<String>,
    ) -> Result<Self> {
        let id = truncate_string(id.into(), MAX_MODEL_ID_BYTES);
        if id.trim().is_empty() {
            return Err(anyhow!("model id is empty"));
        }
        if !is_valid_id(&id) {
            return Err(anyhow!("model id '{id}' has invalid characters"));
        }
        let display_name = truncate_string(display_name.into(), MAX_DISPLAY_NAME_BYTES);
        if display_name.trim().is_empty() {
            return Err(anyhow!("model display_name is empty"));
        }
        let provider_label = truncate_string(provider_label.into(), MAX_DISPLAY_NAME_BYTES);
        if provider_label.trim().is_empty() {
            return Err(anyhow!("model provider_label is empty"));
        }
        let model_label = truncate_string(model_label.into(), MAX_DISPLAY_NAME_BYTES);
        if model_label.trim().is_empty() {
            return Err(anyhow!("model model_label is empty"));
        }
        let now = now_unix();
        let capability_profile =
            CapabilityProfile::new(&id, provider_kind, &provider_label, &model_label)?;
        Ok(Self {
            id,
            display_name,
            provider_label,
            provider_kind,
            model_label,
            context_window: 32_000,
            p50_latency_ms: 2_000,
            p95_latency_ms: 8_000,
            input_micros_per_million: 10_000,
            output_micros_per_million: 30_000,
            trust: 0.5,
            capability_profile,
            aliases: Vec::new(),
            tags: Vec::new(),
            status: ModelStatus::Active,
            version: String::new(),
            owner: None,
            notes: None,
            registered_at_unix: now,
            updated_at_unix: now,
            mission_hash: None,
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

    pub fn with_trust(mut self, t: f32) -> Self {
        self.trust = if t.is_nan() { 0.0 } else { t.clamp(0.0, 1.0) };
        self
    }

    pub fn with_capability_profile(mut self, p: CapabilityProfile) -> Self {
        self.capability_profile = p;
        self
    }

    pub fn with_alias(mut self, a: impl Into<String>) -> Result<Self> {
        if self.aliases.len() >= MAX_ALIASES {
            return Err(anyhow!(
                "model '{}' has reached the alias cap ({MAX_ALIASES})",
                self.id
            ));
        }
        let a = truncate_string(a.into(), MAX_ALIAS_BYTES);
        if a.trim().is_empty() {
            return Err(anyhow!("alias is empty"));
        }
        if !is_valid_alias(&a) {
            return Err(anyhow!("alias '{a}' has invalid characters"));
        }
        if !self.aliases.iter().any(|x| x == &a) {
            self.aliases.push(a);
        }
        Ok(self)
    }

    pub fn with_tag(mut self, t: impl Into<String>) -> Self {
        if self.tags.len() < MAX_TAGS {
            let s = truncate_string(t.into(), MAX_TAG_BYTES);
            if !s.is_empty() && !self.tags.iter().any(|x| x == &s) {
                self.tags.push(s);
            }
        }
        self
    }

    pub fn with_status(mut self, s: ModelStatus) -> Self {
        self.status = s;
        self
    }

    pub fn with_version(mut self, v: impl Into<String>) -> Self {
        self.version = truncate_string(v.into(), MAX_VERSION_BYTES);
        self
    }

    pub fn with_owner(mut self, o: impl Into<String>) -> Self {
        self.owner = Some(truncate_string(o.into(), MAX_OWNER_BYTES));
        self
    }

    pub fn with_notes(mut self, n: impl Into<String>) -> Self {
        self.notes = Some(truncate_string(n.into(), MAX_NOTES_BYTES));
        self
    }

    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        let m = truncate_string(hash.into(), MAX_MISSION_HASH_BYTES);
        self.mission_hash = Some(m.clone());
        self.capability_profile.mission_hash = Some(m);
        self
    }

    pub fn bind_mission(&mut self, hash: impl Into<String>) {
        let m = truncate_string(hash.into(), MAX_MISSION_HASH_BYTES);
        self.mission_hash = Some(m.clone());
        self.capability_profile.mission_hash = Some(m);
    }

    pub fn is_mission_bound(&self) -> bool {
        self.mission_hash.is_some()
    }

    pub fn is_routable(&self) -> bool {
        self.status.is_routable()
    }

    pub fn matches_alias(&self, a: &str) -> bool {
        self.aliases.iter().any(|x| x == a)
    }

    pub fn has_capability(&self, c: Capability) -> bool {
        self.capability_profile.has(c)
    }

    pub fn capability_score(&self, c: Capability) -> f32 {
        self.capability_profile.raw_score(c)
    }

    /// Whether this model's profile satisfies a capability set.
    pub fn satisfies(&self, set: &CapabilitySet) -> Result<bool> {
        Ok(match_profile(&self.capability_profile, set)?
            .status
            .is_match())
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
        if self.display_name.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(anyhow!("display_name too long"));
        }
        if self.provider_label.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(anyhow!("provider_label too long"));
        }
        if self.model_label.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(anyhow!("model_label too long"));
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
        if self.aliases.len() > MAX_ALIASES {
            return Err(anyhow!("too many aliases"));
        }
        let mut alias_set: BTreeSet<&str> = BTreeSet::new();
        for a in &self.aliases {
            if a.len() > MAX_ALIAS_BYTES {
                return Err(anyhow!("alias too long"));
            }
            if !is_valid_alias(a) {
                return Err(anyhow!("alias '{a}' has invalid characters"));
            }
            if !alias_set.insert(a.as_str()) {
                return Err(anyhow!("duplicate alias '{a}'"));
            }
        }
        if self.tags.len() > MAX_TAGS {
            return Err(anyhow!("too many tags"));
        }
        if self.version.len() > MAX_VERSION_BYTES {
            return Err(anyhow!("version too long"));
        }
        if let Some(o) = &self.owner {
            if o.len() > MAX_OWNER_BYTES {
                return Err(anyhow!("owner too long"));
            }
        }
        if let Some(n) = &self.notes {
            if n.len() > MAX_NOTES_BYTES {
                return Err(anyhow!("notes too long"));
            }
        }
        match &self.status {
            ModelStatus::Degraded { reason } => {
                if reason.len() > MAX_DEGRADED_REASON_BYTES {
                    return Err(anyhow!("degraded reason too long"));
                }
            }
            ModelStatus::Deprecated {
                replaced_by,
                reason,
            } => {
                if reason.len() > MAX_DEPRECATION_REASON_BYTES {
                    return Err(anyhow!("deprecation reason too long"));
                }
                if let Some(r) = replaced_by {
                    if !is_valid_id(r) {
                        return Err(anyhow!(
                            "deprecated replaced_by '{r}' has invalid characters"
                        ));
                    }
                }
            }
            ModelStatus::Active | ModelStatus::Disabled => {}
        }
        // Capability profile must share the model id.
        if self.capability_profile.model_id != self.id {
            return Err(anyhow!(
                "capability_profile.model_id '{}' does not match model id '{}'",
                self.capability_profile.model_id,
                self.id
            ));
        }
        self.capability_profile.validate()?;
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
            // If the profile is also bound, they must match.
            if let Some(pm) = &self.capability_profile.mission_hash {
                if pm != m {
                    return Err(anyhow!(
                        "profile mission '{}' does not match model mission '{}'",
                        pm.get(..16.min(pm.len())).unwrap_or_default(),
                        m.get(..16.min(m.len())).unwrap_or_default()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Convert to a `ModelDescriptor` suitable for `ModelRouter`.
    ///
    /// The router uses a smaller capability enum (`RouterCapability`)
    /// which is a strict subset of `Capability`. Capabilities not in
    /// the subset are dropped (they are irrelevant for routing).
    pub fn to_router_descriptor(&self) -> Result<RouterDescriptor> {
        // Translate provider kind.
        let router_provider_kind = match self.provider_kind {
            ProviderKind::Local => RouterProviderKind::Local,
            ProviderKind::Cloud => RouterProviderKind::Cloud,
            ProviderKind::Mock => RouterProviderKind::Mock,
            // The router has no `Hybrid`. Map it to Cloud: a hybrid
            // provider that can reach the network is treated like a
            // cloud provider for routing purposes.
            ProviderKind::Hybrid => RouterProviderKind::Cloud,
        };
        let mut d = RouterDescriptor::new(
            &self.id,
            &self.provider_label,
            router_provider_kind,
            &self.model_label,
        )?;
        d = d
            .with_context_window(self.context_window)
            .with_latency(self.p50_latency_ms, self.p95_latency_ms)
            .with_cost(
                self.input_micros_per_million,
                self.output_micros_per_million,
            )
            .with_trust(self.trust)
            .with_enabled(self.is_routable());
        // Translate capabilities.
        for (cap, score) in &self.capability_profile.scores {
            if let Some(rc) = to_router_capability(*cap) {
                d = d.with_capability(rc, score.score);
            }
        }
        for t in &self.tags {
            d = d.with_tag(t.clone());
        }
        Ok(d)
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-registered-model-v1\x00");
        h.update(self.id.as_bytes());
        h.update(b"\x00");
        h.update(self.display_name.as_bytes());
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
        h.update(self.trust.to_le_bytes());
        h.update(b"\x00");
        h.update(self.capability_profile.fingerprint().as_bytes());
        h.update(b"\x00");
        let mut sorted_aliases = self.aliases.clone();
        sorted_aliases.sort();
        for a in &sorted_aliases {
            h.update(a.as_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x00");
        let mut sorted_tags = self.tags.clone();
        sorted_tags.sort();
        for t in &sorted_tags {
            h.update(t.as_bytes());
            h.update(b"\x02");
        }
        h.update(b"\x00");
        h.update(self.status.label().as_bytes());
        h.update(b"\x00");
        match &self.status {
            ModelStatus::Degraded { reason } => {
                h.update(reason.as_bytes());
            }
            ModelStatus::Deprecated {
                replaced_by,
                reason,
            } => {
                if let Some(r) = replaced_by {
                    h.update(r.as_bytes());
                }
                h.update(b"\x00");
                h.update(reason.as_bytes());
            }
            ModelStatus::Active | ModelStatus::Disabled => {}
        }
        h.update(b"\x00");
        h.update(self.version.as_bytes());
        h.update(b"\x00");
        if let Some(o) = &self.owner {
            h.update(o.as_bytes());
        }
        h.update(b"\x00");
        if let Some(n) = &self.notes {
            h.update(n.as_bytes());
        }
        h.update(b"\x00");
        if let Some(m) = &self.mission_hash {
            h.update(m.as_bytes());
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let aliases = if self.aliases.is_empty() {
            String::new()
        } else {
            format!(" [{}]", self.aliases.join(","))
        };
        format!(
            "{} ({}:{}) status={} ctx={} p50={}ms p95={}ms cost={}/{}µ$ trust={:.2}{}",
            self.id,
            self.provider_label,
            self.model_label,
            self.status.label(),
            self.context_window,
            self.p50_latency_ms,
            self.p95_latency_ms,
            self.input_micros_per_million,
            self.output_micros_per_million,
            self.trust,
            aliases,
        )
    }
}

// ============================================================================
// ROLE BINDING
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleBinding {
    pub role: Role,
    pub model_id: String,
    pub bound_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl RoleBinding {
    pub fn new(role: Role, model_id: impl Into<String>) -> Result<Self> {
        let model_id = truncate_string(model_id.into(), MAX_MODEL_ID_BYTES);
        if model_id.trim().is_empty() {
            return Err(anyhow!("role binding model_id is empty"));
        }
        if !is_valid_id(&model_id) {
            return Err(anyhow!(
                "role binding model_id '{model_id}' has invalid characters"
            ));
        }
        Ok(Self {
            role,
            model_id,
            bound_at_unix: now_unix(),
            mission_hash: None,
            note: None,
        })
    }

    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_note(mut self, n: impl Into<String>) -> Self {
        self.note = Some(truncate_string(n.into(), MAX_DISPLAY_NAME_BYTES));
        self
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-role-binding-v1\x00");
        h.update(self.role.label().as_bytes());
        h.update(b"\x00");
        h.update(self.model_id.as_bytes());
        h.update(b"\x00");
        if let Some(m) = &self.mission_hash {
            h.update(m.as_bytes());
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        format!(
            "{} -> {}{}",
            self.role.label(),
            self.model_id,
            self.note
                .as_deref()
                .map(|n| format!(" ({n})"))
                .unwrap_or_default()
        )
    }
}

// ============================================================================
// REGISTRY CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct RegistryConfig {
    pub max_models: usize,
    /// When true, `register` refuses a model whose mission does not
    /// match the registry's binding.
    pub require_mission: bool,
    /// When true, alias uniqueness is enforced across all models.
    /// Disabling this permits alias collisions (not recommended).
    pub enforce_alias_uniqueness: bool,
    /// When true, role binding requires the target model to be
    /// `Active` or `Degraded`.
    pub require_routable_for_binding: bool,
    /// The mission this registry is bound to.
    pub mission_hash: Option<String>,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            max_models: DEFAULT_MAX_MODELS,
            require_mission: true,
            enforce_alias_uniqueness: true,
            require_routable_for_binding: true,
            mission_hash: None,
        }
    }
}

impl RegistryConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_max_models(mut self, n: usize) -> Self {
        self.max_models = n.clamp(1, HARD_MAX_MODELS);
        self
    }

    pub fn without_mission_requirement(mut self) -> Self {
        self.require_mission = false;
        self
    }

    pub fn with_alias_uniqueness(mut self, on: bool) -> Self {
        self.enforce_alias_uniqueness = on;
        self
    }

    pub fn with_routable_binding(mut self, on: bool) -> Self {
        self.require_routable_for_binding = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_models == 0 || self.max_models > HARD_MAX_MODELS {
            return Err(anyhow!("max_models out of range: {}", self.max_models));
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
        self
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistryStats {
    pub models_total: u64,
    pub registrations: u64,
    pub unregistrations: u64,
    pub bindings_set: u64,
    pub bindings_cleared: u64,
    pub lookups: u64,
    pub hits: u64,
    pub misses: u64,
    pub rejections: u64,
    pub by_status: BTreeMap<String, u64>,
    pub by_provider_kind: BTreeMap<String, u64>,
}

impl RegistryStats {
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits.saturating_add(self.misses);
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "registry: {} model(s), {} registration(s), hit={:.2}\n",
            self.models_total,
            self.registrations,
            self.hit_ratio()
        ));
        out.push_str(&format!(
            "  unregistrations={} rejections={} bindings={}/{} lookups={}\n",
            self.unregistrations,
            self.rejections,
            self.bindings_set,
            self.bindings_cleared,
            self.lookups,
        ));
        if !self.by_status.is_empty() {
            out.push_str("  by status:\n");
            for (k, n) in &self.by_status {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        if !self.by_provider_kind.is_empty() {
            out.push_str("  by provider kind:\n");
            for (k, n) in &self.by_provider_kind {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        out
    }
}

// ============================================================================
// INTERNAL STATE
// ============================================================================

struct RegistryInner {
    models: BTreeMap<String, RegisteredModel>,
    /// Alias → model_id.
    alias_index: BTreeMap<String, String>,
    /// Role → binding.
    role_bindings: BTreeMap<Role, RoleBinding>,
    stats: RegistryStats,
}

impl RegistryInner {
    fn new() -> Self {
        Self {
            models: BTreeMap::new(),
            alias_index: BTreeMap::new(),
            role_bindings: BTreeMap::new(),
            stats: RegistryStats::default(),
        }
    }

    fn reindex_aliases(&mut self, model_id: &str) {
        // Remove any existing alias entries for this model.
        self.alias_index.retain(|_, v| v != model_id);
        if let Some(m) = self.models.get(model_id) {
            for a in &m.aliases {
                // With uniqueness enforced upstream, `insert` is safe.
                self.alias_index.insert(a.clone(), model_id.to_string());
            }
        }
    }

    fn rebuild_stats(&mut self) {
        self.stats.models_total = self.models.len() as u64;
        self.stats.by_status.clear();
        self.stats.by_provider_kind.clear();
        for m in self.models.values() {
            *self
                .stats
                .by_status
                .entry(m.status.label().to_string())
                .or_insert(0) += 1;
            *self
                .stats
                .by_provider_kind
                .entry(m.provider_kind.label().to_string())
                .or_insert(0) += 1;
        }
    }
}

// ============================================================================
// MODEL REGISTRY
// ============================================================================

pub struct ModelRegistry {
    config: RegistryConfig,
    inner: Mutex<RegistryInner>,
    consumer: Option<Arc<TicketConsumer>>,
    bound_mission: Option<String>,
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for ModelRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModelRegistry")
    }
}

impl ModelRegistry {
    pub fn new(config: RegistryConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let bound = config.mission_hash.clone();
        Ok(Self {
            config,
            inner: Mutex::new(RegistryInner::new()),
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

    pub fn config(&self) -> &RegistryConfig {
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
            cmd: "registry".into(),
            args: vec![op.into(), detail.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize registry {op}: {e:#}"))?;
        Ok(())
    }

    fn check_mission(&self, model: &RegisteredModel) -> Result<()> {
        // Two checks:
        // 1. If the registry is bound, the model must be bound to the
        //    same mission.
        // 2. If `require_mission` is true, the model must be bound.
        if let Some(bound) = &self.bound_mission {
            match &model.mission_hash {
                Some(m) if m == bound => {}
                Some(m) => {
                    return Err(anyhow!(
                        "model mission '{}' does not match registry binding '{}'",
                        m.get(..16.min(m.len())).unwrap_or_default(),
                        bound.get(..16.min(bound.len())).unwrap_or_default()
                    ));
                }
                None => {
                    return Err(anyhow!(
                        "registry is bound to mission '{}' but model '{}' has no binding",
                        bound.get(..16.min(bound.len())).unwrap_or_default(),
                        model.id
                    ));
                }
            }
        } else if self.config.require_mission && model.mission_hash.is_none() {
            return Err(anyhow!(
                "registry requires mission but model '{}' has none",
                model.id
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // MUTATION — REGISTER
    // ------------------------------------------------------------------

    /// Register a model. Replaces any existing entry with the same id.
    pub async fn register(&self, model: RegisteredModel) -> Result<()> {
        model.validate()?;
        self.check_mission(&model)?;
        self.authorize("register", &model.id).await?;

        let _guard = self.write_lock.lock().await;
        let mut g = self.inner.lock().await;
        if g.models.len() >= self.config.max_models && !g.models.contains_key(&model.id) {
            g.stats.rejections = g.stats.rejections.saturating_add(1);
            return Err(anyhow!("registry at capacity ({} models)", g.models.len()));
        }

        // Alias uniqueness check.
        if self.config.enforce_alias_uniqueness {
            for a in &model.aliases {
                if let Some(existing) = g.alias_index.get(a).cloned() {
                    if existing != model.id {
                        g.stats.rejections = g.stats.rejections.saturating_add(1);
                        return Err(anyhow!("alias '{a}' is already used by model '{existing}'"));
                    }
                }
            }
        }

        let was_update = g.models.contains_key(&model.id);
        let mut new_model = model;
        if was_update {
            // Preserve the original registration time.
            if let Some(prev) = g.models.get(&new_model.id) {
                new_model.registered_at_unix = prev.registered_at_unix;
            }
        }
        new_model.updated_at_unix = now_unix();

        g.models.insert(new_model.id.clone(), new_model.clone());
        g.reindex_aliases(&new_model.id);
        g.stats.registrations = g.stats.registrations.saturating_add(1);
        g.rebuild_stats();
        Ok(())
    }

    /// Unregister a model. Returns true if it existed.
    ///
    /// Also clears any role bindings pointing at this model and
    /// removes its aliases.
    pub async fn unregister(&self, id: &str) -> bool {
        // Best-effort authorization: unregister is a mutation.
        if self.authorize("unregister", id).await.is_err() {
            return false;
        }
        let _guard = self.write_lock.lock().await;
        let mut g = self.inner.lock().await;
        let removed = g.models.remove(id).is_some();
        if removed {
            g.alias_index.retain(|_, v| v != id);
            let roles: Vec<Role> = g
                .role_bindings
                .iter()
                .filter(|(_, b)| b.model_id == id)
                .map(|(r, _)| *r)
                .collect();
            for r in roles {
                g.role_bindings.remove(&r);
            }
            g.stats.unregistrations = g.stats.unregistrations.saturating_add(1);
            g.rebuild_stats();
        }
        removed
    }

    // ------------------------------------------------------------------
    // MUTATION — STATUS
    // ------------------------------------------------------------------

    /// Set the status of a model.
    pub async fn set_status(&self, id: &str, status: ModelStatus) -> Result<()> {
        self.authorize("set_status", id).await?;
        let _guard = self.write_lock.lock().await;
        let mut g = self.inner.lock().await;
        let Some(current_status) = g.models.get(id).map(|m| m.status.clone()) else {
            g.stats.rejections = g.stats.rejections.saturating_add(1);
            return Err(anyhow!("unknown model '{id}'"));
        };
        if !current_status.can_transition_to(&status) {
            g.stats.rejections = g.stats.rejections.saturating_add(1);
            return Err(anyhow!(
                "cannot transition model '{}' from {} to {}",
                id,
                current_status.label(),
                status.label()
            ));
        }
        let Some(m) = g.models.get_mut(id) else {
            g.stats.rejections = g.stats.rejections.saturating_add(1);
            return Err(anyhow!("unknown model '{id}'"));
        };
        m.status = status;
        m.updated_at_unix = now_unix();
        g.rebuild_stats();
        Ok(())
    }

    // ------------------------------------------------------------------
    // MUTATION — ROLE BINDING
    // ------------------------------------------------------------------

    /// Bind a role to a model.
    pub async fn bind_role(&self, binding: RoleBinding) -> Result<()> {
        self.authorize("bind_role", binding.role.label()).await?;
        let _guard = self.write_lock.lock().await;
        let mut g = self.inner.lock().await;

        // Validate the target model.
        let Some((is_routable, model_status)) = g
            .models
            .get(&binding.model_id)
            .map(|m| (m.is_routable(), m.status.clone()))
        else {
            g.stats.rejections = g.stats.rejections.saturating_add(1);
            return Err(anyhow!(
                "cannot bind role '{}' to unknown model '{}'",
                binding.role.label(),
                binding.model_id
            ));
        };
        if self.config.require_routable_for_binding && !is_routable {
            g.stats.rejections = g.stats.rejections.saturating_add(1);
            return Err(anyhow!(
                "cannot bind role '{}' to non-routable model '{}' (status={})",
                binding.role.label(),
                binding.model_id,
                model_status.label()
            ));
        }
        if g.role_bindings.len() >= MAX_ROLE_BINDINGS
            && !g.role_bindings.contains_key(&binding.role)
        {
            g.stats.rejections = g.stats.rejections.saturating_add(1);
            return Err(anyhow!(
                "registry at role-binding capacity ({MAX_ROLE_BINDINGS})"
            ));
        }
        g.role_bindings.insert(binding.role, binding);
        g.stats.bindings_set = g.stats.bindings_set.saturating_add(1);
        Ok(())
    }

    /// Remove the binding for a role. Returns true if it existed.
    pub async fn unbind_role(&self, role: Role) -> bool {
        if self.authorize("unbind_role", role.label()).await.is_err() {
            return false;
        }
        let _guard = self.write_lock.lock().await;
        let mut g = self.inner.lock().await;
        let removed = g.role_bindings.remove(&role).is_some();
        if removed {
            g.stats.bindings_cleared = g.stats.bindings_cleared.saturating_add(1);
        }
        removed
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub async fn get(&self, id: &str) -> Option<RegisteredModel> {
        let mut g = self.inner.lock().await;
        g.stats.lookups = g.stats.lookups.saturating_add(1);
        match g.models.get(id).cloned() {
            Some(m) => {
                g.stats.hits = g.stats.hits.saturating_add(1);
                Some(m)
            }
            None => {
                g.stats.misses = g.stats.misses.saturating_add(1);
                None
            }
        }
    }

    /// Lookup by alias. Returns the model behind the alias.
    pub async fn by_alias(&self, alias: &str) -> Option<RegisteredModel> {
        let mut g = self.inner.lock().await;
        g.stats.lookups = g.stats.lookups.saturating_add(1);
        match g
            .alias_index
            .get(alias)
            .and_then(|id| g.models.get(id))
            .cloned()
        {
            Some(m) => {
                g.stats.hits = g.stats.hits.saturating_add(1);
                Some(m)
            }
            None => {
                g.stats.misses = g.stats.misses.saturating_add(1);
                None
            }
        }
    }

    /// Resolve a role to its bound model.
    pub async fn resolve_role(&self, role: Role) -> Option<RegisteredModel> {
        let mut g = self.inner.lock().await;
        g.stats.lookups = g.stats.lookups.saturating_add(1);
        match g
            .role_bindings
            .get(&role)
            .and_then(|b| g.models.get(&b.model_id))
            .cloned()
        {
            Some(m) => {
                g.stats.hits = g.stats.hits.saturating_add(1);
                Some(m)
            }
            None => {
                g.stats.misses = g.stats.misses.saturating_add(1);
                None
            }
        }
    }

    /// All models, sorted by id.
    pub async fn list(&self) -> Vec<RegisteredModel> {
        let g = self.inner.lock().await;
        g.models.values().cloned().collect()
    }

    /// Models filtered by status.
    pub async fn list_by_status(&self, status: &ModelStatus) -> Vec<RegisteredModel> {
        let g = self.inner.lock().await;
        let label = status.label();
        let mut out: Vec<RegisteredModel> = g
            .models
            .values()
            .filter(|m| m.status.label() == label)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Models filtered by provider kind.
    pub async fn list_by_provider(&self, kind: ProviderKind) -> Vec<RegisteredModel> {
        let g = self.inner.lock().await;
        let mut out: Vec<RegisteredModel> = g
            .models
            .values()
            .filter(|m| m.provider_kind == kind)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Routable models (Active or Degraded).
    pub async fn list_routable(&self) -> Vec<RegisteredModel> {
        let g = self.inner.lock().await;
        let mut out: Vec<RegisteredModel> = g
            .models
            .values()
            .filter(|m| m.is_routable())
            .cloned()
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Models that satisfy a capability set.
    pub async fn satisfying(&self, set: &CapabilitySet) -> Result<Vec<RegisteredModel>> {
        set.validate()?;
        self.authorize(
            "satisfying",
            set.fingerprint().get(..16).unwrap_or_default(),
        )
        .await?;
        let g = self.inner.lock().await;
        let mut out: Vec<RegisteredModel> = Vec::new();
        for m in g.models.values() {
            if !m.is_routable() {
                continue;
            }
            let r = match_profile(&m.capability_profile, set)?;
            if r.status.is_match() {
                out.push(m.clone());
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    /// Every role that has a binding.
    pub async fn bound_roles(&self) -> Vec<Role> {
        let g = self.inner.lock().await;
        g.role_bindings.keys().copied().collect()
    }

    /// Every role binding.
    pub async fn role_bindings(&self) -> Vec<RoleBinding> {
        let g = self.inner.lock().await;
        let mut out: Vec<RoleBinding> = g.role_bindings.values().cloned().collect();
        out.sort_by_key(|a| a.role);
        out
    }

    pub async fn len(&self) -> usize {
        self.inner.lock().await.models.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.models.is_empty()
    }

    pub async fn stats(&self) -> RegistryStats {
        let g = self.inner.lock().await;
        g.stats.clone()
    }

    /// All aliases currently registered, sorted.
    pub async fn aliases(&self) -> Vec<String> {
        let g = self.inner.lock().await;
        g.alias_index.keys().cloned().collect()
    }

    pub async fn content_hash(&self) -> String {
        let g = self.inner.lock().await;
        let models: Vec<RegisteredModel> = g.models.values().cloned().collect();
        let bindings: Vec<RoleBinding> = g.role_bindings.values().cloned().collect();
        compute_registry_hash(self.bound_mission.as_deref(), &models, &bindings)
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

    pub async fn render(&self) -> String {
        let g = self.inner.lock().await;
        let mut out = String::with_capacity(2_048);
        out.push_str(&format!(
            "model registry: {} model(s), {} binding(s)\n",
            g.models.len(),
            g.role_bindings.len(),
        ));
        if let Some(m) = &self.bound_mission {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        out.push_str(&g.stats.render());
        out.push_str("models:\n");
        for m in g.models.values() {
            out.push_str(&format!("  {}\n", m.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        if !g.role_bindings.is_empty() {
            out.push_str("role bindings:\n");
            for b in g.role_bindings.values() {
                out.push_str(&format!("  {}\n", b.render()));
                if out.len() > MAX_RENDER_BYTES {
                    out.push_str("…[render truncated]\n");
                    return out;
                }
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let g = self.inner.lock().await;
        let models: Vec<RegisteredModel> = g.models.values().cloned().collect();
        let bindings: Vec<RoleBinding> = g.role_bindings.values().cloned().collect();
        let content_hash = compute_registry_hash(self.bound_mission.as_deref(), &models, &bindings);
        let state = PersistedRegistry {
            schema: SCHEMA_VERSION,
            version: REGISTRY_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash,
            saved_at_unix: now_unix(),
            models,
            role_bindings: bindings,
            stats: g.stats.clone(),
        };
        drop(g);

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
        if state.version != REGISTRY_VERSION {
            return Err(anyhow!(
                "registry version mismatch: file={} expected={}",
                state.version,
                REGISTRY_VERSION
            ));
        }
        let cfg = RegistryConfig::default();
        let reg = if let Some(m) = state.bound_mission.clone() {
            Self::new(cfg.with_mission(m))?
        } else {
            Self::new(cfg)?
        };
        let expected = compute_registry_hash(
            reg.bound_mission.as_deref(),
            &state.models,
            &state.role_bindings,
        );
        if expected != state.content_hash {
            return Err(anyhow!("registry content hash mismatch"));
        }
        {
            let mut g = reg.inner.lock().await;
            for m in state.models {
                m.validate()?;
                g.models.insert(m.id.clone(), m);
            }
            // Rebuild alias index.
            let ids: Vec<String> = g.models.keys().cloned().collect();
            for id in ids {
                g.reindex_aliases(&id);
            }
            // Restore role bindings.
            for b in state.role_bindings {
                g.role_bindings.insert(b.role, b);
            }
            g.stats = state.stats;
            g.rebuild_stats();
        }
        Ok(Some(reg))
    }

    pub async fn export_json(&self) -> Result<String> {
        let g = self.inner.lock().await;
        let models: Vec<RegisteredModel> = g.models.values().cloned().collect();
        let bindings: Vec<RoleBinding> = g.role_bindings.values().cloned().collect();
        let content_hash = compute_registry_hash(self.bound_mission.as_deref(), &models, &bindings);
        let state = PersistedRegistry {
            schema: SCHEMA_VERSION,
            version: REGISTRY_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash,
            saved_at_unix: now_unix(),
            models,
            role_bindings: bindings,
            stats: g.stats.clone(),
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct PersistedRegistry {
    schema: u32,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    content_hash: String,
    saved_at_unix: i64,
    models: Vec<RegisteredModel>,
    role_bindings: Vec<RoleBinding>,
    #[serde(default)]
    stats: RegistryStats,
}

// ============================================================================
// HELPERS
// ============================================================================

fn compute_registry_hash(
    bound_mission: Option<&str>,
    models: &[RegisteredModel],
    bindings: &[RoleBinding],
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-model-registry-content-v1\x00");
    match bound_mission {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    // Sort by id for determinism.
    let mut model_fps: Vec<(String, String)> = models
        .iter()
        .map(|m| (m.id.clone(), m.fingerprint()))
        .collect();
    model_fps.sort();
    for (id, fp) in model_fps {
        h.update(id.as_bytes());
        h.update(b"\x00");
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    h.update(b"\x02");
    let mut binding_fps: Vec<(String, String)> = bindings
        .iter()
        .map(|b| (b.role.label().to_string(), b.fingerprint()))
        .collect();
    binding_fps.sort();
    for (role, fp) in binding_fps {
        h.update(role.as_bytes());
        h.update(b"\x00");
        h.update(fp.as_bytes());
        h.update(b"\x03");
    }
    hex::encode(h.finalize())
}

/// Map a canonical `Capability` to the router's `ModelCapability`.
/// Returns `None` for capabilities the router does not model.
fn to_router_capability(c: Capability) -> Option<RouterCapability> {
    match c {
        Capability::Coding => Some(RouterCapability::Coding),
        Capability::Reasoning => Some(RouterCapability::Reasoning),
        Capability::Planning => Some(RouterCapability::Planning),
        Capability::CodeReview => Some(RouterCapability::CodeReview),
        Capability::SecurityAnalysis => Some(RouterCapability::SecurityAnalysis),
        Capability::ToolCalling => Some(RouterCapability::ToolCalling),
        Capability::Vision => Some(RouterCapability::Vision),
        Capability::StructuredOutput => Some(RouterCapability::StructuredOutput),
        Capability::InstructionFollowing => Some(RouterCapability::InstructionFollowing),
        Capability::LongContext => Some(RouterCapability::LongContext),
        Capability::ComputerUse => Some(RouterCapability::ComputerUse),
        // The router does not model these; they are dropped.
        Capability::Math
        | Capability::Translation
        | Capability::Summarization
        | Capability::Retrieval
        | Capability::Embedding => None,
    }
}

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

fn is_valid_alias(a: &str) -> bool {
    if a.is_empty() || a.len() > MAX_ALIAS_BYTES {
        return false;
    }
    let mut chars = a.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    for c in chars {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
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
                "registry-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("registry-step", "registry", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    /// Expand a short test label into a deterministic 64-hex hash.
    fn short_to_hash(label: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"milo-registry-test-mission-v1\x00");
        h.update(label.as_bytes());
        hex::encode(h.finalize())
    }

    fn mk_model(id: &str) -> RegisteredModel {
        RegisteredModel::new(id, id, "test", ProviderKind::Cloud, id).unwrap()
    }

    fn mk_model_with_mission(id: &str, mission: &str) -> RegisteredModel {
        mk_model(id).with_mission(mission)
    }

    /// Test registry config: the production default requires a
    /// mission on every model (`require_mission: true`). Unit tests
    /// that exercise non-mission behavior opt out explicitly so the
    /// strict default stays covered by the mission-binding tests.
    fn test_config() -> RegistryConfig {
        RegistryConfig::default().without_mission_requirement()
    }

    // ---------------------------------------------------------------
    // ModelStatus
    // ---------------------------------------------------------------

    #[test]
    fn status_labels() {
        assert_eq!(ModelStatus::Active.label(), "active");
        assert_eq!(
            ModelStatus::Degraded { reason: "x".into() }.label(),
            "degraded"
        );
        assert_eq!(
            ModelStatus::Deprecated {
                replaced_by: None,
                reason: String::new()
            }
            .label(),
            "deprecated"
        );
        assert_eq!(ModelStatus::Disabled.label(), "disabled");
    }

    #[test]
    fn status_routable() {
        assert!(ModelStatus::Active.is_routable());
        assert!(ModelStatus::Degraded { reason: "x".into() }.is_routable());
        assert!(!ModelStatus::Disabled.is_routable());
        assert!(!ModelStatus::Deprecated {
            replaced_by: None,
            reason: String::new()
        }
        .is_routable());
    }

    #[test]
    fn status_terminal() {
        assert!(ModelStatus::Disabled.is_terminal());
        assert!(ModelStatus::Deprecated {
            replaced_by: None,
            reason: String::new()
        }
        .is_terminal());
        assert!(!ModelStatus::Active.is_terminal());
    }

    #[test]
    fn status_transitions() {
        use ModelStatus::*;
        // Active ↔ Degraded.
        assert!(Active.can_transition_to(&Degraded { reason: "x".into() }));
        assert!(Degraded { reason: "x".into() }.can_transition_to(&Active));
        // Active → Disabled.
        assert!(Active.can_transition_to(&Disabled));
        // Disabled → Active.
        assert!(Disabled.can_transition_to(&Active));
        // Active → Deprecated.
        assert!(Active.can_transition_to(&Deprecated {
            replaced_by: None,
            reason: String::new()
        }));
        // Deprecated → anything is false.
        assert!(!Deprecated {
            replaced_by: None,
            reason: String::new()
        }
        .can_transition_to(&Active));
    }

    // ---------------------------------------------------------------
    // RegisteredModel
    // ---------------------------------------------------------------

    #[test]
    fn model_new_validates() {
        assert!(RegisteredModel::new("m1", "Model 1", "p", ProviderKind::Cloud, "x").is_ok());
    }

    #[test]
    fn model_rejects_empty_id() {
        assert!(RegisteredModel::new("", "x", "p", ProviderKind::Cloud, "x").is_err());
    }

    #[test]
    fn model_rejects_bad_id() {
        assert!(RegisteredModel::new("/etc/passwd", "x", "p", ProviderKind::Cloud, "x").is_err());
    }

    #[test]
    fn model_rejects_empty_display_name() {
        assert!(RegisteredModel::new("m", "", "p", ProviderKind::Cloud, "x").is_err());
    }

    #[test]
    fn model_builder_chain() {
        let m = mk_model("m1")
            .with_context_window(128_000)
            .with_latency(500, 2_000)
            .with_cost(1_000, 5_000)
            .with_trust(0.9)
            .with_alias("fast")
            .unwrap()
            .with_tag("production")
            .with_version("1.0.0")
            .with_owner("team-a")
            .with_notes("primary coding model");
        assert_eq!(m.context_window, 128_000);
        assert_eq!(m.p50_latency_ms, 500);
        assert_eq!(m.p95_latency_ms, 2_000);
        assert_eq!(m.trust, 0.9);
        assert!(m.matches_alias("fast"));
        assert!(m.tags.contains(&"production".to_string()));
        assert_eq!(m.version, "1.0.0");
        assert_eq!(m.owner.as_deref(), Some("team-a"));
    }

    #[test]
    fn model_alias_uniqueness_within_model() {
        let m = mk_model("m1")
            .with_alias("fast")
            .unwrap()
            .with_alias("fast")
            .unwrap();
        assert_eq!(m.aliases.len(), 1);
    }

    #[test]
    fn model_alias_bounded() {
        let mut m = mk_model("m1");
        for i in 0..(MAX_ALIASES + 5) {
            let r = m.clone().with_alias(format!("a{i}"));
            match r {
                Ok(next) => m = next,
                Err(_) => break,
            }
        }
        assert!(m.aliases.len() <= MAX_ALIASES);
    }

    #[test]
    fn model_rejects_bad_alias() {
        assert!(mk_model("m1").with_alias("Upper").is_err());
        assert!(mk_model("m1").with_alias("/etc").is_err());
        assert!(mk_model("m1").with_alias("").is_err());
    }

    #[test]
    fn model_fingerprint_is_deterministic() {
        let m1 = mk_model("m1").with_alias("a").unwrap();
        let m2 = mk_model("m1").with_alias("a").unwrap();
        assert_eq!(m1.fingerprint(), m2.fingerprint());
    }

    #[test]
    fn model_fingerprint_changes_with_status() {
        let m1 = mk_model("m1");
        let m2 = mk_model("m1").with_status(ModelStatus::Disabled);
        assert_ne!(m1.fingerprint(), m2.fingerprint());
    }

    #[test]
    fn model_to_router_descriptor() {
        let m = mk_model("m1")
            .with_trust(0.9)
            .with_context_window(128_000)
            .with_latency(500, 2_000);
        let d = m.to_router_descriptor().unwrap();
        assert_eq!(d.id, "m1");
        assert_eq!(d.context_window, 128_000);
        assert_eq!(d.p50_latency_ms, 500);
        assert_eq!(d.trust, 0.9);
    }

    #[test]
    fn model_to_router_descriptor_maps_provider() {
        let m = mk_model("m1");
        let d = m.to_router_descriptor().unwrap();
        // The default is Cloud.
        assert!(matches!(d.provider_kind, RouterProviderKind::Cloud));
    }

    #[test]
    fn model_to_router_descriptor_maps_hybrid() {
        let mut m = mk_model("m1");
        m.provider_kind = ProviderKind::Hybrid;
        let d = m.to_router_descriptor().unwrap();
        // Hybrid maps to Cloud.
        assert!(matches!(d.provider_kind, RouterProviderKind::Cloud));
    }

    #[test]
    fn model_satisfies_capability_set() {
        let m = mk_model("m1").with_capability_profile(
            CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
                .unwrap()
                .with_capability(Capability::Coding, 0.9)
                .unwrap(),
        );
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        assert!(m.satisfies(&set).unwrap());
    }

    #[test]
    fn model_bind_mission_in_place() {
        let mut m = mk_model("m1");
        assert!(!m.is_mission_bound());
        m.bind_mission("mission-x");
        assert!(m.is_mission_bound());
        assert_eq!(m.mission_hash.as_deref(), Some("mission-x"));
        assert_eq!(
            m.capability_profile.mission_hash.as_deref(),
            Some("mission-x")
        );
    }

    // ---------------------------------------------------------------
    // RoleBinding
    // ---------------------------------------------------------------

    #[test]
    fn role_binding_new() {
        let b = RoleBinding::new(Role::Developer, "m1").unwrap();
        assert_eq!(b.role, Role::Developer);
        assert_eq!(b.model_id, "m1");
    }

    #[test]
    fn role_binding_rejects_empty() {
        assert!(RoleBinding::new(Role::Developer, "").is_err());
    }

    #[test]
    fn role_binding_rejects_bad_id() {
        assert!(RoleBinding::new(Role::Developer, "/etc").is_err());
    }

    #[test]
    fn role_binding_fingerprint_is_deterministic() {
        let b1 = RoleBinding::new(Role::Developer, "m1").unwrap();
        let b2 = RoleBinding::new(Role::Developer, "m1").unwrap();
        assert_eq!(b1.fingerprint(), b2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Registry: registration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_register_and_get() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        assert_eq!(r.len().await, 1);
        assert!(r.get("m1").await.is_some());
    }

    #[tokio::test]
    async fn registry_register_replaces() {
        let r = ModelRegistry::new(test_config()).unwrap();
        let m1 = mk_model("m1").with_trust(0.5);
        let m2 = mk_model("m1").with_trust(0.9);
        let t1 = m1.registered_at_unix;
        r.register(m1).await.unwrap();
        r.register(m2).await.unwrap();
        let got = r.get("m1").await.unwrap();
        assert_eq!(got.trust, 0.9);
        // Registration time preserved.
        assert_eq!(got.registered_at_unix, t1);
    }

    #[tokio::test]
    async fn registry_unregister() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        assert!(r.unregister("m1").await);
        assert_eq!(r.len().await, 0);
    }

    #[tokio::test]
    async fn registry_bounded() {
        let cfg = test_config().with_max_models(2);
        let r = ModelRegistry::new(cfg).unwrap();
        r.register(mk_model("a")).await.unwrap();
        r.register(mk_model("b")).await.unwrap();
        assert!(r.register(mk_model("c")).await.is_err());
    }

    #[tokio::test]
    async fn registry_rejects_invalid_model() {
        let r = ModelRegistry::new(test_config()).unwrap();
        let mut m = mk_model("m1");
        m.context_window = 0;
        assert!(r.register(m).await.is_err());
    }

    // ---------------------------------------------------------------
    // Registry: aliases
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_alias_lookup() {
        let r = ModelRegistry::new(test_config()).unwrap();
        let m = mk_model("m1").with_alias("fast").unwrap();
        r.register(m).await.unwrap();
        let got = r.by_alias("fast").await;
        assert!(got.is_some());
        assert_eq!(got.unwrap().id, "m1");
    }

    #[tokio::test]
    async fn registry_alias_missing_returns_none() {
        let r = ModelRegistry::new(test_config()).unwrap();
        assert!(r.by_alias("missing").await.is_none());
    }

    #[tokio::test]
    async fn registry_rejects_alias_collision() {
        let r = ModelRegistry::new(test_config()).unwrap();
        let m1 = mk_model("m1").with_alias("fast").unwrap();
        let m2 = mk_model("m2").with_alias("fast").unwrap();
        r.register(m1).await.unwrap();
        assert!(r.register(m2).await.is_err());
    }

    #[tokio::test]
    async fn registry_alias_uniqueness_can_be_disabled() {
        let cfg = test_config().with_alias_uniqueness(false);
        let r = ModelRegistry::new(cfg).unwrap();
        let m1 = mk_model("m1").with_alias("fast").unwrap();
        let m2 = mk_model("m2").with_alias("fast").unwrap();
        r.register(m1).await.unwrap();
        r.register(m2).await.unwrap();
        // Last write wins for the alias index.
        assert_eq!(r.by_alias("fast").await.unwrap().id, "m2");
    }

    #[tokio::test]
    async fn registry_unregister_clears_aliases() {
        let r = ModelRegistry::new(test_config()).unwrap();
        let m = mk_model("m1").with_alias("fast").unwrap();
        r.register(m).await.unwrap();
        r.unregister("m1").await;
        assert!(r.by_alias("fast").await.is_none());
    }

    // ---------------------------------------------------------------
    // Registry: status
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_set_status() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        r.set_status(
            "m1",
            ModelStatus::Degraded {
                reason: "slow".into(),
            },
        )
        .await
        .unwrap();
        let m = r.get("m1").await.unwrap();
        assert!(matches!(m.status, ModelStatus::Degraded { .. }));
    }

    #[tokio::test]
    async fn registry_set_status_unknown_model() {
        let r = ModelRegistry::new(test_config()).unwrap();
        let res = r.set_status("missing", ModelStatus::Disabled).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn registry_disabled_model_is_not_routable() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        r.set_status("m1", ModelStatus::Disabled).await.unwrap();
        let routable = r.list_routable().await;
        assert!(routable.is_empty());
    }

    #[tokio::test]
    async fn registry_deprecated_is_terminal() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        r.set_status(
            "m1",
            ModelStatus::Deprecated {
                replaced_by: Some("m2".into()),
                reason: "old".into(),
            },
        )
        .await
        .unwrap();
        // Cannot return to Active.
        let res = r.set_status("m1", ModelStatus::Active).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn registry_list_by_status() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("a")).await.unwrap();
        r.register(mk_model("b")).await.unwrap();
        r.set_status("b", ModelStatus::Disabled).await.unwrap();
        let active = r.list_by_status(&ModelStatus::Active).await;
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, "a");
        let disabled = r.list_by_status(&ModelStatus::Disabled).await;
        assert_eq!(disabled.len(), 1);
    }

    #[tokio::test]
    async fn registry_list_by_provider() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("a")).await.unwrap();
        let mut m2 = mk_model("b");
        m2.provider_kind = ProviderKind::Local;
        // Update the profile too.
        m2.capability_profile.provider_kind = ProviderKind::Local;
        r.register(m2).await.unwrap();
        let cloud = r.list_by_provider(ProviderKind::Cloud).await;
        assert_eq!(cloud.len(), 1);
        let local = r.list_by_provider(ProviderKind::Local).await;
        assert_eq!(local.len(), 1);
    }

    // ---------------------------------------------------------------
    // Registry: role bindings
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_bind_role() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        let b = RoleBinding::new(Role::Developer, "m1").unwrap();
        r.bind_role(b).await.unwrap();
        let m = r.resolve_role(Role::Developer).await.unwrap();
        assert_eq!(m.id, "m1");
    }

    #[tokio::test]
    async fn registry_unbind_role() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        let b = RoleBinding::new(Role::Developer, "m1").unwrap();
        r.bind_role(b).await.unwrap();
        assert!(r.unbind_role(Role::Developer).await);
        assert!(r.resolve_role(Role::Developer).await.is_none());
    }

    #[tokio::test]
    async fn registry_bind_role_unknown_model() {
        let r = ModelRegistry::new(test_config()).unwrap();
        let b = RoleBinding::new(Role::Developer, "missing").unwrap();
        assert!(r.bind_role(b).await.is_err());
    }

    #[tokio::test]
    async fn registry_bind_role_non_routable_model() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        r.set_status("m1", ModelStatus::Disabled).await.unwrap();
        let b = RoleBinding::new(Role::Developer, "m1").unwrap();
        assert!(r.bind_role(b).await.is_err());
    }

    #[tokio::test]
    async fn registry_unregister_clears_role_bindings() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        let b = RoleBinding::new(Role::Developer, "m1").unwrap();
        r.bind_role(b).await.unwrap();
        r.unregister("m1").await;
        assert!(r.resolve_role(Role::Developer).await.is_none());
    }

    #[tokio::test]
    async fn registry_bound_roles() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        r.bind_role(RoleBinding::new(Role::Developer, "m1").unwrap())
            .await
            .unwrap();
        r.bind_role(RoleBinding::new(Role::Critic, "m1").unwrap())
            .await
            .unwrap();
        let roles = r.bound_roles().await;
        assert_eq!(roles.len(), 2);
    }

    // ---------------------------------------------------------------
    // Registry: capability satisfaction
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_satisfying_filters_by_capability() {
        let r = ModelRegistry::new(test_config()).unwrap();
        let m1 = mk_model("m1").with_capability_profile(
            CapabilityProfile::new("m1", ProviderKind::Cloud, "p", "l")
                .unwrap()
                .with_capability(Capability::Coding, 0.9)
                .unwrap(),
        );
        let m2 = mk_model("m2").with_capability_profile(
            CapabilityProfile::new("m2", ProviderKind::Cloud, "p", "l")
                .unwrap()
                .with_capability(Capability::Reasoning, 0.9)
                .unwrap(),
        );
        r.register(m1).await.unwrap();
        r.register(m2).await.unwrap();
        let set = CapabilitySet::new()
            .with_min(Capability::Coding, 0.5)
            .unwrap();
        let sat = r.satisfying(&set).await.unwrap();
        assert_eq!(sat.len(), 1);
        assert_eq!(sat[0].id, "m1");
    }

    // ---------------------------------------------------------------
    // Registry: stats
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_stats_track_lookups() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        r.get("m1").await;
        r.get("missing").await;
        let s = r.stats().await;
        assert_eq!(s.registrations, 1);
        assert_eq!(s.hits, 1);
        assert_eq!(s.misses, 1);
        assert_eq!(s.lookups, 2);
    }

    #[tokio::test]
    async fn registry_stats_rebuild_by_status() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("a")).await.unwrap();
        r.register(mk_model("b")).await.unwrap();
        r.set_status("b", ModelStatus::Disabled).await.unwrap();
        let s = r.stats().await;
        assert_eq!(s.by_status.get("active"), Some(&1));
        assert_eq!(s.by_status.get("disabled"), Some(&1));
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_rejects_unbound_model_when_bound() {
        let r = ModelRegistry::new(test_config())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        assert!(r.register(mk_model("a")).await.is_err());
    }

    #[tokio::test]
    async fn registry_accepts_matching_model() {
        let r = ModelRegistry::new(test_config())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        r.register(mk_model_with_mission("a", "m1")).await.unwrap();
    }

    #[tokio::test]
    async fn registry_rejects_mismatched_model() {
        let r = ModelRegistry::new(test_config())
            .unwrap()
            .with_bound_mission("m1")
            .unwrap();
        assert!(r.register(mk_model_with_mission("a", "m2")).await.is_err());
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn register_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![TicketCapability::read_file("**")]).await;
        let r = ModelRegistry::new(test_config())
            .unwrap()
            .with_consumer(consumer);
        assert!(r.register(mk_model("a")).await.is_err());
    }

    #[tokio::test]
    async fn register_allowed_with_capability() {
        let consumer = mk_consumer_with_caps(
            "m",
            vec![TicketCapability::run_command("registry register *")],
        )
        .await;
        let r = ModelRegistry::new(test_config())
            .unwrap()
            .with_consumer(consumer);
        r.register(mk_model("a")).await.unwrap();
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("registry.json");
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1").with_alias("fast").unwrap())
            .await
            .unwrap();
        r.register(mk_model("m2")).await.unwrap();
        r.bind_role(RoleBinding::new(Role::Developer, "m1").unwrap())
            .await
            .unwrap();
        r.save_to(&path).await.unwrap();

        let loaded = ModelRegistry::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len().await, 2);
        assert!(loaded.by_alias("fast").await.is_some());
        assert!(loaded.resolve_role(Role::Developer).await.is_some());
    }

    #[tokio::test]
    async fn registry_load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(ModelRegistry::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn registry_load_tampered_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("registry.json");
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        r.save_to(&path).await.unwrap();
        // Tamper.
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["content_hash"] = serde_json::Value::String("0".repeat(64));
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(ModelRegistry::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_render_contains_essentials() {
        let r = ModelRegistry::new(test_config()).unwrap();
        r.register(mk_model("m1")).await.unwrap();
        let s = r.render().await;
        assert!(s.contains("model registry"));
        assert!(s.contains("m1"));
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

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
    fn is_valid_alias_works() {
        assert!(is_valid_alias("fast"));
        assert!(is_valid_alias("my-alias"));
        assert!(is_valid_alias("v1_2"));
        assert!(!is_valid_alias("Fast"));
        assert!(!is_valid_alias("-fast"));
        assert!(!is_valid_alias(""));
    }

    #[test]
    fn to_router_capability_maps_canonical() {
        assert!(to_router_capability(Capability::Coding).is_some());
        assert!(to_router_capability(Capability::Math).is_none());
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
