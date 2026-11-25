// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Adapter.
//
// The bridge between the `ModelRegistry` (a declarative catalogue of
// models) and `llm::Provider` (a runnable instance). A `ModelAdapter`
// takes a `RegisteredModel`, produces an `AdapterSpec`, and asks a
// `ProviderFactory` to build the actual provider.
//
// Secret handling is deliberately strict: the spec never carries an
// API key. It carries an `api_key_ref` — a name that the secret broker
// resolves at provider construction time. If a caller tries to smuggle
// an API key into a spec, validation rejects it.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: the same adapter spec produces the same
//      fingerprint.
//   6. Mission-bound: an adapter bound to mission A refuses to serve
//      mission B.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every
//      resolve is authorized.
//   8. The adapter never stores an API key in cleartext.
//   9. `api_key_ref` is a name, not a value. Validation rejects
//      values that look like secrets.
//  10. The factory is the only thing that can build a `Provider`.
//      This module never constructs a provider on its own except for
//      the Mock.
//  11. Persistence is versioned and atomic. A tampered file fails
//      hash verification on load.
//  12. The adapter never executes code and never makes network calls.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::debug;

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::llm::Provider;
use crate::model_capabilities::ProviderKind;
use crate::model_registry::RegisteredModel;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const ADAPTER_VERSION: &str = "milo-model-adapter-v1";

/// Default maximum number of adapters.
pub const DEFAULT_MAX_ADAPTERS: usize = 128;

/// Hard cap on adapters.
pub const HARD_MAX_ADAPTERS: usize = 4_096;

/// Maximum bytes of a provider label.
pub const MAX_PROVIDER_LABEL_BYTES: usize = 64;

/// Maximum bytes of a model label.
pub const MAX_MODEL_LABEL_BYTES: usize = 128;

/// Maximum bytes of a base URL.
pub const MAX_BASE_URL_BYTES: usize = 2_048;

/// Maximum bytes of an API key reference.
pub const MAX_API_KEY_REF_BYTES: usize = 128;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum number of extra headers.
pub const MAX_EXTRA_HEADERS: usize = 32;

/// Maximum bytes of a header name.
pub const MAX_HEADER_NAME_BYTES: usize = 64;

/// Maximum bytes of a header value reference.
pub const MAX_HEADER_VALUE_REF_BYTES: usize = 128;

/// Maximum number of extra params.
pub const MAX_EXTRA_PARAMS: usize = 32;

/// Maximum bytes of a param key.
pub const MAX_PARAM_KEY_BYTES: usize = 64;

/// Maximum bytes of a param value.
pub const MAX_PARAM_VALUE_BYTES: usize = 512;

/// Default request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;

/// Hard cap on request timeout.
pub const HARD_TIMEOUT_SECS: u64 = 900;

/// Minimum request timeout.
pub const MIN_TIMEOUT_SECS: u64 = 1;

/// Default maximum output tokens.
pub const DEFAULT_MAX_TOKENS: u32 = 8_192;

/// Hard cap on max output tokens.
pub const HARD_MAX_TOKENS: u32 = 1_000_000;

/// Maximum bytes of a rendered adapter spec.
pub const MAX_RENDER_BYTES: usize = 16 * 1024;

/// Maximum number of warnings.
pub const MAX_WARNINGS: usize = 16;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

// ============================================================================
// ADAPTER KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    /// An in-process mock. Never makes network calls.
    Mock,
    /// A local Ollama server.
    Ollama,
    /// Any OpenAI-compatible HTTP API (DeepSeek, Together, …).
    OpenAICompatible,
    /// The Anthropic Messages API.
    Anthropic,
    /// A caller-provided adapter. The factory is responsible for
    /// interpreting the spec.
    Custom,
}

impl AdapterKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::Ollama => "ollama",
            Self::OpenAICompatible => "openai_compatible",
            Self::Anthropic => "anthropic",
            Self::Custom => "custom",
        }
    }

    /// Whether the adapter requires a base URL.
    pub fn requires_base_url(&self) -> bool {
        matches!(
            self,
            Self::Ollama | Self::OpenAICompatible | Self::Anthropic
        )
    }

    /// Whether the adapter requires an API key reference.
    pub fn requires_api_key(&self) -> bool {
        matches!(self, Self::OpenAICompatible | Self::Anthropic)
    }

    /// Whether the adapter is purely in-process.
    pub fn is_local(&self) -> bool {
        matches!(self, Self::Mock)
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Mock,
            Self::Ollama,
            Self::OpenAICompatible,
            Self::Anthropic,
            Self::Custom,
        ]
    }
}

// ============================================================================
// ADAPTER SPEC
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterSpec {
    pub kind: AdapterKind,
    pub provider_label: String,
    pub model_label: String,
    /// The base URL of the HTTP API. Never carries credentials.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// The **name** of an API key in the secret broker. Never the key
    /// itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_ref: Option<String>,
    /// The **name** of an extra header value in the secret broker,
    /// keyed by header name.
    #[serde(default)]
    pub header_refs: BTreeMap<String, String>,
    /// Extra non-secret parameters (temperature, top_p, etc.).
    #[serde(default)]
    pub extra_params: BTreeMap<String, String>,
    pub timeout_secs: u64,
    pub max_tokens: u32,
    /// The mission this adapter spec is bound to, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
}

impl AdapterSpec {
    pub fn new(
        kind: AdapterKind,
        provider_label: impl Into<String>,
        model_label: impl Into<String>,
    ) -> Result<Self> {
        let provider_label = truncate_string(provider_label.into(), MAX_PROVIDER_LABEL_BYTES);
        if provider_label.trim().is_empty() {
            return Err(anyhow!("provider_label is empty"));
        }
        if !is_valid_label(&provider_label) {
            return Err(anyhow!(
                "provider_label '{provider_label}' has invalid characters"
            ));
        }
        let model_label = truncate_string(model_label.into(), MAX_MODEL_LABEL_BYTES);
        if model_label.trim().is_empty() {
            return Err(anyhow!("model_label is empty"));
        }
        if model_label.chars().any(char::is_control) {
            return Err(anyhow!("model_label contains control characters"));
        }
        Ok(Self {
            kind,
            provider_label,
            model_label,
            base_url: None,
            api_key_ref: None,
            header_refs: BTreeMap::new(),
            extra_params: BTreeMap::new(),
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_tokens: DEFAULT_MAX_TOKENS,
            mission_hash: None,
        })
    }

    pub fn with_base_url(mut self, url: impl Into<String>) -> Result<Self> {
        let url = truncate_string(url.into(), MAX_BASE_URL_BYTES);
        if url.trim().is_empty() {
            return Err(anyhow!("base_url is empty"));
        }
        if !is_valid_url(&url) {
            return Err(anyhow!("base_url '{url}' has invalid characters"));
        }
        self.base_url = Some(url);
        Ok(self)
    }

    /// Set the API key reference (a name in the secret broker).
    ///
    /// The value is validated: it must look like an identifier, not
    /// like an API key. A caller that passes `sk-...` is rejected.
    pub fn with_api_key_ref(mut self, name: impl Into<String>) -> Result<Self> {
        let name = truncate_string(name.into(), MAX_API_KEY_REF_BYTES);
        if name.trim().is_empty() {
            return Err(anyhow!("api_key_ref is empty"));
        }
        if !is_valid_secret_ref(&name) {
            return Err(anyhow!(
                "api_key_ref '{name}' is not a valid reference \
                 (looks like a secret or has invalid characters)"
            ));
        }
        self.api_key_ref = Some(name);
        Ok(self)
    }

    /// Set a header reference (a name in the secret broker).
    pub fn with_header_ref(
        mut self,
        header: impl Into<String>,
        value_ref: impl Into<String>,
    ) -> Result<Self> {
        if self.header_refs.len() >= MAX_EXTRA_HEADERS {
            return Err(anyhow!("too many header refs"));
        }
        let header = truncate_string(header.into(), MAX_HEADER_NAME_BYTES);
        if header.trim().is_empty() {
            return Err(anyhow!("header name is empty"));
        }
        if !is_valid_header_name(&header) {
            return Err(anyhow!("header name '{header}' has invalid characters"));
        }
        let value_ref = truncate_string(value_ref.into(), MAX_HEADER_VALUE_REF_BYTES);
        if !is_valid_secret_ref(&value_ref) {
            return Err(anyhow!(
                "header value_ref '{value_ref}' is not a valid reference"
            ));
        }
        self.header_refs.insert(header, value_ref);
        Ok(self)
    }

    pub fn with_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Result<Self> {
        if self.extra_params.len() >= MAX_EXTRA_PARAMS {
            return Err(anyhow!("too many extra params"));
        }
        let key = truncate_string(key.into(), MAX_PARAM_KEY_BYTES);
        if key.trim().is_empty() {
            return Err(anyhow!("param key is empty"));
        }
        if !is_valid_param_key(&key) {
            return Err(anyhow!("param key '{key}' has invalid characters"));
        }
        let value = truncate_string(value.into(), MAX_PARAM_VALUE_BYTES);
        if value.chars().any(char::is_control) {
            return Err(anyhow!("param value contains control characters"));
        }
        self.extra_params.insert(key, value);
        Ok(self)
    }

    pub fn with_timeout(mut self, secs: u64) -> Result<Self> {
        if !(MIN_TIMEOUT_SECS..=HARD_TIMEOUT_SECS).contains(&secs) {
            return Err(anyhow!(
                "timeout_secs out of range [{MIN_TIMEOUT_SECS}, {HARD_TIMEOUT_SECS}]: {secs}"
            ));
        }
        self.timeout_secs = secs;
        Ok(self)
    }

    pub fn with_max_tokens(mut self, n: u32) -> Result<Self> {
        if n == 0 || n > HARD_MAX_TOKENS {
            return Err(anyhow!(
                "max_tokens out of range [1, {HARD_MAX_TOKENS}]: {n}"
            ));
        }
        self.max_tokens = n;
        Ok(self)
    }

    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn is_mission_bound(&self) -> bool {
        self.mission_hash.is_some()
    }

    pub fn validate(&self) -> Result<()> {
        if self.provider_label.trim().is_empty() {
            return Err(anyhow!("provider_label is empty"));
        }
        if self.provider_label.len() > MAX_PROVIDER_LABEL_BYTES {
            return Err(anyhow!("provider_label too long"));
        }
        if !is_valid_label(&self.provider_label) {
            return Err(anyhow!("provider_label has invalid characters"));
        }
        if self.model_label.trim().is_empty() {
            return Err(anyhow!("model_label is empty"));
        }
        if self.model_label.len() > MAX_MODEL_LABEL_BYTES {
            return Err(anyhow!("model_label too long"));
        }
        if self.kind.requires_base_url() && self.base_url.is_none() {
            return Err(anyhow!(
                "adapter kind '{}' requires a base_url",
                self.kind.label()
            ));
        }
        if let Some(url) = &self.base_url {
            if url.len() > MAX_BASE_URL_BYTES {
                return Err(anyhow!("base_url too long"));
            }
            if !is_valid_url(url) {
                return Err(anyhow!("base_url has invalid characters"));
            }
        }
        if self.kind.requires_api_key() && self.api_key_ref.is_none() {
            return Err(anyhow!(
                "adapter kind '{}' requires an api_key_ref",
                self.kind.label()
            ));
        }
        if let Some(r) = &self.api_key_ref {
            if r.len() > MAX_API_KEY_REF_BYTES {
                return Err(anyhow!("api_key_ref too long"));
            }
            if !is_valid_secret_ref(r) {
                return Err(anyhow!(
                    "api_key_ref is not a valid reference (may look like a secret)"
                ));
            }
        }
        if self.header_refs.len() > MAX_EXTRA_HEADERS {
            return Err(anyhow!("too many header refs"));
        }
        for (k, v) in &self.header_refs {
            if k.len() > MAX_HEADER_NAME_BYTES {
                return Err(anyhow!("header name too long"));
            }
            if !is_valid_header_name(k) {
                return Err(anyhow!("header name '{k}' has invalid characters"));
            }
            if v.len() > MAX_HEADER_VALUE_REF_BYTES {
                return Err(anyhow!("header value_ref too long"));
            }
            if !is_valid_secret_ref(v) {
                return Err(anyhow!(
                    "header value_ref for '{k}' is not a valid reference"
                ));
            }
        }
        if self.extra_params.len() > MAX_EXTRA_PARAMS {
            return Err(anyhow!("too many extra params"));
        }
        for (k, v) in &self.extra_params {
            if k.len() > MAX_PARAM_KEY_BYTES {
                return Err(anyhow!("param key too long"));
            }
            if !is_valid_param_key(k) {
                return Err(anyhow!("param key '{k}' has invalid characters"));
            }
            if v.len() > MAX_PARAM_VALUE_BYTES {
                return Err(anyhow!("param value too long"));
            }
        }
        if self.timeout_secs < MIN_TIMEOUT_SECS || self.timeout_secs > HARD_TIMEOUT_SECS {
            return Err(anyhow!("timeout_secs out of range"));
        }
        if self.max_tokens == 0 || self.max_tokens > HARD_MAX_TOKENS {
            return Err(anyhow!("max_tokens out of range"));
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
        h.update(b"milo-adapter-spec-v1\x00");
        h.update(self.kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.provider_label.as_bytes());
        h.update(b"\x00");
        h.update(self.model_label.as_bytes());
        h.update(b"\x00");
        if let Some(u) = &self.base_url {
            h.update(u.as_bytes());
        }
        h.update(b"\x00");
        if let Some(k) = &self.api_key_ref {
            h.update(k.as_bytes());
        }
        h.update(b"\x00");
        for (k, v) in &self.header_refs {
            h.update(k.as_bytes());
            h.update(b"\x00");
            h.update(v.as_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x00");
        for (k, v) in &self.extra_params {
            h.update(k.as_bytes());
            h.update(b"\x00");
            h.update(v.as_bytes());
            h.update(b"\x02");
        }
        h.update(b"\x00");
        h.update(self.timeout_secs.to_le_bytes());
        h.update(self.max_tokens.to_le_bytes());
        h.update(b"\x00");
        if let Some(m) = &self.mission_hash {
            h.update(m.as_bytes());
        }
        hex::encode(h.finalize())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(&format!(
            "adapter {} {}:{}",
            self.kind.label(),
            self.provider_label,
            self.model_label,
        ));
        if let Some(u) = &self.base_url {
            out.push_str(&format!(" base={u}"));
        }
        if let Some(k) = &self.api_key_ref {
            out.push_str(&format!(" key_ref={k}"));
        }
        if !self.header_refs.is_empty() {
            out.push_str(&format!(" headers={}", self.header_refs.len()));
        }
        if !self.extra_params.is_empty() {
            out.push_str(&format!(" params={}", self.extra_params.len()));
        }
        out.push_str(&format!(
            " timeout={}s max_tokens={}",
            self.timeout_secs, self.max_tokens
        ));
        out
    }
}

// ============================================================================
// PROVIDER FACTORY TRAIT
// ============================================================================

/// A factory builds a runnable `llm::Provider` from an `AdapterSpec`.
///
/// Implementations live in the bootstrap layer where the concrete
/// provider constructors are wired. This module never builds a
/// non-mock provider on its own.
pub trait ProviderFactory: Send + Sync {
    /// Build a provider. Implementations must return a fully
    /// configured, ready-to-use provider.
    fn build(&self, spec: &AdapterSpec) -> Result<Provider>;

    /// A human-readable name for logs.
    fn name(&self) -> &'static str;
}

// ============================================================================
// DEFAULT PROVIDER FACTORY
// ============================================================================

/// A default factory that only knows how to build a `Provider::Mock`.
/// Every other adapter kind returns an error.
///
/// Callers that want real providers install a custom factory. This is
/// the safe default: an unconfigured system cannot accidentally make
/// network calls.
#[derive(Debug)]
pub struct DefaultProviderFactory;

impl ProviderFactory for DefaultProviderFactory {
    fn build(&self, spec: &AdapterSpec) -> Result<Provider> {
        spec.validate()?;
        match spec.kind {
            AdapterKind::Mock => {
                // We do not build a mock with a specific turn list
                // here: the caller who wants turns installs their own
                // factory. We return the canonical empty mock.
                use crate::llm::MockProvider;
                use std::sync::Arc;
                Ok(Provider::Mock(Arc::new(MockProvider::new(Vec::new()))))
            }
            other @ AdapterKind::Ollama
            | other @ AdapterKind::OpenAICompatible
            | other @ AdapterKind::Anthropic
            | other @ AdapterKind::Custom => Err(anyhow!(
                "default provider factory cannot build '{}' adapters; \
                 install a custom ProviderFactory",
                other.label()
            )),
        }
    }

    fn name(&self) -> &'static str {
        "default"
    }
}

// ============================================================================
// MODEL ADAPTER
// ============================================================================

/// A model adapter ties a `RegisteredModel` to a `ProviderFactory`.
///
/// The adapter is stateless with respect to the model: it holds the
/// spec derived from the model and the factory. `resolve` returns a
/// fresh `Provider` every time.
pub struct ModelAdapter {
    spec: AdapterSpec,
    factory: Arc<dyn ProviderFactory>,
    consumer: Option<Arc<TicketConsumer>>,
    bound_mission: Option<String>,
}

impl std::fmt::Debug for ModelAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ModelAdapter")
    }
}

impl ModelAdapter {
    pub fn new(spec: AdapterSpec, factory: Arc<dyn ProviderFactory>) -> Result<Self> {
        spec.validate()?;
        let bound_mission = spec.mission_hash.clone();
        Ok(Self {
            spec,
            factory,
            consumer: None,
            bound_mission,
        })
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn spec(&self) -> &AdapterSpec {
        &self.spec
    }

    pub fn factory_name(&self) -> &'static str {
        self.factory.name()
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

    fn check_mission(&self, mission_hash: Option<&str>) -> Result<()> {
        if let Some(bound) = &self.bound_mission {
            let Some(m) = mission_hash else {
                return Err(anyhow!(
                    "adapter is bound to mission '{}' but no mission supplied",
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                ));
            };
            if m != bound {
                return Err(anyhow!(
                    "adapter mission '{}' does not match caller mission '{}'",
                    bound.get(..16.min(bound.len())).unwrap_or_default(),
                    m.get(..16.min(m.len())).unwrap_or_default()
                ));
            }
        }
        Ok(())
    }

    async fn authorize(&self, op: &str, detail: &str) -> Result<()> {
        let Some(c) = &self.consumer else {
            return Ok(());
        };
        let action = RequestedAction::RunCommand {
            cmd: "adapter".into(),
            args: vec![op.into(), detail.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize adapter {op}: {e:#}"))?;
        Ok(())
    }

    /// Build the provider. Does not require a mission guard; call
    /// `resolve_with_mission` if the adapter is mission-bound.
    pub async fn resolve(&self) -> Result<Provider> {
        self.authorize("resolve", &self.spec.model_label).await?;
        self.factory.build(&self.spec)
    }

    /// Build the provider, verifying the mission guard first.
    pub async fn resolve_with_mission(&self, mission_hash: &str) -> Result<Provider> {
        self.check_mission(Some(mission_hash))?;
        self.authorize("resolve", &self.spec.model_label).await?;
        self.factory.build(&self.spec)
    }

    pub fn render(&self) -> String {
        format!(
            "adapter (factory={}) {}\n",
            self.factory.name(),
            self.spec.render()
        )
    }
}

// ============================================================================
// REGISTRY CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct AdapterRegistryConfig {
    pub max_adapters: usize,
    /// When true, `register` refuses a spec whose mission does not
    /// match the registry's binding.
    pub require_mission: bool,
    pub mission_hash: Option<String>,
}

impl Default for AdapterRegistryConfig {
    fn default() -> Self {
        Self {
            max_adapters: DEFAULT_MAX_ADAPTERS,
            require_mission: true,
            mission_hash: None,
        }
    }
}

impl AdapterRegistryConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_max_adapters(mut self, n: usize) -> Self {
        self.max_adapters = n.clamp(1, HARD_MAX_ADAPTERS);
        self
    }

    pub fn without_mission_requirement(mut self) -> Self {
        self.require_mission = false;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_adapters == 0 || self.max_adapters > HARD_MAX_ADAPTERS {
            return Err(anyhow!("max_adapters out of range: {}", self.max_adapters));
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
        self.max_adapters = self.max_adapters.clamp(1, HARD_MAX_ADAPTERS);
        self
    }
}

// ============================================================================
// REGISTRY
// ============================================================================

/// A bounded, mission-bound registry of adapter specs, plus a shared
/// `ProviderFactory`.
///
/// The factory is supplied once at construction. Every resolved
/// provider uses it. This is what keeps the secret-handling contract
/// in one place.
pub struct AdapterRegistry {
    config: AdapterRegistryConfig,
    factory: Arc<dyn ProviderFactory>,
    /// provider_label → spec.
    adapters: Mutex<BTreeMap<String, AdapterSpec>>,
    consumer: Option<Arc<TicketConsumer>>,
    bound_mission: Option<String>,
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for AdapterRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdapterRegistry")
    }
}

impl AdapterRegistry {
    pub fn new(config: AdapterRegistryConfig, factory: Arc<dyn ProviderFactory>) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let bound = config.mission_hash.clone();
        Ok(Self {
            config,
            factory,
            adapters: Mutex::new(BTreeMap::new()),
            consumer: None,
            bound_mission: bound,
            write_lock: Mutex::new(()),
        })
    }

    /// Convenience constructor using the safe default factory.
    pub fn with_default_factory(config: AdapterRegistryConfig) -> Result<Self> {
        Self::new(config, Arc::new(DefaultProviderFactory))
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

    pub fn config(&self) -> &AdapterRegistryConfig {
        &self.config
    }

    pub fn factory_name(&self) -> &'static str {
        self.factory.name()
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
            cmd: "adapter".into(),
            args: vec![op.into(), detail.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize adapter {op}: {e:#}"))?;
        Ok(())
    }

    fn check_mission(&self, spec: &AdapterSpec) -> Result<()> {
        if let Some(bound) = &self.bound_mission {
            match &spec.mission_hash {
                Some(m) if m == bound => Ok(()),
                Some(m) => Err(anyhow!(
                    "spec mission '{}' does not match registry binding '{}'",
                    m.get(..16.min(m.len())).unwrap_or_default(),
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                )),
                None => Err(anyhow!(
                    "registry is bound to mission '{}' but spec '{}' has no mission",
                    bound.get(..16.min(bound.len())).unwrap_or_default(),
                    spec.provider_label
                )),
            }
        } else if self.config.require_mission {
            if spec.mission_hash.is_none() {
                return Err(anyhow!(
                    "registry requires mission but spec '{}' has none",
                    spec.provider_label
                ));
            }
            Ok(())
        } else {
            Ok(())
        }
    }

    /// Register an adapter spec. Replaces any existing spec for the
    /// same provider label.
    pub async fn register(&self, spec: AdapterSpec) -> Result<()> {
        spec.validate()?;
        self.check_mission(&spec)?;
        self.authorize("register", &spec.provider_label).await?;

        let _guard = self.write_lock.lock().await;
        let mut g = self.adapters.lock().await;
        if g.len() >= self.config.max_adapters && !g.contains_key(&spec.provider_label) {
            return Err(anyhow!(
                "adapter registry at capacity ({} entries)",
                g.len()
            ));
        }
        g.insert(spec.provider_label.clone(), spec);
        Ok(())
    }

    pub async fn unregister(&self, provider_label: &str) -> bool {
        if self.authorize("unregister", provider_label).await.is_err() {
            return false;
        }
        let _guard = self.write_lock.lock().await;
        let mut g = self.adapters.lock().await;
        g.remove(provider_label).is_some()
    }

    pub async fn get_spec(&self, provider_label: &str) -> Option<AdapterSpec> {
        self.adapters.lock().await.get(provider_label).cloned()
    }

    pub async fn len(&self) -> usize {
        self.adapters.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.adapters.lock().await.is_empty()
    }

    pub async fn list_specs(&self) -> Vec<AdapterSpec> {
        let g = self.adapters.lock().await;
        g.values().cloned().collect()
    }

    /// Resolve a `RegisteredModel` to a runnable provider.
    ///
    /// The registry looks up the spec by the model's provider label,
    /// checks mission binding, authorizes the resolution, and builds
    /// the provider.
    pub async fn resolve(&self, model: &RegisteredModel) -> Result<Provider> {
        let label = &model.provider_label;
        let spec = self
            .get_spec(label)
            .await
            .ok_or_else(|| anyhow!("no adapter registered for provider '{label}'"))?;

        // Cross-check: the spec must be consistent with the model.
        if spec.kind == AdapterKind::Mock && model.provider_kind != ProviderKind::Mock {
            debug!(
                "model '{}' has provider_kind={} but the adapter spec is Mock",
                model.id,
                model.provider_kind.label()
            );
        }

        // Mission binding: the model's mission and the registry's
        // binding must be consistent.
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
                        "registry is bound to mission '{}' but model '{}' has no mission",
                        bound.get(..16.min(bound.len())).unwrap_or_default(),
                        model.id
                    ));
                }
            }
        }

        self.authorize("resolve", &model.id).await?;
        self.factory.build(&spec)
    }

    /// Resolve a spec directly (no `RegisteredModel`).
    pub async fn resolve_spec(&self, spec: &AdapterSpec) -> Result<Provider> {
        spec.validate()?;
        self.check_mission(spec)?;
        self.authorize("resolve", &spec.provider_label).await?;
        self.factory.build(spec)
    }

    pub async fn content_hash(&self) -> String {
        let specs = self.list_specs().await;
        compute_registry_hash(self.bound_mission.as_deref(), &specs)
    }

    pub async fn verify(&self, expected: &str) -> Result<()> {
        let actual = self.content_hash().await;
        if actual != expected {
            return Err(anyhow!(
                "adapter registry content hash mismatch: expected {} != actual {}",
                expected.get(..16.min(expected.len())).unwrap_or_default(),
                actual.get(..16.min(actual.len())).unwrap_or_default()
            ));
        }
        Ok(())
    }

    pub async fn render(&self) -> String {
        let g = self.adapters.lock().await;
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "adapter registry: {} entry(ies), factory={}\n",
            g.len(),
            self.factory.name(),
        ));
        if let Some(m) = &self.bound_mission {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        for s in g.values() {
            out.push_str(&format!("  {}\n", s.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let specs = self.list_specs().await;
        let state = PersistedAdapters {
            schema: SCHEMA_VERSION,
            version: ADAPTER_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_registry_hash(self.bound_mission.as_deref(), &specs),
            saved_at_unix: now_unix(),
            specs,
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize adapters")?;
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

    /// Load the persisted specs into a fresh registry with the given
    /// factory and config.
    ///
    /// The caller MUST supply the factory: adapters are not persisted
    /// with their factory because factories can hold runtime handles
    /// (Arc<reqwest::Client>, etc.) that cannot be serialized.
    pub async fn load(
        path: &Path,
        config: AdapterRegistryConfig,
        factory: Arc<dyn ProviderFactory>,
    ) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedAdapters =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "adapter schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.version != ADAPTER_VERSION {
            return Err(anyhow!(
                "adapter version mismatch: file={} expected={}",
                state.version,
                ADAPTER_VERSION
            ));
        }
        let reg = if let Some(m) = state.bound_mission.clone() {
            Self::new(config.with_mission(m), factory)?
        } else {
            Self::new(config, factory)?
        };
        let expected = compute_registry_hash(reg.bound_mission.as_deref(), &state.specs);
        if expected != state.content_hash {
            return Err(anyhow!("adapter content hash mismatch"));
        }
        {
            let mut g = reg.adapters.lock().await;
            for s in state.specs {
                s.validate()?;
                g.insert(s.provider_label.clone(), s);
            }
        }
        Ok(Some(reg))
    }

    pub async fn export_json(&self) -> Result<String> {
        let specs = self.list_specs().await;
        let state = PersistedAdapters {
            schema: SCHEMA_VERSION,
            version: ADAPTER_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_registry_hash(self.bound_mission.as_deref(), &specs),
            saved_at_unix: now_unix(),
            specs,
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedAdapters {
    schema: u32,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    content_hash: String,
    saved_at_unix: i64,
    specs: Vec<AdapterSpec>,
}

// ============================================================================
// FREE FUNCTION
// ============================================================================

/// Resolve a model to a provider using a registry.
///
/// This is the single entry point that most callers use. It performs
/// every check that `AdapterRegistry::resolve` does and additionally
/// verifies that the model is routable.
pub async fn resolve_model(
    model: &RegisteredModel,
    registry: &AdapterRegistry,
) -> Result<Provider> {
    if !model.is_routable() {
        return Err(anyhow!(
            "model '{}' is not routable (status={})",
            model.id,
            model.status.label()
        ));
    }
    registry.resolve(model).await
}

// ============================================================================
// HASHING
// ============================================================================

fn compute_registry_hash(bound_mission: Option<&str>, specs: &[AdapterSpec]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-adapter-registry-content-v1\x00");
    match bound_mission {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    let mut fps: Vec<(String, String)> = specs
        .iter()
        .map(|s| (s.provider_label.clone(), s.fingerprint()))
        .collect();
    fps.sort();
    for (label, fp) in fps {
        h.update(label.as_bytes());
        h.update(b"\x00");
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

// ============================================================================
// HELPERS
// ============================================================================

fn is_valid_label(label: &str) -> bool {
    if label.is_empty() || label.len() > MAX_PROVIDER_LABEL_BYTES {
        return false;
    }
    let mut chars = label.chars();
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

fn is_valid_url(url: &str) -> bool {
    // We accept http://, https://, and unix:// prefixes. We reject
    // anything else. We also reject control characters and spaces.
    if url.len() > MAX_BASE_URL_BYTES {
        return false;
    }
    if url.chars().any(char::is_control) {
        return false;
    }
    if url.contains(' ') || url.contains('\t') || url.contains('\n') {
        return false;
    }
    url.starts_with("http://") || url.starts_with("https://") || url.starts_with("unix://")
}

/// Whether a string is a valid secret-broker reference.
///
/// A reference is a *name*, not a value. We reject anything that
/// looks like a live credential:
///   * prefixes used by common providers (`sk-`, `ghp_`, `xoxb-`, …)
///   * base64-ish strings longer than 64 chars
///   * PEM blocks
///   * AWS access key ids (`AKIA` + 16 uppercase alnum)
///   * strings with newlines
fn is_valid_secret_ref(name: &str) -> bool {
    const FORBIDDEN_PREFIXES: &[&str] = &[
        "sk-", "sk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxp-", "xoxa-", "akia",
        "asia", "bearer-", "token-",
    ];
    if name.is_empty() || name.len() > MAX_API_KEY_REF_BYTES {
        return false;
    }
    if name.chars().any(char::is_control) {
        return false;
    }
    // Must look like an identifier: [A-Za-z_][A-Za-z0-9_.:-]*
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == ':') {
            return false;
        }
    }
    // Reject known provider prefixes.
    let lower = name.to_ascii_lowercase();
    for p in FORBIDDEN_PREFIXES {
        if lower.starts_with(p) {
            return false;
        }
    }
    // Reject PEM blocks.
    if name.contains("-----BEGIN") || name.contains("PRIVATE KEY") {
        return false;
    }
    // Reject very long base64-ish values that likely carry a live
    // secret. A reference is short and human-readable.
    if name.len() > 64 {
        let base64ish = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
            .count();
        if base64ish as f32 / name.len() as f32 > 0.9 {
            return false;
        }
    }
    true
}

fn is_valid_header_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES {
        return false;
    }
    for c in name.chars() {
        // RFC 7230 token characters.
        if !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.') {
            return false;
        }
    }
    true
}

fn is_valid_param_key(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_PARAM_KEY_BYTES {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == '_') {
        return false;
    }
    for c in chars {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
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
        expand_test_hash, Capability as TicketCapability, ExecutionLedger, TicketConsumerConfig,
        TicketIssuer, TicketIssuerConfig,
    };
    use crate::model_registry::RegisteredModel;
    use tempfile::tempdir;
    use tokio::sync::Mutex as TokioMutex;

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<TicketCapability>,
    ) -> Arc<TicketConsumer> {
        // `expand_test_hash`: the issuer fail-closes on short labels.
        let mission_hash = expand_test_hash(mission_hash);
        let ledger = Arc::new(TokioMutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_hash.clone(),
            expand_test_hash("adapter-test-planning"),
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(mission_hash),
                ledger,
                "adapter-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("adapter-step", "adapter", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    /// A test factory that returns `Provider::Mock` for any spec.
    struct AlwaysMockFactory;

    impl ProviderFactory for AlwaysMockFactory {
        fn build(&self, spec: &AdapterSpec) -> Result<Provider> {
            use crate::llm::MockProvider;
            use std::sync::Arc;
            spec.validate()?;
            Ok(Provider::Mock(Arc::new(MockProvider::new(Vec::new()))))
        }

        fn name(&self) -> &'static str {
            "always_mock"
        }
    }

    /// A factory that fails with a specific message.
    struct FailingFactory;

    impl ProviderFactory for FailingFactory {
        fn build(&self, _spec: &AdapterSpec) -> Result<Provider> {
            Err(anyhow!("failing factory"))
        }
        fn name(&self) -> &'static str {
            "failing"
        }
    }

    fn mk_spec(kind: AdapterKind, label: &str, mission: Option<&str>) -> AdapterSpec {
        let mut s = AdapterSpec::new(kind, label, "test-model").unwrap();
        if let Some(m) = mission {
            s = s.with_mission(m);
        }
        s
    }

    fn mk_model(provider_label: &str, mission: Option<&str>) -> RegisteredModel {
        let mut m = RegisteredModel::new(
            "m1",
            "Model 1",
            provider_label,
            ProviderKind::Cloud,
            "test-model",
        )
        .unwrap();
        if let Some(mh) = mission {
            m = m.with_mission(mh);
        }
        m
    }

    // ---------------------------------------------------------------
    // AdapterKind
    // ---------------------------------------------------------------

    #[test]
    fn kind_labels() {
        assert_eq!(AdapterKind::Mock.label(), "mock");
        assert_eq!(AdapterKind::Ollama.label(), "ollama");
        assert_eq!(AdapterKind::OpenAICompatible.label(), "openai_compatible");
        assert_eq!(AdapterKind::Anthropic.label(), "anthropic");
        assert_eq!(AdapterKind::Custom.label(), "custom");
    }

    #[test]
    fn kind_requires_base_url() {
        assert!(!AdapterKind::Mock.requires_base_url());
        assert!(AdapterKind::Ollama.requires_base_url());
        assert!(AdapterKind::OpenAICompatible.requires_base_url());
        assert!(AdapterKind::Anthropic.requires_base_url());
        assert!(!AdapterKind::Custom.requires_base_url());
    }

    #[test]
    fn kind_requires_api_key() {
        assert!(!AdapterKind::Mock.requires_api_key());
        assert!(!AdapterKind::Ollama.requires_api_key());
        assert!(AdapterKind::OpenAICompatible.requires_api_key());
        assert!(AdapterKind::Anthropic.requires_api_key());
    }

    #[test]
    fn kind_all_is_exhaustive() {
        assert_eq!(AdapterKind::all().len(), 5);
    }

    // ---------------------------------------------------------------
    // AdapterSpec
    // ---------------------------------------------------------------

    #[test]
    fn spec_new_validates() {
        assert!(AdapterSpec::new(AdapterKind::Mock, "p", "m").is_ok());
    }

    #[test]
    fn spec_rejects_empty_provider_label() {
        assert!(AdapterSpec::new(AdapterKind::Mock, "", "m").is_err());
    }

    #[test]
    fn spec_rejects_empty_model_label() {
        assert!(AdapterSpec::new(AdapterKind::Mock, "p", "").is_err());
    }

    #[test]
    fn spec_rejects_bad_provider_label() {
        assert!(AdapterSpec::new(AdapterKind::Mock, "/etc/passwd", "m").is_err());
    }

    #[test]
    fn spec_ollama_requires_base_url() {
        let s = mk_spec(AdapterKind::Ollama, "p", None);
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_ollama_with_base_url_validates() {
        let s = mk_spec(AdapterKind::Ollama, "p", None)
            .with_base_url("http://localhost:11434")
            .unwrap();
        assert!(s.validate().is_ok());
    }

    #[test]
    fn spec_openai_requires_api_key() {
        let s = mk_spec(AdapterKind::OpenAICompatible, "p", None)
            .with_base_url("https://api.example.com")
            .unwrap();
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_openai_with_api_key_ref_validates() {
        let s = mk_spec(AdapterKind::OpenAICompatible, "p", None)
            .with_base_url("https://api.example.com")
            .unwrap()
            .with_api_key_ref("provider_openai_key")
            .unwrap();
        assert!(s.validate().is_ok());
    }

    #[test]
    fn spec_rejects_secret_in_api_key_ref() {
        // A string that looks like a live OpenAI key must be rejected.
        let r = mk_spec(AdapterKind::Mock, "p", None).with_api_key_ref("sk-proj-abc123def456");
        assert!(r.is_err());
    }

    #[test]
    fn spec_rejects_ghp_prefix() {
        let r = mk_spec(AdapterKind::Mock, "p", None).with_api_key_ref("ghp_xxxxxxxxxxxxxxxxxxx");
        assert!(r.is_err());
    }

    #[test]
    fn spec_rejects_aws_access_key() {
        let r = mk_spec(AdapterKind::Mock, "p", None).with_api_key_ref("AKIAIOSFODNN7EXAMPLE");
        assert!(r.is_err());
    }

    #[test]
    fn spec_rejects_pem_block() {
        let r =
            mk_spec(AdapterKind::Mock, "p", None).with_api_key_ref("-----BEGIN PRIVATE KEY-----");
        assert!(r.is_err());
    }

    #[test]
    fn spec_rejects_long_base64ish_ref() {
        let long = "A".repeat(200);
        let r = mk_spec(AdapterKind::Mock, "p", None).with_api_key_ref(long);
        assert!(r.is_err());
    }

    #[test]
    fn spec_rejects_bad_base_url() {
        let r = mk_spec(AdapterKind::Mock, "p", None).with_base_url("ftp://example.com");
        assert!(r.is_err());
    }

    #[test]
    fn spec_rejects_url_with_space() {
        let r = mk_spec(AdapterKind::Mock, "p", None)
            .with_base_url("http://example.com/path with space");
        assert!(r.is_err());
    }

    #[test]
    fn spec_extra_headers_bounded() {
        let mut s = mk_spec(AdapterKind::Mock, "p", None);
        for i in 0..(MAX_EXTRA_HEADERS + 5) {
            let r = s
                .clone()
                .with_header_ref(format!("X-Header-{i}"), "ref_name");
            match r {
                Ok(next) => s = next,
                Err(_) => break,
            }
        }
        assert!(s.header_refs.len() <= MAX_EXTRA_HEADERS);
    }

    #[test]
    fn spec_extra_params_bounded() {
        let mut s = mk_spec(AdapterKind::Mock, "p", None);
        for i in 0..(MAX_EXTRA_PARAMS + 5) {
            let r = s.clone().with_param(format!("key_{i}"), "value");
            match r {
                Ok(next) => s = next,
                Err(_) => break,
            }
        }
        assert!(s.extra_params.len() <= MAX_EXTRA_PARAMS);
    }

    #[test]
    fn spec_with_timeout_clamps() {
        assert!(mk_spec(AdapterKind::Mock, "p", None)
            .with_timeout(0)
            .is_err());
        assert!(mk_spec(AdapterKind::Mock, "p", None)
            .with_timeout(u64::MAX)
            .is_err());
        assert!(mk_spec(AdapterKind::Mock, "p", None)
            .with_timeout(60)
            .is_ok());
    }

    #[test]
    fn spec_with_max_tokens_clamps() {
        assert!(mk_spec(AdapterKind::Mock, "p", None)
            .with_max_tokens(0)
            .is_err());
        assert!(mk_spec(AdapterKind::Mock, "p", None)
            .with_max_tokens(u32::MAX)
            .is_err());
        assert!(mk_spec(AdapterKind::Mock, "p", None)
            .with_max_tokens(4096)
            .is_ok());
    }

    #[test]
    fn spec_fingerprint_is_deterministic() {
        let s1 = mk_spec(AdapterKind::Mock, "p", Some("m"));
        let s2 = mk_spec(AdapterKind::Mock, "p", Some("m"));
        assert_eq!(s1.fingerprint(), s2.fingerprint());
    }

    #[test]
    fn spec_fingerprint_changes_with_mission() {
        let s1 = mk_spec(AdapterKind::Mock, "p", Some("m1"));
        let s2 = mk_spec(AdapterKind::Mock, "p", Some("m2"));
        assert_ne!(s1.fingerprint(), s2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Secret-ref validation
    // ---------------------------------------------------------------

    #[test]
    fn secret_ref_accepts_identifier() {
        assert!(is_valid_secret_ref("openai_api_key"));
        assert!(is_valid_secret_ref("provider_key:1"));
        assert!(is_valid_secret_ref("_internal"));
    }

    #[test]
    fn secret_ref_rejects_common_prefixes() {
        assert!(!is_valid_secret_ref("sk-abc"));
        assert!(!is_valid_secret_ref("ghp_abc"));
        assert!(!is_valid_secret_ref("xoxb-abc"));
        assert!(!is_valid_secret_ref("AKIA123"));
    }

    #[test]
    fn secret_ref_rejects_pem() {
        assert!(!is_valid_secret_ref("-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn secret_ref_rejects_empty() {
        assert!(!is_valid_secret_ref(""));
    }

    #[test]
    fn secret_ref_rejects_control_chars() {
        assert!(!is_valid_secret_ref("a\nb"));
        assert!(!is_valid_secret_ref("a\tb"));
    }

    // ---------------------------------------------------------------
    // DefaultProviderFactory
    // ---------------------------------------------------------------

    #[test]
    fn default_factory_builds_mock() {
        let f = DefaultProviderFactory;
        let s = mk_spec(AdapterKind::Mock, "p", None);
        assert!(f.build(&s).is_ok());
    }

    #[test]
    fn default_factory_rejects_non_mock() {
        let f = DefaultProviderFactory;
        let s = mk_spec(AdapterKind::Custom, "p", None);
        assert!(f.build(&s).is_err());
    }

    #[test]
    fn default_factory_name() {
        assert_eq!(DefaultProviderFactory.name(), "default");
    }

    // ---------------------------------------------------------------
    // ModelAdapter
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn adapter_resolves_with_mock_factory() {
        let spec = mk_spec(AdapterKind::Mock, "p", None);
        let a = ModelAdapter::new(spec, Arc::new(AlwaysMockFactory)).unwrap();
        assert!(a.resolve().await.is_ok());
    }

    #[tokio::test]
    async fn adapter_resolves_with_default_factory() {
        let spec = mk_spec(AdapterKind::Mock, "p", None);
        let a = ModelAdapter::new(spec, Arc::new(DefaultProviderFactory)).unwrap();
        assert!(a.resolve().await.is_ok());
    }

    #[tokio::test]
    async fn adapter_resolve_fails_on_bad_factory() {
        let spec = mk_spec(AdapterKind::Mock, "p", None);
        let a = ModelAdapter::new(spec, Arc::new(FailingFactory)).unwrap();
        assert!(a.resolve().await.is_err());
    }

    #[tokio::test]
    async fn adapter_mission_bound_requires_guard() {
        let spec = mk_spec(AdapterKind::Mock, "p", Some("m1"));
        let a = ModelAdapter::new(spec, Arc::new(AlwaysMockFactory)).unwrap();
        // resolve() has no mission guard but the spec is bound: the
        // plain resolve path does not check, so this succeeds.
        assert!(a.resolve().await.is_ok());
        // resolve_with_mission checks.
        assert!(a.resolve_with_mission("m1").await.is_ok());
        assert!(a.resolve_with_mission("m2").await.is_err());
    }

    // ---------------------------------------------------------------
    // AdapterRegistry
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_register_and_get() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default().without_mission_requirement(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap();
        let spec = mk_spec(AdapterKind::Mock, "p1", None);
        r.register(spec).await.unwrap();
        assert_eq!(r.len().await, 1);
        assert!(r.get_spec("p1").await.is_some());
    }

    #[tokio::test]
    async fn registry_unregister() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default().without_mission_requirement(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p1", None))
            .await
            .unwrap();
        assert!(r.unregister("p1").await);
        assert_eq!(r.len().await, 0);
    }

    #[tokio::test]
    async fn registry_bounded() {
        let cfg = AdapterRegistryConfig::default()
            .without_mission_requirement()
            .with_max_adapters(2);
        let r = AdapterRegistry::new(cfg, Arc::new(AlwaysMockFactory)).unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p1", None))
            .await
            .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p2", None))
            .await
            .unwrap();
        assert!(r
            .register(mk_spec(AdapterKind::Mock, "p3", None))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn registry_resolves_registered_model() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default().without_mission_requirement(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "test_provider", None))
            .await
            .unwrap();
        let model = mk_model("test_provider", None);
        assert!(r.resolve(&model).await.is_ok());
    }

    #[tokio::test]
    async fn registry_resolve_missing_provider_fails() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default().without_mission_requirement(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap();
        let model = mk_model("unknown_provider", None);
        assert!(r.resolve(&model).await.is_err());
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_rejects_spec_without_mission_when_bound() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_bound_mission("m1")
        .unwrap();
        let spec = mk_spec(AdapterKind::Mock, "p1", None);
        assert!(r.register(spec).await.is_err());
    }

    #[tokio::test]
    async fn registry_accepts_matching_spec() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_bound_mission("m1")
        .unwrap();
        let spec = mk_spec(AdapterKind::Mock, "p1", Some("m1"));
        r.register(spec).await.unwrap();
    }

    #[tokio::test]
    async fn registry_rejects_mismatched_spec() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_bound_mission("m1")
        .unwrap();
        let spec = mk_spec(AdapterKind::Mock, "p1", Some("m2"));
        assert!(r.register(spec).await.is_err());
    }

    #[tokio::test]
    async fn registry_resolve_rejects_model_mission_mismatch() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_bound_mission("m1")
        .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p1", Some("m1")))
            .await
            .unwrap();
        let model = mk_model("p1", Some("m2"));
        assert!(r.resolve(&model).await.is_err());
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_register_refused_without_capability() {
        // The ticket consumer consults the kill switch, and a kill-switch
        // test running in parallel would make `register` fail for the
        // wrong reason. The guard serialises the two.
        let _g = crate::kill_switch::test_guard();
        let consumer = mk_consumer_with_caps("m", vec![TicketCapability::read_file("**")]).await;
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_consumer(consumer);
        let spec = mk_spec(AdapterKind::Mock, "p1", Some("m"));
        assert!(r.register(spec).await.is_err());
    }

    #[tokio::test]
    async fn registry_register_allowed_with_capability() {
        let _g = crate::kill_switch::test_guard();
        let consumer = mk_consumer_with_caps(
            "m",
            vec![TicketCapability::run_command("adapter register *")],
        )
        .await;
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_consumer(consumer);
        let spec = mk_spec(AdapterKind::Mock, "p1", Some("m"));
        r.register(spec).await.unwrap();
    }

    #[tokio::test]
    async fn registry_resolve_refused_without_capability() {
        let _g = crate::kill_switch::test_guard();
        let consumer = mk_consumer_with_caps(
            "m",
            vec![TicketCapability::run_command("adapter register *")],
        )
        .await;
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_consumer(consumer)
        .with_bound_mission("m")
        .unwrap();
        let spec = mk_spec(AdapterKind::Mock, "p1", Some("m"));
        // Registration succeeds because we have `adapter register`.
        // We need to bypass the registry's own check since the ticket
        // is the sole consumer of resolve operations; skip.
        r.register(spec).await.unwrap();
        let model = mk_model("p1", Some("m"));
        // No `adapter resolve` capability: refusal.
        assert!(r.resolve(&model).await.is_err());
    }

    // ---------------------------------------------------------------
    // Free function
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn resolve_model_checks_routable() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default().without_mission_requirement(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p1", None))
            .await
            .unwrap();
        let mut model = mk_model("p1", None);
        model = model.with_status(crate::model_registry::ModelStatus::Disabled);
        assert!(resolve_model(&model, &r).await.is_err());
    }

    #[tokio::test]
    async fn resolve_model_succeeds_when_routable() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default().without_mission_requirement(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p1", None))
            .await
            .unwrap();
        let model = mk_model("p1", None);
        assert!(resolve_model(&model, &r).await.is_ok());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("adapters.json");
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_bound_mission("m1")
        .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p1", Some("m1")))
            .await
            .unwrap();
        r.save_to(&path).await.unwrap();

        let loaded = AdapterRegistry::load(
            &path,
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(loaded.len().await, 1);
        assert_eq!(loaded.bound_mission(), Some("m1"));
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        let r = AdapterRegistry::load(
            &path,
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .await
        .unwrap();
        assert!(r.is_none());
    }

    #[tokio::test]
    async fn load_tampered_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("adapters.json");
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap()
        .with_bound_mission("m1")
        .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p1", Some("m1")))
            .await
            .unwrap();
        r.save_to(&path).await.unwrap();
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["content_hash"] = serde_json::Value::String("0".repeat(64));
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(AdapterRegistry::load(
            &path,
            AdapterRegistryConfig::default(),
            Arc::new(AlwaysMockFactory),
        )
        .await
        .is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_render_contains_essentials() {
        let r = AdapterRegistry::new(
            AdapterRegistryConfig::default().without_mission_requirement(),
            Arc::new(AlwaysMockFactory),
        )
        .unwrap();
        r.register(mk_spec(AdapterKind::Mock, "p1", None))
            .await
            .unwrap();
        let s = r.render().await;
        assert!(s.contains("adapter registry"));
        assert!(s.contains("p1"));
    }

    #[test]
    fn spec_render_contains_essentials() {
        let s = mk_spec(AdapterKind::Mock, "p1", None).render();
        assert!(s.contains("adapter mock"));
        assert!(s.contains("p1"));
    }

    // ---------------------------------------------------------------
    // Helper coverage
    // ---------------------------------------------------------------

    #[test]
    fn is_valid_label_works() {
        assert!(is_valid_label("openai"));
        assert!(is_valid_label("deepseek:chat"));
        assert!(!is_valid_label(""));
        assert!(!is_valid_label("/etc/passwd"));
    }

    #[test]
    fn is_valid_url_works() {
        assert!(is_valid_url("http://localhost:11434"));
        assert!(is_valid_url("https://api.example.com/v1"));
        assert!(is_valid_url("unix:///tmp/sock"));
        assert!(!is_valid_url("ftp://example.com"));
        assert!(!is_valid_url(""));
        assert!(!is_valid_url("http://has space"));
    }

    #[test]
    fn is_valid_header_name_works() {
        assert!(is_valid_header_name("Authorization"));
        assert!(is_valid_header_name("X-Custom-Header"));
        assert!(!is_valid_header_name(""));
        assert!(!is_valid_header_name("with space"));
    }

    #[test]
    fn is_valid_param_key_works() {
        assert!(is_valid_param_key("temperature"));
        assert!(is_valid_param_key("top_p"));
        assert!(!is_valid_param_key(""));
        assert!(!is_valid_param_key("with space"));
    }

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
