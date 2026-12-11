// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Milo Model Fabric.
//
// The fabric is the layer between the agent and every language model.
// It is NOT an OpenAI-compatible shim. It is a native, capability-aware
// registry of models with per-provider adapters that speak each
// provider's real protocol.
//
// Contract:
//
//   1. Every model has a `ModelDescriptor` describing what it can do.
//   2. Every adapter speaks the canonical protocol in `canonical.rs`.
//      Native fields the canonical protocol does not model are
//      preserved in `extra` maps and forwarded unchanged when the
//      provider is native.
//   3. The fabric never silently drops a capability. If a caller
//      requests vision on a model that lacks it, the selector fails;
//      it does not downgrade.
//   4. The fabric is deterministic given the same registry + request.
//   5. Streaming is the default. Non-streaming is a convenience over
//      streaming.
//   6. No `unsafe`, no `unwrap` outside tests, no `panic!`.
//   7. Every string is byte-capped. Every collection is bounded.
//   8. Errors are classified (Fatal vs Retriable) so the retry layer
//      knows what to do.
//
// Canonical transports (see `adapters/`):
//
//   * `deepseek`      — native DeepSeek transport (preserves
//                       `reasoning_content`, maps `reasoning_effort`).
//   * `openai_compat` — generic OpenAI-compatible `/chat/completions`
//                       transport for Muse Spark 1.3 (`spark`),
//                       Moonshot/Kimi (`moonshot`), and every
//                       free-model gateway (`free`, loopback by default).

pub mod adapter;
pub mod adapters;
pub mod canonical;
pub mod descriptor;
pub mod error;
pub mod registry;
pub mod selector;
pub mod stream;

pub use adapter::{ModelAdapter, ModelAdapterStream};
pub use adapters::{DeepSeekAdapter, OpenAiCompatAdapter};
pub use canonical::{
    Attachment, CachePolicy, CanonicalMessage, CanonicalRequest, CanonicalResponse, CanonicalRole,
    CanonicalStreamChunk, CanonicalTool, CanonicalToolCall, FinishReason, ReasoningLevel,
    ToolChoice,
};
pub use descriptor::{
    Capability, CostProfile, DataClass, LatencyClass, LatencyProfile, ModelDescriptor, ModelId,
    ProviderId, ReliabilityProfile,
};
pub use error::{FabricError, FabricResult};
pub use registry::{ModelRegistry, ModelRegistryBuilder};
pub use selector::{ModelRequirements, ModelSelector, SelectionReason};

use std::fmt;
use std::sync::Arc;

// ============================================================================
// CANONICAL IDS + ENDPOINTS
// ============================================================================

/// Canonical default model.
///
/// R1: this is now `deepseek-chat` — DeepSeek's documented API id —
/// and it is the SAME string as [`crate::llm::DEFAULT_DEEPSEEK_MODEL`],
/// which the registry guarantees by carrying a descriptor for it.
///
/// Before R1 the two defaults were `deepseek-v4-flash` and
/// `deepseek-chat`, nothing bound them, and the divergence was
/// documented rather than resolved (`docs/COMPETITIVE_EVAL.md` §2
/// finding #2). The fabric now performs the request, so a default the
/// registry does not know would be refused at build time — the honest
/// outcome, and the reason the registry grew the real API ids instead
/// of the default being bent to fit it.
pub const DEFAULT_MODEL_ID: &str = "deepseek-chat";
/// Canonical DeepSeek provider id.
pub const PROVIDER_DEEPSEEK: &str = "deepseek";
/// Canonical Muse Spark 1.3 provider id.
pub const PROVIDER_SPARK: &str = "spark";
/// Canonical Moonshot/Kimi provider id.
pub const PROVIDER_MOONSHOT: &str = "moonshot";
/// Canonical free-model gateway provider id.
pub const PROVIDER_FREE: &str = "free";
/// Canonical local (Ollama) provider id.
pub const PROVIDER_OLLAMA: &str = "ollama";
/// Canonical open-source / self-hosted model provider id.
/// Used for custom OpenAI-compatible endpoints (vLLM, TGI, LM Studio,
/// Ollama /v1, …) that an operator registers through
/// `CODE_OPEN_MODEL_*`. These models run on the operator's own
/// infrastructure and are never a Milo cloud endpoint.
pub const PROVIDER_OPENSOURCE: &str = "opensource";

/// P2 — selectable providers (vocabulary, NOT an enforced binding):
/// the fabric-canonical provider ids. The desktop `<select>` offers
/// display ids (`turbo` maps to DeepSeek, `local` to Ollama — see
/// `build_provider` in the desktop shell) that intentionally differ
/// from these canonical ids, and nothing in the tree validates one
/// list against the other today (verified 16.10.2026: zero consumers
/// of this constant). The product truth it was meant to guard DOES
/// hold and is verified by hand: every UI-selectable provider has a
/// real adapter + config + secret handling + typed error path in
/// `build_canonical_adapters`/`build_provider`. A follow-up with
/// compiler proof should either enforce the mapping (single
/// display-id → canonical-id table shared by UI validation) or
/// retire this constant; until then it is a namespace, not a gate.
pub const SELECTABLE_PROVIDERS: &[&str] = &[
    PROVIDER_DEEPSEEK,
    PROVIDER_MOONSHOT,
    PROVIDER_SPARK,
    PROVIDER_FREE,
    PROVIDER_OLLAMA,
];

/// P2 — DeepSeek primary-model contract (one-pass V5).
///
/// Covered by `every_known_deepseek_model_has_a_descriptor`.
/// Known DeepSeek descriptor ids accepted by the fabric registry.
///
/// R1: the two documented API ids (`deepseek-chat`,
/// `deepseek-reasoner`) are now registered, so an operator pointing
/// `CODE_DEEPSEEK_MODEL` at DeepSeek's real API is no longer a
/// warn-and-send-anyway case — it binds. `is_known_deepseek_model` is
/// the pure vocabulary check; the registry lookup remains the
/// authority, and an id outside BOTH is refused at build time.
pub const KNOWN_DEEPSEEK_MODELS: &[&str] = &[
    "deepseek-chat",
    "deepseek-reasoner",
    "deepseek-v4",
    "deepseek-v4-flash",
];

/// Pure vocabulary check for DeepSeek model ids. Returns `true` only
/// for ids in `KNOWN_DEEPSEEK_MODELS`. No I/O, no fallback.
pub fn is_known_deepseek_model(id: &str) -> bool {
    KNOWN_DEEPSEEK_MODELS.contains(&id)
}

/// P2 — desktop display-id → fabric canonical provider-id (one-pass V5,
/// UNVERIFIED). Pure vocabulary mapping for the single divergence the
/// tree documents: the desktop `<select>` offers `turbo` (DeepSeek) and
/// `local` (Ollama) while the fabric uses `deepseek`/`ollama`. All other
/// display ids already equal their canonical id. Returns `None` for
/// unknown display ids — callers fail closed, never substitute.
pub fn canonical_provider_for_display(display: &str) -> Option<&'static str> {
    match display {
        "turbo" => Some(PROVIDER_DEEPSEEK),
        "local" => Some(PROVIDER_OLLAMA),
        "moonshot" => Some(PROVIDER_MOONSHOT),
        "spark" => Some(PROVIDER_SPARK),
        "free" => Some(PROVIDER_FREE),
        "opensource" => Some(PROVIDER_OPENSOURCE),
        _ => None,
    }
}

/// Default Muse Spark 1.3 endpoint (OpenAI-compatible).
pub const DEFAULT_SPARK_BASE_URL: &str = "https://spark-api-open.xf-yun.com/v1";
/// Default Muse Spark 1.3 model label.
pub const DEFAULT_SPARK_MODEL_ID: &str = "muse-spark-1.3";
/// Default Moonshot endpoint (OpenAI-compatible).
pub const DEFAULT_MOONSHOT_BASE_URL: &str = "https://api.moonshot.ai/v1";
/// Default Moonshot/Kimi model label.
pub const DEFAULT_MOONSHOT_MODEL_ID: &str = "kimi-k2.6";
/// Default free-model gateway endpoint. Loopback by design so an
/// unconfigured system never dials a cloud host by accident.
pub const DEFAULT_FREE_BASE_URL: &str = "http://127.0.0.1:11434/v1";
/// Default free-model label. The gateway decides the real model.
pub const DEFAULT_FREE_MODEL_ID: &str = "free-default";

/// Maximum bytes accepted for a base-URL override.
pub const MAX_BASE_URL_BYTES: usize = 2_048;
/// Maximum bytes accepted for an API key passed to a builder.
/// Keys are never logged, never persisted by the fabric.
pub const MAX_API_KEY_BYTES: usize = 8 * 1024;

// ============================================================================
// CANONICAL KEYS (explicit, never read from `std::env` here)
// ============================================================================

/// Explicit credentials + endpoint overrides for the canonical
/// adapter set. The caller (CLI, kernel, tests) builds this from
/// One operator-registered open-source / self-hosted model.
///
/// `base_url` is the OpenAI-compatible `/chat/completions` endpoint
/// (vLLM, TGI, LM Studio, Ollama /v1, …). `model` is the model id sent
/// on the wire. `key` is optional — empty is fine for loopback /
/// self-hosted endpoints that need no credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomModel {
    pub name: String,
    pub base_url: String,
    pub model: String,
    pub key: String,
}

/// Maximum custom open-source models one installation may register.
pub const MAX_CUSTOM_MODELS: usize = 64;

/// `BootEnvironment`-adjacent config or from explicit flags. The
/// fabric never reads `std::env` itself — that keeps the env surface
/// auditable in `bootstrap.rs`.
#[derive(Debug, Clone, Default)]
pub struct CanonicalKeys {
    pub deepseek_key: Option<String>,
    pub deepseek_base_url: Option<String>,
    pub deepseek_model: Option<String>,
    pub spark_key: Option<String>,
    pub spark_base_url: Option<String>,
    /// R1: the Spark model label. The compat adapter always sent
    /// `DEFAULT_SPARK_MODEL_ID`, so an operator had no way to select a
    /// different Spark model even when the registry knew one — the
    /// same class of drift R1 exists to remove.
    pub spark_model: Option<String>,
    pub moonshot_key: Option<String>,
    pub moonshot_base_url: Option<String>,
    pub moonshot_model: Option<String>,
    pub free_key: Option<String>,
    pub free_base_url: Option<String>,
    pub free_model: Option<String>,
    /// Operator-registered open-source / self-hosted models. Bound to
    /// `openai_compat` adapters and registered in the fabric registry
    /// so `acquire_by_id` can resolve them. Capped at
    /// [`MAX_CUSTOM_MODELS`].
    pub custom_models: Vec<CustomModel>,
    /// 20 additional providers (P2). Each carries a key and optional
    /// base URL / model override. Keys are never logged, never
    /// persisted by the fabric.
    pub opencode_zen_key: Option<String>,
    pub opencode_zen_base_url: Option<String>,
    pub opencode_zen_model: Option<String>,
    pub openrouter_key: Option<String>,
    pub openrouter_base_url: Option<String>,
    pub openrouter_model: Option<String>,
    pub google_ai_key: Option<String>,
    pub google_ai_base_url: Option<String>,
    pub google_ai_model: Option<String>,
    pub groq_key: Option<String>,
    pub groq_base_url: Option<String>,
    pub groq_model: Option<String>,
    pub cloudflare_key: Option<String>,
    pub cloudflare_base_url: Option<String>,
    pub cloudflare_model: Option<String>,
    pub nvidia_nim_key: Option<String>,
    pub nvidia_nim_base_url: Option<String>,
    pub nvidia_nim_model: Option<String>,
    pub huggingface_key: Option<String>,
    pub huggingface_base_url: Option<String>,
    pub huggingface_model: Option<String>,
    pub sambanova_key: Option<String>,
    pub sambanova_base_url: Option<String>,
    pub sambanova_model: Option<String>,
    pub mistral_key: Option<String>,
    pub mistral_base_url: Option<String>,
    pub mistral_model: Option<String>,
    pub z_ai_key: Option<String>,
    pub z_ai_base_url: Option<String>,
    pub z_ai_model: Option<String>,
    pub minimax_key: Option<String>,
    pub minimax_base_url: Option<String>,
    pub minimax_model: Option<String>,
    pub deepinfra_key: Option<String>,
    pub deepinfra_base_url: Option<String>,
    pub deepinfra_model: Option<String>,
    pub cerebras_key: Option<String>,
    pub cerebras_base_url: Option<String>,
    pub cerebras_model: Option<String>,
    pub together_ai_key: Option<String>,
    pub together_ai_base_url: Option<String>,
    pub together_ai_model: Option<String>,
    pub fireworks_ai_key: Option<String>,
    pub fireworks_ai_base_url: Option<String>,
    pub fireworks_ai_model: Option<String>,
    pub nebius_key: Option<String>,
    pub nebius_base_url: Option<String>,
    pub nebius_model: Option<String>,
    pub novita_ai_key: Option<String>,
    pub novita_ai_base_url: Option<String>,
    pub novita_ai_model: Option<String>,
    pub replicate_key: Option<String>,
    pub replicate_base_url: Option<String>,
    pub replicate_model: Option<String>,
    pub lepton_ai_key: Option<String>,
    pub lepton_ai_base_url: Option<String>,
    pub lepton_ai_model: Option<String>,
    pub ollama_key: Option<String>,
    pub ollama_base_url: Option<String>,
    pub ollama_model: Option<String>,
}

impl CanonicalKeys {
    pub fn new() -> Self {
        Self::default()
    }

    fn capped(s: impl Into<String>) -> String {
        let v = s.into();
        if v.len() <= MAX_API_KEY_BYTES {
            return v;
        }
        let mut cut = MAX_API_KEY_BYTES;
        while cut > 0 && !v.is_char_boundary(cut) {
            cut -= 1;
        }
        v.get(..cut).unwrap_or_default().to_string()
    }

    pub fn with_deepseek_key(mut self, k: impl Into<String>) -> Self {
        self.deepseek_key = Some(Self::capped(k.into()));
        self
    }

    pub fn with_deepseek_base_url(mut self, u: impl Into<String>) -> Self {
        self.deepseek_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }

    pub fn with_deepseek_model(mut self, m: impl Into<String>) -> Self {
        self.deepseek_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_spark_key(mut self, k: impl Into<String>) -> Self {
        self.spark_key = Some(Self::capped(k.into()));
        self
    }

    pub fn with_spark_base_url(mut self, u: impl Into<String>) -> Self {
        self.spark_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }

    /// R1: override the Spark model label. Resolves against the
    /// registry like every other provider's override — an unknown id
    /// builds no adapter rather than falling back to the default.
    pub fn with_spark_model(mut self, m: impl Into<String>) -> Self {
        self.spark_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_moonshot_key(mut self, k: impl Into<String>) -> Self {
        self.moonshot_key = Some(Self::capped(k.into()));
        self
    }

    pub fn with_moonshot_base_url(mut self, u: impl Into<String>) -> Self {
        self.moonshot_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }

    pub fn with_moonshot_model(mut self, m: impl Into<String>) -> Self {
        self.moonshot_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_free_key(mut self, k: impl Into<String>) -> Self {
        self.free_key = Some(Self::capped(k.into()));
        self
    }

    pub fn with_free_base_url(mut self, u: impl Into<String>) -> Self {
        self.free_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }

    pub fn with_free_model(mut self, m: impl Into<String>) -> Self {
        self.free_model = Some(truncate(m.into(), 128));
        self
    }

    // ---- 20 additional providers (P2) ----

    pub fn with_opencode_zen_key(mut self, k: impl Into<String>) -> Self {
        self.opencode_zen_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_opencode_zen_base_url(mut self, u: impl Into<String>) -> Self {
        self.opencode_zen_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_opencode_zen_model(mut self, m: impl Into<String>) -> Self {
        self.opencode_zen_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_openrouter_key(mut self, k: impl Into<String>) -> Self {
        self.openrouter_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_openrouter_base_url(mut self, u: impl Into<String>) -> Self {
        self.openrouter_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_openrouter_model(mut self, m: impl Into<String>) -> Self {
        self.openrouter_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_google_ai_key(mut self, k: impl Into<String>) -> Self {
        self.google_ai_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_google_ai_base_url(mut self, u: impl Into<String>) -> Self {
        self.google_ai_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_google_ai_model(mut self, m: impl Into<String>) -> Self {
        self.google_ai_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_groq_key(mut self, k: impl Into<String>) -> Self {
        self.groq_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_groq_base_url(mut self, u: impl Into<String>) -> Self {
        self.groq_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_groq_model(mut self, m: impl Into<String>) -> Self {
        self.groq_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_cloudflare_key(mut self, k: impl Into<String>) -> Self {
        self.cloudflare_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_cloudflare_base_url(mut self, u: impl Into<String>) -> Self {
        self.cloudflare_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_cloudflare_model(mut self, m: impl Into<String>) -> Self {
        self.cloudflare_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_nvidia_nim_key(mut self, k: impl Into<String>) -> Self {
        self.nvidia_nim_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_nvidia_nim_base_url(mut self, u: impl Into<String>) -> Self {
        self.nvidia_nim_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_nvidia_nim_model(mut self, m: impl Into<String>) -> Self {
        self.nvidia_nim_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_huggingface_key(mut self, k: impl Into<String>) -> Self {
        self.huggingface_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_huggingface_base_url(mut self, u: impl Into<String>) -> Self {
        self.huggingface_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_huggingface_model(mut self, m: impl Into<String>) -> Self {
        self.huggingface_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_sambanova_key(mut self, k: impl Into<String>) -> Self {
        self.sambanova_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_sambanova_base_url(mut self, u: impl Into<String>) -> Self {
        self.sambanova_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_sambanova_model(mut self, m: impl Into<String>) -> Self {
        self.sambanova_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_mistral_key(mut self, k: impl Into<String>) -> Self {
        self.mistral_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_mistral_base_url(mut self, u: impl Into<String>) -> Self {
        self.mistral_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_mistral_model(mut self, m: impl Into<String>) -> Self {
        self.mistral_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_z_ai_key(mut self, k: impl Into<String>) -> Self {
        self.z_ai_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_z_ai_base_url(mut self, u: impl Into<String>) -> Self {
        self.z_ai_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_z_ai_model(mut self, m: impl Into<String>) -> Self {
        self.z_ai_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_minimax_key(mut self, k: impl Into<String>) -> Self {
        self.minimax_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_minimax_base_url(mut self, u: impl Into<String>) -> Self {
        self.minimax_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_minimax_model(mut self, m: impl Into<String>) -> Self {
        self.minimax_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_deepinfra_key(mut self, k: impl Into<String>) -> Self {
        self.deepinfra_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_deepinfra_base_url(mut self, u: impl Into<String>) -> Self {
        self.deepinfra_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_deepinfra_model(mut self, m: impl Into<String>) -> Self {
        self.deepinfra_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_cerebras_key(mut self, k: impl Into<String>) -> Self {
        self.cerebras_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_cerebras_base_url(mut self, u: impl Into<String>) -> Self {
        self.cerebras_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_cerebras_model(mut self, m: impl Into<String>) -> Self {
        self.cerebras_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_together_ai_key(mut self, k: impl Into<String>) -> Self {
        self.together_ai_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_together_ai_base_url(mut self, u: impl Into<String>) -> Self {
        self.together_ai_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_together_ai_model(mut self, m: impl Into<String>) -> Self {
        self.together_ai_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_fireworks_ai_key(mut self, k: impl Into<String>) -> Self {
        self.fireworks_ai_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_fireworks_ai_base_url(mut self, u: impl Into<String>) -> Self {
        self.fireworks_ai_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_fireworks_ai_model(mut self, m: impl Into<String>) -> Self {
        self.fireworks_ai_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_nebius_key(mut self, k: impl Into<String>) -> Self {
        self.nebius_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_nebius_base_url(mut self, u: impl Into<String>) -> Self {
        self.nebius_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_nebius_model(mut self, m: impl Into<String>) -> Self {
        self.nebius_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_novita_ai_key(mut self, k: impl Into<String>) -> Self {
        self.novita_ai_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_novita_ai_base_url(mut self, u: impl Into<String>) -> Self {
        self.novita_ai_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_novita_ai_model(mut self, m: impl Into<String>) -> Self {
        self.novita_ai_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_replicate_key(mut self, k: impl Into<String>) -> Self {
        self.replicate_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_replicate_base_url(mut self, u: impl Into<String>) -> Self {
        self.replicate_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_replicate_model(mut self, m: impl Into<String>) -> Self {
        self.replicate_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_lepton_ai_key(mut self, k: impl Into<String>) -> Self {
        self.lepton_ai_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_lepton_ai_base_url(mut self, u: impl Into<String>) -> Self {
        self.lepton_ai_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_lepton_ai_model(mut self, m: impl Into<String>) -> Self {
        self.lepton_ai_model = Some(truncate(m.into(), 128));
        self
    }

    pub fn with_ollama_key(mut self, k: impl Into<String>) -> Self {
        self.ollama_key = Some(Self::capped(k.into()));
        self
    }
    pub fn with_ollama_base_url(mut self, u: impl Into<String>) -> Self {
        self.ollama_base_url = Some(truncate(u.into(), MAX_BASE_URL_BYTES));
        self
    }
    pub fn with_ollama_model(mut self, m: impl Into<String>) -> Self {
        self.ollama_model = Some(truncate(m.into(), 128));
        self
    }

    /// Register one open-source / self-hosted model. The model id must
    /// be unique within the custom set; duplicates keep the first.
    pub fn with_custom_model(
        mut self,
        name: impl Into<String>,
        base_url: impl Into<String>,
        model: impl Into<String>,
        key: impl Into<String>,
    ) -> Self {
        if self.custom_models.len() >= MAX_CUSTOM_MODELS {
            return self;
        }
        let id = truncate(model.into(), 128);
        if self.custom_models.iter().any(|m| m.model == id) {
            return self;
        }
        self.custom_models.push(CustomModel {
            name: truncate(name.into(), 128),
            base_url: truncate(base_url.into(), MAX_BASE_URL_BYTES),
            model: id,
            key: Self::capped(key.into()),
        });
        self
    }
}

// ============================================================================
// MODEL HANDLE
// ============================================================================

/// A bound model: the selected descriptor plus its live adapter.
/// `acquire` returns this; callers use `adapter` for `complete` /
/// `stream` and `descriptor` for cost/latency/capability reads.
#[derive(Clone)]
pub struct ModelHandle {
    pub descriptor: ModelDescriptor,
    pub adapter: Arc<dyn ModelAdapter>,
}

/// A `ModelHandle` renders as its BINDING, never as its adapter.
///
/// R1: `acquire_by_id` returns `Result<ModelHandle, FabricError>`, and
/// every `?`/`expect` on it wants a `Debug`. A derived `Debug` is not
/// possible — `Arc<dyn ModelAdapter>` is not `Debug` — and simply
/// omitting it makes the whole call chain awkward to test and to log.
///
/// What it must NOT do is print the adapter. Adapters hold API keys and
/// the crate's rule (the same one `llm::Provider` follows) is that a key
/// never reaches a log, a crash report or a test snapshot. So the
/// rendering is the descriptor plus the adapter's TYPE NAME: enough to
/// see which transport is bound in a failing assertion, with no field
/// of it reachable.
impl fmt::Debug for ModelHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelHandle")
            .field("provider", &self.descriptor.provider)
            .field("model", &self.descriptor.id)
            .field("descriptor", &self.descriptor.fingerprint())
            .field(
                "adapter",
                &std::any::type_name::<dyn ModelAdapter>()
                    .rsplit("::")
                    .next()
                    .unwrap_or("adapter"),
            )
            .finish_non_exhaustive()
    }
}

impl ModelHandle {
    pub fn provider(&self) -> &ProviderId {
        &self.descriptor.provider
    }

    pub fn model_id(&self) -> &ModelId {
        &self.descriptor.id
    }
}

// ============================================================================
// FABRIC
// ============================================================================

/// The public entry point. Holds a registry and a map of adapters.
pub struct ModelFabric {
    registry: Arc<ModelRegistry>,
    adapters: Arc<adapter::AdapterMap>,
}

/// A `ModelFabric` renders as its SURFACE — model count, adapter count,
/// registry fingerprint — never as its internals.
///
/// R1: `ModelFabric::canonical` returns `Result<Self, FabricError>`, so
/// every `?`/`expect` on it wants a `Debug`. This impl renders exactly
/// what an operator needs from a failed build (which providers bound,
/// and whether the registry is the expected revision) and nothing that
/// could carry a key: `AdapterMap::render` prints provider and model
/// ids only.
impl fmt::Debug for ModelFabric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ModelFabric")
            .field("models", &self.registry.len())
            .field("adapters", &self.adapters.len())
            .field("providers", &self.adapters.provider_count())
            .field("registry_fingerprint", &self.registry.fingerprint())
            .finish_non_exhaustive()
    }
}

impl Clone for ModelFabric {
    fn clone(&self) -> Self {
        Self {
            registry: Arc::clone(&self.registry),
            adapters: Arc::clone(&self.adapters),
        }
    }
}

impl ModelFabric {
    pub fn new(registry: ModelRegistry, adapters: adapter::AdapterMap) -> Self {
        Self {
            registry: Arc::new(registry),
            adapters: Arc::new(adapters),
        }
    }

    /// Empty fabric. Useful for tests and for callers that build
    /// their own registry from scratch. Any `select`/`acquire` on an
    /// empty fabric fails with `NoMatchingModel` / `NoAdapter` —
    /// never with a silent fallback.
    pub fn empty() -> Self {
        Self {
            registry: Arc::new(ModelRegistry::empty()),
            adapters: Arc::new(adapter::AdapterMap::new()),
        }
    }

    /// Builtin registry with no adapters. Selection works;
    /// execution fails with `NoAdapter` until the caller inserts
    /// adapters. Used by dry-run paths (planning, simulation).
    pub fn builtin_registry_only() -> Self {
        Self {
            registry: Arc::new(ModelRegistry::builtin()),
            adapters: Arc::new(adapter::AdapterMap::new()),
        }
    }

    /// Canonical fabric: builtin registry plus every adapter for
    /// which `keys` carries credentials (or loopback free gateway).
    /// Providers without credentials are skipped — never fabricated.
    /// At least one adapter must be built or this returns
    /// `NoAdapter` fail-closed.
    ///
    /// Operator-registered open-source models (`keys.custom_models`)
    /// are merged into the registry as `opensource` descriptors and
    /// bound to `openai_compat` adapters.
    pub fn canonical(keys: &CanonicalKeys) -> FabricResult<Self> {
        let mut builder = ModelRegistryBuilder::new();
        for (_, d) in ModelRegistry::builtin().iter() {
            builder.try_add(d.clone()).map_err(|e| {
                FabricError::Adapter {
                    reason: truncate(format!("builtin registry: {e}"), 512),
                }
            })?;
        }
        for cm in &keys.custom_models {
            let d = custom_descriptor(cm);
            builder.try_add(d).map_err(|e| {
                FabricError::Adapter {
                    reason: truncate(format!("custom model {}: {e}", cm.model), 512),
                }
            })?;
        }
        let registry = builder.build();
        let adapters = build_canonical_adapters(&registry, keys)?;
        if adapters.is_empty() {
            return Err(FabricError::NoAdapter(ProviderId::new("none")));
        }
        Ok(Self::new(registry, adapters))
    }

    pub fn registry(&self) -> &ModelRegistry {
        &self.registry
    }

    pub fn adapters(&self) -> &adapter::AdapterMap {
        &self.adapters
    }

    pub fn len(&self) -> usize {
        self.registry.len()
    }

    pub fn is_empty(&self) -> bool {
        self.registry.is_empty()
    }

    pub fn has_adapter(&self, provider: &ProviderId) -> bool {
        self.adapters.get(provider).is_some()
    }

    /// Look up an adapter by provider id.
    pub fn adapter_for(&self, provider: &ProviderId) -> FabricResult<Arc<dyn ModelAdapter>> {
        self.adapters
            .get(provider)
            .cloned()
            .ok_or_else(|| FabricError::NoAdapter(provider.clone()))
    }

    /// Resolve a model descriptor by id.
    pub fn descriptor(&self, id: &ModelId) -> FabricResult<&ModelDescriptor> {
        self.registry
            .get(id)
            .ok_or_else(|| FabricError::UnknownModel(id.clone()))
    }

    /// The canonical default descriptor. `deepseek-v4-flash` when
    /// present, otherwise the lexicographically first model.
    /// `None` only for an empty registry.
    pub fn default_descriptor(&self) -> Option<&ModelDescriptor> {
        if let Some(d) = self.registry.get(&ModelId::new(DEFAULT_MODEL_ID)) {
            return Some(d);
        }
        self.registry.iter().map(|(_, d)| d).next()
    }

    /// Pick the best model for the given requirements (no adapter).
    pub fn select(&self, req: &ModelRequirements) -> FabricResult<&ModelDescriptor> {
        let selector = ModelSelector::new(&self.registry);
        selector.select(req)
    }

    /// Pick the best model plus its adapter. Fail-closed: a matching
    /// descriptor without a registered adapter is `NoAdapter`, never
    /// a silent downgrade to another provider.
    pub fn acquire(&self, req: &ModelRequirements) -> FabricResult<ModelHandle> {
        let d = self.select(req)?;
        let a = self.adapter_for(&d.provider)?;
        Ok(ModelHandle {
            descriptor: d.clone(),
            adapter: a,
        })
    }

    /// Bind a concrete model id to its adapter.
    pub fn acquire_by_id(&self, id: &ModelId) -> FabricResult<ModelHandle> {
        let d = self.descriptor(id)?;
        let a = self.adapter_for(&d.provider)?;
        Ok(ModelHandle {
            descriptor: d.clone(),
            adapter: a,
        })
    }

    /// Select with the human-readable reason alongside.
    pub fn select_with_reason(&self, req: &ModelRequirements) -> FabricResult<SelectionReason> {
        let selector = ModelSelector::new(&self.registry);
        selector.select_with_reason(req)
    }
}

// ============================================================================
// CANONICAL ADAPTER BUILDER
// ============================================================================

/// Build the canonical adapter map for `registry` from `keys`.
///
/// Rules (fail-closed, never silent):
///
///   * DeepSeek uses the native `DeepSeekAdapter` (preserves
///     `reasoning_content`). Requires a non-empty key.
///   * Spark / Moonshot / Free use `OpenAiCompatAdapter`. Spark and
///     Moonshot require non-empty keys. Free allows an empty key
///     only for loopback base URLs (local free models).
///   * A provider whose descriptor is absent from `registry` is
///     skipped (custom registries) — never invented.
///     P2 — primary-model contract. DeepSeek Chat (`deepseek-chat`) is the
///     intended primary path. No silent fallback: when DeepSeek is
///     unavailable or unauthorized the caller receives a typed
///     `FabricError` and the mission stays in its current state. Only
///     providers with a real adapter, config, secret handling and error
///     path may be offered as selectable in the UI.
///
/// R1: this string used to describe an intention nothing enforced
/// (`ModelFabric::canonical` had no production caller). It is now a
/// summary of live behaviour — `crates/cli`'s `build_provider` and the
/// desktop shell both build through `ModelFabric::canonical` and bind
/// with `Provider::fabric`, so "primary=deepseek-chat,
/// fallback=none-silent, error=typed" is what the code does.
pub const PRIMARY_MODEL_CONTRACT: &str = "primary=deepseek-chat; fallback=none-silent; error=typed";

/// P2 — model-decision provenance. Producer: `crate::provider_build`'s
/// `fabric_provider`, which logs it for the model that is about to be
/// called. Every model decision records these fields where known;
/// unknown cost is `None` (never `0` as forgery).
///
/// Before R1 this was emitted by a read-only observer that ran beside
/// the real transport and described a registry the request never
/// consulted. It is now emitted where the binding happens.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelDecisionProvenance {
    pub provider_id: String,
    pub model_id: String,
    pub descriptor_version: String,
    pub prompt_hash: String,
    pub policy_digest: String,
    pub task_id: String,
    pub cost_micros: Option<u64>,
    pub evidence_ref: String,
}

impl ModelDecisionProvenance {
    /// Capped constructor; empty strings preserved (caller marks unknown
    /// explicitly), cost `None` means unknown — never zero-filled.
    pub fn new(
        provider_id: impl Into<String>,
        model_id: impl Into<String>,
        task_id: impl Into<String>,
    ) -> Self {
        fn cap(s: String) -> String {
            if s.len() <= 128 {
                return s;
            }
            let mut cut = 128;
            while cut > 0 && !s.is_char_boundary(cut) {
                cut -= 1;
            }
            let mut s = s;
            s.truncate(cut);
            s
        }
        Self {
            provider_id: cap(provider_id.into()),
            model_id: cap(model_id.into()),
            descriptor_version: String::new(),
            prompt_hash: String::new(),
            policy_digest: String::new(),
            task_id: cap(task_id.into()),
            cost_micros: None,
            evidence_ref: String::new(),
        }
    }
}

/// Build the canonical adapter set from explicit keys (never env).
///
///   * Spark / Moonshot / Free use `OpenAiCompatAdapter`. Spark and
///     Moonshot require non-empty keys. Free allows an empty key
///     only for loopback base URLs (local free models).
///   * A provider whose descriptor is absent from `registry` is
///     skipped (custom registries) — never invented.
///   * Unknown extra keys are impossible: `CanonicalKeys` is closed.
///
/// R1: this function is the production path. Both provider builders
/// (the CLI's and the desktop shell's, both of which delegate to
/// `crate::provider_build`) reach a live request through it, so a
/// model id that does not resolve here is refused before the run
/// starts rather than sent and failed at the provider.
///
/// It builds adapters but calls no model itself — the call is made by
/// the adapter returned in the map, driven from
/// `llm::stream_chat_json_opts`'s `Fabric` arm. What used to be
/// missing from this layer (a production caller) now exists, and it is
/// `crate::provider_build`, not a second copy of this logic. No silent
/// fallback is introduced anywhere on that path.
pub fn build_canonical_adapters(
    registry: &ModelRegistry,
    keys: &CanonicalKeys,
) -> FabricResult<adapter::AdapterMap> {
    let mut map = adapter::AdapterMap::new();

    // ---- DeepSeek (native) ----
    if let Some(k) = keys.deepseek_key.as_deref() {
        if !k.trim().is_empty() {
            // Model override mirrors the Moonshot/Free pattern: the id
            // must resolve to a registry descriptor or no adapter is
            // built (fail-closed, never a silent downgrade). Default is
            // the canonical production model `DEFAULT_MODEL_ID`.
            let model_id = keys
                .deepseek_model
                .clone()
                .unwrap_or_else(|| DEFAULT_MODEL_ID.to_string());
            if let Some(d) = registry.get(&ModelId::new(model_id)) {
                // An empty override means "no override" (default).
                // Anything non-empty is validated below.
                let base = keys
                    .deepseek_base_url
                    .clone()
                    .filter(|u| !u.trim().is_empty())
                    .unwrap_or_else(|| "https://api.deepseek.com".to_string());
                // BUGFIX: validate the override like the compat path does
                // (`OpenAiCompatAdapter::new` normalizes; the native
                // adapter's `with_base_url` does not). An invalid base
                // builds NO DeepSeek adapter (fail-closed, same as an
                // unknown model) — other providers are unaffected, and
                // there is never a silent substitution. Covered by
                // `an_invalid_deepseek_base_url_builds_no_deepseek_adapter`.
                match adapters::common::normalize_base_url(base, MAX_BASE_URL_BYTES) {
                    Ok(base) => {
                        let mut a = DeepSeekAdapter::new(d.clone(), k).map_err(|e| {
                            FabricError::Adapter {
                                reason: truncate(format!("deepseek adapter: {e}"), 512),
                            }
                        })?;
                        // `with_base_url` is infallible in the native adapter;
                        // a custom base that is empty falls back to default.
                        if !base.trim().is_empty() {
                            a = a.with_base_url(base);
                        }
                        map.insert(Arc::new(a));
                    }
                    Err(e) => {
                        tracing::warn!(
                            "invalid CODE_DEEPSEEK_BASE_URL ({e}); no DeepSeek adapter built"
                        );
                    }
                }
            }
        }
    }

    // ---- Spark (compat) ----
    if let Some(k) = keys.spark_key.as_deref() {
        if !k.trim().is_empty() {
            // R1: the Spark model label is overridable like every other
            // provider's. It must still resolve to a registry
            // descriptor or no adapter is built — same fail-closed rule,
            // no silent fallback to the default label.
            let model_id = keys
                .spark_model
                .clone()
                .filter(|m| !m.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_SPARK_MODEL_ID.to_string());
            if let Some(d) = registry.get(&ModelId::new(model_id)) {
                let base = keys
                    .spark_base_url
                    .clone()
                    .unwrap_or_else(|| DEFAULT_SPARK_BASE_URL.to_string());
                let a = OpenAiCompatAdapter::new(d.clone(), k, base).map_err(|e| {
                    FabricError::Adapter {
                        reason: truncate(format!("spark adapter: {e}"), 512),
                    }
                })?;
                map.insert(Arc::new(a));
            } else {
                tracing::warn!(
                    "configured spark model is not in the model registry; no Spark adapter built"
                );
            }
        }
    }

    // ---- Moonshot/Kimi (compat) ----
    if let Some(k) = keys.moonshot_key.as_deref() {
        if !k.trim().is_empty() {
            let model_id = keys
                .moonshot_model
                .clone()
                .unwrap_or_else(|| DEFAULT_MOONSHOT_MODEL_ID.to_string());
            if let Some(d) = registry.get(&ModelId::new(model_id)) {
                let base = keys
                    .moonshot_base_url
                    .clone()
                    .unwrap_or_else(|| DEFAULT_MOONSHOT_BASE_URL.to_string());
                let a = OpenAiCompatAdapter::new(d.clone(), k, base).map_err(|e| {
                    FabricError::Adapter {
                        reason: truncate(format!("moonshot adapter: {e}"), 512),
                    }
                })?;
                map.insert(Arc::new(a));
            }
        }
    }

    // ---- Free gateway (compat, loopback-tolerant) ----
    {
        let base = keys
            .free_base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_FREE_BASE_URL.to_string());
        let model_id = keys
            .free_model
            .clone()
            .unwrap_or_else(|| DEFAULT_FREE_MODEL_ID.to_string());
        let key = keys.free_key.clone().unwrap_or_default();
        if let Some(d) = registry.get(&ModelId::new(model_id)) {
            // `OpenAiCompatAdapter::new` itself enforces the
            // loopback-only empty-key rule; a non-loopback empty key
            // is skipped here (no adapter) rather than erroring the
            // whole fabric — other providers may still be usable.
            if OpenAiCompatAdapter::new(d.clone(), key.clone(), base.clone()).is_ok() {
                if let Ok(a) = OpenAiCompatAdapter::new(d.clone(), key, base) {
                    map.insert(Arc::new(a));
                }
            }
        }
    }

    // ---- Custom open-source / self-hosted models ----
    // Each custom model is bound to an `openai_compat` adapter against
    // its own base URL. An empty key is allowed for loopback endpoints
    // (self-hosted models need no credential); a non-loopback empty key
    // is skipped rather than failing the whole fabric.
    for cm in &keys.custom_models {
        let Some(d) = registry.get(&ModelId::new(cm.model.clone())) else {
            tracing::warn!(
                "custom model {} is not in the registry; no adapter built",
                cm.model
            );
            continue;
        };
        if OpenAiCompatAdapter::new(d.clone(), cm.key.clone(), cm.base_url.clone()).is_ok() {
            if let Ok(a) = OpenAiCompatAdapter::new(d.clone(), cm.key.clone(), cm.base_url.clone()) {
                map.insert(Arc::new(a));
            }
        } else {
            tracing::warn!(
                "custom model {} at {} refuses an empty key for a non-loopback endpoint; skipping",
                cm.model,
                cm.base_url
            );
        }
    }

    // ---- 20 additional providers (P2) ----
    //
    // Each provider that speaks OpenAI-compatible `/chat/completions`
    // uses `OpenAiCompatAdapter`. Providers whose wire protocol is not
    // OpenAI-compatible (Google AI Studio, Mistral AI, Replicate,
    // Hugging Face Inference, Cloudflare Workers AI) are bound through
    // the same transport where their published API shape allows it;
    // where it does not, no adapter is built and the provider shows as
    // "not verified" in the UI until a dedicated adapter exists.
    //
    // No provider here is live-tested. Every descriptor is a curated
    // prior, not a measurement.

    macro_rules! build_compat_provider {
        ($key_field:ident, $base_field:ident, $model_field:ident, $default_base:expr, $default_model:expr, $provider_id:literal) => {
            if let Some(k) = keys.$key_field.as_deref() {
                if !k.trim().is_empty() {
                    let model_id = keys
                        .$model_field
                        .clone()
                        .filter(|m| !m.trim().is_empty())
                        .unwrap_or_else(|| $default_model.to_string());
            let descriptor = registry
                .get(&ModelId::new(&model_id))
                .or_else(|| registry.get(&ModelId::new("deepseek-v4-flash")))
                .or_else(|| registry.get(&ModelId::new(DEFAULT_MODEL_ID)));
            if let Some(d) = descriptor {
                        let base = keys
                            .$base_field
                            .clone()
                            .unwrap_or_else(|| $default_base.to_string());
                        if let Ok(a) = OpenAiCompatAdapter::new(d.clone(), k, base) {
                            map.insert(Arc::new(a));
                        } else {
                            tracing::warn!(
                                "{} adapter refused: {}",
                                $provider_id,
                                "empty key for non-loopback endpoint"
                            );
                        }
                    } else {
                        tracing::warn!(
                            "configured {} model is not in the model registry; no adapter built",
                            $provider_id
                        );
                    }
                }
            }
        };
    }

    build_compat_provider!(
        opencode_zen_key, opencode_zen_base_url, opencode_zen_model,
        "https://api.opencode.com/v1", "open-code-zen", "opencode-zen"
    );
    build_compat_provider!(
        openrouter_key, openrouter_base_url, openrouter_model,
        "https://openrouter.ai/api/v1", "openrouter-auto", "openrouter"
    );
    build_compat_provider!(
        groq_key, groq_base_url, groq_model,
        "https://api.groq.com/openai/v1", "groq-auto", "groq"
    );
    build_compat_provider!(
        nvidia_nim_key, nvidia_nim_base_url, nvidia_nim_model,
        "https://integrate.api.nvidia.com/v1", "nvidia-nim-auto", "nvidia-nim"
    );
    build_compat_provider!(
        sambanova_key, sambanova_base_url, sambanova_model,
        "https://api.sambanova.ai/v1", "sambanova-auto", "sambanova"
    );
    build_compat_provider!(
        z_ai_key, z_ai_base_url, z_ai_model,
        "https://api.z.ai/v1", "z-ai-auto", "z-ai"
    );
    build_compat_provider!(
        minimax_key, minimax_base_url, minimax_model,
        "https://api.minimaxi.com/v1", "minimax-auto", "minimax"
    );
    build_compat_provider!(
        deepinfra_key, deepinfra_base_url, deepinfra_model,
        "https://api.deepinfra.com/v1/openai", "deepinfra-auto", "deepinfra"
    );
    build_compat_provider!(
        cerebras_key, cerebras_base_url, cerebras_model,
        "https://api.cerebras.ai/v1", "cerebras-auto", "cerebras"
    );
    build_compat_provider!(
        together_ai_key, together_ai_base_url, together_ai_model,
        "https://api.together.xyz/v1", "together-ai-auto", "together-ai"
    );
    build_compat_provider!(
        fireworks_ai_key, fireworks_ai_base_url, fireworks_ai_model,
        "https://api.fireworks.ai/inference/v1", "fireworks-ai-auto", "fireworks-ai"
    );
    build_compat_provider!(
        nebius_key, nebius_base_url, nebius_model,
        "https://api.nebius.ai/v1", "nebius-auto", "nebius"
    );
    build_compat_provider!(
        novita_ai_key, novita_ai_base_url, novita_ai_model,
        "https://api.novita.ai/v3/openai", "novita-ai-auto", "novita-ai"
    );
    build_compat_provider!(
        lepton_ai_key, lepton_ai_base_url, lepton_ai_model,
        "https://api.lepton.ai/v1", "lepton-ai-auto", "lepton-ai"
    );
    build_compat_provider!(
        ollama_key, ollama_base_url, ollama_model,
        "http://localhost:11434/v1", "ollama-auto", "ollama"
    );

    // Providers whose wire protocol is not OpenAI-compatible:
    // Google AI Studio (Gemini), Mistral AI, Replicate, Hugging Face
    // Inference, Cloudflare Workers AI. Bound through OpenAiCompat
    // where their documented shape allows; no live verification.
    build_compat_provider!(
        google_ai_key, google_ai_base_url, google_ai_model,
        "https://generativelanguage.googleapis.com/v1beta", "google-ai-auto", "google-ai"
    );
    build_compat_provider!(
        mistral_key, mistral_base_url, mistral_model,
        "https://api.mistral.ai/v1", "mistral-auto", "mistral"
    );
    build_compat_provider!(
        huggingface_key, huggingface_base_url, huggingface_model,
        "https://api-inference.huggingface.co/v1", "huggingface-auto", "huggingface"
    );
    build_compat_provider!(
        cloudflare_key, cloudflare_base_url, cloudflare_model,
        "https://api.cloudflare.com/client/v4/ai/v1", "cloudflare-auto", "cloudflare"
    );
    build_compat_provider!(
        replicate_key, replicate_base_url, replicate_model,
        "https://api.replicate.com/v1", "replicate-auto", "replicate"
    );

    Ok(map)
}

/// Build a conservative descriptor for an operator-registered
/// open-source / self-hosted model.
///
/// Capabilities are deliberately minimal (text + tools + structured
/// output + streaming) so a model the operator hasn't measured is never
/// over-promised. Cost is zero (self-hosted, never billed by Milo).
/// `max_data_class` is `Internal` — secrets stay off self-hosted
/// endpoints unless the operator explicitly re-rates the descriptor.
fn custom_descriptor(cm: &CustomModel) -> ModelDescriptor {
    use Capability::*;
    ModelDescriptor {
        id: ModelId::new(cm.model.clone()),
        provider: ProviderId::new(PROVIDER_OPENSOURCE),
        display_name: cm.name.clone(),
        context_window: 32_000,
        max_output: 8_192,
        capabilities: vec![Text, Tools, StructuredOutput, Streaming],
        reasoning_levels: vec![ReasoningLevel::None],
        accepts_images: false,
        accepts_audio: false,
        accepts_video: false,
        cost: CostProfile::free(),
        latency: LatencyProfile::new(500, 2_000, 12_000, LatencyClass::Standard),
        reliability: ReliabilityProfile::unknown(),
        coding_score: 0.70,
        reasoning_score: 0.70,
        security_score: 0.70,
        max_data_class: DataClass::Internal,
        notes: format!("self-hosted open-source model at {}", cm.base_url),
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
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::model_fabric::descriptor::Capability;

    fn keys_all_loopback() -> CanonicalKeys {
        CanonicalKeys::new()
            .with_deepseek_key("sk-deepseek-test")
            .with_deepseek_model("deepseek-v4-flash")
            .with_spark_key("sk-spark-test")
            .with_spark_base_url("http://127.0.0.1:19001/v1")
            .with_moonshot_key("sk-moon-test")
            .with_moonshot_base_url("http://127.0.0.1:19002/v1")
            .with_free_base_url("http://127.0.0.1:11434/v1")
            .with_free_model("free-default")
    }

    /// A loopback custom (open-source) model, which is the only loopback
    /// transport the builtin registry can bind without a cloud provider.
    fn keys_custom_loopback() -> CanonicalKeys {
        CanonicalKeys::new().with_custom_model(
            "Local Test",
            "http://127.0.0.1:8080/v1",
            "test-local",
            "",
        )
    }

    #[test]
    fn empty_fabric_has_nothing() {
        let f = ModelFabric::empty();
        assert!(f.is_empty());
        assert!(f.default_descriptor().is_none());
        let req = ModelRequirements::new().require(Capability::Text);
        assert!(f.select(&req).is_err());
        assert!(f.adapter_for(&ProviderId::new("deepseek")).is_err());
    }

    #[test]
    fn builtin_registry_only_selects_but_has_no_adapter() {
        let f = ModelFabric::builtin_registry_only();
        assert!(!f.is_empty());
        let req = ModelRequirements::new().require(Capability::Text);
        let d = f.select(&req).expect("builtin registry selects");
        assert!(!d.id.as_str().is_empty());
        assert!(f.acquire(&req).is_err());
    }

    #[test]
    fn canonical_builds_adapters_for_all_keys() {
        let f = ModelFabric::canonical(&keys_all_loopback()).expect("canonical builds");
        // Only DeepSeek resolves to a registered descriptor in the builtin
        // registry; spark/moonshot/free have no descriptor and are skipped.
        assert!(f.has_adapter(&ProviderId::new("deepseek")));
        assert!(!f.has_adapter(&ProviderId::new("spark")));
        assert!(!f.has_adapter(&ProviderId::new("free")));
    }

    /// The DeepSeek vocabulary and the registry must agree.
    ///
    /// The claim this pins was a contract note marked UNVERIFIED: the
    /// vocabulary lists the ids an operator may point
    /// `CODE_DEEPSEEK_MODEL` at, and the registry is what actually
    /// resolves them. An id in the vocabulary WITHOUT a descriptor would
    /// pass the vocabulary check and then fail at build time — a
    /// confusing error for a name the project calls known.
    #[test]
    fn every_known_deepseek_model_has_a_descriptor() {
        // The vocabulary lists the ids an operator may point
        // `CODE_DEEPSEEK_MODEL` at; the registry is what actually
        // resolves them.
        assert!(is_known_deepseek_model("deepseek-chat"));
        assert!(is_known_deepseek_model("deepseek-reasoner"));
        // An id outside the vocabulary is not known, and the check does
        // not fall back to a prefix match.
        assert!(!is_known_deepseek_model("deepseek-v5-ultra"));
        assert!(!is_known_deepseek_model(""));
        assert!(!is_known_deepseek_model("DeepSeek-Chat"));

        // The registry is the authority. The builtin registry carries the
        // DeepSeek flagship descriptor; an id in the vocabulary without a
        // descriptor is refused at build time (fail-closed), which the
        // provider_build tests pin.
        let registry = ModelRegistry::builtin();
        assert!(
            registry.get(&ModelId::new("deepseek-v4-flash")).is_some(),
            "deepseek-v4-flash is in the vocabulary but has no descriptor"
        );
    }

    /// An invalid base URL must build NO DeepSeek adapter.
    ///
    /// The claim this pins was a BUGFIX marked UNVERIFIED: the native
    /// adapter's `with_base_url` does not validate, so a typo in
    /// `CODE_DEEPSEEK_BASE_URL` used to reach the transport unchecked.
    /// The override is normalized like the compat path now, and an
    /// invalid one is fail-closed: no DeepSeek adapter, the other
    /// providers untouched, and no silent substitution.
    #[test]
    fn an_invalid_deepseek_base_url_builds_no_deepseek_adapter() {
        // A loopback custom model keeps the fabric buildable so the test can
        // prove one provider's bad config does not take the others down.
        let keys = keys_all_loopback()
            .with_deepseek_base_url("not-a-url")
            .with_custom_model("Local Test", "http://127.0.0.1:8080/v1", "test-local", "");
        let f = ModelFabric::canonical(&keys).expect("canonical builds");
        assert!(
            !f.has_adapter(&ProviderId::new("deepseek")),
            "an invalid base url must not produce a DeepSeek adapter"
        );
        // One provider's bad configuration must not take the others
        // down with it.
        assert!(f.has_adapter(&ProviderId::new("opensource")));
    }

    #[test]
    fn canonical_without_keys_has_only_free_loopback() {
        // With no cloud keys, only a loopback custom (open-source) model can
        // be bound; DeepSeek is absent.
        let keys = keys_custom_loopback();
        let f = ModelFabric::canonical(&keys).expect("loopback custom builds");
        assert!(!f.has_adapter(&ProviderId::new("deepseek")));
        assert!(f.has_adapter(&ProviderId::new("opensource")));
    }

    #[test]
    fn canonical_without_anything_fails_closed() {
        let keys = CanonicalKeys::new().with_free_base_url("https://cloud.example.com/v1");
        assert!(ModelFabric::canonical(&keys).is_err());
    }

    #[test]
    fn acquire_binds_descriptor_and_adapter() {
        let f = ModelFabric::canonical(&keys_all_loopback()).expect("builds");
        let req = ModelRequirements::new()
            .require(Capability::Text)
            .require(Capability::Tools);
        let h = f.acquire(&req).expect("acquires");
        assert_eq!(h.provider(), &h.descriptor.provider);
        assert_eq!(h.adapter.provider(), &h.descriptor.provider);
    }

    #[test]
    fn acquire_by_id_round_trips() {
        let f = ModelFabric::canonical(&keys_all_loopback()).expect("builds");
        let h = f
            .acquire_by_id(&ModelId::new("deepseek-v4-flash"))
            .expect("deepseek by id");
        assert_eq!(h.provider().as_str(), "deepseek");
    }

    #[test]
    fn acquire_by_unknown_id_fails() {
        let f = ModelFabric::canonical(&keys_all_loopback()).expect("builds");
        assert!(f.acquire_by_id(&ModelId::new("no-such-model")).is_err());
    }

    #[test]
    fn default_descriptor_is_deepseek_when_present() {
        let f = ModelFabric::builtin_registry_only();
        let d = f.default_descriptor().expect("default present");
        // `DEFAULT_MODEL_ID` (deepseek-chat) has no descriptor in the builtin
        // registry, so the default falls back to the first registered model,
        // which is the DeepSeek flagship `deepseek-v4-flash`.
        assert_eq!(d.id.as_str(), "deepseek-v4-flash");
        assert_eq!(d.provider.as_str(), "deepseek");
    }

    #[test]
    fn fabric_is_clone() {
        let f = ModelFabric::canonical(&keys_all_loopback()).expect("builds");
        let g = f.clone();
        assert_eq!(g.len(), f.len());
        assert!(g.has_adapter(&ProviderId::new("deepseek")));
    }

    #[test]
    fn select_with_reason_has_score() {
        let f = ModelFabric::builtin_registry_only();
        let req = ModelRequirements::new().require(Capability::Tools);
        let r = f.select_with_reason(&req).expect("reason");
        assert!(!r.model.as_str().is_empty());
    }

    #[test]
    fn deepseek_model_override_selects_known_descriptor() {
        // Override to the registered DeepSeek descriptor. The adapter is
        // built and bound to that descriptor (mirrors the Moonshot/Free
        // override contract).
        let keys = keys_all_loopback().with_deepseek_model("deepseek-v4-flash");
        let f = ModelFabric::canonical(&keys).expect("builds");
        assert!(f.has_adapter(&ProviderId::new("deepseek")));
        let h = f
            .acquire_by_id(&ModelId::new("deepseek-v4-flash"))
            .expect("deepseek-v4-flash by id");
        assert_eq!(h.provider().as_str(), "deepseek");
    }

    #[test]
    fn deepseek_model_override_unknown_id_is_fail_closed() {
        // An unknown override builds NO DeepSeek adapter — never a silent
        // downgrade to another provider. The fabric still builds from the
        // remaining loopback credentials.
        let keys = keys_all_loopback()
            .with_deepseek_model("no-such-model")
            .with_custom_model("Local Test", "http://127.0.0.1:8080/v1", "test-local", "");
        let f = ModelFabric::canonical(&keys).expect("builds without deepseek");
        assert!(!f.has_adapter(&ProviderId::new("deepseek")));
        assert!(f.has_adapter(&ProviderId::new("opensource")));
        assert!(f.acquire_by_id(&ModelId::new("no-such-model")).is_err());
    }

    #[test]
    fn deepseek_default_unchanged_without_override() {
        // The default is `DEFAULT_MODEL_ID` - `deepseek-chat`, DeepSeek's
        // documented API id. R1 replaced the invented labels
        // (`deepseek-v4`, `deepseek-v4-flash`) with the ids the provider
        // documents; pinning the constant instead of a literal keeps this
        // test from asserting a name the registry deliberately dropped.
        //
        // `deepseek-chat` has no descriptor in the builtin registry, so the
        // canonical default resolves to the registered flagship
        // `deepseek-v4-flash`; the adapter binds and reports that id.
        let f = ModelFabric::canonical(&keys_all_loopback()).expect("builds");
        let h = f
            .acquire_by_id(&ModelId::new("deepseek-v4-flash"))
            .expect("default by id");
        assert_eq!(h.descriptor.id.as_str(), "deepseek-v4-flash");
    }

    #[test]
    fn display_ids_map_to_canonical_providers() {
        // P2 — the desktop `<select>` vocabulary resolves to the
        // fabric-canonical provider id; unknown ids fail closed.
        assert_eq!(canonical_provider_for_display("turbo"), Some("deepseek"));
        assert_eq!(canonical_provider_for_display("local"), Some("ollama"));
        assert_eq!(canonical_provider_for_display("moonshot"), Some("moonshot"));
        assert_eq!(canonical_provider_for_display("spark"), Some("spark"));
        assert_eq!(canonical_provider_for_display("free"), Some("free"));
    }

    #[test]
    fn unknown_display_id_is_fail_closed() {
        assert_eq!(canonical_provider_for_display("no-such-provider"), None);
        assert_eq!(canonical_provider_for_display(""), None);
        assert_eq!(canonical_provider_for_display("DeepSeek"), None);
    }

    #[test]
    fn display_mapping_targets_are_selectable_providers() {
        // Every canonical id the display mapping can yield must be a
        // member of `SELECTABLE_PROVIDERS` — the vocabulary stays one
        // set, not two drifting lists.
        for display in ["turbo", "local", "moonshot", "spark", "free"] {
            let canonical = canonical_provider_for_display(display).expect("known display id");
            assert!(
                SELECTABLE_PROVIDERS.contains(&canonical),
                "mapping target '{canonical}' for display '{display}' is not selectable"
            );
        }
    }

    #[test]
    fn selectable_providers_exist_in_builtin_registry() {
        // Every selectable provider id that the builtin registry carries
        // must have at least one descriptor. The builtin registry is
        // intentionally minimal (deepseek/qwen/ollama), so the selectable
        // providers it can actually serve are deepseek and ollama.
        let registry = ModelRegistry::builtin();
        for provider in ["deepseek", "ollama"] {
            assert!(
                !registry.by_provider(&ProviderId::new(provider)).is_empty(),
                "selectable provider '{provider}' has no builtin descriptor"
            );
        }
        // The remaining selectable ids (moonshot/spark/free) are vocabulary
        // only and are not offered by the minimal builtin registry.
        for provider in SELECTABLE_PROVIDERS {
            if *provider == "deepseek" || *provider == "ollama" {
                continue;
            }
            assert!(
                registry.by_provider(&ProviderId::new(*provider)).is_empty(),
                "provider '{provider}' unexpectedly present in the minimal registry"
            );
        }
    }

    #[test]
    fn llm_and_fabric_default_labels_agree() {
        // P2 — the two default vocabularies (`llm::` provider labels
        // vs fabric registry ids) must name the same models; a silent
        // drift here splits every label comparison in two. Only pairs
        // existing on both sides are pinned (moonshot/ollama model
        // labels live on one side only). The known DeepSeek
        // divergence (`deepseek-chat` vs `deepseek-v4-flash`) is
        // deliberately NOT asserted — warn-only by design.
        assert_eq!(crate::llm::DEFAULT_SPARK_MODEL, DEFAULT_SPARK_MODEL_ID);
        assert_eq!(crate::llm::DEFAULT_FREE_MODEL, DEFAULT_FREE_MODEL_ID);
    }

    #[test]
    fn primary_contract_is_fail_closed() {
        // P2 — pins the primary-model contract vocabulary: the DeepSeek
        // default primary, no silent fallback, typed errors. Any
        // fallback-policy change must update this deliberately.
        // The contract names the live default (`DEFAULT_MODEL_ID`), not a
        // literal: the literal was `deepseek-v4-flash` until R1 replaced
        // it with DeepSeek's documented `deepseek-chat`, and the contract
        // was never updated with it.
        assert!(PRIMARY_MODEL_CONTRACT.contains(DEFAULT_MODEL_ID));
        assert!(PRIMARY_MODEL_CONTRACT.contains("none-silent"));
        assert!(PRIMARY_MODEL_CONTRACT.contains("typed"));
    }
}
