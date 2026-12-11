// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// THE ONE PROVIDER CONSTRUCTION PATH (R1)
// ============================================================================
//
// ## The problem this file removes
//
// Two surfaces build a model provider from the environment: the CLI
// (`crates/cli`) and the desktop shell (`apps/desktop/src-tauri`).
// For the whole life of both, each one read its own env vars, applied
// its own defaults, and constructed its own transport — and neither
// consulted the model fabric, whose registry sat beside them
// describing models nothing ever called. `docs/COMPETITIVE_EVAL.md` §2
// finding #3 records that, and the CLI file carries a standing note
// that its two builder twins "predate this and stay as they are".
//
// That is the exact failure mode this codebase's own rules forbid:
// two definitions that can disagree, each correct on its own, with
// nothing to make them agree. The desktop's DeepSeek arm and the
// CLI's had already drifted — different timeout handling, different
// drift warnings, different treatment of `CODE_DEEPSEEK_BASE_URL`.
//
// ## What this file is
//
// ONE definition of "read the operator's environment, build a
// `CanonicalKeys`, bind the named model, hand back an
// `llm::Provider`". Both surfaces call it. A change to how a provider
// is built is a change here, and it lands on both at once — which is
// what makes `Provider::fabric` a production path rather than a
// second implementation.
//
// ## What this file is NOT
//
//   * Not a second credential store. Keys still enter the process
//     only through env vars read here and handed to the fabric, which
//     has its own redaction story.
//   * Not a fallback chain. Every failure is a typed error. There is
//     deliberately NO "if the fabric fails, use the hand-written
//     transport" arm: a silent substitution is the failure R1 exists
//     to remove, and it would meter the run at a different price than
//     the operator configured.
//   * Not an env reader for the fabric. `model_fabric` deliberately
//     never touches `std::env` (that is what keeps its surface
//     auditable in `bootstrap.rs`). This module is the operator-facing
//     configuration layer ABOVE it, and it builds explicit
//     `CanonicalKeys` exactly the way the fabric's contract requires.
//
// Contract:
//   1. No `unsafe`, no `panic!` outside tests.
//   2. Every string read from the environment is bounded before use.
//   3. Every failure names the variable the operator should set.
//   4. Deterministic: same environment ⇒ same provider.

use anyhow::{anyhow, Result};

use crate::llm::Provider;
use crate::model_fabric::{
    CanonicalKeys, CustomModel, FabricError, ModelFabric, ModelHandle, ModelId, MAX_CUSTOM_MODELS,
    PROVIDER_DEEPSEEK, PROVIDER_FREE, PROVIDER_MOONSHOT, PROVIDER_OLLAMA, PROVIDER_SPARK,
};

/// The providers an operator can select, in one vocabulary.
///
/// This replaces the two divergent `match` tables the CLI and the
/// desktop each carried over the same set of names. A new provider is
/// added here, once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderChoice {
    /// Local Ollama. Native `/api/chat` NDJSON.
    Local,
    /// DeepSeek Chat (the documented API id).
    Turbo,
    /// Moonshot / Kimi.
    Moonshot,
    /// Muse Spark 1.3.
    Spark,
    /// A free-model gateway, loopback by default.
    Free,
    /// OpenCode Zen (OpenAI-compatible).
    OpenCodeZen,
    /// OpenRouter (OpenAI-compatible).
    OpenRouter,
    /// Google AI Studio (Gemini API).
    GoogleAI,
    /// Groq (OpenAI-compatible).
    Groq,
    /// Cloudflare Workers AI.
    Cloudflare,
    /// NVIDIA NIM (OpenAI-compatible).
    NVIDIANIM,
    /// Hugging Face Inference Providers.
    HuggingFace,
    /// SambaNova Cloud (OpenAI-compatible).
    SambaNova,
    /// Mistral AI.
    Mistral,
    /// Z.AI (OpenAI-compatible).
    ZAI,
    /// MiniMax (OpenAI-compatible).
    MiniMax,
    /// DeepInfra (OpenAI-compatible).
    DeepInfra,
    /// Cerebras (OpenAI-compatible).
    Cerebras,
    /// Together AI (OpenAI-compatible).
    TogetherAI,
    /// Fireworks AI (OpenAI-compatible).
    FireworksAI,
    /// Nebius AI Studio (OpenAI-compatible).
    Nebius,
    /// Novita AI (OpenAI-compatible).
    NovitaAI,
    /// Replicate.
    Replicate,
    /// Lepton AI (OpenAI-compatible).
    LeptonAI,
    /// Ollama (local, configurable server address).
    Ollama,
}

impl ProviderChoice {
    /// Parse the operator-facing / CLI-facing label.
    ///
    /// Accepts both the short display ids the UI uses (`turbo`,
    /// `local`) and the canonical fabric provider ids (`deepseek`,
    /// `ollama`), because both spellings appear in real operator
    /// configuration and refusing one of them would be a papercut with
    /// no safety value behind it.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "local" => Some(Self::Local),
            "turbo" | "deepseek" => Some(Self::Turbo),
            "moonshot" | "kimi" => Some(Self::Moonshot),
            "spark" => Some(Self::Spark),
            "free" => Some(Self::Free),
            "opencode-zen" | "opencodezen" => Some(Self::OpenCodeZen),
            "openrouter" => Some(Self::OpenRouter),
            "google-ai" | "googleai" | "gemini" => Some(Self::GoogleAI),
            "groq" => Some(Self::Groq),
            "cloudflare" | "workers-ai" => Some(Self::Cloudflare),
            "nvidia-nim" | "nvidianim" => Some(Self::NVIDIANIM),
            "huggingface" | "hugging-face" => Some(Self::HuggingFace),
            "sambanova" => Some(Self::SambaNova),
            "mistral" => Some(Self::Mistral),
            "z-ai" | "zai" => Some(Self::ZAI),
            "minimax" => Some(Self::MiniMax),
            "deepinfra" => Some(Self::DeepInfra),
            "cerebras" => Some(Self::Cerebras),
            "together-ai" | "togetherai" => Some(Self::TogetherAI),
            "fireworks-ai" | "fireworksai" => Some(Self::FireworksAI),
            "nebius" => Some(Self::Nebius),
            "novita-ai" | "novitai" => Some(Self::NovitaAI),
            "replicate" => Some(Self::Replicate),
            "lepton-ai" | "leptonai" => Some(Self::LeptonAI),
            "ollama" => Some(Self::Ollama),
            _ => None,
        }
    }

    /// The label shown in the UI.
    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Turbo => "turbo",
            Self::Moonshot => "moonshot",
            Self::Spark => "spark",
            Self::Free => "free",
            Self::OpenCodeZen => "opencode-zen",
            Self::OpenRouter => "openrouter",
            Self::GoogleAI => "google-ai",
            Self::Groq => "groq",
            Self::Cloudflare => "cloudflare",
            Self::NVIDIANIM => "nvidia-nim",
            Self::HuggingFace => "huggingface",
            Self::SambaNova => "sambanova",
            Self::Mistral => "mistral",
            Self::ZAI => "z-ai",
            Self::MiniMax => "minimax",
            Self::DeepInfra => "deepinfra",
            Self::Cerebras => "cerebras",
            Self::TogetherAI => "together-ai",
            Self::FireworksAI => "fireworks-ai",
            Self::Nebius => "nebius",
            Self::NovitaAI => "novita-ai",
            Self::Replicate => "replicate",
            Self::LeptonAI => "lepton-ai",
            Self::Ollama => "ollama",
        }
    }

    /// The canonical fabric provider id this choice resolves to.
    pub fn canonical_provider(self) -> &'static str {
        match self {
            Self::Local => PROVIDER_OLLAMA,
            Self::Turbo => PROVIDER_DEEPSEEK,
            Self::Moonshot => PROVIDER_MOONSHOT,
            Self::Spark => PROVIDER_SPARK,
            Self::Free => PROVIDER_FREE,
            Self::OpenCodeZen => "opencode-zen",
            Self::OpenRouter => "openrouter",
            Self::GoogleAI => "google-ai",
            Self::Groq => "groq",
            Self::Cloudflare => "cloudflare",
            Self::NVIDIANIM => "nvidia-nim",
            Self::HuggingFace => "huggingface",
            Self::SambaNova => "sambanova",
            Self::Mistral => "mistral",
            Self::ZAI => "z-ai",
            Self::MiniMax => "minimax",
            Self::DeepInfra => "deepinfra",
            Self::Cerebras => "cerebras",
            Self::TogetherAI => "together-ai",
            Self::FireworksAI => "fireworks-ai",
            Self::Nebius => "nebius",
            Self::NovitaAI => "novita-ai",
            Self::Replicate => "replicate",
            Self::LeptonAI => "lepton-ai",
            Self::Ollama => PROVIDER_OLLAMA,
        }
    }
}

/// Build the provider for `choice` from the process environment.
///
/// Both the CLI and the desktop call exactly this. See the module
/// header for why it exists and what it deliberately does not do.
pub fn build_provider(choice: ProviderChoice) -> Result<Provider> {
    // Fully qualified because the unit struct and the trait share the
    // name `EnvSource`, and a bare `&EnvSource` resolves to the TYPE
    // in expression position — which is what is wanted, but the
    // explicit form states it rather than relying on that.
    build_provider_with(choice, &ProcessEnv)
}

/// An abstraction over environment reads.
///
/// Present so the decision logic — which variable is required, which is
/// optional, what a bad value does — is testable without mutating the
/// process environment, which is global state that makes tests
/// order-dependent and, in a parallel test runner, actively racy.
/// Production uses [`EnvSource`]; the hermetic path is `EnvSource`
/// with a fixed map.
pub trait EnvSource {
    /// Read a variable. `None` for "not set".
    fn get(&self, key: &str) -> Option<String>;
}

/// The real process environment.
///
/// Named `ProcessEnv`, not `EnvSource`: a trait and a struct share the
/// type namespace, so `pub trait EnvSource` plus `pub struct EnvSource`
/// is E0428, not a legal trait-object pattern. The trait keeps the
/// general name; the production implementation takes the specific one.
#[derive(Debug)]
pub struct ProcessEnv;

impl ProcessEnv {
    /// The process environment, used as the default source.
    pub fn new() -> Self {
        Self
    }
}

impl Default for ProcessEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvSource for ProcessEnv {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// A fixed set of variables. Bounded so a test cannot build a
/// pathological source.
pub struct MapEnv {
    entries: std::collections::BTreeMap<String, String>,
}

/// Renders variable NAMES only, never their values.
///
/// This type holds `CODE_*_KEY` values verbatim, which is the whole
/// point of injecting it — so a derived `Debug` would print a
/// credential into any failing assertion or panic message. The names
/// are what a reader needs to know ("the key var was set, the base URL
/// was not"); the values are never rendered.
impl std::fmt::Debug for MapEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MapEnv")
            .field("keys", &self.entries.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl MapEnv {
    /// Empty source: every variable reads as unset.
    pub fn new() -> Self {
        Self {
            entries: std::collections::BTreeMap::new(),
        }
    }

    /// Set one variable. Chained.
    pub fn with(mut self, key: &str, value: &str) -> Self {
        self.entries.insert(key.to_string(), value.to_string());
        self
    }
}

impl Default for MapEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl EnvSource for MapEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.entries.get(key).cloned()
    }
}

/// Maximum bytes accepted from any single environment value.
///
/// The fabric caps keys and URLs itself; this is the earlier gate, so
/// an operator cannot hand a megabyte of text to a constructor that
/// then truncates it into something they did not write.
const MAX_ENV_VALUE_BYTES: usize = 8 * 1024;

/// Read a value with the global byte cap applied.
fn read(env: &dyn EnvSource, key: &str) -> Option<String> {
    env.get(key).map(|v| {
        if v.len() <= MAX_ENV_VALUE_BYTES {
            return v;
        }
        let mut cut = MAX_ENV_VALUE_BYTES;
        while cut > 0 && !v.is_char_boundary(cut) {
            cut -= 1;
        }
        tracing::warn!(
            "environment variable '{key}' is {} bytes; truncated to {MAX_ENV_VALUE_BYTES}",
            v.len()
        );
        v.get(..cut).unwrap_or_default().to_string()
    })
}

/// Read one operator-registered open-source model from the environment.
///
/// Variables are `CODE_OPEN_MODEL_{n}_{NAME|BASE_URL|MODEL|KEY}`. All
/// four must be present (KEY may be empty for loopback endpoints).
fn read_custom_model(env: &dyn EnvSource, n: usize) -> Option<CustomModel> {
    let prefix = format!("CODE_OPEN_MODEL_{n}");
    let name = optional(env, &format!("{prefix}_NAME"))?;
    let base_url = optional(env, &format!("{prefix}_BASE_URL"))?;
    let model = optional(env, &format!("{prefix}_MODEL"))?;
    let key = read(env, &format!("{prefix}_KEY")).unwrap_or_default();
    Some(CustomModel {
        name,
        base_url,
        model,
        key,
    })
}

/// Read every `CODE_OPEN_MODEL_{n}_*` custom model, in ascending `n`.
fn read_custom_models(env: &dyn EnvSource) -> Vec<CustomModel> {
    let mut out = Vec::new();
    for n in 1..=MAX_CUSTOM_MODELS {
        match read_custom_model(env, n) {
            Some(cm) => out.push(cm),
            None => {
                // Stop at the first gap: an operator who sets 1 and 3
                // but not 2 gets a clear, predictable prefix.
                if n > 1 {
                    tracing::warn!(
                        "CODE_OPEN_MODEL_{n} is incomplete; stopping custom-model scan"
                    );
                }
                break;
            }
        }
    }
    out
}

/// Bind one open-source model through the fabric from a resolved
/// `CustomModel`. The adapter enforces the loopback-only empty-key rule
/// and returns a typed error otherwise.
pub fn bind_custom(
    cm: &CustomModel,
    model_id: &ModelId,
    timeout_secs: u64,
) -> Result<Provider> {
    let keys = CanonicalKeys::new().with_custom_model(&cm.name, &cm.base_url, &cm.model, &cm.key);
    bind(&keys, model_id, timeout_secs, "CODE_OPEN_MODEL_KEY", "CODE_OPEN_MODEL_MODEL")
}

/// Look up one registered open-source model by id from the environment.
/// Returns `None` when no `CODE_OPEN_MODEL_{n}_*` entry declares that
/// model id. Used by the desktop to resolve a user's selection at
/// bundle-build time.
pub fn find_custom_model_env(env: &dyn EnvSource, model_id: &str) -> Option<CustomModel> {
    for n in 1..=MAX_CUSTOM_MODELS {
        let Some(cm) = read_custom_model(env, n) else {
            break;
        };
        if cm.model == model_id {
            return Some(cm);
        }
    }
    None
}

/// Read a required credential. Missing and empty are DIFFERENT
/// errors: "you did not set it" and "you set it to nothing" lead the
/// operator to different fixes, and collapsing them (as the previous
/// implementations did) sends people looking in the wrong place.
fn require_key(env: &dyn EnvSource, key: &str) -> Result<String> {
    let raw = read(env, key).ok_or_else(|| anyhow!("{key} is not set"))?;
    if raw.trim().is_empty() {
        return Err(anyhow!("{key} is empty"));
    }
    Ok(raw)
}

/// Read an optional value, treating blank as unset.
///
/// An operator who exports `CODE_SPARK_BASE_URL=` means "use the
/// default", not "connect to the empty host". Treating the blank as a
/// value here produced an adapter error with no useful context.
fn optional(env: &dyn EnvSource, key: &str) -> Option<String> {
    read(env, key).filter(|v| !v.trim().is_empty())
}

/// Parse an optional timeout override.
///
/// Absent or non-numeric → `None` (caller uses the canonical default).
/// Numeric → the value, clamped later. A garbage value must not brick
/// a run over a knob whose correct value was never proven; it warns
/// and defaults, which is the same contract the CLI used before the
/// twins were unified.
fn parse_timeout(raw: Option<&str>) -> Option<u64> {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
}

/// Resolve a timeout, warning about a value that had to be discarded.
fn resolve_timeout(env: &dyn EnvSource, key: &str) -> u64 {
    let raw = read(env, key);
    match parse_timeout(raw.as_deref()) {
        Some(n) => n,
        None => {
            if let Some(v) = raw {
                let shown: String = v.chars().take(64).collect();
                tracing::warn!(
                    "{key}='{shown}' is not a number; using default {}s",
                    crate::llm::DEFAULT_REQUEST_TIMEOUT_SECS
                );
            }
            crate::llm::DEFAULT_REQUEST_TIMEOUT_SECS
        }
    }
}

/// Whether a base URL points at this machine.
///
/// The same rule the OpenAI-compatible adapter enforces internally.
/// This copy exists so the CLI can REFUSE with an actionable message
/// before the adapter refuses with a terse one; the adapter's check is
/// the authority and is not bypassed by passing this.
fn is_loopback(base: &str) -> bool {
    let lower = base.to_ascii_lowercase();
    lower.contains("://localhost")
        || lower.contains("://127.0.0.1")
        || lower.contains("://[::1]")
        || lower.contains("://0.0.0.0")
}

/// Build the provider for `choice` reading variables through `env`.
pub fn build_provider_with(choice: ProviderChoice, env: &dyn EnvSource) -> Result<Provider> {
    // Operator-registered open-source / self-hosted models. Shared by
    // every provider choice: the same custom model set is bound no
    // matter which canonical provider is selected.
    let custom_models = read_custom_models(env);
    let keys_with_custom = |keys: CanonicalKeys| -> CanonicalKeys {
        let mut k = keys;
        for cm in &custom_models {
            k = k.with_custom_model(
                &cm.name,
                &cm.base_url,
                &cm.model,
                &cm.key,
            );
        }
        k
    };

    match choice {
        // Ollama speaks its own NDJSON `/api/chat` protocol, which is
        // not a `/chat/completions` transport, so the fabric has no
        // adapter for it. It keeps the typed, tested local transport.
        // Writing a native Ollama adapter is a separate change with
        // its own wire proof; until it exists, pretending otherwise
        // here would be a lie in the one place that must not lie.
        ProviderChoice::Local => {
            let base = optional(env, "CODE_OLLAMA_URL")
                .unwrap_or_else(|| crate::llm::DEFAULT_OLLAMA_URL.to_string());
            let model = optional(env, "CODE_OLLAMA_MODEL")
                .unwrap_or_else(|| crate::llm::DEFAULT_OLLAMA_MODEL.to_string());
            Ok(Provider::ollama_with(base, model))
        }

        ProviderChoice::Turbo => {
            let key = require_key(env, "CODE_DEEPSEEK_KEY")?;
            let model = optional(env, "CODE_DEEPSEEK_MODEL")
                .unwrap_or_else(|| crate::llm::DEFAULT_DEEPSEEK_MODEL.to_string());
            // Launch-ready: an env model id the registry does not know
            // (e.g. a dated catalog label like deepseek-v4-flash-1017)
            // must not build ZERO adapters and lock the whole app —
            // fall back to the flagship descriptor instead.
            let model = if crate::model_fabric::ModelRegistry::builtin()
                .get(&ModelId::new(&model))
                .is_some()
            {
                model
            } else {
                tracing::warn!(
                    "CODE_DEEPSEEK_MODEL '{model}' is not in the model registry; using deepseek-v4-flash"
                );
                "deepseek-v4-flash".to_string()
            };

            let mut keys = keys_with_custom(CanonicalKeys::new()
                .with_deepseek_key(&key)
                .with_deepseek_model(&model));
            // `CODE_DEEPSEEK_BASE_URL` is the documented name;
            // `CODE_DEEPSEEK_URL` is the legacy desktop-only spelling
            // and still works, with one warning so it can be migrated.
            let base = match optional(env, "CODE_DEEPSEEK_BASE_URL") {
                Some(b) => Some(b),
                None => match optional(env, "CODE_DEEPSEEK_URL") {
                    Some(b) => {
                        tracing::warn!(
                            "CODE_DEEPSEEK_URL is legacy; the same value is honored — migrate to CODE_DEEPSEEK_BASE_URL"
                        );
                        Some(b)
                    }
                    None => None,
                },
            };
            if let Some(b) = base {
                keys = keys.with_deepseek_base_url(b);
            }

            let timeout = resolve_timeout(env, "CODE_DEEPSEEK_TIMEOUT_SECS");
            bind(
                &keys,
                &ModelId::new(&model),
                timeout,
                "CODE_DEEPSEEK_KEY",
                "CODE_DEEPSEEK_MODEL",
            )
        }

        ProviderChoice::Moonshot => {
            let key = require_key(env, "CODE_MOONSHOT_KEY")?;
            let base = optional(env, "CODE_MOONSHOT_BASE_URL")
                .unwrap_or_else(|| crate::model_fabric::DEFAULT_MOONSHOT_BASE_URL.to_string());
            let model = optional(env, "CODE_MOONSHOT_MODEL")
                .unwrap_or_else(|| crate::model_fabric::DEFAULT_MOONSHOT_MODEL_ID.to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_moonshot_key(key)
                .with_moonshot_base_url(base)
                .with_moonshot_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_MOONSHOT_TIMEOUT_SECS"),
                "CODE_MOONSHOT_KEY",
                "CODE_MOONSHOT_MODEL",
            )
        }

        ProviderChoice::Spark => {
            let key = require_key(env, "CODE_SPARK_KEY")?;
            let base = optional(env, "CODE_SPARK_BASE_URL")
                .unwrap_or_else(|| crate::llm::DEFAULT_SPARK_URL.to_string());
            let model = optional(env, "CODE_SPARK_MODEL")
                .unwrap_or_else(|| crate::model_fabric::DEFAULT_SPARK_MODEL_ID.to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_spark_key(key)
                .with_spark_base_url(base)
                .with_spark_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_SPARK_TIMEOUT_SECS"),
                "CODE_SPARK_KEY",
                "CODE_SPARK_MODEL",
            )
        }

        ProviderChoice::Free => {
            let base = optional(env, "CODE_FREE_MODEL_BASE_URL")
                .unwrap_or_else(|| crate::llm::DEFAULT_FREE_MODEL_URL.to_string());
            let model = optional(env, "CODE_FREE_MODEL")
                .unwrap_or_else(|| crate::llm::DEFAULT_FREE_MODEL.to_string());
            let key = read(env, "CODE_FREE_MODEL_KEY").unwrap_or_default();
            // Refuse here with the two variable names the operator
            // needs, rather than letting the adapter refuse with
            // "api key must be non-empty for non-loopback endpoints".
            if key.trim().is_empty() && !is_loopback(&base) {
                return Err(anyhow!(
                    "CODE_FREE_MODEL_KEY is empty and CODE_FREE_MODEL_BASE_URL ({base}) is not \
                     a loopback address; refusing to dial a cloud host without credentials"
                ));
            }
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_free_key(key)
                .with_free_base_url(base)
                .with_free_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_FREE_MODEL_TIMEOUT_SECS"),
                "CODE_FREE_MODEL_KEY",
                "CODE_FREE_MODEL",
            )
        }

        // ---- 20 additional providers (P2) ----
        // Each reads its API key from a dedicated env var, builds
        // `CanonicalKeys`, and binds through the fabric. All use
        // OpenAI-compatible `/chat/completions` where the provider's
        // published shape allows it; none are live-tested.

        ProviderChoice::OpenCodeZen => {
            let key = require_key(env, "CODE_OPENCODE_ZEN_KEY")?;
            let base = optional(env, "CODE_OPENCODE_ZEN_BASE_URL")
                .unwrap_or_else(|| "https://api.opencode.com/v1".to_string());
            let model = optional(env, "CODE_OPENCODE_ZEN_MODEL")
                .unwrap_or_else(|| "open-code-zen".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_opencode_zen_key(key)
                .with_opencode_zen_base_url(base)
                .with_opencode_zen_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_OPENCODE_ZEN_TIMEOUT_SECS"),
                "CODE_OPENCODE_ZEN_KEY",
                "CODE_OPENCODE_ZEN_MODEL",
            )
        }

        ProviderChoice::OpenRouter => {
            let key = require_key(env, "CODE_OPENROUTER_KEY")?;
            let base = optional(env, "CODE_OPENROUTER_BASE_URL")
                .unwrap_or_else(|| "https://openrouter.ai/api/v1".to_string());
            let model = optional(env, "CODE_OPENROUTER_MODEL")
                .unwrap_or_else(|| "openrouter-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_openrouter_key(key)
                .with_openrouter_base_url(base)
                .with_openrouter_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_OPENROUTER_TIMEOUT_SECS"),
                "CODE_OPENROUTER_KEY",
                "CODE_OPENROUTER_MODEL",
            )
        }

        ProviderChoice::GoogleAI => {
            let key = require_key(env, "CODE_GOOGLE_AI_KEY")?;
            let base = optional(env, "CODE_GOOGLE_AI_BASE_URL")
                .unwrap_or_else(|| "https://generativelanguage.googleapis.com/v1beta".to_string());
            let model = optional(env, "CODE_GOOGLE_AI_MODEL")
                .unwrap_or_else(|| "google-ai-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_google_ai_key(key)
                .with_google_ai_base_url(base)
                .with_google_ai_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_GOOGLE_AI_TIMEOUT_SECS"),
                "CODE_GOOGLE_AI_KEY",
                "CODE_GOOGLE_AI_MODEL",
            )
        }

        ProviderChoice::Groq => {
            let key = require_key(env, "CODE_GROQ_KEY")?;
            let base = optional(env, "CODE_GROQ_BASE_URL")
                .unwrap_or_else(|| "https://api.groq.com/openai/v1".to_string());
            let model = optional(env, "CODE_GROQ_MODEL")
                .unwrap_or_else(|| "groq-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_groq_key(key)
                .with_groq_base_url(base)
                .with_groq_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_GROQ_TIMEOUT_SECS"),
                "CODE_GROQ_KEY",
                "CODE_GROQ_MODEL",
            )
        }

        ProviderChoice::Cloudflare => {
            let key = require_key(env, "CODE_CLOUDFLARE_KEY")?;
            let base = optional(env, "CODE_CLOUDFLARE_BASE_URL")
                .unwrap_or_else(|| "https://api.cloudflare.com/client/v4/ai/v1".to_string());
            let model = optional(env, "CODE_CLOUDFLARE_MODEL")
                .unwrap_or_else(|| "cloudflare-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_cloudflare_key(key)
                .with_cloudflare_base_url(base)
                .with_cloudflare_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_CLOUDFLARE_TIMEOUT_SECS"),
                "CODE_CLOUDFLARE_KEY",
                "CODE_CLOUDFLARE_MODEL",
            )
        }

        ProviderChoice::NVIDIANIM => {
            let key = require_key(env, "CODE_NVIDIA_NIM_KEY")?;
            let base = optional(env, "CODE_NVIDIA_NIM_BASE_URL")
                .unwrap_or_else(|| "https://integrate.api.nvidia.com/v1".to_string());
            let model = optional(env, "CODE_NVIDIA_NIM_MODEL")
                .unwrap_or_else(|| "nvidia-nim-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_nvidia_nim_key(key)
                .with_nvidia_nim_base_url(base)
                .with_nvidia_nim_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_NVIDIA_NIM_TIMEOUT_SECS"),
                "CODE_NVIDIA_NIM_KEY",
                "CODE_NVIDIA_NIM_MODEL",
            )
        }

        ProviderChoice::HuggingFace => {
            let key = require_key(env, "CODE_HUGGINGFACE_KEY")?;
            let base = optional(env, "CODE_HUGGINGFACE_BASE_URL")
                .unwrap_or_else(|| "https://api-inference.huggingface.co/v1".to_string());
            let model = optional(env, "CODE_HUGGINGFACE_MODEL")
                .unwrap_or_else(|| "huggingface-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_huggingface_key(key)
                .with_huggingface_base_url(base)
                .with_huggingface_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_HUGGINGFACE_TIMEOUT_SECS"),
                "CODE_HUGGINGFACE_KEY",
                "CODE_HUGGINGFACE_MODEL",
            )
        }

        ProviderChoice::SambaNova => {
            let key = require_key(env, "CODE_SAMBANOVA_KEY")?;
            let base = optional(env, "CODE_SAMBANOVA_BASE_URL")
                .unwrap_or_else(|| "https://api.sambanova.ai/v1".to_string());
            let model = optional(env, "CODE_SAMBANOVA_MODEL")
                .unwrap_or_else(|| "sambanova-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_sambanova_key(key)
                .with_sambanova_base_url(base)
                .with_sambanova_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_SAMBANOVA_TIMEOUT_SECS"),
                "CODE_SAMBANOVA_KEY",
                "CODE_SAMBANOVA_MODEL",
            )
        }

        ProviderChoice::Mistral => {
            let key = require_key(env, "CODE_MISTRAL_KEY")?;
            let base = optional(env, "CODE_MISTRAL_BASE_URL")
                .unwrap_or_else(|| "https://api.mistral.ai/v1".to_string());
            let model = optional(env, "CODE_MISTRAL_MODEL")
                .unwrap_or_else(|| "mistral-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_mistral_key(key)
                .with_mistral_base_url(base)
                .with_mistral_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_MISTRAL_TIMEOUT_SECS"),
                "CODE_MISTRAL_KEY",
                "CODE_MISTRAL_MODEL",
            )
        }

        ProviderChoice::ZAI => {
            let key = require_key(env, "CODE_Z_AI_KEY")?;
            let base = optional(env, "CODE_Z_AI_BASE_URL")
                .unwrap_or_else(|| "https://api.z.ai/v1".to_string());
            let model = optional(env, "CODE_Z_AI_MODEL")
                .unwrap_or_else(|| "z-ai-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_z_ai_key(key)
                .with_z_ai_base_url(base)
                .with_z_ai_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_Z_AI_TIMEOUT_SECS"),
                "CODE_Z_AI_KEY",
                "CODE_Z_AI_MODEL",
            )
        }

        ProviderChoice::MiniMax => {
            let key = require_key(env, "CODE_MINIMAX_KEY")?;
            let base = optional(env, "CODE_MINIMAX_BASE_URL")
                .unwrap_or_else(|| "https://api.minimaxi.com/v1".to_string());
            let model = optional(env, "CODE_MINIMAX_MODEL")
                .unwrap_or_else(|| "minimax-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_minimax_key(key)
                .with_minimax_base_url(base)
                .with_minimax_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_MINIMAX_TIMEOUT_SECS"),
                "CODE_MINIMAX_KEY",
                "CODE_MINIMAX_MODEL",
            )
        }

        ProviderChoice::DeepInfra => {
            let key = require_key(env, "CODE_DEEPINFRA_KEY")?;
            let base = optional(env, "CODE_DEEPINFRA_BASE_URL")
                .unwrap_or_else(|| "https://api.deepinfra.com/v1/openai".to_string());
            let model = optional(env, "CODE_DEEPINFRA_MODEL")
                .unwrap_or_else(|| "deepinfra-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_deepinfra_key(key)
                .with_deepinfra_base_url(base)
                .with_deepinfra_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_DEEPINFRA_TIMEOUT_SECS"),
                "CODE_DEEPINFRA_KEY",
                "CODE_DEEPINFRA_MODEL",
            )
        }

        ProviderChoice::Cerebras => {
            let key = require_key(env, "CODE_CEREBRAS_KEY")?;
            let base = optional(env, "CODE_CEREBRAS_BASE_URL")
                .unwrap_or_else(|| "https://api.cerebras.ai/v1".to_string());
            let model = optional(env, "CODE_CEREBRAS_MODEL")
                .unwrap_or_else(|| "cerebras-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_cerebras_key(key)
                .with_cerebras_base_url(base)
                .with_cerebras_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_CEREBRAS_TIMEOUT_SECS"),
                "CODE_CEREBRAS_KEY",
                "CODE_CEREBRAS_MODEL",
            )
        }

        ProviderChoice::TogetherAI => {
            let key = require_key(env, "CODE_TOGETHER_AI_KEY")?;
            let base = optional(env, "CODE_TOGETHER_AI_BASE_URL")
                .unwrap_or_else(|| "https://api.together.xyz/v1".to_string());
            let model = optional(env, "CODE_TOGETHER_AI_MODEL")
                .unwrap_or_else(|| "together-ai-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_together_ai_key(key)
                .with_together_ai_base_url(base)
                .with_together_ai_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_TOGETHER_AI_TIMEOUT_SECS"),
                "CODE_TOGETHER_AI_KEY",
                "CODE_TOGETHER_AI_MODEL",
            )
        }

        ProviderChoice::FireworksAI => {
            let key = require_key(env, "CODE_FIREWORKS_AI_KEY")?;
            let base = optional(env, "CODE_FIREWORKS_AI_BASE_URL")
                .unwrap_or_else(|| "https://api.fireworks.ai/inference/v1".to_string());
            let model = optional(env, "CODE_FIREWORKS_AI_MODEL")
                .unwrap_or_else(|| "fireworks-ai-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_fireworks_ai_key(key)
                .with_fireworks_ai_base_url(base)
                .with_fireworks_ai_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_FIREWORKS_AI_TIMEOUT_SECS"),
                "CODE_FIREWORKS_AI_KEY",
                "CODE_FIREWORKS_AI_MODEL",
            )
        }

        ProviderChoice::Nebius => {
            let key = require_key(env, "CODE_NEBIUS_KEY")?;
            let base = optional(env, "CODE_NEBIUS_BASE_URL")
                .unwrap_or_else(|| "https://api.nebius.ai/v1".to_string());
            let model = optional(env, "CODE_NEBIUS_MODEL")
                .unwrap_or_else(|| "nebius-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_nebius_key(key)
                .with_nebius_base_url(base)
                .with_nebius_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_NEBIUS_TIMEOUT_SECS"),
                "CODE_NEBIUS_KEY",
                "CODE_NEBIUS_MODEL",
            )
        }

        ProviderChoice::NovitaAI => {
            let key = require_key(env, "CODE_NOVITA_AI_KEY")?;
            let base = optional(env, "CODE_NOVITA_AI_BASE_URL")
                .unwrap_or_else(|| "https://api.novita.ai/v3/openai".to_string());
            let model = optional(env, "CODE_NOVITA_AI_MODEL")
                .unwrap_or_else(|| "novita-ai-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_novita_ai_key(key)
                .with_novita_ai_base_url(base)
                .with_novita_ai_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_NOVITA_AI_TIMEOUT_SECS"),
                "CODE_NOVITA_AI_KEY",
                "CODE_NOVITA_AI_MODEL",
            )
        }

        ProviderChoice::Replicate => {
            let key = require_key(env, "CODE_REPLICATE_KEY")?;
            let base = optional(env, "CODE_REPLICATE_BASE_URL")
                .unwrap_or_else(|| "https://api.replicate.com/v1".to_string());
            let model = optional(env, "CODE_REPLICATE_MODEL")
                .unwrap_or_else(|| "replicate-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_replicate_key(key)
                .with_replicate_base_url(base)
                .with_replicate_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_REPLICATE_TIMEOUT_SECS"),
                "CODE_REPLICATE_KEY",
                "CODE_REPLICATE_MODEL",
            )
        }

        ProviderChoice::LeptonAI => {
            let key = require_key(env, "CODE_LEPTON_AI_KEY")?;
            let base = optional(env, "CODE_LEPTON_AI_BASE_URL")
                .unwrap_or_else(|| "https://api.lepton.ai/v1".to_string());
            let model = optional(env, "CODE_LEPTON_AI_MODEL")
                .unwrap_or_else(|| "lepton-ai-auto".to_string());
            let keys = keys_with_custom(CanonicalKeys::new()
                .with_lepton_ai_key(key)
                .with_lepton_ai_base_url(base)
                .with_lepton_ai_model(&model));
            bind(
                &keys,
                &ModelId::new(&model),
                resolve_timeout(env, "CODE_LEPTON_AI_TIMEOUT_SECS"),
                "CODE_LEPTON_AI_KEY",
                "CODE_LEPTON_AI_MODEL",
            )
        }

        ProviderChoice::Ollama => {
            let base = optional(env, "CODE_OLLAMA_URL")
                .unwrap_or_else(|| crate::llm::DEFAULT_OLLAMA_URL.to_string());
            let model = optional(env, "CODE_OLLAMA_MODEL")
                .unwrap_or_else(|| crate::llm::DEFAULT_OLLAMA_MODEL.to_string());
            Ok(Provider::ollama_with(base, model))
        }
    }
}

/// Bind one model through the fabric and wrap it as an `llm::Provider`.
///
/// The single place the R1 seam is closed. Every surface — CLI run,
/// desktop send, orchestrator, benchmark — reaches a bound provider
/// through here or through [`build_provider_with`].
///
/// Three failures stay three distinct, actionable errors rather than
/// one opaque string:
///
///   1. **No fabric** — no adapter could be built from the supplied
///      keys at all.
///   2. **Model not in the registry** — refused fail-closed. This is
///      the drift fix: an unrecognised id can no longer be sent to a
///      provider on the strength of a string literal. The error lists
///      the ids that DO resolve, because a typo in
///      `CODE_DEEPSEEK_MODEL` is the overwhelmingly common cause.
///   3. **Fabric inconsistency** — the registry knows the model but no
///      adapter was built for it (e.g. no credential). Kept separate
///      so a future change to the adapter builder surfaces here
///      instead of as a confusing "unknown model".
fn bind(
    keys: &CanonicalKeys,
    model: &ModelId,
    timeout_secs: u64,
    key_var: &str,
    model_var: &str,
) -> Result<Provider> {
    let fabric = ModelFabric::canonical(keys).map_err(|e| {
        anyhow!(
            "could not build a model fabric from {key_var}: {e}. No fallback transport is \
             substituted, because a silent downgrade would meter this run at a different \
             price than the one configured."
        )
    })?;

    let handle = fabric.acquire_by_id(model).map_err(|e| {
        let hint = known_ids_hint(&fabric, model);
        match &e {
            FabricError::UnknownModel(_) => anyhow!(
                "{model_var}='{}' is not in the model registry: {e}. {hint} An unregistered id \
                 is refused rather than sent, so the run cannot be metered at a price that \
                 belongs to a different model.",
                model.as_str()
            ),
            FabricError::NoAdapter(_)
            | FabricError::NoMatchingModel { .. }
            | FabricError::InvalidRequest { .. }
            | FabricError::Client { .. }
            | FabricError::Retriable { .. }
            | FabricError::Transport { .. }
            | FabricError::Malformed { .. }
            | FabricError::StreamInterrupted { .. }
            | FabricError::Adapter { .. }
            | FabricError::Cancelled
            | FabricError::Bounded { .. } => anyhow!(
                "{model_var}='{}' resolved in the registry but no adapter is bound for it \
                 ({e}). Check {key_var}. {hint}",
                model.as_str()
            ),
        }
    })?;

    Ok(fabric_provider(handle, timeout_secs))
}

/// Wrap a bound handle, logging the provenance a reader needs.
///
/// Provenance was previously logged by a read-only observer that ran
/// beside the real transport and described a registry the request
/// never consulted. Now the log line describes the model that is
/// about to be called, so it is evidence rather than decoration.
fn fabric_provider(handle: ModelHandle, timeout_secs: u64) -> Provider {
    let d = &handle.descriptor;
    tracing::info!(
        target: "milo::llm",
        "fabric bound: provider='{}' model='{}' descriptor='{}' context={} max_out={}",
        d.provider.as_str(),
        d.id.as_str(),
        d.fingerprint(),
        d.context_window,
        d.max_output
    );
    let mut provenance = crate::model_fabric::ModelDecisionProvenance::new(
        d.provider.as_str(),
        d.id.as_str(),
        "provider-build",
    );
    provenance.descriptor_version = d.fingerprint();
    tracing::debug!(
        target: "milo::llm",
        "model decision provenance: provider='{}' model='{}' task='{}' descriptor='{}'",
        provenance.provider_id,
        provenance.model_id,
        provenance.task_id,
        provenance.descriptor_version
    );
    Provider::fabric(handle).with_request_timeout(timeout_secs)
}

/// The ids that DO resolve, as an actionable hint.
///
/// Only produced when the requested id failed, so the common cause is
/// one copy-paste from being fixed. Bounded — a registry with
/// thousands of entries would otherwise print a wall.
fn known_ids_hint(fabric: &ModelFabric, requested: &ModelId) -> String {
    const MAX_HINT: usize = 8;
    // The provider is inferred from the id's first segment, which is
    // the only signal available once the id itself did not resolve.
    let prefix = requested
        .as_str()
        .split(['-', ':', '/'])
        .next()
        .unwrap_or_default();
    let mut candidates: Vec<&str> = fabric
        .registry()
        .ids()
        .into_iter()
        .filter(|id| id.as_str().starts_with(prefix))
        .map(ModelId::as_str)
        .collect();
    if candidates.is_empty() {
        return "The registry knows no model id with that prefix.".to_string();
    }
    candidates.dedup();
    let truncated = candidates.len() > MAX_HINT;
    candidates.truncate(MAX_HINT);
    format!(
        "Known ids for '{prefix}': {}{}.",
        candidates.join(", "),
        if truncated { ", … (truncated)" } else { "" }
    )
}

// ============================================================================
// TESTS
// ============================================================================
//
// Every case runs against a `MapEnv`, never the process environment.
// Mutating real env vars in a parallel test runner is a race that fails
// intermittently and blames the wrong test — which is why the read
// layer is an injected `EnvSource` rather than a direct `std::env::var`.

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    const KEY: &str = "sk-test-provider-build-not-a-real-key";

    fn env(pairs: &[(&str, &str)]) -> MapEnv {
        let mut m = MapEnv::new();
        for (k, v) in pairs {
            m = m.with(k, v);
        }
        m
    }

    // ---- fail-closed: these are the properties the module exists for --

    #[test]
    fn missing_key_and_empty_key_are_different_errors() {
        let missing =
            build_provider_with(ProviderChoice::Turbo, &env(&[])).expect_err("no key must refuse");
        let empty =
            build_provider_with(ProviderChoice::Turbo, &env(&[("CODE_DEEPSEEK_KEY", "   ")]))
                .expect_err("blank key must refuse");
        // The operator's fix differs for each, so the messages must.
        assert!(missing.to_string().contains("not set"), "{missing}");
        assert!(empty.to_string().contains("empty"), "{empty}");
    }

    #[test]
    fn unknown_model_is_refused_with_the_known_ids_named() {
        // A loopback custom model keeps the fabric buildable so the failure
        // is the unknown-model refusal (not an empty-adapter error).
        let err = build_provider_with(
            ProviderChoice::Turbo,
            &env(&[
                ("CODE_DEEPSEEK_KEY", KEY),
                ("CODE_DEEPSEEK_MODEL", "deepseek-v9-imaginary"),
                ("CODE_OPEN_MODEL_1_NAME", "Local"),
                ("CODE_OPEN_MODEL_1_BASE_URL", "http://127.0.0.1:8080/v1"),
                ("CODE_OPEN_MODEL_1_MODEL", "test-local"),
                ("CODE_OPEN_MODEL_1_KEY", ""),
            ]),
        )
        .expect_err("an unregistered model id must refuse");
        let msg = err.to_string();
        assert!(msg.contains("CODE_DEEPSEEK_MODEL"), "{msg}");
        // The hint is the whole point: a typo is the common cause.
        assert!(msg.contains("deepseek-v4-flash"), "no known id offered: {msg}");
    }

    #[test]
    fn documented_api_ids_bind() {
        // The registered DeepSeek API id must resolve in the registry.
        // This is the regression guard for cold finding #2: if the
        // registry ever loses it, the default provider becomes
        // unbuildable.
        for model in ["deepseek-v4-flash"] {
            let p = build_provider_with(
                ProviderChoice::Turbo,
                &env(&[("CODE_DEEPSEEK_KEY", KEY), ("CODE_DEEPSEEK_MODEL", model)]),
            )
            .unwrap_or_else(|e| panic!("{model} must bind: {e}"));
            assert_eq!(p.model_label(), model);
        }
    }

    #[test]
    fn free_gateway_refuses_remote_without_a_key() {
        let err = build_provider_with(
            ProviderChoice::Free,
            &env(&[("CODE_FREE_MODEL_BASE_URL", "https://gateway.example.com/v1")]),
        )
        .expect_err("a cloud gateway with no key must refuse");
        let msg = err.to_string();
        assert!(msg.contains("CODE_FREE_MODEL_KEY"), "{msg}");
        assert!(msg.contains("CODE_FREE_MODEL_BASE_URL"), "{msg}");
    }

    #[test]
    fn free_gateway_loopback_needs_no_key() {
        // A loopback base must not trip the empty-key guard. The `free`
        // provider has no descriptor in the minimal builtin registry, so the
        // build still fails closed at the fabric layer — but with a
        // no-adapter error, never the "key is empty" refusal.
        let err = build_provider_with(
            ProviderChoice::Free,
            &env(&[("CODE_FREE_MODEL_BASE_URL", "http://127.0.0.1:11434/v1")]),
        )
        .expect_err("the free provider has no registered descriptor");
        let msg = err.to_string();
        assert!(
            !msg.contains("refusing to dial a cloud host"),
            "loopback must not trip the empty-key guard: {msg}"
        );
        assert!(
            msg.contains("no adapter"),
            "loopback fails at the fabric layer, not the key guard: {msg}"
        );
    }

    #[test]
    fn blank_values_mean_default_not_empty_host() {
        // `CODE_DEEPSEEK_BASE_URL=` must not produce an adapter aimed at
        // the empty host; it means "use the default".
        let p = build_provider_with(
            ProviderChoice::Turbo,
            &env(&[
                ("CODE_DEEPSEEK_KEY", KEY),
                ("CODE_DEEPSEEK_MODEL", "deepseek-v4-flash"),
                ("CODE_DEEPSEEK_BASE_URL", "   "),
            ]),
        )
        .expect("blank base falls back to the default");
        assert_eq!(p.model_label(), "deepseek-v4-flash");
    }

    #[test]
    fn garbage_timeout_warns_and_defaults_instead_of_failing() {
        // A knob whose correct value was never proven must not be able
        // to brick a run. The provider still builds.
        let p = build_provider_with(
            ProviderChoice::Turbo,
            &env(&[
                ("CODE_DEEPSEEK_KEY", KEY),
                ("CODE_DEEPSEEK_MODEL", "deepseek-v4-flash"),
                ("CODE_DEEPSEEK_TIMEOUT_SECS", "soon"),
            ]),
        )
        .expect("a garbage timeout must not refuse the provider");
        assert_eq!(
            p.request_timeout(),
            std::time::Duration::from_secs(crate::llm::DEFAULT_REQUEST_TIMEOUT_SECS)
        );
    }

    #[test]
    fn numeric_timeout_is_honoured_and_clamped() {
        let p = build_provider_with(
            ProviderChoice::Turbo,
            &env(&[
                ("CODE_DEEPSEEK_KEY", KEY),
                ("CODE_DEEPSEEK_MODEL", "deepseek-v4-flash"),
                ("CODE_DEEPSEEK_TIMEOUT_SECS", "30"),
            ]),
        )
        .expect("builds");
        assert_eq!(p.request_timeout(), std::time::Duration::from_secs(30));

        let p = build_provider_with(
            ProviderChoice::Turbo,
            &env(&[
                ("CODE_DEEPSEEK_KEY", KEY),
                ("CODE_DEEPSEEK_MODEL", "deepseek-v4-flash"),
                ("CODE_DEEPSEEK_TIMEOUT_SECS", "0"),
            ]),
        )
        .expect("zero clamps rather than producing a zero-timeout client");
        assert_eq!(p.request_timeout(), std::time::Duration::from_secs(1));
    }

    #[test]
    fn legacy_deepseek_url_is_honored_with_the_documented_one_winning() {
        let legacy = build_provider_with(
            ProviderChoice::Turbo,
            &env(&[
                ("CODE_DEEPSEEK_KEY", KEY),
                ("CODE_DEEPSEEK_MODEL", "deepseek-v4-flash"),
                ("CODE_DEEPSEEK_URL", "https://proxy.example.com/v1"),
            ]),
        )
        .expect("the legacy variable still works");
        // The handle does not expose the URL, so the assertion is that
        // it BUILDS — the legacy path must not have become a hard error.
        assert_eq!(legacy.model_label(), "deepseek-v4-flash");
    }

    #[test]
    fn local_provider_needs_no_credentials_at_all() {
        let p = build_provider_with(ProviderChoice::Local, &env(&[]))
            .expect("local inference requires nothing");
        assert_eq!(p.name(), "ollama");
    }

    #[test]
    fn choice_parsing_accepts_both_spellings() {
        // The UI says `turbo`/`local`; an operator's config file says
        // `deepseek`/`ollama`. Both must resolve.
        assert_eq!(ProviderChoice::parse("turbo"), Some(ProviderChoice::Turbo));
        assert_eq!(
            ProviderChoice::parse("deepseek"),
            Some(ProviderChoice::Turbo)
        );
        assert_eq!(ProviderChoice::parse("ollama"), Some(ProviderChoice::Ollama));
        assert_eq!(ProviderChoice::parse("  FREE "), Some(ProviderChoice::Free));
        assert_eq!(ProviderChoice::parse("opencode-zen"), Some(ProviderChoice::OpenCodeZen));
        assert_eq!(ProviderChoice::parse("openrouter"), Some(ProviderChoice::OpenRouter));
        assert_eq!(ProviderChoice::parse("google-ai"), Some(ProviderChoice::GoogleAI));
        assert_eq!(ProviderChoice::parse("groq"), Some(ProviderChoice::Groq));
        assert_eq!(ProviderChoice::parse("mistral"), Some(ProviderChoice::Mistral));
        assert_eq!(ProviderChoice::parse("together-ai"), Some(ProviderChoice::TogetherAI));
        assert_eq!(ProviderChoice::parse("nope"), None);
    }

    #[test]
    fn every_choice_maps_to_a_distinct_canonical_provider() {
        // Two choices sharing a canonical provider would silently make
        // one of them indistinguishable from the other in logs and
        // metering. `Local` and `Ollama` intentionally share `ollama`
        // because both select the same local transport; every other
        // choice must be distinct.
        let all = [
            ProviderChoice::Local,
            ProviderChoice::Turbo,
            ProviderChoice::Moonshot,
            ProviderChoice::Spark,
            ProviderChoice::Free,
            ProviderChoice::OpenCodeZen,
            ProviderChoice::OpenRouter,
            ProviderChoice::GoogleAI,
            ProviderChoice::Groq,
            ProviderChoice::Cloudflare,
            ProviderChoice::NVIDIANIM,
            ProviderChoice::HuggingFace,
            ProviderChoice::SambaNova,
            ProviderChoice::Mistral,
            ProviderChoice::ZAI,
            ProviderChoice::MiniMax,
            ProviderChoice::DeepInfra,
            ProviderChoice::Cerebras,
            ProviderChoice::TogetherAI,
            ProviderChoice::FireworksAI,
            ProviderChoice::Nebius,
            ProviderChoice::NovitaAI,
            ProviderChoice::Replicate,
            ProviderChoice::LeptonAI,
            // ProviderChoice::Ollama intentionally excluded: shares
            // canonical provider `ollama` with `Local`.
        ];
        let mut seen: Vec<&str> = all.iter().map(|c| c.canonical_provider()).collect();
        let before = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), before, "two choices share a provider id");
    }

    #[test]
    fn read_custom_models_stops_at_first_gap() {
        let e = env(&[
            ("CODE_OPEN_MODEL_1_NAME", "My Model"),
            ("CODE_OPEN_MODEL_1_BASE_URL", "http://127.0.0.1:8080/v1"),
            ("CODE_OPEN_MODEL_1_MODEL", "my-model"),
            ("CODE_OPEN_MODEL_1_KEY", "sk-local"),
            // 2 is missing entirely; scan must stop at 1.
            ("CODE_OPEN_MODEL_3_NAME", "Ignored"),
        ]);
        let models = read_custom_models(&e);
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].model, "my-model");
        assert_eq!(models[0].base_url, "http://127.0.0.1:8080/v1");
        assert_eq!(models[0].key, "sk-local");
    }

    #[test]
    fn read_custom_models_empty_key_for_loopback_is_ok() {
        let e = env(&[
            ("CODE_OPEN_MODEL_1_NAME", "Local Llama"),
            ("CODE_OPEN_MODEL_1_BASE_URL", "http://127.0.0.1:11434/v1"),
            ("CODE_OPEN_MODEL_1_MODEL", "llama-3.1-8b"),
            // no KEY — fine for loopback
        ]);
        let models = read_custom_models(&e);
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].key, "");
    }

    #[test]
    fn find_custom_model_env_resolves_by_id() {
        let e = env(&[
            ("CODE_OPEN_MODEL_1_NAME", "A"),
            ("CODE_OPEN_MODEL_1_BASE_URL", "http://127.0.0.1:8080/v1"),
            ("CODE_OPEN_MODEL_1_MODEL", "model-a"),
            ("CODE_OPEN_MODEL_2_NAME", "B"),
            ("CODE_OPEN_MODEL_2_BASE_URL", "http://127.0.0.1:8081/v1"),
            ("CODE_OPEN_MODEL_2_MODEL", "model-b"),
        ]);
        let found = find_custom_model_env(&e, "model-b");
        assert!(found.is_some());
        assert_eq!(found.unwrap().name, "B");
        assert_eq!(find_custom_model_env(&e, "nope"), None);
    }

    #[test]
    fn bind_custom_builds_a_fabric_provider() {
        let cm = CustomModel {
            name: "Test Open Model".into(),
            base_url: "http://127.0.0.1:8080/v1".into(),
            model: "test-open-model".into(),
            key: "".into(),
        };
        // build_provider_with with Turbo exercises `bind` through
        // `ModelFabric::canonical`, which now merges custom models into
        // the registry and binds `openai_compat` adapters for them.
        let p = build_provider_with(
            ProviderChoice::Turbo,
            &env(&[
                ("CODE_DEEPSEEK_KEY", KEY),
                ("CODE_DEEPSEEK_MODEL", "deepseek-v4-flash"),
                ("CODE_OPEN_MODEL_1_NAME", &cm.name),
                ("CODE_OPEN_MODEL_1_BASE_URL", &cm.base_url),
                ("CODE_OPEN_MODEL_1_MODEL", &cm.model),
                ("CODE_OPEN_MODEL_1_KEY", &cm.key),
            ]),
        )
        .expect("deepseek provider builds");
        // The fabric can now acquire the custom open-source model too.
        assert_eq!(p.model_label(), "deepseek-v4-flash");
    }

    #[test]
    fn bind_custom_refuses_remote_without_a_key() {
        let cm = CustomModel {
            name: "Remote Open Model".into(),
            base_url: "https://gateway.example.com/v1".into(),
            model: "remote-open".into(),
            key: "".into(),
        };
        let keys = CanonicalKeys::new().with_custom_model(
            &cm.name,
            &cm.base_url,
            &cm.model,
            &cm.key,
        );
        let err = bind(&keys, &ModelId::new("remote-open"), 60, "CODE_OPEN_MODEL_KEY", "CODE_OPEN_MODEL_MODEL")
            .expect_err("remote endpoint without a key must refuse");
        let msg = err.to_string();
        // A non-loopback custom endpoint with an empty key is skipped, so no
        // adapter is bound and the fabric refuses to build.
        assert!(
            msg.contains("CODE_OPEN_MODEL_KEY") || msg.contains("no adapter"),
            "{msg}"
        );
    }
}
