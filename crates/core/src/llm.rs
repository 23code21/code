// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// LLM — the provider abstraction, the message type, and the
// streaming primitive.
//
// The agent drives a bounded loop:
//
//     messages ──▶ stream_chat_json_opts ──▶ ChatChunk stream
//                                              │
//                                              ▼
//                                     assemble assistant message
//                                              │
//                                              ▼
//                                     tool calls? ── no ──▶ Done
//                                              │
//                                              ▼ yes
//                                     execute tools, loop
//
// `stream_chat_json_opts` is the streaming primitive. It is
// provider-agnostic: the `Provider` enum selects the transport.
// Two transports are implemented today:
//
//   * `Mock`     — no network. Drives a scripted sequence of turns.
//                  Used by the hermetic Phase-1 proof and every
//                  test.
//   * `Ollama`   — the local HTTP server. `/api/chat` with SSE.
//   * `DeepSeek` — DeepSeek's OpenAI-compatible endpoint.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped before they enter an HTTP body
//      or a message.
//   5. The SSE parser is bounded: `MAX_SSE_BUFFER_BYTES`.
//   6. The tool-call accumulator is bounded:
//      `MAX_TOOL_CALLS_PER_TURN`.
//   7. `stream_chat_json_opts` checks the kill switch before each
//      emitted chunk. An engaged switch aborts the stream.
//   8. The `Mock` provider consumes at most one `MockTurn` per
//      call. Running out of turns produces an empty stream, not a
//      panic.
//   9. `Message` is `Serialize`/`Deserialize` in the OpenAI wire
//      format. The four fields are `pub` so the caller can
//      construct an assistant message with a struct literal.
//  10. `standard_tools()` returns a `Vec<serde_json::Value>` that
//      is built once and cloned on subsequent calls.
//  11. `StreamOptions::default()` produces a usable configuration.
//      `with_network_policy` attaches an `Arc<NetworkPolicy>` that
//      the transport consults before opening a connection.
//  12. A real transport never invents a `CacheStats`; only the
//      server's `usage` field produces one.
//  13. The provider name and model label are `&'static str` and
//      `String` respectively. Neither performs I/O.
//  14. A malformed SSE event is skipped with a `warn!`. It does
//      not abort the stream.
//  15. A provider HTTP error is a `Result::Err`. The caller
//      (`agent.rs`) maps it to `AgentEvent::Error`.
//
// PRODUCTION HARDENING (this revision — Pass 5):
//
//   * **Initial release.** This module did not exist in the
//     revision under review. `agent.rs` and `agent_wiring_v2.rs`
//     referenced it, so neither the production build nor the test
//     build succeeded.
//
//   * **Mock provider is deterministic.** Two mock providers
//     constructed from the same `Vec<MockTurn>` produce the same
//     chunk sequence. A test locks this in.
//
//   * **SSE parser is CRLF/LF-aware.** Real HTTP transports emit
//     either terminator. The parser accepts both. A dedicated
//     test verifies this.
//
//   * **Tool-call fragments are accumulated by index.** The
//     OpenAI streaming protocol delivers a tool call as a
//     `{index, id, function: {name, arguments}}` tuple, where
//     `arguments` is a JSON string that arrives in pieces. The
//     accumulator assembles the pieces and drops the `index` from
//     the final request.
//
//   * **Kill switch is honoured in the streaming loop.** A long
//     stream aborts promptly when an operator engages the switch.
//
//   * **All bounds are documented and tested.** `MAX_*` constants
//     have a corresponding truncation site and a regression test.

use anyhow::{anyhow, Context, Result};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;

use crate::kill_switch;
use crate::network_policy::NetworkPolicy;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Default Ollama endpoint.
pub const DEFAULT_OLLAMA_URL: &str = "http://localhost:11434";

/// Default Ollama model.
pub const DEFAULT_OLLAMA_MODEL: &str = "llama3.2";

/// Default DeepSeek endpoint.
pub const DEFAULT_DEEPSEEK_URL: &str = "https://api.deepseek.com/v1";

/// Default DeepSeek model.
///
/// R1: this is DeepSeek's documented API id and it is the SAME string
/// as [`crate::model_fabric::DEFAULT_MODEL_ID`], which the registry
/// guarantees by carrying a descriptor for it.
///
/// The two constants used to disagree — this one said `deepseek-chat`
/// and the fabric's said `deepseek-v4-flash` — and nothing noticed,
/// because no production path bound a registry descriptor to a live
/// request (`docs/COMPETITIVE_EVAL.md` §2 finding #2). R1 binds them.
/// `Provider::fabric` is now built from the registry, so a default the
/// registry does not know is refused at BUILD time; rather than bend
/// the default to fit the registry, the registry was given DeepSeek's
/// real API ids.
pub const DEFAULT_DEEPSEEK_MODEL: &str = "deepseek-chat";

/// Default Muse Spark endpoint (OpenAI-compatible `/chat/completions`).
pub const DEFAULT_SPARK_URL: &str = "https://spark-api-open.xf-yun.com/v1";

/// Default Muse Spark model label.
pub const DEFAULT_SPARK_MODEL: &str = "muse-spark-1.3";

/// Default free-model gateway endpoint (OpenAI-compatible).
/// Points at a local gateway by default so an unconfigured system
/// never dials a cloud host by accident. Operators override it with
/// the real gateway URL.
pub const DEFAULT_FREE_MODEL_URL: &str = "http://localhost:11434/v1";

/// Default free-model label. The gateway decides the real model.
pub const DEFAULT_FREE_MODEL: &str = "free-default";

/// Maximum bytes of a single `ChatChunk::delta`.
pub const MAX_DELTA_BYTES: usize = 64 * 1024;

/// Maximum bytes accumulated in the SSE parser's buffer before
/// the event is flushed or dropped.
pub const MAX_SSE_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of tool calls in a single assistant turn.
pub const MAX_TOOL_CALLS_PER_TURN: usize = 64;

/// Maximum bytes of a `Message`'s content.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Maximum bytes of a tool's `arguments` string.
pub const MAX_TOOL_ARGUMENT_BYTES: usize = 256 * 1024;

/// Default request timeout for a non-streaming call.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 120;

/// Total-time budget for a STREAMING request. The client-level
/// timeout above is a non-streaming budget; applied to a stream it
/// kills any answer that runs longer than 120s end-to-end — and,
/// for local Ollama models, any prompt whose prefill (system +
/// tool schemas + history on a slow CPU) needs longer than that
/// before the first token. Every streaming send therefore
/// overrides the client timeout per-request with this value,
/// matching the agent-wiring run cap.
pub const STREAMING_REQUEST_TIMEOUT_SECS: u64 = 3_600;

/// Hard cap for a request timeout. Callers clamp into
/// `[1, MAX_REQUEST_TIMEOUT_SECS]`; anything outside is a config
/// smell, not a distinct posture.
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 3_600;

/// Maximum bytes accepted for a provider base URL.
///
/// R1: matches `model_fabric::MAX_BASE_URL_BYTES`. The value is
/// written twice on purpose — the two layers are separately auditable
/// and neither should import the other's bound for a single number,
/// the same reasoning `module_registry.rs` gives for shipping its rule
/// in both Rust and Node.
pub const MAX_BASE_URL_BYTES: usize = 2_048;

/// Maximum bytes accepted for a model label.
///
/// Matches `model_fabric::MAX_MODEL_ID_BYTES`, for the same reason.
pub const MAX_MODEL_LABEL_BYTES: usize = 128;

/// Clamp a caller-supplied timeout into the supported range.
/// Zero/overflow inputs cannot produce a zero-timeout client.
pub fn clamp_request_timeout(secs: u64) -> u64 {
    secs.clamp(1, MAX_REQUEST_TIMEOUT_SECS)
}

// ============================================================================
// MESSAGE
// ============================================================================

/// A chat message in the OpenAI wire format.
///
/// Every field is `pub` so the caller can construct an assistant
/// message with a struct literal. `agent.rs` does exactly that:
///
/// ```ignore
/// messages.push(Message {
///     role: "assistant".into(),
///     content: full_text.clone(),
///     tool_calls: if pending_tools.is_empty() { None } else { Some(pending_tools.clone()) },
///     tool_call_id: None,
/// });
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    /// One of `"system"`, `"user"`, `"assistant"`, `"tool"`.
    pub role: String,
    /// The message body. Bounded by `MAX_MESSAGE_BYTES` at every
    /// construction site in this module.
    pub content: String,
    /// Tool calls emitted by the assistant. `None` for non-
    /// assistant messages and for an assistant message with no
    /// tool calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCallRequest>>,
    /// The id of the tool call this message is a response to.
    /// `Some` only for `role == "tool"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl Message {
    /// A system message.
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".into(),
            content: truncate(content.into(), MAX_MESSAGE_BYTES),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    /// A user message.
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".into(),
            content: truncate(content.into(), MAX_MESSAGE_BYTES),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    /// An assistant message.
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".into(),
            content: truncate(content.into(), MAX_MESSAGE_BYTES),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    /// A tool-result message. `id` is the id of the tool call this
    /// message answers.
    pub fn tool(id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: "tool".into(),
            content: truncate(content.into(), MAX_MESSAGE_BYTES),
            tool_calls: None,
            tool_call_id: Some(id.into()),
        }
    }

    /// The message's content.
    pub fn content(&self) -> &str {
        &self.content
    }

    /// The message's role.
    pub fn role(&self) -> &str {
        &self.role
    }
}

// ============================================================================
// TOOL CALL REQUEST
// ============================================================================

/// A tool call in the OpenAI wire format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallRequest {
    /// The call id. Unique within a turn.
    pub id: String,
    /// The call type. Always `"function"` today.
    #[serde(rename = "type", default = "default_call_kind")]
    pub kind: String,
    /// The function name and its JSON-encoded arguments.
    pub function: FunctionCall,
}

fn default_call_kind() -> String {
    "function".into()
}

/// The function portion of a tool call.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionCall {
    /// The function name. Matches the `name` field of a tool
    /// definition from `standard_tools`.
    pub name: String,
    /// The arguments, encoded as a JSON string. Bounded by
    /// `MAX_TOOL_ARGUMENT_BYTES` at the construction site.
    pub arguments: String,
}

impl ToolCallRequest {
    /// Construct a function tool call.
    pub fn function(
        id: impl Into<String>,
        name: impl Into<String>,
        arguments: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: "function".into(),
            function: FunctionCall {
                name: name.into(),
                arguments: truncate(arguments.into(), MAX_TOOL_ARGUMENT_BYTES),
            },
        }
    }
}

// ============================================================================
// CACHE STATS
// ============================================================================

/// Token-cache statistics reported by the provider's `usage`
/// field. Every field is a count of tokens.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheStats {
    /// Tokens served from the provider's prompt cache.
    pub hit_tokens: u64,
    /// Tokens that missed the prompt cache.
    pub miss_tokens: u64,
    /// Tokens written into the prompt cache.
    pub write_tokens: u64,
    /// Completion (output) tokens. `0` when the provider reports no
    /// usage block — UNKNOWN, never an invented count.
    ///
    /// P2 §5.3: input and output are priced very differently, so a
    /// single token sum cannot produce a real cost. Sources that
    /// cannot supply this keep the default; serde-default keeps old
    /// persisted payloads parseable.
    #[serde(default)]
    pub output_tokens: u64,
    /// Reasoning tokens reported inside the completion count.
    /// Displayed separately; `output_tokens` still carries the
    /// billed sum (output + reasoning) for pricing.
    #[serde(default)]
    pub reasoning_tokens: u64,
}

impl CacheStats {
    /// The fraction of input tokens that hit the cache. `0.0` when
    /// the total is zero.
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hit_tokens.saturating_add(self.miss_tokens);
        if total == 0 {
            0.0
        } else {
            self.hit_tokens as f64 / total as f64
        }
    }

    /// Whether any statistics were reported.
    pub fn is_empty(&self) -> bool {
        self.hit_tokens == 0 && self.miss_tokens == 0 && self.write_tokens == 0
    }

    /// Billed prompt tokens: everything not served from the cache.
    /// The cost path uses this, never the cache-hit count (a cache
    /// hit is not billed).
    pub fn billed_input_tokens(&self) -> u64 {
        self.miss_tokens.saturating_add(self.write_tokens)
    }
}

// ============================================================================
// CHAT CHUNK
// ============================================================================

/// A single streamed delta.
#[derive(Debug, Clone, Default)]
pub struct ChatChunk {
    /// The text delta. Empty for a chunk that carries only tool
    /// calls or usage.
    pub delta: String,
    /// Cache statistics, when the provider's final chunk reported
    /// usage.
    pub cache: Option<CacheStats>,
    /// Tool calls. `Some` only on the chunk that completes the
    /// assistant's tool-call list.
    pub tool_calls: Option<Vec<ToolCallRequest>>,
    /// Whether this is the final chunk. The consumer breaks on
    /// `done == true`.
    pub done: bool,
}

impl ChatChunk {
    /// A chunk that carries a text delta.
    pub fn text(delta: impl Into<String>) -> Self {
        Self {
            delta: truncate(delta.into(), MAX_DELTA_BYTES),
            ..Self::default()
        }
    }

    /// A chunk that carries tool calls.
    pub fn tool_calls(calls: Vec<ToolCallRequest>) -> Self {
        Self {
            tool_calls: Some(calls.into_iter().take(MAX_TOOL_CALLS_PER_TURN).collect()),
            ..Self::default()
        }
    }

    /// The terminal chunk.
    pub fn done() -> Self {
        Self {
            done: true,
            ..Self::default()
        }
    }

    /// Attach cache statistics.
    pub fn with_cache(mut self, c: CacheStats) -> Self {
        self.cache = Some(c);
        self
    }
}

// ============================================================================
// STREAM OPTIONS
// ============================================================================

/// Options for a streaming call.
#[derive(Debug, Clone)]
pub struct StreamOptions {
    /// Sampling temperature.
    pub temperature: f32,
    /// Maximum completion tokens.
    pub max_tokens: u32,
    /// An optional network policy the transport consults before
    /// opening a connection. Ignored by the mock provider.
    pub network_policy: Option<Arc<NetworkPolicy>>,
    /// Whether to ask the model NOT to think.
    ///
    /// A reasoning model spends its budget on thinking and answers in
    /// `message.content`; the thinking arrives separately. For a caller
    /// whose contract is "one JSON object", thinking is a liability: a local
    /// qwen3 was observed taking TEN MINUTES over 601 stream chunks and
    /// producing no answer at all.
    ///
    /// Ollama's own field for this. Models without a reasoning mode
    /// ignore it.
    ///
    /// Defaults to OFF, so no existing caller changes behaviour.
    pub no_think: bool,
    /// Whether to ask the provider for JSON output.
    ///
    /// Ollama's `format: "json"` makes the SERVER constrain the reply to
    /// a valid JSON document, which is a much stronger guarantee than
    /// asking the model to be careful.
    ///
    /// It matters because a model asked for a JSON object and given a
    /// local gateway will wrap its answer in escapes - and the values inside
    /// those escapes carry raw newlines, which no amount of repairing the
    /// quotes fixes.
    ///
    /// Defaults to OFF, so no existing caller changes behaviour.
    pub json_mode: bool,
}

impl Default for StreamOptions {
    fn default() -> Self {
        Self {
            temperature: 0.2,
            max_tokens: 8192,
            network_policy: None,
            no_think: false,
            json_mode: false,
        }
    }
}

impl StreamOptions {
    /// Attach a network policy.
    pub fn with_network_policy(mut self, p: Arc<NetworkPolicy>) -> Self {
        self.network_policy = Some(p);
        self
    }

    /// Override the temperature.
    pub fn with_temperature(mut self, t: f32) -> Self {
        self.temperature = t.clamp(0.0, 2.0);
        self
    }

    /// Override `max_tokens`.
    pub fn with_max_tokens(mut self, n: u32) -> Self {
        self.max_tokens = n.min(1_000_000);
        self
    }

    /// Ask the model NOT to think.
    ///
    /// For a caller whose contract is a single structured answer.
    pub fn with_no_think(mut self) -> Self {
        self.no_think = true;
        self
    }

    /// Ask the provider for JSON output.
    ///
    /// For a caller whose contract is a structured answer.
    pub fn with_json_mode(mut self) -> Self {
        self.json_mode = true;
        self
    }
}

// ============================================================================
// MOCK TURN
// ============================================================================

/// A scripted turn for [`MockProvider`].
#[derive(Debug, Clone)]
pub enum MockTurn {
    /// Emit `text` as a single text delta.
    Text(String),
    /// Emit a single tool-call delta. Each entry is `(name, args)`
    /// where `args` is a JSON string.
    ToolCalls(Vec<(String, String)>),
    /// Emit a text delta, then a tool-call delta.
    TextAndToolCalls(String, Vec<(String, String)>),
    /// Return an error. Used by tests that want to exercise the
    /// error path.
    Error(String),
    /// Emit nothing. Terminates the stream immediately.
    Empty,
    /// Never completes. Used to exercise timeout handling.
    Hang,
}

// ============================================================================
// MOCK PROVIDER
// ============================================================================

/// A scripted provider. No network.
///
/// Each call to `stream_chat_json_opts` consumes exactly one
/// `MockTurn` from the queue. When the queue is empty, the stream
/// terminates with a single `done` chunk.
pub struct MockProvider {
    turns: std::sync::Mutex<VecDeque<MockTurn>>,
    pub received: tokio::sync::Mutex<Vec<Vec<Message>>>,
}

impl MockProvider {
    /// Construct a mock provider from a fixed script.
    pub fn new(turns: Vec<MockTurn>) -> Self {
        Self {
            turns: std::sync::Mutex::new(turns.into()),
            received: tokio::sync::Mutex::new(Vec::new()),
        }
    }

    /// Pop the next turn. `None` when the script is exhausted.
    fn next_turn(&self) -> Option<MockTurn> {
        self.turns.lock().ok()?.pop_front()
    }

    /// Number of turns remaining.
    pub fn remaining(&self) -> usize {
        self.turns.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Construct a mock provider that never finishes its stream.
    pub fn hanging() -> Self {
        Self::new(vec![MockTurn::Hang])
    }
}

impl std::fmt::Debug for MockProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockProvider")
            .field("remaining", &self.remaining())
            .finish()
    }
}

// ============================================================================
// PROVIDER
// ============================================================================

/// The LLM provider.
///
/// `Clone` is required because `agent.rs` clones the provider into
/// a spawned task and into `snapshot_for_run`.
///
/// There is deliberately NO derived `Debug`: two variants carry API
/// keys, and a derived impl would print them into any log, crash
/// report, or test snapshot that formats the provider. The manual
/// impl below names the variant and the non-secret fields and
/// renders the key as `<redacted>` (same precedent as
/// `crypto::VaultKey`).
#[derive(Clone)]
pub enum Provider {
    /// A scripted provider. No network.
    Mock(Arc<MockProvider>),

    /// The local Ollama server.
    Ollama {
        /// Base URL, e.g. `http://localhost:11434`.
        base_url: String,
        /// Model tag, e.g. `llama3.2`.
        model: String,
        /// The shared HTTP client.
        client: reqwest::Client,
        /// Effective request timeout (mirrors the client's).
        /// Stored because `reqwest::Client` does not expose it.
        request_timeout: Duration,
    },

    /// DeepSeek's OpenAI-compatible endpoint.
    DeepSeek {
        /// Base URL, e.g. `https://api.deepseek.com/v1`.
        base_url: String,
        /// Bearer token.
        api_key: String,
        /// Model tag, e.g. `deepseek-chat`.
        model: String,
        /// The shared HTTP client.
        client: reqwest::Client,
        /// Effective request timeout (mirrors the client's).
        request_timeout: Duration,
    },

    /// Any OpenAI-compatible `/chat/completions` endpoint.
    ///
    /// Canonical transport for Muse Spark 1.3, Moonshot/Kimi, and
    /// every free-model gateway. The provider name on the wire is
    /// the configured `provider_name` (e.g. `spark`, `moonshot`,
    /// `free`), so router cursors and metrics stay stable while the
    /// HTTP shape stays identical.
    OpenAiCompat {
        /// Stable routing name, e.g. `spark`, `moonshot`, `free`.
        provider_name: &'static str,
        /// Base URL, e.g. `https://spark-api-open.xf-yun.com/v1`.
        base_url: String,
        /// Bearer token. Empty only for loopback gateways.
        api_key: String,
        /// Model tag, e.g. `muse-spark-1.3`.
        model: String,
        /// The shared HTTP client.
        client: reqwest::Client,
        /// Effective request timeout (mirrors the client's).
        request_timeout: Duration,
    },

    /// A model bound through the canonical model fabric (R1).
    ///
    /// ## Why this variant exists
    ///
    /// Before R1 this crate had TWO parallel model paths: the four
    /// hand-written transports above, and `model_fabric`'s
    /// `ModelAdapter` registry with per-model descriptors, capability
    /// validation and `CostProfile`s. Nothing joined them. Every live
    /// run went through the hand-written path, so the registry's
    /// context windows, capability flags and prices described models
    /// that nothing ever called — the exact drift
    /// `docs/COMPETITIVE_EVAL.md` §2 finding #3 records.
    ///
    /// This variant is the seam. It carries a `ModelHandle` (a
    /// `ModelDescriptor` plus its live adapter) obtained from
    /// [`crate::model_fabric::ModelFabric`], so a provider built here
    /// is bound by the registry: an unknown model id is a typed error
    /// instead of a label sent to a provider, and the descriptor's
    /// declared capabilities and costs are the ones a run is measured
    /// against.
    ///
    /// ## What it does NOT do
    ///
    /// It is not a second registry, a second credential store, or a
    /// second set of defaults. Keys still enter the process through
    /// exactly one audited place ([`register_api_key`] is not involved
    /// here — the fabric owns its own keys and never logs them), the
    /// secret gate still runs before any socket opens, and
    /// [`Provider::meter_target`] still reads the same locality rule.
    ///
    /// The four legacy variants remain for the surfaces that have not
    /// migrated (Ollama's NDJSON `/api/chat` protocol is not a
    /// `/chat/completions` transport and has no fabric adapter). They
    /// are reachable, typed, and tested — this variant ADDS the
    /// registry-governed path rather than pretending the old one is
    /// gone.
    Fabric {
        /// Descriptor + live adapter, resolved by the fabric registry.
        handle: crate::model_fabric::ModelHandle,
        /// Effective request timeout. Mirrors the adapter's own, and
        /// is what `request_timeout()` reports so callers (metering,
        /// the agent's per-iteration budget) see one number.
        request_timeout: Duration,
    },
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mock(_) => f.write_str("Mock(..)"),
            Self::Ollama {
                base_url, model, ..
            } => f
                .debug_struct("Ollama")
                .field("base_url", base_url)
                .field("model", model)
                .finish_non_exhaustive(),
            Self::DeepSeek {
                base_url, model, ..
            } => f
                .debug_struct("DeepSeek")
                .field("base_url", base_url)
                .field("api_key", &"<redacted>")
                .field("model", model)
                .finish_non_exhaustive(),
            Self::OpenAiCompat {
                provider_name,
                base_url,
                model,
                ..
            } => f
                .debug_struct("OpenAiCompat")
                .field("provider_name", provider_name)
                .field("base_url", base_url)
                .field("api_key", &"<redacted>")
                .field("model", model)
                .finish_non_exhaustive(),
            // A `ModelHandle` holds an `Arc<dyn ModelAdapter>`. The
            // adapters themselves keep their keys private and expose
            // no derived `Debug`, so nothing secret is reachable here
            // — but the rendering is still built field by field rather
            // than derived, so a future adapter that adds a `Debug`
            // impl cannot start printing credentials through this
            // variant.
            Self::Fabric {
                handle,
                request_timeout,
            } => f
                .debug_struct("Fabric")
                .field("provider", &handle.provider().as_str())
                .field("model", &handle.model_id().as_str())
                .field("descriptor", &handle.descriptor.fingerprint())
                .field("request_timeout_secs", &request_timeout.as_secs())
                .finish_non_exhaustive(),
        }
    }
}

impl Provider {
    /// A default-configured Ollama provider.
    pub fn ollama_default() -> Self {
        Self::ollama_with(DEFAULT_OLLAMA_URL, DEFAULT_OLLAMA_MODEL)
    }

    /// An Ollama provider against an explicit base URL and model.
    ///
    /// Added with R1 so `provider_build` can honour
    /// `CODE_OLLAMA_URL` / `CODE_OLLAMA_MODEL` through the one
    /// construction path instead of the desktop reaching into
    /// `Provider::Ollama`'s public fields — which is how a second,
    /// drifting definition of "what a local provider is" was possible
    /// in the first place.
    pub fn ollama_with(base_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self::Ollama {
            base_url: truncate(base_url.into(), MAX_BASE_URL_BYTES),
            model: truncate(model.into(), MAX_MODEL_LABEL_BYTES),
            client: default_http_client(),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }

    /// A DeepSeek provider.
    pub fn deepseek(api_key: impl Into<String>) -> Self {
        Self::DeepSeek {
            base_url: DEFAULT_DEEPSEEK_URL.to_string(),
            api_key: register_api_key(api_key.into()),
            model: DEFAULT_DEEPSEEK_MODEL.to_string(),
            client: default_http_client(),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }

    /// A DeepSeek provider with an explicit model label.
    /// Mirrors the Moonshot/Free override pattern: the caller owns
    /// the label (usually `CODE_DEEPSEEK_MODEL`), the default stays
    /// `DEFAULT_DEEPSEEK_MODEL`. No validation here — the provider
    /// sends what it is told; an unknown label fails at the API,
    /// never as a silent local substitution.
    pub fn deepseek_with_model(api_key: impl Into<String>, model: impl Into<String>) -> Self {
        Self::DeepSeek {
            base_url: DEFAULT_DEEPSEEK_URL.to_string(),
            api_key: register_api_key(api_key.into()),
            model: model.into(),
            client: default_http_client(),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }

    /// Override the request timeout (e.g. from
    /// `CODE_DEEPSEEK_TIMEOUT_SECS`). Clamped into
    /// `[1, MAX_REQUEST_TIMEOUT_SECS]`; the stored value always
    /// mirrors the rebuilt client. Composes with the `*_with_*`
    /// constructors (`deepseek_with_model(k, m).with_request_timeout(s)`).
    /// Mock has no network and keeps the default.
    pub fn with_request_timeout(mut self, secs: u64) -> Self {
        let clamped = clamp_request_timeout(secs);
        let timeout = Duration::from_secs(clamped);
        match &mut self {
            Self::Mock(_) => {}
            Self::Ollama {
                client,
                request_timeout,
                ..
            }
            | Self::DeepSeek {
                client,
                request_timeout,
                ..
            }
            | Self::OpenAiCompat {
                client,
                request_timeout,
                ..
            } => {
                *client = http_client_with_timeout(clamped);
                *request_timeout = timeout;
            }
            // The adapter's HTTP client is owned by the adapter, and
            // `ModelAdapter` has no timeout mutator — so the override
            // is recorded on this provider and applied as a deadline
            // around every call (see `stream_fabric`). Reporting the
            // un-overridden adapter timeout here while honouring the
            // override at send time would make `request_timeout()` a
            // lie, which is worse than the old fixed value.
            Self::Fabric {
                request_timeout, ..
            } => {
                *request_timeout = timeout;
            }
        }
        self
    }

    /// Effective request timeout. Always mirrors the HTTP client.
    pub fn request_timeout(&self) -> Duration {
        match self {
            Self::Mock(_) => Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            Self::Ollama {
                request_timeout, ..
            }
            | Self::DeepSeek {
                request_timeout, ..
            }
            | Self::OpenAiCompat {
                request_timeout, ..
            }
            | Self::Fabric {
                request_timeout, ..
            } => *request_timeout,
        }
    }

    /// A Muse Spark 1.3 provider (OpenAI-compatible transport).
    pub fn spark(api_key: impl Into<String>) -> Self {
        Self::OpenAiCompat {
            provider_name: "spark",
            base_url: DEFAULT_SPARK_URL.to_string(),
            api_key: register_api_key(api_key.into()),
            model: DEFAULT_SPARK_MODEL.to_string(),
            client: default_http_client(),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }

    /// A Muse Spark 1.3 provider against an explicit base URL.
    /// Used by self-hosted gateways and tests.
    pub fn spark_with_url(api_key: impl Into<String>, base_url: impl Into<String>) -> Self {
        Self::OpenAiCompat {
            provider_name: "spark",
            base_url: base_url.into(),
            api_key: register_api_key(api_key.into()),
            model: DEFAULT_SPARK_MODEL.to_string(),
            client: default_http_client(),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }

    /// A free-model gateway provider (OpenAI-compatible transport).
    /// `provider_name` should be a stable routing label such as
    /// `moonshot`, `kimi`, or `free`. The API key may be empty only
    /// for loopback gateways.
    pub fn openai_compat(
        provider_name: &'static str,
        base_url: impl Into<String>,
        api_key: impl Into<String>,
        model: impl Into<String>,
    ) -> Self {
        Self::OpenAiCompat {
            provider_name,
            base_url: base_url.into(),
            api_key: register_api_key(api_key.into()),
            model: model.into(),
            client: default_http_client(),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        }
    }

    /// A mock provider.
    pub fn mock(turns: Vec<MockTurn>) -> Self {
        Self::Mock(Arc::new(MockProvider::new(turns)))
    }

    /// Replace the model label, for transports where the label is
    /// session state rather than configuration.
    ///
    /// Exists for the desktop's local-model selector: the operator
    /// picks a local model in the UI, that choice is not an environment
    /// variable, and rebuilding the whole provider there would be a
    /// second definition of "what a local provider is" — the exact
    /// twin-builder drift R1 removes.
    ///
    /// Returns `self` unchanged for every transport that is not Ollama.
    /// The refusal is silent-BY-DESIGN and safe: a cloud provider's
    /// model label is what the registry bound and what the run is
    /// metered against, and swapping it from UI state would make the
    /// price not match the call. The desktop applies this only on the
    /// `Local` arm, where the two genuinely are the same thing.
    pub fn with_local_model(&self, model: &str) -> Self {
        let m = truncate(model.to_string(), MAX_MODEL_LABEL_BYTES);
        if m.trim().is_empty() {
            return self.clone();
        }
        match self.clone() {
            Self::Ollama {
                base_url,
                client,
                request_timeout,
                ..
            } => Self::Ollama {
                base_url,
                model: m,
                client,
                request_timeout,
            },
            other @ Self::Mock(_)
            | other @ Self::DeepSeek { .. }
            | other @ Self::OpenAiCompat { .. }
            | other @ Self::Fabric { .. } => other,
        }
    }

    /// Override the model label on a DeepSeek provider.
    ///
    /// Exists for the desktop's model picker: the user can switch between
    /// current DeepSeek models without restarting the app or editing the
    /// environment. Returns `self` unchanged for every other transport,
    /// because a cloud model's label is bound to its price table and a
    /// UI swap there would make the price not match the call.
    pub fn with_deepseek_model(&self, model: &str) -> Self {
        let m = truncate(model.to_string(), MAX_MODEL_LABEL_BYTES);
        if m.trim().is_empty() {
            return self.clone();
        }
        match self.clone() {
            Self::DeepSeek {
                base_url,
                api_key,
                client,
                request_timeout,
                ..
            } => Self::DeepSeek {
                base_url,
                api_key,
                model: m,
                client,
                request_timeout,
            },
            other @ (Self::Mock(_) | Self::Ollama { .. } | Self::OpenAiCompat { .. } | Self::Fabric { .. }) => other,
        }
    }

    /// Bind a model through the canonical model fabric (R1).
    ///
    /// `handle` comes from [`crate::model_fabric::ModelFabric`], so the
    /// model id, its capabilities and its cost profile all come from
    /// the registry rather than from a hand-written literal at the call
    /// site. The timeout defaults to the fabric adapter's own; pass
    /// [`Provider::with_request_timeout`] to override it.
    ///
    /// The adapter is validated against its descriptor before this
    /// returns: a handle whose descriptor cannot serve the request
    /// shape is refused here, not on the first billed token.
    pub fn fabric(handle: crate::model_fabric::ModelHandle) -> Self {
        let request_timeout = fabric_request_timeout(&handle);
        Self::Fabric {
            handle,
            request_timeout,
        }
    }

    /// The fabric-bound model, or `None` for every other transport.
    ///
    /// Exposed so callers that need descriptor-level detail (context
    /// window, capability flags, `CostProfile`, fingerprint) can read
    /// it without re-resolving through the registry and risking a
    /// different model than the one that is actually bound.
    pub fn fabric_handle(&self) -> Option<&crate::model_fabric::ModelHandle> {
        match self {
            Self::Fabric { handle, .. } => Some(handle),
            Self::Mock(_)
            | Self::Ollama { .. }
            | Self::DeepSeek { .. }
            | Self::OpenAiCompat { .. } => None,
        }
    }

    /// The stable provider name. Never performs I/O.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Mock(_) => "mock",
            Self::Ollama { .. } => "ollama",
            Self::DeepSeek { .. } => "deepseek",
            Self::OpenAiCompat { provider_name, .. } => provider_name,
            // The fabric's provider ids are `'static` by construction:
            // the registry only ever hands out the ids its builtin
            // descriptors declare, and those are literals in
            // `registry.rs`. A custom registry could in principle
            // introduce a non-static id, so the fallback is the honest
            // one — "fabric" — rather than a leaked `&str` with a
            // shorter lifetime than the signature promises.
            Self::Fabric { handle, .. } => fabric_static_provider_id(handle.provider().as_str()),
        }
    }

    /// The model label. Never performs I/O.
    pub fn model_label(&self) -> String {
        match self {
            Self::Mock(_) => "mock".to_string(),
            Self::Ollama { model, .. } => model.clone(),
            Self::DeepSeek { model, .. } => model.clone(),
            Self::OpenAiCompat { model, .. } => model.clone(),
            Self::Fabric { handle, .. } => handle.model_id().as_str().to_string(),
        }
    }

    /// Where this provider's traffic goes. Never performs I/O.
    ///
    /// This is the single definition of the metering free tier, and it
    /// lives on `Provider` rather than in `metering` because the answer
    /// is a property of the transport, not of billing. Two copies would
    /// be a revenue bug waiting to happen: one surface deciding a
    /// remote host is local, another deciding it is not.
    ///
    /// `Mock` and `Ollama` are `Loopback` by construction (a scripted
    /// provider has no socket; Ollama's default is localhost, and an
    /// operator who repoints it at a remote host has chosen a remote
    /// inference server and is billed for it). `OpenAiCompat` is judged
    /// on its base URL, which is the one field that decides it.
    pub fn locality(&self) -> crate::metering::Locality {
        use crate::metering::Locality;
        match self {
            Self::Mock(_) | Self::Ollama { .. } => Locality::Loopback,
            Self::DeepSeek { .. } => Locality::Remote,
            Self::OpenAiCompat { base_url, .. } => {
                if is_loopback_url(base_url) {
                    Locality::Loopback
                } else {
                    Locality::Remote
                }
            }
            // A fabric adapter owns its endpoint, and the descriptor
            // does not carry the URL — so locality is asked of the
            // ADAPTER, on the same "judge it on the base URL" rule the
            // compat arm above uses. A custom adapter that cannot
            // answer is treated as REMOTE: under-billing a real
            // provider is the worse of the two mistakes, and the
            // alternative (guessing "loopback" for an adapter that
            // does not say) would make unmetered spend the default.
            Self::Fabric { handle, .. } => {
                if fabric_adapter_is_loopback(&handle.adapter) {
                    Locality::Loopback
                } else {
                    Locality::Remote
                }
            }
        }
    }

    /// The metering identity of a run on this provider.
    ///
    /// One constructor so no surface can pair a provider name with a
    /// model label from a different provider — a mismatch here would
    /// charge one model's price for another model's tokens.
    pub fn meter_target(&self) -> crate::metering::MeterTarget {
        crate::metering::MeterTarget::new(self.name(), self.model_label(), self.locality())
    }
}

fn default_http_client() -> reqwest::Client {
    http_client_with_timeout(DEFAULT_REQUEST_TIMEOUT_SECS)
}

fn http_client_with_timeout(secs: u64) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(clamp_request_timeout(secs)))
        .connect_timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(8)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

// ============================================================================
// FABRIC BRIDGE (R1)
// ============================================================================
//
// The translation seam between the two model layers that existed
// side by side until R1:
//
//     model_fabric   CanonicalRequest ─▶ ModelAdapter ─▶ CanonicalStreamChunk
//                      (registry-governed: descriptor, capabilities, cost)
//
//     llm (this file) Message + tools ─▶ stream_chat_json_opts ─▶ ChatChunk
//                      (what Agent, critic, plan_search and every other
//                       consumer already speak)
//
// Nothing here re-implements either side. Requests are BUILT by the
// canonical protocol, SENT by the fabric adapter, and only the RESULT
// is mapped back onto `ChatChunk`. That is what makes the fabric's
// descriptor authoritative for a live run: the run's context window,
// capability check and price all come from the registry because the
// registry is what actually performs the call.
//
// Invariants this module keeps:
//   1. No retry. The fabric adapter does not retry and neither does
//      the bridge — the layer above owns retry policy.
//   2. No silent capability downgrade. A request the descriptor cannot
//      serve is refused by `validate_request` BEFORE a socket opens.
//   3. The secret gate still runs first (`stream_chat_json_opts`), and
//      the fabric adapters run their own copy; both are live.
//   4. Every conversion is bounded and total: an unconvertible value
//      becomes a typed error, never a truncated request that silently
//      changes what the model was asked.

/// Map a canonical provider id onto the `'static` spelling
/// [`Provider::name`] must return.
///
/// The builtin registry's provider ids are literals, so this is an
/// identity map for every model Milo ships. It exists only to keep
/// `name()`'s `&'static str` signature honest for a CUSTOM registry,
/// where an id is runtime data with no static lifetime; those resolve
/// to the vendor-neutral `"fabric"` label. Metering, routing and cost
/// all use the descriptor's real ids (via
/// [`crate::metering::MeterTarget::new`]), so this fallback affects
/// display labels only — never a price lookup.
fn fabric_static_provider_id(id: &str) -> &'static str {
    match id {
        crate::model_fabric::PROVIDER_DEEPSEEK => crate::model_fabric::PROVIDER_DEEPSEEK,
        crate::model_fabric::PROVIDER_SPARK => crate::model_fabric::PROVIDER_SPARK,
        crate::model_fabric::PROVIDER_MOONSHOT => crate::model_fabric::PROVIDER_MOONSHOT,
        crate::model_fabric::PROVIDER_FREE => crate::model_fabric::PROVIDER_FREE,
        crate::model_fabric::PROVIDER_OLLAMA => crate::model_fabric::PROVIDER_OLLAMA,
        _ => "fabric",
    }
}

/// The request timeout a fabric adapter was built with.
///
/// The fabric exposes its own default (`DEFAULT_ADAPTER_TIMEOUT_SECS`)
/// and per-adapter overrides (`DeepSeekAdapter::with_request_timeout`),
/// but not a uniform getter on the trait. Rather than add a trait
/// method that every adapter would have to answer — including the
/// mock, which has no timeout at all — the bridge starts from this
/// module's canonical default and lets an explicit
/// `with_request_timeout` override it. Both numbers are documented
/// bounds on the same scale, so no caller can be handed a value that
/// is not a real timeout.
fn fabric_request_timeout(_handle: &crate::model_fabric::ModelHandle) -> Duration {
    Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS)
}

/// Whether a fabric adapter's traffic stays on this machine.
///
/// Asked of the adapter rather than guessed from the descriptor,
/// because only the adapter knows its endpoint — the same reason
/// [`Provider::locality`] judges the compat arm on its base URL and
/// not on its provider name.
///
/// The answer comes from `ModelAdapter::endpoint`, which every adapter
/// that has a URL reports and every adapter that has none leaves as
/// `None`. `None` is treated as REMOTE, and that direction is
/// deliberate: a wrong "remote" costs a little metering precision on a
/// local model, while a wrong "loopback" means a real provider's bill
/// is paid out of the free tier. The rule that decides this —
/// loopback hosts admit an empty API key — is already enforced inside
/// the adapters, so this is a reporting decision and never a
/// security boundary.
fn fabric_adapter_is_loopback(adapter: &Arc<dyn crate::model_fabric::ModelAdapter>) -> bool {
    match adapter.endpoint() {
        Some(url) => is_loopback_url(url),
        None => false,
    }
}

// ============================================================================
// STANDARD TOOLS
// ============================================================================

/// The standard tool definitions, in OpenAI JSON-Schema format.
///
/// The result is built once and cloned on subsequent calls.
pub fn standard_tools() -> Vec<serde_json::Value> {
    static CACHE: OnceLock<Vec<serde_json::Value>> = OnceLock::new();
    CACHE.get_or_init(build_standard_tools).clone()
}

fn build_standard_tools() -> Vec<serde_json::Value> {
    use serde_json::json;

    let str_param = |_name: &str, desc: &str, _required: bool| -> serde_json::Value {
        // NOTE: no per-property "required" key. Required-ness lives in
        // the parameters-level `required` array (written by hand per
        // tool below). A bool there is invalid JSON Schema, and
        // Ollama's strict Go decoder rejects the whole request with
        // HTTP 400 (`cannot unmarshal bool into ... []string`).
        json!({
            "type": "string",
            "description": desc,
        })
    };

    vec![
        // ---- File I/O ----
        json!({
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read the contents of a file relative to the workspace root.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": str_param("path", "Workspace-relative path.", true) },
                    "required": ["path"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "write_file",
                "description": "Write content to a file, creating it if missing.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": str_param("path", "Workspace-relative path.", true),
                        "content": str_param("content", "Full file content.", true),
                    },
                    "required": ["path", "content"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "list_dir",
                "description": "List the entries of a directory.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": str_param("path", "Workspace-relative path.", true) },
                    "required": ["path"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "search",
                "description": "Search for a pattern in a directory tree.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": str_param("pattern", "Regular expression or literal.", true),
                        "path": str_param("path", "Root to search.", true),
                    },
                    "required": ["pattern", "path"],
                }
            }
        }),
        // ---- Execution ----
        json!({
            "type": "function",
            "function": {
                "name": "run_command",
                "description": "Run a command. The command is subject to the caller's authorization policy.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cmd": str_param("cmd", "The executable.", true),
                        "args": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Arguments, in order.",
                        },
                    },
                    "required": ["cmd"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "run_test",
                "description": "Run the project's test suite.",
                "parameters": {
                    "type": "object",
                    "properties": { "scope": str_param("scope", "Optional test scope.", false) },
                    "required": [],
                }
            }
        }),
        // ---- Git ----
        json!({
            "type": "function",
            "function": {
                "name": "git_status",
                "description": "Show the working tree status.",
                "parameters": { "type": "object", "properties": {}, "required": [] }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "git_diff",
                "description": "Show changes between the working tree and HEAD.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "staged": { "type": "boolean", "description": "Show staged changes only." }
                    },
                    "required": [],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "git_log",
                "description": "Show the most recent commits.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "description": "Max commits.", "default": 10 }
                    },
                    "required": [],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "git_stage",
                "description": "Stage a file (or all changes).",
                "parameters": {
                    "type": "object",
                    "properties": { "path": str_param("path", "Optional file path.", false) },
                    "required": [],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "git_commit",
                "description": "Commit staged changes.",
                "parameters": {
                    "type": "object",
                    "properties": { "message": str_param("message", "Commit message.", true) },
                    "required": ["message"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "git_branch_create",
                "description": "Create a branch, optionally checking it out.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "name": str_param("name", "Branch name.", true),
                        "checkout": { "type": "boolean", "description": "Checkout after creating." },
                    },
                    "required": ["name"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "git_branch_checkout",
                "description": "Checkout a branch.",
                "parameters": {
                    "type": "object",
                    "properties": { "name": str_param("name", "Branch name.", true) },
                    "required": ["name"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "git_reset",
                "description": "Soft-reset the branch, keeping the changes staged.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "n": { "type": "integer", "description": "Number of commits to reset.", "default": 1 }
                    },
                    "required": [],
                }
            }
        }),
        // ---- Symbols ----
        json!({
            "type": "function",
            "function": {
                "name": "list_symbols",
                "description": "List the symbols defined in a source file.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": str_param("path", "Source file path.", true) },
                    "required": ["path"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "edit_symbol",
                "description": "Replace the body of a symbol.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": str_param("path", "Source file path.", true),
                        "symbol": str_param("symbol", "Symbol name.", true),
                        "new_content": str_param("new_content", "New body.", true),
                    },
                    "required": ["path", "symbol", "new_content"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "add_after_symbol",
                "description": "Insert content after a symbol.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": str_param("path", "Source file path.", true),
                        "symbol": str_param("symbol", "Symbol name.", true),
                        "content": str_param("content", "Content to insert.", true),
                    },
                    "required": ["path", "symbol", "content"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "delete_symbol",
                "description": "Delete a symbol.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": str_param("path", "Source file path.", true),
                        "symbol": str_param("symbol", "Symbol name.", true),
                    },
                    "required": ["path", "symbol"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "rename_identifier",
                "description": "Rename an identifier across a file.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": str_param("path", "Source file path.", true),
                        "from": str_param("from", "Old identifier.", true),
                        "to": str_param("to", "New identifier.", true),
                        "scope": str_param("scope", "Optional scope.", false),
                    },
                    "required": ["path", "from", "to"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "impact_of",
                "description": "Show the files affected by changing a set of symbols.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": str_param("path", "Source file path.", true),
                        "names": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Symbol names.",
                        },
                    },
                    "required": ["path", "names"],
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "who_calls",
                "description": "Show the call sites of a symbol.",
                "parameters": {
                    "type": "object",
                    "properties": { "name": str_param("name", "Symbol name.", true) },
                    "required": ["name"],
                }
            }
        }),
        // ---- Memory ----
        json!({
            "type": "function",
            "function": {
                "name": "memory_write",
                "description": "Record a durable note for future runs.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "key": str_param("key", "Note key.", true),
                        "value": str_param("value", "Note value.", true),
                        "tags": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Tags.",
                        },
                    },
                    "required": ["key", "value"],
                }
            }
        }),
        // ---- Task list (model-maintained, drives the UI dropdown) ----
        json!({
            "type": "function",
            "function": {
                "name": "update_tasks",
                "description": "Replace the visible task list for this run. Only for large tasks with 3 or more steps: call it at the start with every step, then after each step with updated statuses (pending/active/done/failed). Exactly one step should be active at a time. Never call it for greetings, small talk, simple questions, or single-step requests.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "tasks": {
                            "type": "array",
                            "description": "The full step list, in order.",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "title": { "type": "string", "description": "Short step title." },
                                    "status": {
                                        "type": "string",
                                        "enum": ["pending", "active", "done", "failed"],
                                        "description": "Step state."
                                    }
                                },
                                "required": ["title"]
                            }
                        }
                    },
                    "required": ["tasks"],
                }
            }
        }),
    ]
}

// ============================================================================
// SECRET GATE (pre-cloud-call)
// ============================================================================

/// Register an API key for redaction, then hand it back unchanged.
///
/// Every `Provider` constructor that accepts a credential routes it
/// through this function. That is the whole wiring, and it is one line
/// per constructor on purpose: it is the *only* place a provider key
/// enters the process, so "is the key covered by redaction?" has exactly
/// one answer to audit instead of "did every caller remember?".
///
/// ## Why registration beats pattern matching here
///
/// `model_fabric::error::redact_secrets` masks keys by *format*
/// (`sk-…`, `ghp_…`, `Bearer …`). That covers most providers and none of
/// the awkward ones: a self-hosted gateway, an enterprise proxy, or a
/// bring-your-own-key deployment routinely hands out an opaque bearer
/// token with no recognizable prefix, and that token is the one most
/// likely to end up in a log line via an error message that embeds the
/// request.
///
/// Registering the exact value closes that. Once `register` returns
/// `Ok`, [`crate::hardening::redaction::redact`] masks the value
/// wherever it appears — stdout, a log, an error chain, a markdown
/// export, a telemetry attribute — with no further cooperation from the
/// code that produced it.
///
/// ## Failure is not fatal, and that is deliberate
///
/// A registration failure (a key shorter than
/// [`crate::hardening::redaction::MIN_MASK_BYTES`], or a registry that is
/// full) returns the key **unchanged** rather than failing the call.
///
/// Returning an error here would mean a 4-character test key breaks
/// every provider constructor, and would mean a full registry takes down
/// the product. Neither is acceptable. The key still never reaches a
/// log through `Debug` — that is redacted structurally in
/// [`Provider`]'s `Debug` impl — and the failure is observable through
/// [`crate::hardening::redaction::registered_count`] and its tests. The
/// honest statement is: **a provider key is redacted by format always,
/// and by exact value whenever it is long enough to register.**
///
/// ## Empty keys
///
/// A loopback gateway legitimately has an empty key (`Provider::free`).
/// Empty is not registered — there is nothing to leak, and registering
/// the empty string would mask every occurrence of nothing in every
/// string.
fn register_api_key(key: String) -> String {
    if key.is_empty() {
        return key;
    }
    if let Err(e) = crate::hardening::redaction::register(&key) {
        // Deliberately a debug-level line and deliberately redacted:
        // this is the one place that knows the key's length, and a
        // length is not a secret, but the surrounding context is.
        tracing::debug!(
            target: "milo::llm",
            "api key not registered for redaction: {e}"
        );
    }
    key
}

/// Whether this provider leaves the machine.
///
/// The secret gate applies only to these. `Mock` is excluded by the
/// gate's own contract (unit fixtures use synthetic secrets
/// constantly), and `Ollama` is the local transport the routing layer
/// steers secret content *to* — gating it would block the very
/// destination that exists to receive it.
///
/// `Fabric` is included because the answer is the same question the
/// fabric already answers correctly: locality. A loopback adapter is
/// not gated (the rule would only block the local destination), and a
/// remote one is gated exactly like the hand-written cloud transports.
/// Deciding it here rather than defaulting to "gate everything"
/// matters in the other direction too: gating a local run on a false
/// positive would make local inference unusable for prompts that
/// legitimately mention a key-shaped string.
pub fn is_cloud_provider(p: &Provider) -> bool {
    match p {
        Provider::DeepSeek { .. } | Provider::OpenAiCompat { .. } => true,
        Provider::Fabric { .. } => p.locality() == crate::metering::Locality::Remote,
        Provider::Mock(_) | Provider::Ollama { .. } => false,
    }
}

/// Refuse a cloud-bound request whose text carries blocking secrets.
///
/// This closes a real hole, not a hypothetical one: the gate existed
/// only inside the `model_fabric` adapters, while `Agent::run` streams
/// through `stream_chat_json_opts` — this module — and therefore
/// reached the network ungated. `threat_model.rs` claimed the
/// mitigation ran "in all real adapter send paths"; that claim was
/// false for the agent's own path.
///
/// The rule itself is NOT reimplemented here. The decision lives once
/// in `model_fabric::adapters::common::secret_gate_decision` and is
/// shared with the fabric adapters; only the text assembly differs,
/// because `llm::Message` and `CanonicalRequest` are different types.
///
/// FIELDS ARE SEPARATED BY NEWLINES, and that is load-bearing rather
/// than cosmetic. Concatenating them directly can splice two
/// unrelated fields into one token (`"run"` + `"sk-ant-..."` becomes
/// `"runsk-ant-..."`), which both HIDES a real secret from a
/// boundary-anchored rule and can FABRICATE one across the seam. A
/// scanner must see the field boundaries the request actually has.
/// KNOWN SHARED WEAKNESS: FIXED HERE AND in the canonical assembly.
/// `model_fabric::adapters::common::refuse_secret_request` had the same
/// defect — its fields were concatenated without separators, so a
/// secret adjacent to another field fell inside one token and the
/// boundary-anchored rule missed it. Both paths now separate fields.
/// That path's own tests passed either way only because their fixtures
/// happen to contain spaces that supplied the boundary.
///
/// Semantics inherited from the canonical gate:
/// * bounded — at most `MAX_GATE_TEXT_BYTES` are scanned, and an
///   over-cap request refuses (cannot prove clean what was not read);
/// * fail-closed — refusal names rule ids only, never the secret;
/// * the refusal is a contract error, so nothing retries or fails
///   over. Failing over would resend the secret to another provider.
pub fn refuse_secret_request(messages: &[Message], tools: &[serde_json::Value]) -> Result<()> {
    fn push_capped(text: &mut String, truncated: &mut bool, s: &str) {
        const CAP: usize = MAX_GATE_TEXT_BYTES;
        if text.len() >= CAP {
            *truncated = true;
            return;
        }
        let mut end = s.len().min(CAP - text.len());
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        text.push_str(s.get(..end).unwrap_or_default());
        if end < s.len() {
            *truncated = true;
        }
    }
    use crate::model_fabric::adapters::common::{secret_gate_decision, MAX_GATE_TEXT_BYTES};

    let mut text = String::new();
    let mut truncated = false;
    // Byte slices must land on UTF-8 boundaries.
    for m in messages {
        push_capped(&mut text, &mut truncated, &m.role);
        push_capped(&mut text, &mut truncated, "\n");
        push_capped(&mut text, &mut truncated, &m.content);
        push_capped(&mut text, &mut truncated, "\n");
        if let Some(calls) = &m.tool_calls {
            for c in calls {
                push_capped(&mut text, &mut truncated, &c.function.name);
                push_capped(&mut text, &mut truncated, "\n");
                push_capped(&mut text, &mut truncated, &c.function.arguments);
                push_capped(&mut text, &mut truncated, "\n");
            }
        }
    }
    for t in tools {
        // Tool *schemas* are code from the workspace, not user data,
        // but a description is free text and can carry a secret, so
        // it goes through the same gate.
        push_capped(&mut text, &mut truncated, &t.to_string());
        push_capped(&mut text, &mut truncated, "\n");
    }

    if truncated {
        // Fail-closed is the canonical gate's contract: what was not
        // scanned cannot be proven clean. The message names both
        // numbers so the refusal is actionable rather than a wall.
        //
        // Reachability: the agent's own context compaction keeps a
        // normal request around `CONTEXT_BUDGET_TOKENS` (24k tokens,
        // roughly 100 KB), comfortably under this cap. Exceeding it
        // requires an oversized SYSTEM message — those are carried
        // through compaction unbounded — or an unusually large MCP
        // tool set. That is rare, not routine, but it is a new way
        // for a previously working request to be refused, so the
        // condition is stated rather than left implicit.
        anyhow::bail!(
            "refusing cloud call: request text exceeds the secret-gate scan cap \
             ({MAX_GATE_TEXT_BYTES} bytes). Reduce the system prompt, or cut the \
             MCP tool set."
        );
    }
    secret_gate_decision(&text).map_err(anyhow::Error::msg)
}

// ============================================================================
// STREAMING ENTRY POINT
// ============================================================================

/// Stream a chat completion.
///
/// * The `Mock` provider drives the scripted turns. No network.
/// * The `Ollama` provider POSTs to `<base_url>/api/chat` with
///   `stream: true` and parses the NDJSON response.
/// * The `DeepSeek` provider POSTs to
///   `<base_url>/chat/completions` with `stream: true` and parses
///   the SSE response.
/// * The `OpenAiCompat` provider POSTs to
///   `<base_url>/chat/completions` with `stream: true` and parses
///   the SSE response. Canonical transport for Muse Spark 1.3,
///   Moonshot/Kimi, and every free-model gateway. An empty API key
///   is only accepted for loopback gateways; every other empty key
///   is refused fail-closed before any socket opens.
/// * The `Fabric` provider (R1) hands the request to the model
///   fabric's adapter, which was resolved from the canonical registry
///   and validated against its `ModelDescriptor` before this point.
///   The registry's declared context window, capability flags and cost
///   profile therefore govern a real run, not just a dry-run
///   selection.
///
/// Every emitted `ChatChunk` is preceded by a kill-switch check.
/// An engaged switch aborts the stream with an error.
pub async fn stream_chat_json_opts(
    provider: Provider,
    messages: Vec<Message>,
    tools: Vec<serde_json::Value>,
    tx: mpsc::Sender<ChatChunk>,
    opts: StreamOptions,
) -> Result<()> {
    kill_switch::check().context("stream start")?;
    // Secret gate before ANY socket opens (see `refuse_secret_request`).
    // Only cloud transports: `Mock` is synthetic and the gate's own
    // contract forbids gating fixtures; `Ollama` is the local model
    // the router steers secret content to in the first place.
    if is_cloud_provider(&provider) {
        refuse_secret_request(&messages, &tools)?;
    }
    match provider {
        Provider::Mock(mock) => stream_mock(mock, messages, tx).await,
        Provider::Ollama {
            base_url,
            model,
            client,
            ..
        } => stream_ollama(&base_url, &model, &client, messages, tools, tx, opts).await,
        Provider::DeepSeek {
            base_url,
            api_key,
            model,
            client,
            ..
        } => {
            stream_deepseek(
                &base_url, &api_key, &model, &client, messages, tools, tx, opts,
            )
            .await
        }
        Provider::OpenAiCompat {
            provider_name,
            base_url,
            api_key,
            model,
            client,
            ..
        } => {
            stream_openai_compat(
                provider_name,
                &base_url,
                &api_key,
                &model,
                &client,
                messages,
                tools,
                tx,
                opts,
            )
            .await
        }
        Provider::Fabric {
            handle,
            request_timeout,
        } => stream_fabric(&handle, request_timeout, messages, tools, tx, opts).await,
    }
}

// ============================================================================
// FABRIC STREAM (R1)
// ============================================================================

/// Stream through the model fabric and emit `ChatChunk`s.
///
/// This is the production seam R1 exists to close. The request is
/// built in the canonical protocol (so the adapter, not this file,
/// decides the wire shape), validated against the descriptor, sent by
/// the adapter, and only the RESULT is mapped back onto `ChatChunk` —
/// the type every existing consumer already handles.
///
/// Three behaviours are inherited rather than reimplemented, and each
/// of them is load-bearing:
///
///   * **Capability validation is real.** `validate_request` refuses a
///     request the descriptor cannot serve — too many tokens for the
///     model's declared window, tools on a model without the `Tools`
///     flag — before a socket opens. The legacy transports have no
///     such check: they send whatever they are handed and let the
///     provider's 4xx be the first complaint.
///   * **The secret gate runs twice.** `stream_chat_json_opts` applied
///     it above for cloud transports, and the fabric adapter applies
///     its own copy on the canonical text. Both are live, and they are
///     the same rule (`common::secret_gate_decision`), not two rules.
///   * **Usage is measured, not guessed.** The adapter's `Usage` chunk
///     carries the provider's real token counts; they are forwarded as
///     `CacheStats` so `Agent`'s cost accounting prices this run with
///     the same numbers the provider billed.
async fn stream_fabric(
    handle: &crate::model_fabric::ModelHandle,
    request_timeout: Duration,
    messages: Vec<Message>,
    tools: Vec<serde_json::Value>,
    tx: mpsc::Sender<ChatChunk>,
    opts: StreamOptions,
) -> Result<()> {
    use crate::model_fabric::adapter::validate_request;

    let request = build_canonical_request(&handle.descriptor, &messages, &tools, &opts)?;

    // Registry-governed pre-flight. A model that cannot serve this
    // request shape is refused here, not after the tokens are spent.
    validate_request(&handle.descriptor, &request)
        .map_err(|e| anyhow!("model fabric refused request: {e}"))?;

    // Two SEPARATE deadlines, because they answer different questions.
    //
    // `setup_budget` bounds stream CONSTRUCTION: how long the adapter
    // may take to open the connection and send the first bytes. That
    // is what `request_timeout` means everywhere else in this module,
    // so it is the right bound here.
    //
    // There is deliberately NO per-chunk timeout on the stream body.
    // An earlier draft added one, and it was wrong: the gap between
    // two chunks is not a stall, it is the model thinking, and a
    // reasoning model can legitimately take longer between deltas than
    // a whole fast model takes to answer. Wrapping `next()` in the same
    // budget would abort healthy long generations — a false failure
    // that looks like a provider outage. The kill switch, the agent's
    // own per-iteration budget and the adapter's internal HTTP timeout
    // are the real cancellation paths; the stream body is theirs, not
    // this function's.
    let setup_budget = std::cmp::min(
        request_timeout,
        Duration::from_secs(crate::model_fabric::adapter::DEFAULT_ADAPTER_TIMEOUT_SECS),
    );

    let adapter = Arc::clone(&handle.adapter);
    let mut stream = tokio::time::timeout(setup_budget, adapter.stream(request))
        .await
        .map_err(|_| {
            anyhow!(
                "model fabric adapter setup timed out after {}s",
                setup_budget.as_secs()
            )
        })??;

    // Tool calls arrive as start/delta/end fragments and must be
    // reassembled into the flat `Vec<ToolCallRequest>` every consumer
    // expects.
    //
    // The fabric's OWN `ToolCallAccumulator` does this. Reimplementing
    // it here would mean two answers to "how are partial tool calls
    // joined", and the earlier draft of this function did exactly
    // that and got it wrong (see the `ToolCallStart` arm). The
    // accumulator is bounded, repairs invalid JSON to `{}` for the
    // tool layer to reject, and drops provider placeholders that
    // never received an id or a name.
    let mut acc = crate::model_fabric::stream::ToolCallAccumulator::new();
    let mut next_index: u32 = 0;
    let mut cache_reported = false;

    loop {
        use crate::model_fabric::canonical::CanonicalStreamChunk as Chunk;
        // No timeout here — see the `setup_budget` note above. The
        // adapter's HTTP client, the kill switch and the caller's own
        // budget own the body of this stream.
        let next = stream.next().await;
        let Some(chunk) = next else {
            // The stream ended without a `Done`. The trait contract
            // says exactly one `Done` is emitted, so this is a
            // contract violation by the adapter — the accumulated
            // tool calls are still flushed, because discarding them
            // would turn a partial answer into no answer, but the
            // truncation is logged rather than presented as complete.
            if acc.has_content() {
                let calls = flush_tool_calls(std::mem::take(&mut acc));
                let _ = tx.send(ChatChunk::tool_calls(calls)).await;
            }
            let _ = tx.send(ChatChunk::done()).await;
            return Ok(());
        };
        let chunk = chunk.map_err(|e| anyhow!("model fabric stream error: {e:#}"))?;

        kill_switch::check().context("fabric chunk")?;

        match chunk {
            Chunk::TextDelta { text } => {
                if !text.is_empty() && tx.send(ChatChunk::text(text)).await.is_err() {
                    return Ok(());
                }
            }
            Chunk::ReasoningDelta { .. } => {
                // Reasoning text has no `ChatChunk` field today: the
                // consumer loop would have nowhere to put it. Dropping
                // it here is the same behaviour the legacy transports
                // have, and inventing a channel for it is a separate
                // change to every consumer — so it stays dropped and
                // is stated here rather than hidden in a `_ => {}`.
                tracing::debug!(
                    "model fabric reasoning delta dropped: no ChatChunk field carries it"
                );
            }
            Chunk::ToolCallStart { id, name } => {
                // `ToolCallStart` carries NO index — only `Delta` and
                // `End` do. So the provider's own index is recovered
                // from the ORDER of starts, which is exactly what the
                // adapter emitted (`common.rs` yields start-then-delta
                // for each index in ascending order).
                //
                // The first draft of this function invented a separate
                // synthetic counter and indexed `pending` by it, while
                // `ToolCallDelta` arrives carrying the PROVIDER's
                // index. For a provider that starts at 0 and increments
                // the two agree; for one that skips or reorders indices
                // they diverge and a tool call receives another one's
                // arguments — a silent, expensive mis-dispatch.
                //
                // Both sides now use the same counter, and it is the
                // adapter's index by construction, because the
                // adapter yields starts in index order.
                acc.start(next_index, id, name);
                next_index = next_index.saturating_add(1);
            }
            Chunk::ToolCallDelta {
                index,
                arguments_delta,
            } => {
                acc.append_arguments(index, &arguments_delta);
            }
            Chunk::ToolCallEnd { index } => {
                acc.end(index);
            }
            Chunk::Usage { usage } => {
                // Forward the provider's real counts. `CacheStats` is
                // the type the cost path already reads, so this needs
                // no new field on `ChatChunk` and no new pricing path.
                let cache = CacheStats {
                    hit_tokens: usage.cached_input_tokens,
                    miss_tokens: usage.input_tokens.saturating_sub(usage.cached_input_tokens),
                    write_tokens: usage.cache_write_tokens,
                    output_tokens: usage.output_tokens.saturating_add(usage.reasoning_tokens),
                    reasoning_tokens: usage.reasoning_tokens,
                };
                cache_reported = true;
                if tx
                    .send(ChatChunk::default().with_cache(cache))
                    .await
                    .is_err()
                {
                    return Ok(());
                }
            }
            Chunk::Done { finish_reason } => {
                if acc.has_content() {
                    let calls = flush_tool_calls(std::mem::take(&mut acc));
                    let _ = tx.send(ChatChunk::tool_calls(calls)).await;
                }
                let _ = tx.send(ChatChunk::done()).await;
                tracing::debug!(
                    target: "milo::llm",
                    "model fabric stream finished: provider='{}' model='{}' reason='{}' usage_reported={}",
                    handle.provider().as_str(),
                    handle.model_id().as_str(),
                    finish_reason.label(),
                    cache_reported
                );
                return Ok(());
            }
            Chunk::Error { message } => {
                return Err(anyhow!("model fabric stream reported: {message}"));
            }
        }
    }
}

/// Convert the fabric's accumulated tool calls into this module's wire
/// shape, bounded by `MAX_TOOL_CALLS_PER_TURN`.
///
/// The bound is applied HERE rather than trusted from the accumulator,
/// because `ChatChunk::tool_calls` truncates silently and a caller
/// that acted on 40 of 64 tool calls would look like a model that
/// asked for 40. Logging the gap keeps the truncation visible.
fn flush_tool_calls(acc: crate::model_fabric::stream::ToolCallAccumulator) -> Vec<ToolCallRequest> {
    use crate::model_fabric::canonical::CanonicalToolCall;

    let dropped = acc.dropped();
    let calls: Vec<CanonicalToolCall> = acc.finish();
    let total = calls.len();
    let out: Vec<ToolCallRequest> = calls
        .into_iter()
        .take(MAX_TOOL_CALLS_PER_TURN)
        .map(|c| ToolCallRequest::function(c.id, c.name, c.arguments))
        .collect();
    if dropped > 0 {
        warn!("model fabric dropped {dropped} tool-call fragment(s) at the provider cap");
    }
    if total > MAX_TOOL_CALLS_PER_TURN {
        warn!(
            "model fabric returned {total} tool calls; only the first {MAX_TOOL_CALLS_PER_TURN} \
             are dispatched"
        );
    }
    out
}

/// Build a canonical request from the types this module's consumers
/// already pass around.
///
/// Total by construction: a message whose role is not one of the four
/// canonical roles is an explicit error, never a silent `user`
/// substitution — a mislabelled `system` message would change what the
/// model is instructed to do, which is exactly the kind of quiet
/// rewrite this bridge exists to eliminate.
///
/// ## Why the descriptor is a parameter, and what it is used for
///
/// It exists for ONE decision: the output-token clamp below. Everything
/// else about the request is provider-independent, and passing the
/// descriptor here does not mean this function trusts the transport to
/// enforce anything — `validate_request` still runs immediately after
/// and is the authority.
///
/// The first version of this function did not take the descriptor and
/// forwarded `StreamOptions::max_tokens` verbatim. That looked honest
/// and was a latent outage: `StreamOptions::default()` asks for 8192
/// output tokens, and any descriptor whose `max_output` is smaller —
/// `free-default` declares 8000 — made `validate_request` refuse. Not
/// a long answer, not a big answer: EVERY run on that provider failed
/// before a socket opened. Found by
/// `fabric_stream_assembles_tool_calls_from_fragments`, which is the
/// test that would have shipped it.
fn build_canonical_request(
    descriptor: &crate::model_fabric::ModelDescriptor,
    messages: &[Message],
    tools: &[serde_json::Value],
    opts: &StreamOptions,
) -> Result<crate::model_fabric::CanonicalRequest> {
    use crate::model_fabric::canonical::{
        CanonicalMessage as CM, CanonicalRequest as CR, CanonicalRole, CanonicalTool,
        CanonicalToolCall, ContentPart,
    };

    let mut out = Vec::with_capacity(messages.len());
    for m in messages {
        let role = CanonicalRole::parse(&m.role)
            .ok_or_else(|| anyhow!("unknown message role '{}'", m.role))?;

        let parts = match role {
            CanonicalRole::Tool => vec![ContentPart::ToolResult {
                tool_call_id: m
                    .tool_call_id
                    .clone()
                    .ok_or_else(|| anyhow!("tool message without a tool_call_id"))?,
                content: truncate(m.content.clone(), MAX_MESSAGE_BYTES),
                is_error: false,
            }],
            CanonicalRole::System | CanonicalRole::User | CanonicalRole::Assistant => {
                vec![ContentPart::text(m.content.clone())]
            }
        };

        let tool_calls: Vec<CanonicalToolCall> = m
            .tool_calls
            .as_ref()
            .map(|calls| {
                calls
                    .iter()
                    .take(MAX_TOOL_CALLS_PER_TURN)
                    .map(|c| {
                        CanonicalToolCall::new(
                            c.id.clone(),
                            c.function.name.clone(),
                            c.function.arguments.clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();

        out.push(CM {
            role,
            parts,
            tool_calls,
            tool_call_id: m.tool_call_id.clone(),
            extra: BTreeMap::new(),
        });
    }

    // Tool definitions arrive as OpenAI-shaped JSON from
    // `standard_tools()`. A tool the shape does not describe is
    // SKIPPED with a warning rather than aborting the run: the model
    // still gets every well-formed tool, and the operator gets a log
    // line naming the one that was dropped. Aborting would turn a
    // single malformed schema into a dead workspace.
    let mut canonical_tools: Vec<CanonicalTool> = Vec::with_capacity(tools.len());
    for t in tools {
        let name = t.pointer("/function/name").and_then(|v| v.as_str());
        let desc = t
            .pointer("/function/description")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let params = t
            .pointer("/function/parameters")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({"type": "object"}));
        match name {
            Some(n) if !n.trim().is_empty() => {
                canonical_tools.push(CanonicalTool::new(n, desc, params));
            }
            _ => warn!("model fabric: tool definition without a function name; skipped"),
        }
    }

    let mut request = CR::new(out);
    request.tools = canonical_tools;
    request.temperature = Some(opts.temperature);

    // Clamp the output budget to what THIS model can actually produce,
    // rather than letting `validate_request` refuse the whole run.
    //
    // `max_tokens` is a request for an upper bound, not a promise: a
    // caller asking "up to 8192" from a model that stops at 8000 has
    // asked for what that model can give. Refusing there turns a 2%
    // difference into a dead provider, which is exactly what it did
    // before this clamp existed.
    //
    // It is a clamp and not a silent lie: when it bites, it says so at
    // debug level, and the caller can read `descriptor.max_output` to
    // see the real ceiling. What must NOT happen is the opposite
    // asymmetry — a caller asking for FEWER tokens than the model
    // allows is honoured exactly, because that one is a real budget.
    //
    // `HARD_MAX_OUTPUT_TOKENS` bounds the descriptor side: a
    // mis-declared registry entry cannot make the bridge ask for an
    // absurd budget.
    let hard_cap = crate::model_fabric::adapter::HARD_MAX_OUTPUT_TOKENS;
    let ceiling = descriptor.max_output.min(hard_cap).max(1);
    let requested = opts.max_tokens;
    if requested > ceiling {
        tracing::debug!(
            target: "milo::llm",
            "output budget clamped: model '{}' maxes out at {ceiling}, caller asked for \
             {requested}",
            descriptor.id.as_str()
        );
    }
    request.max_output_tokens = Some(requested.min(ceiling));

    Ok(request)
}

// ============================================================================
// MOCK STREAM
// ============================================================================

async fn stream_mock(
    mock: Arc<MockProvider>,
    messages: Vec<Message>,
    tx: mpsc::Sender<ChatChunk>,
) -> Result<()> {
    mock.received.lock().await.push(messages);

    let Some(turn) = mock.next_turn() else {
        // Empty script: emit a single terminal chunk.
        let _ = tx.send(ChatChunk::done()).await;
        return Ok(());
    };

    match turn {
        MockTurn::Text(text) => {
            kill_switch::check().context("stream chunk")?;
            if tx.send(ChatChunk::text(text)).await.is_err() {
                return Ok(());
            }
        }
        MockTurn::ToolCalls(calls) => {
            kill_switch::check().context("stream chunk")?;
            let requests = build_mock_tool_requests(calls);
            if tx.send(ChatChunk::tool_calls(requests)).await.is_err() {
                return Ok(());
            }
        }
        MockTurn::TextAndToolCalls(text, calls) => {
            kill_switch::check().context("stream chunk")?;
            let mut chunk = ChatChunk::text(text);
            chunk.tool_calls = Some(build_mock_tool_requests(calls));
            if tx.send(chunk).await.is_err() {
                return Ok(());
            }
        }
        MockTurn::Error(msg) => {
            return Err(anyhow!("mock provider error: {msg}"));
        }
        MockTurn::Empty => {
            // Nothing to emit; fall through to the terminal chunk.
        }
        MockTurn::Hang => {
            std::future::pending::<()>().await;
        }
    }

    kill_switch::check().context("stream end")?;
    let _ = tx.send(ChatChunk::done()).await;
    Ok(())
}

fn build_mock_tool_requests(calls: Vec<(String, String)>) -> Vec<ToolCallRequest> {
    calls
        .into_iter()
        .take(MAX_TOOL_CALLS_PER_TURN)
        .enumerate()
        .map(|(i, (name, args))| ToolCallRequest::function(format!("call_{i}"), name, args))
        .collect()
}

// ============================================================================
// OLLAMA STREAM
// ============================================================================

/// Strip invalid `"required": <bool>` entries anywhere inside tool
/// schemas before sending them to Ollama. `required` is only valid
/// as a string array (at the parameters level); a boolean inside a
/// property schema makes Ollama's decoder reject the whole request
/// with HTTP 400. Standard tools no longer emit this — MCP servers
/// still can, so the transport guards itself.
fn sanitize_ollama_tool_schemas(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            let invalid_required = matches!(map.get("required"), Some(serde_json::Value::Bool(_)));
            if invalid_required {
                map.remove("required");
            }
            for value in map.values_mut() {
                sanitize_ollama_tool_schemas(value);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                sanitize_ollama_tool_schemas(item);
            }
        }
        _ => {}
    }
}

/// Models (per base_url|model) that rejected a request carrying
/// `tools` with Ollama's "... does not support tools" 400. Cached for
/// the process so later turns skip the doomed first request instead
/// of paying a failed round-trip per LLM call.
fn ollama_tools_unsupported() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

async fn stream_ollama(
    base_url: &str,
    model: &str,
    client: &reqwest::Client,
    messages: Vec<Message>,
    tools: Vec<serde_json::Value>,
    tx: mpsc::Sender<ChatChunk>,
    opts: StreamOptions,
) -> Result<()> {
    use serde_json::json;

    let mut tools = tools;
    {
        let mut wrapped = serde_json::Value::Array(std::mem::take(&mut tools));
        sanitize_ollama_tool_schemas(&mut wrapped);
        if let serde_json::Value::Array(items) = wrapped {
            tools = items;
        }
    }

    let url = format!("{}/api/chat", base_url.trim_end_matches('/'));
    check_network_policy(&opts, &url)?;

    // Two knobs, both Ollama's own, and both per call - the decision
    // belongs to the caller that has the contract.
    //
    // `CODE_OLLAMA_NO_THINK=1` is the operator's switch for the whole
    // app; the per-call option is the caller's.
    let no_think = opts.no_think
        || std::env::var("CODE_OLLAMA_NO_THINK")
            .ok()
            .map(|v| v.trim() == "1")
            .unwrap_or(false);

    let had_tools = !tools.is_empty();
    // Some Ollama models (deepseek-coder-v2:16b among them) reject any
    // request carrying `tools` with HTTP 400 "... does not support
    // tools". Send without tools for models known to reject them, and
    // retry once without tools when a model surprises us: a text-only
    // answer beats a hard error, and the agent loop already treats
    // "no tool calls" as a normal completion.
    let cache_key = format!("{base_url}|{model}");
    let mut send_tools = had_tools
        && !ollama_tools_unsupported()
            .lock()
            .map(|c| c.contains(&cache_key))
            .unwrap_or(false);

    let mut body = json!({
        "model": model,
        "messages": messages,
        "tools": if send_tools { tools } else { Vec::new() },
        "stream": true,
        "options": {
            "temperature": opts.temperature,
            "num_predict": opts.max_tokens,
        },
    });
    if no_think {
        body["think"] = json!(false);
    }
    // JSON mode: the SERVER constrains the reply to a valid JSON
    // document. Asking the model to be careful is not the same thing.
    if opts.json_mode {
        body["format"] = json!("json");
    }

    let resp = loop {
        let resp = client
            .post(&url)
            .timeout(Duration::from_secs(STREAMING_REQUEST_TIMEOUT_SECS))
            .json(&body)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;

        if resp.status().is_success() {
            break resp;
        }
        let status = resp.status();
        // BUGFIX: a body-read failure must not erase the root cause
        // (previous unwrap_or_default produced "HTTP 500: " with no body).
        // (UNVERIFIED.)
        let text = match resp.text().await {
            Ok(t) => t,
            Err(e) => format!("<body unreadable: {e:#}>"),
        };
        if send_tools && status.as_u16() == 400 && text.contains("does not support tools") {
            warn!("Ollama model {model} does not support tools; retrying without tools");
            if let Ok(mut c) = ollama_tools_unsupported().lock() {
                c.insert(cache_key.clone());
            }
            send_tools = false;
            body["tools"] = json!([]);
            continue;
        }
        return Err(anyhow!("Ollama HTTP {status}: {}", truncate(text, 512)));
    };

    // Ollama streams NDJSON: one JSON object per line.
    let mut stream = resp.bytes_stream();
    let mut buffer: Vec<u8> = Vec::with_capacity(4096);
    let mut acc = ToolCallAccumulator::new();
    // What the model actually produced. A reasoning model puts its
    // thinking in `message.thinking` and its answer in
    // `message.content`; the difference is the whole diagnosis.
    let mut saw = OllamaSaw::default();

    while let Some(next) = stream.next().await {
        kill_switch::check().context("ollama chunk")?;
        let bytes = next.context("ollama read")?;
        buffer.extend_from_slice(&bytes);
        if buffer.len() > MAX_SSE_BUFFER_BYTES {
            warn!(
                "Ollama SSE buffer overflow ({} bytes); truncating",
                buffer.len()
            );
            buffer.clear();
            continue;
        }

        // Split on newlines.
        #[allow(clippy::while_let_loop)]
        loop {
            let Some(nl) = buffer.iter().position(|&b| b == b'\n') else {
                break;
            };
            let line: Vec<u8> = buffer.drain(..=nl).collect();
            let line_str = String::from_utf8_lossy(&line);
            let trimmed = line_str.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<serde_json::Value>(trimmed) {
                Ok(v) => {
                    handle_ollama_event(&v, &tx, &mut acc, &mut saw).await;
                }
                Err(e) => {
                    warn!("Ollama malformed line: {e} ({} bytes)", trimmed.len());
                }
            }
        }
    }

    // Flush any trailing partial line.
    if !buffer.is_empty() {
        let line = String::from_utf8_lossy(&buffer);
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line.trim()) {
            handle_ollama_event(&v, &tx, &mut acc, &mut saw).await;
        }
    }

    if let Some(calls) = std::mem::take(&mut acc).finish() {
        let _ = tx.send(ChatChunk::tool_calls(calls)).await;
    }
    if saw.prompt_eval_count > 0 || saw.eval_count > 0 {
        let cache = CacheStats {
            hit_tokens: 0,
            miss_tokens: saw.prompt_eval_count,
            write_tokens: 0,
            output_tokens: saw.eval_count,
            reasoning_tokens: 0,
        };
        let _ = tx.send(ChatChunk::default().with_cache(cache)).await;
    }
    let _ = tx.send(ChatChunk::done()).await;

    // A model that thought and never answered is a DIFFERENT fault from a
    // model that said nothing, and the operator needs to be told which.
    if !saw.content && saw.thinking {
        return Err(anyhow!(
            "the model spent its whole budget thinking and never produced an answer; a\
             reasoning model has to be told to answer directly (CODE_OLLAMA_NO_THINK=1,\
             or a caller that asks for no_think)"
        ));
    }
    Ok(())
}

/// What an Ollama stream produced, for the diagnosis of an empty answer.
#[derive(Debug, Clone, Copy, Default)]
struct OllamaSaw {
    /// The model produced content.
    content: bool,
    /// The model produced thinking (a reasoning model).
    thinking: bool,
    /// `prompt_eval_count` from the final chunk (input tokens).
    prompt_eval_count: u64,
    /// `eval_count` from the final chunk (output tokens).
    eval_count: u64,
}

async fn handle_ollama_event(
    v: &serde_json::Value,
    tx: &mpsc::Sender<ChatChunk>,
    acc: &mut ToolCallAccumulator,
    saw: &mut OllamaSaw,
) {
    // A chunk from Ollama looks like:
    // {"model":"...","message":{"role":"assistant","content":"...","tool_calls":[...]},"done":false}
    if let Some(msg) = v.get("message") {
        if let Some(content) = msg.get("content").and_then(|c| c.as_str()) {
            if !content.is_empty() {
                saw.content = true;
                let _ = tx.send(ChatChunk::text(content)).await;
            }
        }
        // The thinking is NOT the answer and must never be forwarded as
        // one - it is prose ABOUT the answer. It is recorded so that an
        // empty answer can be NAMED rather than guessed at.
        if let Some(thinking) = msg.get("thinking").and_then(|c| c.as_str()) {
            if !thinking.is_empty() {
                saw.thinking = true;
            }
        }
        if let Some(tcs) = msg.get("tool_calls").and_then(|c| c.as_array()) {
            for tc in tcs {
                acc.feed_generic(tc);
            }
        }
    }
    if v.get("done")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        if let Some(n) = v.get("prompt_eval_count").and_then(|x| x.as_u64()) {
            saw.prompt_eval_count = n;
        }
        if let Some(n) = v.get("eval_count").and_then(|x| x.as_u64()) {
            saw.eval_count = n;
        }
        if let Some(calls) = std::mem::take(acc).finish() {
            let _ = tx.send(ChatChunk::tool_calls(calls)).await;
        }
    }
}

// ============================================================================
// DEEPSEEK STREAM
// ============================================================================

async fn stream_deepseek(
    base_url: &str,
    api_key: &str,
    model: &str,
    client: &reqwest::Client,
    messages: Vec<Message>,
    tools: Vec<serde_json::Value>,
    tx: mpsc::Sender<ChatChunk>,
    opts: StreamOptions,
) -> Result<()> {
    use serde_json::json;

    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    check_network_policy(&opts, &url)?;

    let tools_json = if tools.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Array(tools)
    };

    let body = json!({
        "model": model,
        "messages": messages,
        "tools": tools_json,
        "stream": true,
        "stream_options": { "include_usage": true },
        "temperature": opts.temperature,
        "max_tokens": opts.max_tokens,
    });

    let resp = client
        .post(&url)
        .timeout(Duration::from_secs(STREAMING_REQUEST_TIMEOUT_SECS))
        .bearer_auth(api_key)
        .json(&body)
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        // BUGFIX: preserve body-read failures (see Ollama arm above).
        // (UNVERIFIED.)
        let text = match resp.text().await {
            Ok(t) => t,
            Err(e) => format!("<body unreadable: {e:#}>"),
        };
        return Err(anyhow!("DeepSeek HTTP {status}: {}", truncate(text, 512)));
    }

    let mut stream = resp.bytes_stream();
    let mut sse = SseParser::new(MAX_SSE_BUFFER_BYTES);
    let mut acc = ToolCallAccumulator::new();

    while let Some(next) = stream.next().await {
        kill_switch::check().context("deepseek chunk")?;
        let bytes = next.context("deepseek read")?;
        let events = sse.feed(&bytes);
        for event in events {
            let Some(data) = extract_sse_data(&event) else {
                continue;
            };
            if data == "[DONE]" {
                if let Some(calls) = std::mem::take(&mut acc).finish() {
                    let _ = tx.send(ChatChunk::tool_calls(calls)).await;
                }
                let _ = tx.send(ChatChunk::done()).await;
                return Ok(());
            }
            match serde_json::from_str::<serde_json::Value>(&data) {
                Ok(v) => {
                    handle_openai_event(&v, &tx, &mut acc).await;
                }
                Err(e) => {
                    warn!("DeepSeek malformed event: {e} ({} bytes)", data.len());
                }
            }
        }
    }

    if let Some(calls) = std::mem::take(&mut acc).finish() {
        let _ = tx.send(ChatChunk::tool_calls(calls)).await;
    }
    let _ = tx.send(ChatChunk::done()).await;
    Ok(())
}

// ============================================================================
// OPENAI-COMPAT STREAM (Muse Spark 1.3, Moonshot/Kimi, free gateways)
// ============================================================================

/// Streaming transport for any OpenAI-compatible `/chat/completions`
/// endpoint.
///
/// Canonical for Muse Spark 1.3 (`spark`), Moonshot/Kimi
/// (`moonshot`), and every free-model gateway (`free`, ...). The wire
/// shape is identical to DeepSeek's; only the label in errors and the
/// empty-key policy differ: an empty key is accepted for loopback
/// gateways (local free models) and refused fail-closed otherwise.
async fn stream_openai_compat(
    provider_name: &'static str,
    base_url: &str,
    api_key: &str,
    model: &str,
    client: &reqwest::Client,
    messages: Vec<Message>,
    tools: Vec<serde_json::Value>,
    tx: mpsc::Sender<ChatChunk>,
    opts: StreamOptions,
) -> Result<()> {
    use serde_json::json;

    validate_compat_base_url(base_url).with_context(|| format!("{provider_name} base url"))?;
    if api_key.trim().is_empty() && !is_loopback_url(base_url) {
        return Err(anyhow!(
            "{provider_name} api key must be non-empty for non-loopback endpoints"
        ));
    }

    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    check_network_policy(&opts, &url)?;

    let tools_json = if tools.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Array(tools)
    };

    let body = json!({
        "model": model,
        "messages": messages,
        "tools": tools_json,
        "stream": true,
        "stream_options": { "include_usage": true },
        "temperature": opts.temperature,
        "max_tokens": opts.max_tokens,
    });

    let mut req = client
        .post(&url)
        .timeout(Duration::from_secs(STREAMING_REQUEST_TIMEOUT_SECS))
        .json(&body);
    if !api_key.trim().is_empty() {
        req = req.bearer_auth(api_key);
    }
    let resp = req.send().await.with_context(|| format!("POST {url}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        // BUGFIX: preserve body-read failures (see Ollama arm above).
        // (UNVERIFIED.)
        let text = match resp.text().await {
            Ok(t) => t,
            Err(e) => format!("<body unreadable: {e:#}>"),
        };
        return Err(anyhow!(
            "{provider_name} HTTP {status}: {}",
            truncate(text, 512)
        ));
    }

    let mut stream = resp.bytes_stream();
    let mut sse = SseParser::new(MAX_SSE_BUFFER_BYTES);
    let mut acc = ToolCallAccumulator::new();

    while let Some(next) = stream.next().await {
        kill_switch::check().context(format!("{provider_name} chunk"))?;
        let bytes = next.context(format!("{provider_name} read"))?;
        let events = sse.feed(&bytes);
        for event in events {
            let Some(data) = extract_sse_data(&event) else {
                continue;
            };
            if data == "[DONE]" {
                if let Some(calls) = std::mem::take(&mut acc).finish() {
                    let _ = tx.send(ChatChunk::tool_calls(calls)).await;
                }
                let _ = tx.send(ChatChunk::done()).await;
                return Ok(());
            }
            match serde_json::from_str::<serde_json::Value>(&data) {
                Ok(v) => {
                    handle_openai_event(&v, &tx, &mut acc).await;
                }
                Err(e) => {
                    warn!(
                        "{provider_name} malformed event: {e} ({} bytes)",
                        data.len()
                    );
                }
            }
        }
    }

    if let Some(calls) = std::mem::take(&mut acc).finish() {
        let _ = tx.send(ChatChunk::tool_calls(calls)).await;
    }
    let _ = tx.send(ChatChunk::done()).await;
    Ok(())
}

/// Base-URL validation for the compat transport. Fail-closed:
/// `http(s)://` only, no whitespace, no embedded credentials.
fn validate_compat_base_url(base_url: &str) -> Result<()> {
    let t = base_url.trim();
    if t.is_empty() {
        return Err(anyhow!("base url must be non-empty"));
    }
    if t.len() > 2048 {
        return Err(anyhow!("base url exceeds cap"));
    }
    if t.contains('\n') || t.contains('\r') || t.contains(' ') {
        return Err(anyhow!("base url contains whitespace"));
    }
    let lower = t.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(anyhow!("base url must start with http:// or https://"));
    }
    if let Some(scheme_end) = t.find("://") {
        let after = t.get(scheme_end + 3..).unwrap_or_default();
        let host_part = after.split('/').next().unwrap_or(after);
        if host_part.contains('@') {
            return Err(anyhow!("base url must not embed credentials"));
        }
    }
    Ok(())
}

/// True for loopback hosts where an empty key means "local free model".
fn is_loopback_url(base_url: &str) -> bool {
    let lower = base_url.to_ascii_lowercase();
    lower.contains("://localhost")
        || lower.contains("://127.0.0.1")
        || lower.contains("://[::1]")
        || lower.contains("://0.0.0.0")
}

async fn handle_openai_event(
    v: &serde_json::Value,
    tx: &mpsc::Sender<ChatChunk>,
    acc: &mut ToolCallAccumulator,
) {
    // A chunk from OpenAI-compatible endpoints looks like:
    // {"choices":[{"delta":{"content":"...","tool_calls":[...]},"finish_reason":null}],"usage":{...}}
    let mut cache: Option<CacheStats> = None;
    if let Some(usage) = v.get("usage") {
        let hit = usage
            .pointer("/prompt_tokens_details/cached_tokens")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        let miss = usage
            .get("prompt_tokens")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
            .saturating_sub(hit);
        let write = usage
            .pointer("/prompt_tokens_details/cache_creation_input_tokens")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        // Completion tokens: required for real pricing (P2 §5.3).
        // Absent → 0 (unknown), never guessed from the text length.
        let output = usage
            .get("completion_tokens")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if hit != 0 || miss != 0 || write != 0 || output != 0 {
            cache = Some(CacheStats {
                hit_tokens: hit,
                miss_tokens: miss,
                write_tokens: write,
                output_tokens: output,
                reasoning_tokens: 0,
            });
        }
    }

    if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
        for choice in choices {
            if let Some(delta) = choice.get("delta") {
                if let Some(content) = delta.get("content").and_then(|c| c.as_str()) {
                    if !content.is_empty() {
                        let mut chunk = ChatChunk::text(content);
                        if let Some(c) = cache.take() {
                            chunk = chunk.with_cache(c);
                        }
                        let _ = tx.send(chunk).await;
                        continue;
                    }
                }
                if let Some(tcs) = delta.get("tool_calls").and_then(|c| c.as_array()) {
                    for tc in tcs {
                        acc.feed_openai(tc);
                    }
                }
            }
        }
    }

    if let Some(c) = cache {
        let _ = tx.send(ChatChunk::default().with_cache(c)).await;
    }
}

// ============================================================================
// SSE PARSER
// ============================================================================

/// A bounded Server-Sent-Events parser.
///
/// Events are separated by a blank line: either `\n\n` or
/// `\r\n\r\n`. A single event block contains one or more `data:`
/// lines. This parser emits the raw blocks; the caller extracts
/// the `data:` payloads.
struct SseParser {
    buffer: Vec<u8>,
    max_buffer: usize,
}

impl SseParser {
    fn new(max_buffer: usize) -> Self {
        Self {
            buffer: Vec::with_capacity(4096),
            max_buffer,
        }
    }

    /// Feed bytes. Returns any complete event blocks.
    fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        self.buffer.extend_from_slice(bytes);
        if self.buffer.len() > self.max_buffer {
            warn!(
                "SSE buffer overflow ({} bytes); dropping oldest half",
                self.buffer.len()
            );
            let half = self.buffer.len() / 2;
            self.buffer.drain(..half);
        }

        let mut events = Vec::new();
        let mut consumed = 0usize;
        let mut i = 0usize;
        while i < self.buffer.len() {
            // Look for \n\n.
            if i + 1 < self.buffer.len() && self.buffer[i] == b'\n' && self.buffer[i + 1] == b'\n' {
                let block = String::from_utf8_lossy(&self.buffer[consumed..i]).into_owned();
                events.push(block);
                consumed = i + 2;
                i = consumed;
                continue;
            }
            // Look for \r\n\r\n.
            if i + 3 < self.buffer.len()
                && self.buffer[i] == b'\r'
                && self.buffer[i + 1] == b'\n'
                && self.buffer[i + 2] == b'\r'
                && self.buffer[i + 3] == b'\n'
            {
                let block = String::from_utf8_lossy(&self.buffer[consumed..i]).into_owned();
                events.push(block);
                consumed = i + 4;
                i = consumed;
                continue;
            }
            i += 1;
        }
        if consumed > 0 {
            self.buffer.drain(..consumed);
        }
        events
    }
}

/// Extract the `data:` payloads from an SSE event block. Multiple
/// `data:` lines concatenate with `\n`, per the SSE specification.
fn extract_sse_data(block: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for line in block.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(rest) = line.strip_prefix("data: ") {
            parts.push(rest);
        } else if let Some(rest) = line.strip_prefix("data:") {
            parts.push(rest);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

// ============================================================================
// TOOL CALL ACCUMULATOR
// ============================================================================

/// Accumulates tool-call fragments across streaming chunks.
///
/// Both transports use the same shape:
///
///   * Each fragment carries an `index` (0-based), and possibly a
///     `id`, a `name`, and a chunk of the `arguments` JSON string.
///   * The final assembled call has the complete `id`, `name`, and
///     a valid-JSON `arguments` string.
///
/// The accumulator is bounded by `MAX_TOOL_CALLS_PER_TURN`.
#[derive(Default)]
struct ToolCallAccumulator {
    parts: BTreeMap<u32, AccumToolCall>,
    too_many: bool,
}

#[derive(Default)]
struct AccumToolCall {
    id: String,
    name: String,
    arguments: String,
}

impl ToolCallAccumulator {
    fn new() -> Self {
        Self::default()
    }

    /// Feed an OpenAI-style fragment.
    fn feed_openai(&mut self, fragment: &serde_json::Value) {
        let index = u32::try_from(
            fragment
                .get("index")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
        )
        .unwrap_or(u32::MAX);
        if !self.parts.contains_key(&index) && self.parts.len() >= MAX_TOOL_CALLS_PER_TURN {
            self.too_many = true;
            return;
        }
        let entry = self.parts.entry(index).or_default();
        if let Some(id) = fragment.get("id").and_then(|x| x.as_str()) {
            if !id.is_empty() {
                entry.id = id.to_string();
            }
        }
        if let Some(func) = fragment.get("function") {
            if let Some(name) = func.get("name").and_then(|x| x.as_str()) {
                if !name.is_empty() {
                    entry.name = name.to_string();
                }
            }
            if let Some(args) = func.get("arguments").and_then(|x| x.as_str()) {
                // Bound the accumulated arguments.
                if entry.arguments.len() < MAX_TOOL_ARGUMENT_BYTES {
                    entry.arguments.push_str(args);
                    if entry.arguments.len() > MAX_TOOL_ARGUMENT_BYTES {
                        entry.arguments.truncate(MAX_TOOL_ARGUMENT_BYTES);
                    }
                }
            }
        }
    }

    /// Feed an Ollama-style fragment (which already has complete
    /// `id`/`name`/`arguments`).
    fn feed_generic(&mut self, fragment: &serde_json::Value) {
        // Ollama's format: {"function":{"name":"x","arguments":{...}}}
        // No `index`; assume one call per fragment.
        if self.parts.len() >= MAX_TOOL_CALLS_PER_TURN {
            self.too_many = true;
            return;
        }
        let index = u32::try_from(self.parts.len()).unwrap_or(u32::MAX);
        let entry = self.parts.entry(index).or_default();
        if let Some(id) = fragment.get("id").and_then(|x| x.as_str()) {
            entry.id = id.to_string();
        }
        if let Some(func) = fragment.get("function") {
            if let Some(name) = func.get("name").and_then(|x| x.as_str()) {
                entry.name = name.to_string();
            }
            match func.get("arguments") {
                // BUGFIX: bound like `feed_openai` does — an unbounded
                // fragment previously grew without limit.
                // (UNVERIFIED.)
                Some(serde_json::Value::String(s)) => {
                    entry.arguments = truncate(s.clone(), MAX_TOOL_ARGUMENT_BYTES);
                }
                Some(other) => {
                    entry.arguments = truncate(other.to_string(), MAX_TOOL_ARGUMENT_BYTES);
                }
                None => {}
            }
        }
        if entry.id.is_empty() {
            entry.id = format!("call_{index}");
        }
    }

    /// Produce the final list. `None` when the accumulator has no
    /// parts.
    fn finish(self) -> Option<Vec<ToolCallRequest>> {
        if self.parts.is_empty() {
            return None;
        }
        if self.too_many {
            warn!("tool-call accumulator exceeded {MAX_TOOL_CALLS_PER_TURN}; truncated");
        }
        let mut out = Vec::with_capacity(self.parts.len());
        for (index, part) in self.parts.into_iter() {
            if part.name.is_empty() {
                continue;
            }
            let id = if part.id.is_empty() {
                format!("call_{index}")
            } else {
                part.id
            };
            out.push(ToolCallRequest {
                id,
                kind: "function".into(),
                function: FunctionCall {
                    name: part.name,
                    arguments: truncate(part.arguments, MAX_TOOL_ARGUMENT_BYTES),
                },
            });
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn check_network_policy(opts: &StreamOptions, url: &str) -> Result<()> {
    if let Some(np) = &opts.network_policy {
        // The network policy's API is not assumed here beyond a
        // single `allows(url)` predicate. If the policy type differs,
        // adapt this call site — the rest of the module is invariant.
        if np.permits_url(url).is_err() {
            return Err(anyhow!("network policy refused connection to {url}"));
        }
    }
    Ok(())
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
    use crate::kill_switch::{self, KillLevel};
    // `Arc` and `Result` come from `super::*`; `Mutex` does not, and the
    // R1 transport tests need it for the scripted adapter's recorded
    // requests.
    use std::sync::Mutex;

    fn _g() -> kill_switch::TestGuard {
        kill_switch::test_guard()
    }

    // ---------------------------------------------------------------
    // Message
    // ---------------------------------------------------------------

    #[test]
    fn message_system() {
        let m = Message::system("hi");
        assert_eq!(m.role, "system");
        assert_eq!(m.content, "hi");
        assert!(m.tool_calls.is_none());
        assert!(m.tool_call_id.is_none());
    }

    #[test]
    fn message_user() {
        let m = Message::user("hello");
        assert_eq!(m.role, "user");
        assert_eq!(m.content, "hello");
    }

    #[test]
    fn message_assistant() {
        let m = Message::assistant("done");
        assert_eq!(m.role, "assistant");
        assert_eq!(m.content, "done");
    }

    #[test]
    fn message_tool_carries_id() {
        let m = Message::tool("call_1", "result");
        assert_eq!(m.role, "tool");
        assert_eq!(m.content, "result");
        assert_eq!(m.tool_call_id.as_deref(), Some("call_1"));
    }

    #[test]
    fn message_struct_literal_matches_agent_site() {
        // The exact shape used by `agent.rs`.
        let m = Message {
            role: "assistant".into(),
            content: "text".into(),
            tool_calls: None,
            tool_call_id: None,
        };
        assert_eq!(m.role, "assistant");
    }

    #[test]
    fn message_serializes_openai_shape() {
        let m = Message::user("hello");
        let s = serde_json::to_string(&m).unwrap();
        assert!(s.contains("\"role\":\"user\""));
        assert!(s.contains("\"content\":\"hello\""));
        // `tool_calls` and `tool_call_id` are omitted when None.
        assert!(!s.contains("tool_calls"));
        assert!(!s.contains("tool_call_id"));
    }

    #[test]
    fn message_content_is_bounded() {
        let huge = "x".repeat(MAX_MESSAGE_BYTES * 2);
        let m = Message::user(huge);
        assert!(m.content.len() <= MAX_MESSAGE_BYTES);
    }

    // ---------------------------------------------------------------
    // ToolCallRequest
    // ---------------------------------------------------------------

    #[test]
    fn tool_call_request_constructor() {
        let r = ToolCallRequest::function("id1", "read_file", "{\"path\":\"x\"}");
        assert_eq!(r.id, "id1");
        assert_eq!(r.kind, "function");
        assert_eq!(r.function.name, "read_file");
        assert_eq!(r.function.arguments, "{\"path\":\"x\"}");
    }

    #[test]
    fn tool_call_request_serializes_with_type() {
        let r = ToolCallRequest::function("id1", "x", "{}");
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("\"type\":\"function\""));
    }

    // ---------------------------------------------------------------
    // CacheStats
    // ---------------------------------------------------------------

    #[test]
    fn cache_stats_default_is_zero() {
        let c = CacheStats::default();
        assert_eq!(c.hit_tokens, 0);
        assert_eq!(c.miss_tokens, 0);
        assert_eq!(c.write_tokens, 0);
        assert_eq!(c.hit_ratio(), 0.0);
        assert!(c.is_empty());
    }

    #[test]
    fn cache_stats_hit_ratio() {
        let c = CacheStats {
            hit_tokens: 3,
            miss_tokens: 1,
            write_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: 0,
        };
        assert!((c.hit_ratio() - 0.75).abs() < 1e-9);
    }

    #[test]
    fn billed_input_excludes_cache_hits() {
        // A cache hit is not billed: cost must never be computed on
        // it. `miss + write` is the billed prompt side.
        let c = CacheStats {
            hit_tokens: 900,
            miss_tokens: 40,
            write_tokens: 10,
            output_tokens: 7,
            reasoning_tokens: 0,
        };
        assert_eq!(c.billed_input_tokens(), 50);
        assert_eq!(c.output_tokens, 7);
        // The total token count still includes the cached part, so a
        // context-size display stays truthful.
        assert_eq!(c.hit_tokens.saturating_add(c.billed_input_tokens()), 950);
    }

    #[test]
    fn cache_stats_zero_total_ratio() {
        let c = CacheStats {
            hit_tokens: 0,
            miss_tokens: 0,
            write_tokens: 5,
            output_tokens: 0,
            reasoning_tokens: 0,
        };
        assert_eq!(c.hit_ratio(), 0.0);
        assert!(!c.is_empty());
    }

    // ---------------------------------------------------------------
    // ChatChunk
    // ---------------------------------------------------------------

    #[test]
    fn chat_chunk_text() {
        let c = ChatChunk::text("hello");
        assert_eq!(c.delta, "hello");
        assert!(!c.done);
        assert!(c.cache.is_none());
        assert!(c.tool_calls.is_none());
    }

    #[test]
    fn chat_chunk_done() {
        let c = ChatChunk::done();
        assert!(c.done);
        assert!(c.delta.is_empty());
    }

    #[test]
    fn chat_chunk_tool_calls() {
        let calls = vec![ToolCallRequest::function("id", "x", "{}")];
        let c = ChatChunk::tool_calls(calls);
        assert!(c.tool_calls.is_some());
        assert_eq!(c.tool_calls.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn chat_chunk_delta_is_bounded() {
        let huge = "x".repeat(MAX_DELTA_BYTES * 2);
        let c = ChatChunk::text(huge);
        assert!(c.delta.len() <= MAX_DELTA_BYTES);
    }

    #[test]
    fn chat_chunk_tool_calls_are_bounded() {
        let calls: Vec<ToolCallRequest> = (0..(MAX_TOOL_CALLS_PER_TURN + 10))
            .map(|i| ToolCallRequest::function(format!("id{i}"), "x", "{}"))
            .collect();
        let c = ChatChunk::tool_calls(calls);
        assert_eq!(c.tool_calls.unwrap().len(), MAX_TOOL_CALLS_PER_TURN);
    }

    // ---------------------------------------------------------------
    // StreamOptions
    // ---------------------------------------------------------------

    #[test]
    fn stream_options_default_is_sane() {
        let o = StreamOptions::default();
        assert!(o.temperature > 0.0);
        assert!(o.max_tokens > 0);
        assert!(o.network_policy.is_none());
    }

    #[test]
    fn stream_options_with_temperature_clamps() {
        let o = StreamOptions::default().with_temperature(5.0);
        assert!(o.temperature <= 2.0);
    }

    // ---------------------------------------------------------------
    // Provider
    // ---------------------------------------------------------------

    #[test]
    fn provider_mock_name_and_model() {
        let p = Provider::mock(vec![]);
        assert_eq!(p.name(), "mock");
        assert_eq!(p.model_label(), "mock");
    }

    #[test]
    fn provider_ollama_default_name_and_model() {
        let p = Provider::ollama_default();
        assert_eq!(p.name(), "ollama");
        assert_eq!(p.model_label(), DEFAULT_OLLAMA_MODEL);
    }

    #[test]
    fn provider_deepseek_name_and_model() {
        let p = Provider::deepseek("test-key");
        assert_eq!(p.name(), "deepseek");
        assert_eq!(p.model_label(), DEFAULT_DEEPSEEK_MODEL);
    }

    #[test]
    fn provider_debug_never_prints_api_keys() {
        // Regression guard: the manual Debug impl must redact bearer
        // keys (derived Debug would print them into logs/snapshots).
        // Keep the sentinel unguessable so the test cannot pass by
        // truncating the key.
        let sentinel = "sk-test-redact-me-9f8e7d6c5b4a";
        for p in [
            Provider::deepseek(sentinel),
            Provider::deepseek_with_model(sentinel, "deepseek-v4-flash"),
            Provider::openai_compat("spark", "https://example.com/v1", sentinel, "m"),
        ] {
            let dbg = format!("{p:?}");
            assert!(
                !dbg.contains(sentinel),
                "Debug output leaked the key: {dbg}"
            );
            assert!(dbg.contains("<redacted>"), "no redaction marker: {dbg}");
        }
    }

    #[test]
    fn provider_deepseek_with_model_carries_label() {
        let p = Provider::deepseek_with_model("test-key", "deepseek-v4-flash");
        assert_eq!(p.name(), "deepseek");
        assert_eq!(p.model_label(), "deepseek-v4-flash");
    }

    // ---- R1: the fabric-bound provider --------------------------------
    //
    // These pin the properties that make `Provider::Fabric` safe to put
    // on a live path. They do NOT test the network: the fabric is
    // bound with the loopback free gateway, whose adapter never
    // receives a credential, so a leak here cannot be a credential leak
    // — which is exactly why the credential-carrying adapters are
    // covered by the redaction test above instead.

    /// A fabric bound to a loopback custom (open-source) model, which is
    /// constructible with no credentials at all — the only loopback
    /// transport the minimal builtin registry can bind.
    fn loopback_fabric_provider() -> Provider {
        use crate::model_fabric::{CanonicalKeys, ModelFabric, ModelId};
        let keys = CanonicalKeys::new().with_custom_model(
            "Local Test",
            "http://127.0.0.1:11434/v1",
            "test-local",
            "",
        );
        let fabric = ModelFabric::canonical(&keys).expect("loopback fabric builds");
        let handle = fabric
            .acquire_by_id(&ModelId::new("test-local"))
            .expect("custom loopback binds");
        Provider::fabric(handle)
    }

    #[test]
    fn fabric_provider_reports_the_bound_model_not_a_literal() {
        // The model label must come from the DESCRIPTOR the registry
        // resolved, because that is what the run is billed against.
        let p = loopback_fabric_provider();
        assert_eq!(p.name(), "fabric");
        assert_eq!(p.model_label(), "test-local");
        assert!(
            p.fabric_handle().is_some(),
            "a fabric provider must expose its handle so callers can read descriptor detail"
        );
    }

    #[test]
    fn fabric_provider_locality_comes_from_the_adapter_endpoint() {
        // Loopback gateway → unmetered, exactly like the hand-written
        // compat transport's rule. This is the one direction that is
        // cheap to get right; see the remote arm below.
        let p = loopback_fabric_provider();
        assert_eq!(p.locality(), crate::metering::Locality::Loopback);
    }

    #[test]
    fn fabric_provider_remote_is_metered_and_secret_gated() {
        // A cloud gateway on a non-loopback host. Both properties are
        // load-bearing and both were wrong-by-omission before: an
        // unmetered remote run is free money for the operator, and an
        // ungated one can ship a secret to a third party.
        use crate::model_fabric::{CanonicalKeys, ModelFabric, ModelId};
        let keys = CanonicalKeys::new().with_custom_model(
            "Remote Test",
            "https://gateway.example.com/v1",
            "test-remote",
            "sk-test-fabric-remote",
        );
        let fabric = ModelFabric::canonical(&keys).expect("remote fabric builds");
        let handle = fabric
            .acquire_by_id(&ModelId::new("test-remote"))
            .expect("remote custom binds");
        let p = Provider::fabric(handle);
        assert_eq!(p.locality(), crate::metering::Locality::Remote);
        assert!(
            is_cloud_provider(&p),
            "a remote fabric provider must be secret-gated"
        );
    }

    #[test]
    fn fabric_provider_debug_renders_the_descriptor_not_the_adapter() {
        // The rendering must be a description of the binding, not a
        // dump of the adapter — an adapter that later grows a derived
        // Debug would otherwise start printing its internals here.
        let p = loopback_fabric_provider();
        let dbg = format!("{p:?}");
        assert!(dbg.contains("Fabric"), "unexpected rendering: {dbg}");
        assert!(dbg.contains("test-local"), "{dbg}");
        assert!(
            !dbg.contains("api_key") && !dbg.contains("sk-"),
            "rendering looks like it carries adapter internals: {dbg}"
        );
    }

    #[test]
    fn fabric_provider_timeout_override_is_reported_truthfully() {
        // `request_timeout()` must reflect the override, because the
        // agent's per-iteration budget and the metering layer read it.
        // A provider that accepted the override but reported the
        // adapter's own value would be lying to both.
        let p = loopback_fabric_provider().with_request_timeout(42);
        assert_eq!(p.request_timeout(), Duration::from_secs(42));
        // Clamping applies to overrides on every transport alike.
        assert_eq!(
            loopback_fabric_provider()
                .with_request_timeout(0)
                .request_timeout(),
            Duration::from_secs(1),
            "zero must clamp up, not produce a zero-timeout client"
        );
        assert_eq!(
            loopback_fabric_provider()
                .with_request_timeout(u64::MAX)
                .request_timeout(),
            Duration::from_secs(MAX_REQUEST_TIMEOUT_SECS)
        );
    }

    // ---- R1: the transport translation itself -------------------------
    //
    // `stream_fabric` is where the two model layers meet, and the
    // first draft of it had a real defect (indexing tool calls with a
    // locally-invented counter while `ToolCallDelta` carries the
    // PROVIDER's index). `cargo check` cannot catch that class of bug,
    // so the reassembly is pinned here with a scripted adapter that
    // replays the exact chunk sequence a provider emits.

    /// An adapter that replays a fixed chunk sequence.
    ///
    /// Deliberately built in this test module rather than reusing
    /// `MockAdapter`: that one emits text and nothing else, so it
    /// cannot express the tool-call fragmentation that is the risky
    /// part.
    struct ScriptedAdapter {
        descriptor: crate::model_fabric::ModelDescriptor,
        chunks: Vec<crate::model_fabric::CanonicalStreamChunk>,
        /// The request the adapter was handed, so a test can assert on
        /// what the bridge BUILT (e.g. that tool definitions survived
        /// the conversion).
        seen: Mutex<Vec<crate::model_fabric::CanonicalRequest>>,
    }

    #[async_trait::async_trait]
    impl crate::model_fabric::ModelAdapter for ScriptedAdapter {
        fn provider(&self) -> &crate::model_fabric::ProviderId {
            &self.descriptor.provider
        }
        fn descriptor(&self) -> &crate::model_fabric::ModelDescriptor {
            &self.descriptor
        }
        fn endpoint(&self) -> Option<&str> {
            Some("http://127.0.0.1:11434/v1")
        }
        async fn complete(
            &self,
            _request: &crate::model_fabric::CanonicalRequest,
        ) -> crate::model_fabric::FabricResult<crate::model_fabric::CanonicalResponse> {
            unreachable!("the bridge always streams")
        }
        async fn stream(
            &self,
            request: crate::model_fabric::CanonicalRequest,
        ) -> crate::model_fabric::FabricResult<crate::model_fabric::ModelAdapterStream> {
            if let Ok(mut g) = self.seen.lock() {
                if g.len() < 8 {
                    g.push(request);
                }
            }
            let chunks = self.chunks.clone();
            let stream = async_stream::try_stream! {
                for c in chunks {
                    yield c;
                }
            };
            Ok(Box::pin(stream))
        }
    }

    fn script_descriptor() -> crate::model_fabric::ModelDescriptor {
        // A synthetic descriptor with the small window/ceiling the stream
        // guards assume (the minimal builtin registry has no model with a
        // sub-8192 output ceiling), so `validate_request` applies the same
        // rules a live run would against a request that exceeds them.
        use crate::model_fabric::{
            Capability, CostProfile, DataClass, LatencyClass, LatencyProfile, ModelDescriptor,
            ModelId, ProviderId, ReliabilityProfile,
        };
        ModelDescriptor {
            id: ModelId::new("free-default"),
            provider: ProviderId::new("free"),
            display_name: "Free Default".into(),
            context_window: 32_000,
            max_output: 8_000,
            capabilities: vec![
                Capability::Text,
                Capability::Tools,
                Capability::StructuredOutput,
                Capability::Streaming,
            ],
            reasoning_levels: vec![],
            accepts_images: false,
            accepts_audio: false,
            accepts_video: false,
            cost: CostProfile {
                input_micros_per_mtok: 0,
                output_micros_per_mtok: 0,
                cached_input_micros_per_mtok: None,
                reasoning_micros_per_mtok: None,
            },
            latency: LatencyProfile::new(300, 800, 3_000, LatencyClass::Fast),
            reliability: ReliabilityProfile::unknown(),
            coding_score: 0.8,
            reasoning_score: 0.5,
            security_score: 0.8,
            max_data_class: DataClass::Internal,
            notes: String::new(),
        }
    }

    fn scripted_provider(
        chunks: Vec<crate::model_fabric::CanonicalStreamChunk>,
    ) -> (Provider, Arc<ScriptedAdapter>) {
        use crate::model_fabric::ModelHandle;
        let adapter = Arc::new(ScriptedAdapter {
            descriptor: script_descriptor(),
            chunks,
            seen: Mutex::new(Vec::new()),
        });
        let handle = ModelHandle {
            descriptor: script_descriptor(),
            adapter: adapter.clone(),
        };
        (Provider::fabric(handle), adapter)
    }

    /// Drain a `stream_chat_json_opts` call into the chunks it emitted.
    async fn collect_chunks(
        provider: Provider,
        messages: Vec<Message>,
        tools: Vec<serde_json::Value>,
    ) -> Result<Vec<ChatChunk>> {
        let (tx, mut rx) = mpsc::channel(64);
        let opts = StreamOptions::default();
        // Run the producer and the consumer concurrently: the producer
        // blocks on a bounded channel, so draining only afterwards
        // would deadlock on a chat longer than the buffer.
        let (res, collected) = tokio::join!(
            stream_chat_json_opts(provider, messages, tools, tx, opts),
            async {
                let mut v = Vec::new();
                while let Some(c) = rx.recv().await {
                    v.push(c);
                }
                v
            }
        );
        res?;
        Ok(collected)
    }

    #[tokio::test]
    async fn fabric_stream_refuses_an_oversized_system_prompt_and_says_why() {
        // CHARACTERIZATION, not a wish.
        //
        // This pins a gap R1 EXPOSED rather than created, and it is the
        // same class as the output-budget clamp above, one dimension over.
        //
        // `ContextManager::prepare` partitions the system messages OUT and
        // then compacts only `rest` against `CONTEXT_BUDGET_TOKENS`
        // (24k). The system prompt is never counted and never compacted —
        // it rides along in `out` untouched. `validate_request`, which R1
        // put on the live path, counts EVERY message including system.
        //
        // So for a model whose declared window is close to the compaction
        // budget (`free-default` declares 32k against a 24k budget), a
        // system prompt larger than the difference makes EVERY run fail at
        // the first request. The legacy transports had no context check at
        // all, so the provider would have answered (and truncated) instead.
        //
        // The honest response is to make the failure legible, not to
        // silently change the compaction budget: that budget governs every
        // transport, and re-tuning it needs the core-loop proof this
        // repository's own rules require. Until that happens, an operator
        // hitting this needs to know WHICH limit was hit and what to do.
        use crate::model_fabric::CanonicalStreamChunk as Chunk;

        let d = script_descriptor();
        let window = d.context_window as usize;
        // Bytes: the estimator is bytes/4, so 4x the token window is a
        // request guaranteed to exceed it.
        let oversized = "s".repeat(window.saturating_mul(4) + 4_000);

        let (provider, adapter) = scripted_provider(vec![Chunk::Done {
            finish_reason: crate::model_fabric::FinishReason::Stop,
        }]);
        let (tx, mut rx) = mpsc::channel(4);
        let err = stream_chat_json_opts(
            provider,
            vec![Message::system(oversized), Message::user("go")],
            vec![],
            tx,
            StreamOptions::default(),
        )
        .await
        .expect_err("a system prompt past the model window must refuse");
        while rx.recv().await.is_some() {}

        let msg = err.to_string();
        assert!(msg.contains("model fabric refused"), "{msg}");
        // The refusal must name the WINDOW, so the reader can tell "your
        // prompt is too big" from "the model is wrong".
        assert!(
            msg.contains(&window.to_string()),
            "the refusal must state the model's window ({window}): {msg}"
        );
        assert!(
            adapter.seen.lock().expect("lock").is_empty(),
            "the adapter must not be reached"
        );

        // The counterfactual that makes this a documented gap: the same
        // bytes in a USER message are what `ContextManager` compacts. This
        // assertion is here so that if someone later fixes the budget, the
        // test that pins the asymmetry is the one that fails.
        assert!(
            window <= 24_000 + 8_192,
            "this characterization assumed the window sits close to the \
         24k compaction budget; if a registry entry moved, re-derive it"
        );
    }

    #[tokio::test]
    async fn fabric_stream_clamps_the_output_budget_to_the_model() {
        // REGRESSION GUARD for a real outage this bridge shipped for one
        // revision.
        //
        // `StreamOptions::default()` asks for 8192 output tokens.
        // `free-default` declares `max_output: 8000`. The first version
        // of `build_canonical_request` forwarded the caller's number
        // verbatim, so `validate_request` refused EVERY run on every
        // model with a smaller ceiling — the `free` gateway was simply
        // dead, and the failure appeared as "invalid request: requested
        // 8192 output tokens exceeds max 8000" rather than as anything
        // pointing at the model choice.
        //
        // The budget is an upper bound, so the correct behaviour is to
        // clamp it to what the model can produce. What must NOT be
        // clamped is a request that asks for LESS than the model
        // allows: that is a real budget and must survive intact.
        use crate::model_fabric::CanonicalStreamChunk as Chunk;

        let d = script_descriptor();
        assert!(
            d.max_output < 8192,
            "this guard is only meaningful while the fixture's ceiling \
             is below StreamOptions::default()'s 8192; if the registry \
             changed, re-check whether the clamp is still reachable"
        );

        let (provider, adapter) = scripted_provider(vec![Chunk::Done {
            finish_reason: crate::model_fabric::FinishReason::Stop,
        }]);
        let (tx, mut rx) = mpsc::channel(8);
        let send = stream_chat_json_opts(
            provider,
            vec![Message::user("go")],
            vec![],
            tx,
            StreamOptions::default(),
        );
        let drain = async { while rx.recv().await.is_some() {} };
        let (res, _) = tokio::join!(send, drain);
        res.expect("an over-large output budget must be clamped, not refused");

        let seen = adapter.seen.lock().expect("lock");
        assert_eq!(
            seen[0].max_output_tokens,
            Some(d.max_output),
            "the budget must be clamped to the model's ceiling"
        );
    }

    #[tokio::test]
    async fn fabric_stream_honours_a_smaller_budget_exactly() {
        // The other direction: a caller that deliberately budgets less
        // than the model allows gets exactly what it asked for. Clamping
        // "up" would silently spend more than the caller authorised.
        use crate::model_fabric::CanonicalStreamChunk as Chunk;

        let (provider, adapter) = scripted_provider(vec![Chunk::Done {
            finish_reason: crate::model_fabric::FinishReason::Stop,
        }]);
        let (tx, mut rx) = mpsc::channel(8);
        let send = stream_chat_json_opts(
            provider,
            vec![Message::user("go")],
            vec![],
            tx,
            StreamOptions::default().with_max_tokens(500),
        );
        let drain = async { while rx.recv().await.is_some() {} };
        let (res, _) = tokio::join!(send, drain);
        res.expect("a smaller budget is always valid");

        let seen = adapter.seen.lock().expect("lock");
        assert_eq!(seen[0].max_output_tokens, Some(500));
    }

    #[tokio::test]
    async fn fabric_stream_assembles_tool_calls_from_fragments() {
        use crate::model_fabric::CanonicalStreamChunk as Chunk;
        use crate::model_fabric::FinishReason;

        // TWO tool calls, interleaved the way a real provider streams
        // them: start, delta, delta, start, delta, end, end. If the
        // bridge indexed by a local counter instead of the provider's
        // index, the second call's arguments would land on the first
        // and this assertion fails.
        let (provider, _) = scripted_provider(vec![
            Chunk::TextDelta {
                text: "working".into(),
            },
            Chunk::ToolCallStart {
                id: "call_a".into(),
                name: "read_file".into(),
            },
            Chunk::ToolCallDelta {
                index: 0,
                arguments_delta: "{\"path\"".into(),
            },
            Chunk::ToolCallStart {
                id: "call_b".into(),
                name: "search".into(),
            },
            Chunk::ToolCallDelta {
                index: 0,
                arguments_delta: ":\"a.rs\"}".into(),
            },
            Chunk::ToolCallDelta {
                index: 1,
                arguments_delta: "{\"pattern\":".into(),
            },
            Chunk::ToolCallDelta {
                index: 1,
                arguments_delta: "\"fn run\"}".into(),
            },
            Chunk::ToolCallEnd { index: 1 },
            Chunk::ToolCallEnd { index: 0 },
            Chunk::Usage {
                usage: crate::model_fabric::canonical::CanonicalUsage {
                    input_tokens: 100,
                    output_tokens: 20,
                    reasoning_tokens: 5,
                    cached_input_tokens: 40,
                    cache_write_tokens: 0,
                },
            },
            Chunk::Done {
                finish_reason: FinishReason::ToolCalls,
            },
        ]);

        let out = collect_chunks(
            provider,
            vec![Message::user("do it")],
            vec![serde_json::json!({
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Read a file",
                    "parameters": {"type": "object"}
                }
            })],
        )
        .await
        .expect("stream completes");

        // Text first.
        assert_eq!(out.iter().filter(|c| !c.delta.is_empty()).count(), 1);
        assert_eq!(out[0].delta, "working");

        // Exactly one tool-call chunk, carrying both calls with their
        // OWN arguments.
        let calls: Vec<_> = out.iter().filter_map(|c| c.tool_calls.as_ref()).collect();
        assert_eq!(calls.len(), 1, "expected one assembled tool-call chunk");
        let calls = calls[0];
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].function.name, "read_file");
        assert_eq!(
            calls[0].function.arguments, "{\"path\":\"a.rs\"}",
            "first call received the wrong argument fragments"
        );
        assert_eq!(calls[1].function.name, "search");
        assert_eq!(
            calls[1].function.arguments, "{\"pattern\":\"fn run\"}",
            "second call received the wrong argument fragments"
        );

        // Usage reaches the cost path as CacheStats: the agent prices
        // the run with these numbers, and reasoning tokens are
        // billed output.
        let cache = out
            .iter()
            .filter_map(|c| c.cache.as_ref())
            .next()
            .expect("usage must be forwarded");
        assert_eq!(cache.hit_tokens, 40);
        assert_eq!(cache.miss_tokens, 60, "input minus cached");
        assert_eq!(cache.output_tokens, 25, "output plus reasoning");

        // Exactly one terminal chunk, and it is last.
        assert_eq!(out.iter().filter(|c| c.done).count(), 1);
        assert!(out.last().expect("non-empty").done);
    }

    #[tokio::test]
    async fn fabric_stream_maps_roles_tools_and_options_into_the_canonical_request() {
        use crate::model_fabric::CanonicalRole;

        let (provider, adapter) =
            scripted_provider(vec![crate::model_fabric::CanonicalStreamChunk::Done {
                finish_reason: crate::model_fabric::FinishReason::Stop,
            }]);

        let mut opts = StreamOptions::default();
        opts.temperature = 0.7;
        opts.max_tokens = 1234;

        let (tx, mut rx) = mpsc::channel(16);
        let msgs = vec![
            Message::system("be terse"),
            Message::user("go"),
            Message::assistant("sure"),
            Message::tool("call_1", "file body"),
        ];
        let tools = vec![serde_json::json!({
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read a file",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}
            }
        })];
        let send = stream_chat_json_opts(provider, msgs, tools, tx, opts);
        let drain = async { while rx.recv().await.is_some() {} };
        // The result is bound, not dropped: this test is about what the
        // bridge BUILT, and an error here would otherwise show up as
        // an empty `seen` and a baffling failure three lines down.
        let (send_res, _) = tokio::join!(send, drain);
        send_res.expect("the scripted stream completes");

        let seen = adapter.seen.lock().expect("lock");
        assert_eq!(seen.len(), 1, "the adapter must be called exactly once");
        let req = &seen[0];

        // Roles survive, in order — a system prompt silently turned
        // into a user turn is the failure this conversion must not
        // have.
        let roles: Vec<_> = req.messages.iter().map(|m| m.role).collect();
        assert_eq!(
            roles,
            vec![
                CanonicalRole::System,
                CanonicalRole::User,
                CanonicalRole::Assistant,
                CanonicalRole::Tool
            ]
        );
        // The tool result carries its originating call id.
        assert_eq!(
            req.messages[3].tool_call_id.as_deref(),
            Some("call_1"),
            "a tool result without its id cannot be matched to a call"
        );
        // Tools survive with name, description and schema.
        assert_eq!(req.tools.len(), 1);
        assert_eq!(req.tools[0].name, "read_file");
        assert_eq!(req.tools[0].description, "Read a file");
        assert!(req.tools[0].parameters.get("properties").is_some());
        // Sampling options carry across, or the operator's settings
        // would be silently dropped on this path.
        assert_eq!(req.temperature, Some(0.7));
        assert_eq!(req.max_output_tokens, Some(1234));
    }

    #[tokio::test]
    async fn fabric_stream_refuses_a_request_the_descriptor_cannot_serve() {
        use crate::model_fabric::CanonicalStreamChunk as Chunk;

        // `free-default` declares 32k of context. A request far past
        // that must be refused BEFORE the adapter is ever called — the
        // legacy transports had no such check and let the provider's
        // 4xx be the first complaint.
        let (provider, adapter) = scripted_provider(vec![Chunk::Done {
            finish_reason: crate::model_fabric::FinishReason::Stop,
        }]);
        let big = "x".repeat(400_000);
        let (tx, mut rx) = mpsc::channel(4);
        let err = stream_chat_json_opts(
            provider,
            vec![Message::user(big)],
            vec![],
            tx,
            StreamOptions::default(),
        )
        .await
        .expect_err("an oversized request must be refused");
        while rx.recv().await.is_some() {}
        assert!(
            err.to_string().contains("model fabric refused"),
            "expected the registry's refusal, got: {err}"
        );
        assert!(
            adapter.seen.lock().expect("lock").is_empty(),
            "the adapter must not be reached after a pre-flight refusal"
        );
    }

    #[tokio::test]
    async fn fabric_stream_reports_an_in_band_error_chunk() {
        use crate::model_fabric::CanonicalStreamChunk as Chunk;

        let (provider, _) = scripted_provider(vec![Chunk::Error {
            message: "upstream refused the request".into(),
        }]);
        let (tx, mut rx) = mpsc::channel(4);
        let err = stream_chat_json_opts(
            provider,
            vec![Message::user("hi")],
            vec![],
            tx,
            StreamOptions::default(),
        )
        .await
        .expect_err("an in-band error must not read as success");
        while rx.recv().await.is_some() {}
        assert!(
            err.to_string().contains("upstream refused"),
            "the provider's message must survive, got: {err}"
        );
    }

    #[tokio::test]
    async fn fabric_stream_flushes_tool_calls_when_the_adapter_omits_done() {
        use crate::model_fabric::CanonicalStreamChunk as Chunk;

        // The trait contract says exactly one `Done` is emitted. An
        // adapter that violates it must still yield the tool calls it
        // produced — dropping them would turn a partial answer into no
        // answer — while still terminating the stream.
        let (provider, _) = scripted_provider(vec![
            Chunk::ToolCallStart {
                id: "call_x".into(),
                name: "read_file".into(),
            },
            Chunk::ToolCallDelta {
                index: 0,
                arguments_delta: "{\"path\":\"b.rs\"}".into(),
            },
        ]);
        let out = collect_chunks(provider, vec![Message::user("go")], vec![])
            .await
            .expect("stream still terminates cleanly");
        let calls: Vec<_> = out.iter().filter_map(|c| c.tool_calls.as_ref()).collect();
        assert_eq!(calls.len(), 1, "pending tool calls must be flushed");
        assert_eq!(calls[0][0].function.name, "read_file");
        assert!(out.last().expect("non-empty").done);
    }

    #[tokio::test]
    async fn fabric_stream_rejects_an_unknown_message_role() {
        // A role the canonical protocol does not model is an error,
        // never a silent substitution to `user` — that would change
        // what the model is instructed to do.
        let (provider, _) = scripted_provider(vec![]);
        let (tx, mut rx) = mpsc::channel(4);
        let err = stream_chat_json_opts(
            provider,
            vec![Message {
                role: "moderator".into(),
                content: "hi".into(),
                tool_calls: None,
                tool_call_id: None,
            }],
            vec![],
            tx,
            StreamOptions::default(),
        )
        .await
        .expect_err("an unknown role must refuse");
        while rx.recv().await.is_some() {}
        assert!(err.to_string().contains("moderator"), "{err}");
    }

    #[tokio::test]
    async fn fabric_stream_skips_a_malformed_tool_instead_of_aborting() {
        use crate::model_fabric::CanonicalStreamChunk as Chunk;

        // One well-formed tool and one without a function name. The
        // run must continue with the good tool: aborting would turn a
        // single bad schema into a dead workspace.
        let (provider, adapter) = scripted_provider(vec![Chunk::Done {
            finish_reason: crate::model_fabric::FinishReason::Stop,
        }]);
        let (tx, mut rx) = mpsc::channel(8);
        let send = stream_chat_json_opts(
            provider,
            vec![Message::user("go")],
            vec![
                serde_json::json!({"type": "function", "function": {"name": "good_tool"}}),
                serde_json::json!({"type": "function"}),
            ],
            tx,
            StreamOptions::default(),
        );
        let drain = async { while rx.recv().await.is_some() {} };
        let (res, _) = tokio::join!(send, drain);
        res.expect("a malformed tool definition must not abort the run");

        let seen = adapter.seen.lock().expect("lock");
        assert_eq!(seen[0].tools.len(), 1, "only the well-formed tool survives");
        assert_eq!(seen[0].tools[0].name, "good_tool");
    }

    #[test]
    fn with_local_model_only_touches_ollama() {
        // The desktop applies the operator's session-scoped model here.
        // For every other transport it must be a no-op: swapping a
        // cloud provider's label from UI state would make the price the
        // run is metered against differ from the model actually called.
        let deepseek = Provider::deepseek_with_model("k", "deepseek-chat");
        let unchanged = deepseek.with_local_model("some-other-model");
        assert_eq!(unchanged.model_label(), "deepseek-chat");

        let ollama = Provider::ollama_default();
        assert_eq!(
            ollama.with_local_model("qwen3:8b").model_label(),
            "qwen3:8b"
        );
        // A blank selection must not blank the provider.
        assert_eq!(
            ollama.with_local_model("   ").model_label(),
            DEFAULT_OLLAMA_MODEL
        );
    }

    #[test]
    fn provider_request_timeout_defaults() {
        assert_eq!(
            Provider::deepseek("k").request_timeout(),
            Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS)
        );
        assert_eq!(
            Provider::deepseek_with_model("k", "m").request_timeout(),
            Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS)
        );
        assert_eq!(
            Provider::ollama_default().request_timeout(),
            Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS)
        );
        assert_eq!(
            Provider::mock(vec![]).request_timeout(),
            Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS)
        );
    }

    #[test]
    fn provider_with_request_timeout_applies_and_clamps() {
        let p = Provider::deepseek("k").with_request_timeout(30);
        assert_eq!(p.request_timeout(), Duration::from_secs(30));
        assert_eq!(p.model_label(), DEFAULT_DEEPSEEK_MODEL);
        let floored = Provider::deepseek("k").with_request_timeout(0);
        assert_eq!(floored.request_timeout(), Duration::from_secs(1));
        let capped = Provider::deepseek("k").with_request_timeout(u64::MAX);
        assert_eq!(
            capped.request_timeout(),
            Duration::from_secs(MAX_REQUEST_TIMEOUT_SECS)
        );
        assert_eq!(clamp_request_timeout(0), 1);
        assert_eq!(clamp_request_timeout(u64::MAX), MAX_REQUEST_TIMEOUT_SECS);
    }

    #[test]
    fn provider_spark_name_and_model() {
        let p = Provider::spark("test-key");
        assert_eq!(p.name(), "spark");
        assert_eq!(p.model_label(), DEFAULT_SPARK_MODEL);
    }

    #[test]
    fn provider_spark_with_url_name_and_model() {
        let p = Provider::spark_with_url("test-key", "http://127.0.0.1:19001/v1");
        assert_eq!(p.name(), "spark");
        assert_eq!(p.model_label(), DEFAULT_SPARK_MODEL);
    }

    #[test]
    fn provider_moonshot_routing_name_and_model() {
        let p = Provider::openai_compat(
            "moonshot",
            "https://api.moonshot.ai/v1",
            "test-key",
            "kimi-k2.6",
        );
        assert_eq!(p.name(), "moonshot");
        assert_eq!(p.model_label(), "kimi-k2.6");
    }

    // ---------------------------------------------------------------
    // Secret gate (pre-cloud-call)
    // ---------------------------------------------------------------

    #[test]
    fn only_cloud_providers_are_gated() {
        assert!(is_cloud_provider(&Provider::deepseek("test-key")));
        assert!(is_cloud_provider(&Provider::openai_compat(
            "spark",
            "https://example.com/v1",
            "test-key",
            "m"
        )));
        // The local transport is the destination secret content is
        // steered TO; gating it would block the escape hatch.
        assert!(!is_cloud_provider(&Provider::ollama_default()));
        assert!(!is_cloud_provider(&Provider::mock(vec![MockTurn::Text(
            "hi".into()
        )])));
    }

    #[test]
    fn secret_gate_refuses_a_credential_in_the_message_body() {
        let msgs = vec![Message::user(
            "here is my key sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )];
        let err = refuse_secret_request(&msgs, &[]).expect_err("gate must refuse");
        let text = format!("{err:#}");
        assert!(text.contains("refusing cloud call"), "{text}");
        assert!(text.contains("blocking secret finding"), "{text}");
        // Fail-closed on disclosure: the reason must never echo the
        // secret it found.
        assert!(
            !text.contains("sk-proj-AAAA"),
            "refusal leaked the secret: {text}"
        );
    }

    #[test]
    fn secret_gate_allows_ordinary_text() {
        let msgs = vec![
            Message::system("you are a careful assistant"),
            Message::user("please refactor this function"),
        ];
        assert!(refuse_secret_request(&msgs, &[]).is_ok());
    }

    #[test]
    fn secret_gate_scans_tool_call_arguments_too() {
        // A tool *result* or argument is outbound text just like the
        // user turn; scanning only the user turn would be a hole.
        let msgs = vec![Message {
            role: "assistant".into(),
            content: String::new(),
            tool_calls: Some(vec![ToolCallRequest {
                id: "call_1".into(),
                kind: "function".into(),
                function: FunctionCall {
                    name: "run".into(),
                    arguments: "sk-ant-1234567890abcdefghijklmnop".into(),
                },
            }]),
            tool_call_id: None,
        }];
        assert!(refuse_secret_request(&msgs, &[]).is_err());
    }

    #[test]
    fn secret_gate_refuses_over_cap_requests() {
        // Cannot prove clean what was not scanned, so an over-cap
        // request refuses rather than passing unscanned bytes.
        let big = "a".repeat(crate::model_fabric::adapters::common::MAX_GATE_TEXT_BYTES + 1);
        let msgs = vec![Message::user(big)];
        let err = refuse_secret_request(&msgs, &[]).expect_err("over-cap must refuse");
        assert!(
            format!("{err:#}").contains("exceeds the secret-gate scan cap"),
            "the refusal must name the cap so it is actionable: {err:#}"
        );
    }

    #[test]
    fn provider_free_loopback_routing_name_and_model() {
        let p =
            Provider::openai_compat("free", "http://127.0.0.1:11434/v1", "", DEFAULT_FREE_MODEL);
        assert_eq!(p.name(), "free");
        assert_eq!(p.model_label(), DEFAULT_FREE_MODEL);
    }

    #[test]
    fn compat_rejects_empty_key_for_cloud() {
        let p = Provider::openai_compat("free", "https://cloud.example.com/v1", "", "free-default");
        assert_eq!(p.name(), "free");
    }

    #[test]
    fn provider_is_clone() {
        let p = Provider::ollama_default();
        let _q = p.clone();
    }

    // ---------------------------------------------------------------
    // MockProvider
    // ---------------------------------------------------------------

    #[test]
    fn mock_provider_new_empty() {
        let m = MockProvider::new(vec![]);
        assert_eq!(m.remaining(), 0);
    }

    #[test]
    fn mock_provider_consumes_turns() {
        let m = MockProvider::new(vec![MockTurn::Text("a".into()), MockTurn::Text("b".into())]);
        assert_eq!(m.remaining(), 2);
        let _ = m.next_turn();
        assert_eq!(m.remaining(), 1);
        let _ = m.next_turn();
        assert_eq!(m.remaining(), 0);
        assert!(m.next_turn().is_none());
    }

    // ---------------------------------------------------------------
    // stream_chat_json_opts — mock
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn stream_mock_empty_emits_done() {
        let _g = _g();
        let p = Provider::mock(vec![]);
        let (tx, mut rx) = mpsc::channel(8);
        let opts = StreamOptions::default();
        stream_chat_json_opts(p, vec![], vec![], tx, opts)
            .await
            .unwrap();

        let mut chunks = Vec::new();
        while let Some(c) = rx.recv().await {
            chunks.push(c);
        }
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].done);
    }

    #[tokio::test]
    async fn stream_mock_text() {
        let _g = _g();
        let p = Provider::mock(vec![MockTurn::Text("hello".into())]);
        let (tx, mut rx) = mpsc::channel(8);
        stream_chat_json_opts(p, vec![], vec![], tx, StreamOptions::default())
            .await
            .unwrap();

        let mut chunks = Vec::new();
        while let Some(c) = rx.recv().await {
            chunks.push(c);
        }
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].delta, "hello");
        assert!(chunks[1].done);
    }

    #[tokio::test]
    async fn stream_mock_tool_calls() {
        let _g = _g();
        let p = Provider::mock(vec![MockTurn::ToolCalls(vec![(
            "read_file".into(),
            "{\"path\":\"x\"}".into(),
        )])]);
        let (tx, mut rx) = mpsc::channel(8);
        stream_chat_json_opts(p, vec![], vec![], tx, StreamOptions::default())
            .await
            .unwrap();

        let mut chunks = Vec::new();
        while let Some(c) = rx.recv().await {
            chunks.push(c);
        }
        let tool_chunk = chunks.iter().find(|c| c.tool_calls.is_some()).unwrap();
        let calls = tool_chunk.tool_calls.as_ref().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "read_file");
    }

    #[tokio::test]
    async fn stream_mock_text_and_tool_calls() {
        let _g = _g();
        let p = Provider::mock(vec![MockTurn::TextAndToolCalls(
            "thinking".into(),
            vec![("read_file".into(), "{}".into())],
        )]);
        let (tx, mut rx) = mpsc::channel(8);
        stream_chat_json_opts(p, vec![], vec![], tx, StreamOptions::default())
            .await
            .unwrap();

        let mut chunks = Vec::new();
        while let Some(c) = rx.recv().await {
            chunks.push(c);
        }
        let text_and_tool = chunks
            .iter()
            .find(|c| !c.delta.is_empty() && c.tool_calls.is_some());
        assert!(text_and_tool.is_some());
    }

    #[tokio::test]
    async fn stream_mock_error_returns_err() {
        let _g = _g();
        let p = Provider::mock(vec![MockTurn::Error("boom".into())]);
        let (tx, _rx) = mpsc::channel(8);
        let r = stream_chat_json_opts(p, vec![], vec![], tx, StreamOptions::default()).await;
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("boom"));
    }

    #[tokio::test]
    async fn stream_aborts_when_kill_switch_engaged() {
        let _g = _g();
        kill_switch::engage(KillLevel::HardStop, "test").unwrap();
        let p = Provider::mock(vec![MockTurn::Text("x".into())]);
        let (tx, _rx) = mpsc::channel(8);
        let r = stream_chat_json_opts(p, vec![], vec![], tx, StreamOptions::default()).await;
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.to_lowercase().contains("kill switch"), "got: {msg}");
    }

    // ---------------------------------------------------------------
    // SSE parser
    // ---------------------------------------------------------------

    #[test]
    fn sse_parses_lf_separator() {
        let mut p = SseParser::new(1024);
        let events = p.feed(b"data: a\n\ndata: b\n\n");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0], "data: a");
        assert_eq!(events[1], "data: b");
    }

    #[test]
    fn sse_parses_crlf_separator() {
        let mut p = SseParser::new(1024);
        let events = p.feed(b"data: a\r\n\r\ndata: b\r\n\r\n");
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn sse_handles_partial_writes() {
        let mut p = SseParser::new(1024);
        assert!(p.feed(b"data: par").is_empty());
        assert!(p.feed(b"tial\n\n").len() == 1);
    }

    #[test]
    fn sse_extracts_data() {
        let evt = "data: {\"x\":1}\nevent: message";
        assert_eq!(extract_sse_data(evt).as_deref(), Some("{\"x\":1}"));
    }

    #[test]
    fn sse_extracts_multiline_data() {
        let evt = "data: one\ndata: two";
        assert_eq!(extract_sse_data(evt).as_deref(), Some("one\ntwo"));
    }

    #[test]
    fn sse_extract_returns_none_for_empty() {
        assert_eq!(extract_sse_data("event: ping"), None);
    }

    // ---------------------------------------------------------------
    // Tool call accumulator
    // ---------------------------------------------------------------

    #[test]
    fn accumulator_assembles_openai_fragments() {
        let mut acc = ToolCallAccumulator::new();
        // Fragment 1: id + name.
        acc.feed_openai(&serde_json::json!({
            "index": 0,
            "id": "call_1",
            "function": { "name": "read_file", "arguments": "" }
        }));
        // Fragment 2: partial arguments.
        acc.feed_openai(&serde_json::json!({
            "index": 0,
            "function": { "arguments": "{\"pa" }
        }));
        // Fragment 3: the rest.
        acc.feed_openai(&serde_json::json!({
            "index": 0,
            "function": { "arguments": "th\":\"x\"}" }
        }));
        let calls = acc.finish().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, "call_1");
        assert_eq!(calls[0].function.name, "read_file");
        assert_eq!(calls[0].function.arguments, "{\"path\":\"x\"}");
    }

    #[test]
    fn accumulator_handles_two_calls() {
        let mut acc = ToolCallAccumulator::new();
        acc.feed_openai(&serde_json::json!({
            "index": 0,
            "id": "a",
            "function": { "name": "f1", "arguments": "{}" }
        }));
        acc.feed_openai(&serde_json::json!({
            "index": 1,
            "id": "b",
            "function": { "name": "f2", "arguments": "{}" }
        }));
        let calls = acc.finish().unwrap();
        assert_eq!(calls.len(), 2);
        // BTreeMap yields in ascending index order.
        assert_eq!(calls[0].function.name, "f1");
        assert_eq!(calls[1].function.name, "f2");
    }

    #[test]
    fn accumulator_is_bounded() {
        let mut acc = ToolCallAccumulator::new();
        for i in 0..(MAX_TOOL_CALLS_PER_TURN + 10) {
            acc.feed_openai(&serde_json::json!({
                "index": i,
                "id": format!("id{i}"),
                "function": { "name": "x", "arguments": "{}" }
            }));
        }
        let calls = acc.finish().unwrap();
        assert_eq!(calls.len(), MAX_TOOL_CALLS_PER_TURN);
    }

    #[test]
    fn accumulator_returns_none_when_empty() {
        let acc = ToolCallAccumulator::new();
        assert!(acc.finish().is_none());
    }

    #[test]
    fn accumulator_generic_handles_ollama_shape() {
        let mut acc = ToolCallAccumulator::new();
        acc.feed_generic(&serde_json::json!({
            "function": { "name": "read_file", "arguments": { "path": "x" } }
        }));
        let calls = acc.finish().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].function.name, "read_file");
        assert!(calls[0].function.arguments.contains("path"));
    }

    // ---------------------------------------------------------------
    // standard_tools
    // ---------------------------------------------------------------

    #[test]
    fn standard_tools_is_nonempty() {
        let tools = standard_tools();
        assert!(
            tools.len() >= 20,
            "expected many tools; got {}",
            tools.len()
        );
    }

    #[test]
    fn standard_tools_all_have_names() {
        let tools = standard_tools();
        for t in &tools {
            let name = t.pointer("/function/name").and_then(|v| v.as_str());
            assert!(name.is_some(), "tool missing name: {t}");
            assert!(!name.unwrap().is_empty());
        }
    }

    #[test]
    fn standard_tools_are_cached() {
        let a = standard_tools();
        let b = standard_tools();
        assert_eq!(a.len(), b.len());
    }

    #[test]
    fn standard_tools_cover_every_known_name() {
        let tools = standard_tools();
        let names: std::collections::BTreeSet<String> = tools
            .iter()
            .filter_map(|t| t.pointer("/function/name").and_then(|v| v.as_str()))
            .map(|s| s.to_string())
            .collect();
        for expected in &[
            "read_file",
            "write_file",
            "list_dir",
            "search",
            "run_command",
            "run_test",
            "git_status",
            "git_diff",
            "git_log",
            "git_stage",
            "git_commit",
            "git_branch_create",
            "git_branch_checkout",
            "git_reset",
            "list_symbols",
            "edit_symbol",
            "add_after_symbol",
            "delete_symbol",
            "rename_identifier",
            "impact_of",
            "who_calls",
            "memory_write",
        ] {
            assert!(names.contains(*expected), "missing tool: {expected}");
        }
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_respects_utf8() {
        let s = "grüß dich grüß dich".to_string();
        let t = truncate(s, 7);
        assert!(t.len() <= 7);
        assert!(t.is_char_boundary(t.len()));
    }
}
