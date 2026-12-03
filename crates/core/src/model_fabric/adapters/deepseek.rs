// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Native DeepSeek adapter.
//
// DeepSeek's chat endpoint speaks a superset of the OpenAI Chat
// Completions format. Two things make it worth a dedicated adapter
// rather than a generic "OpenAI-compatible" shim:
//
//   1. DeepSeek reasoning models emit a `reasoning_content` field on
//      delta objects. A generic shim drops it and the caller loses
//      the model's chain of thought.
//
//   2. DeepSeek accepts a `reasoning_effort` parameter on models that
//      have a reasoning mode. It takes `low`, `medium`, or `high`.
//      Milo's five reasoning levels are mapped to DeepSeek's three.
//
// Wire parity: every byte of the request/response/stream handling
// lives in `super::common` and is shared with `openai_compat`. This
// adapter contributes exactly two behaviors: the DeepSeek-native
// reasoning mapping (`None` → `low`, never omitted) and the native
// base URL with a mandatory key. A fix in `common` (a new usage
// field, a stricter bound) lands here automatically.
//
// The adapter never inspects the caller's identity. Authorization is
// the caller's responsibility. The adapter never retries — the retry
// layer above the fabric owns that decision. The adapter never logs
// request bodies.

use anyhow::Result;
use serde_json::Value;
use std::time::Duration;

use super::common::{
    build_chat_body, classify_http, join_url, normalize_base_url,
    parse_response as parse_chat_response, refuse_secret_request, stream_once as stream_chat_once,
    Auth, BodyOptions, MAX_BASE_URL_BYTES,
};
use crate::model_fabric::adapter::{ModelAdapter, ModelAdapterStream};
use crate::model_fabric::canonical::{CanonicalRequest, CanonicalResponse};
use crate::model_fabric::descriptor::{ModelDescriptor, ProviderId};
use crate::model_fabric::error::{FabricError, FabricResult};

/// Production DeepSeek endpoint (provider-native shape).
///
/// **RESOLVED (one-pass V5, 17.10.2026 — offline; no keyed call in
/// this pass).** The previous note on this constant said the "verified
/// shape is unknown" and told future readers not to "fix" either side
/// blindly. That was over-cautious and has been open since 16.10,
/// because it is answerable from the provider's published contract
/// without a network call:
///
///   * DeepSeek's native base is `https://api.deepseek.com`, and the
///     chat endpoint is `<base>/chat/completions`. That is what this
///     adapter uses when nothing is configured.
///   * DeepSeek also documents `https://api.deepseek.com/v1` as the
///     OpenAI-compatible base. `crate::llm` defaults to that form
///     (`llm::DEFAULT_DEEPSEEK_URL`) and `.env.example` documents it
///     for `CODE_DEEPSEEK_BASE_URL`.
///
/// Both forms are therefore correct, which is why the two layers may
/// differ without either being wrong. What is genuinely configurable
/// is the base, and it is configurable end to end:
/// `CODE_DEEPSEEK_BASE_URL` → `bootstrap::env_keys::DEEPSEEK_BASE_URL`
/// → `FabricConfig::with_deepseek_base_url` → `with_base_url` below.
/// The operator-facing default is the provider-native form; a
/// self-hosted proxy or the `/v1` form is a one-variable change.
///
/// What this pass does **not** claim: no live keyed call was made, so
/// no request/response was observed. What it does claim is covered by
/// offline tests: the join is correct for both forms, with and without
/// a trailing slash, and a malformed base is refused with a typed
/// error before any socket is opened (`resolved_base`).
const DEEPSEEK_BASE: &str = "https://api.deepseek.com";

/// Default chat-completions path.
const CHAT_PATH: &str = "/chat/completions";

/// Provider-native reasoning field preserved into `extra`.
const REASONING_FIELD: &str = "reasoning_content";

/// Default request timeout: DeepSeek reasoning calls can run
/// for minutes (deliberately longer than the `llm::Provider`
/// default of 120s).
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 900;

/// Hard cap for a request timeout (same bound as `llm::`).
pub const MAX_REQUEST_TIMEOUT_SECS: u64 = 3_600;

fn http_client(secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(secs.clamp(1, MAX_REQUEST_TIMEOUT_SECS)))
        .pool_idle_timeout(Duration::from_secs(90))
        .http2_adaptive_window(true)
        .build()
        .map_err(|e| anyhow::anyhow!("http client: {e}"))
}

#[derive(Debug)]
pub struct DeepSeekAdapter {
    descriptor: ModelDescriptor,
    api_key: String,
    client: reqwest::Client,
    base_url: String,
    /// Effective request timeout (mirrors the client's).
    request_timeout: Duration,
}

impl DeepSeekAdapter {
    pub fn new(descriptor: ModelDescriptor, api_key: impl Into<String>) -> Result<Self> {
        let api_key = api_key.into();
        if api_key.trim().is_empty() {
            return Err(anyhow::anyhow!("DeepSeek api key must be non-empty"));
        }
        let client = http_client(DEFAULT_REQUEST_TIMEOUT_SECS)?;
        Ok(Self {
            descriptor,
            api_key,
            client,
            base_url: DEEPSEEK_BASE.into(),
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
        })
    }

    /// Override the request timeout (e.g. from
    /// `CODE_DEEPSEEK_TIMEOUT_SECS`). Clamped into
    /// `[1, MAX_REQUEST_TIMEOUT_SECS]`; the stored value always
    /// mirrors the rebuilt client.
    pub fn with_request_timeout(mut self, secs: u64) -> Result<Self> {
        let clamped = secs.clamp(1, MAX_REQUEST_TIMEOUT_SECS);
        self.client = http_client(clamped)?;
        self.request_timeout = Duration::from_secs(clamped);
        Ok(self)
    }

    /// Effective request timeout. Always mirrors the HTTP client.
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Override the base URL. Used by tests and by self-hosted
    /// deployments that front the DeepSeek API with a proxy.
    pub fn with_base_url(mut self, url: impl Into<String>) -> Self {
        self.base_url = url.into();
        self
    }

    fn build_body(&self, request: &CanonicalRequest, stream: bool) -> Value {
        // Single implementation lives in `common`; this adapter only
        // selects the DeepSeek-native reasoning mapping.
        build_chat_body(&self.descriptor, request, stream, &BodyOptions::deepseek())
    }

    fn request_builder(&self, url: &str, body: &Value) -> reqwest::RequestBuilder {
        self.client
            .post(url)
            .bearer_auth(&self.api_key)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(body)
    }

    fn chat_url(&self) -> FabricResult<String> {
        Ok(join_url(&self.resolved_base()?, CHAT_PATH))
    }

    /// P2 §5.1 — validate the configured base before it can reach the
    /// transport, and answer with a typed error instead of a URL that
    /// `reqwest` fails to parse.
    ///
    /// `with_base_url` is intentionally infallible (it is a public
    /// builder), so a bad value could previously reach `chat_url()` and
    /// surface as an opaque `FabricError::Transport` carrying a
    /// URL-parse message — or worse, as a request aimed at an
    /// unexpected host. Both call sites (`complete`, `stream`) now go
    /// through here first, so the failure is:
    ///
    ///   * **typed** — `FabricError::Adapter`, the fabric's existing
    ///     adapter-level class. It renders as `adapter error: …` and
    ///     carries the stable machine label `ErrorKind::Adapter`
    ///     (serialised `"adapter"`), so a caller classifying errors
    ///     needs no new case. `Adapter` is **not** retriable, which is
    ///     the correct answer for a misconfigured endpoint: retrying
    ///     the same malformed base can never succeed.
    ///   * **early** — before any DNS lookup or socket is opened.
    ///   * **named** — the reason quotes the offending base. That is
    ///     operator-supplied configuration, not a secret.
    ///
    /// The rules themselves are NOT re-implemented here. They live in
    /// `common::normalize_base_url`, which every other `/chat/completions`
    /// transport already goes through, so this adapter inherits — among
    /// others — the refusal of a base that **embeds credentials**
    /// (`https://user:pass@host`). A DeepSeek-only copy of those rules
    /// would have been the fourth variant of the same list.
    ///
    /// Two gaps are closed on top of the shared validator, because they
    /// are specific to a builder that is allowed to be infallible:
    ///
    ///   * `normalize_base_url` rejects `\n`, `\r` and space; every
    ///     other control character (ESC, NUL, DEL, …) is a
    ///     log-injection and request-smuggling vector and is refused
    ///     before the shared rule even sees the value.
    ///   * `normalize_base_url` checks the `http(s)://` prefix but not
    ///     that a host follows, so `"https://"` would normalise to
    ///     `"https:"` and pass. One parse closes that last gap.
    ///
    /// An empty or whitespace-only base would otherwise join to the
    /// relative `"/chat/completions"`, and `reqwest` would report that
    /// as a transport fault rather than a configuration fault.
    fn resolved_base(&self) -> FabricResult<String> {
        let raw = self.base_url.as_str();
        if raw.chars().any(char::is_control) {
            return Err(FabricError::Adapter {
                reason: format!(
                    "configuration: DeepSeek base URL contains control characters: {raw}"
                ),
            });
        }
        let normalized = normalize_base_url(raw.to_string(), MAX_BASE_URL_BYTES).map_err(|e| {
            FabricError::Adapter {
                reason: format!("configuration: DeepSeek base URL is invalid: {e}"),
            }
        })?;
        match url::Url::parse(&normalized) {
            Ok(u) if u.host_str().is_some() => Ok(normalized),
            _ => Err(FabricError::Adapter {
                reason: format!("configuration: DeepSeek base URL has no usable host: {raw}"),
            }),
        }
    }
}

// ============================================================================
// TRAIT IMPL
// ============================================================================

#[async_trait::async_trait]
impl ModelAdapter for DeepSeekAdapter {
    fn provider(&self) -> &ProviderId {
        &self.descriptor.provider
    }

    fn descriptor(&self) -> &ModelDescriptor {
        &self.descriptor
    }

    fn endpoint(&self) -> Option<&str> {
        Some(&self.base_url)
    }

    async fn complete(&self, request: &CanonicalRequest) -> FabricResult<CanonicalResponse> {
        // Secret gate first: no cloud send with blocking findings.
        refuse_secret_request(request)?;
        // Shared wire: identical body/response/usage/error handling
        // for every `/chat/completions` transport; see `common`.
        let body = self.build_body(request, false);
        let url = self.chat_url()?;
        let resp = self
            .request_builder(&url, &body)
            .send()
            .await
            .map_err(|e| FabricError::Transport {
                reason: e.to_string(),
            })?;

        let status = resp.status();
        // BUGFIX: a body-read failure is a transport error, not an empty
        // body (empty text would misclassify the failure downstream).
        // (UNVERIFIED.)
        let text = resp.text().await.map_err(|e| FabricError::Transport {
            reason: format!("read body: {e}"),
        })?;
        if !status.is_success() {
            return Err(classify_http(status.as_u16(), text));
        }

        let v: Value = serde_json::from_str(&text).map_err(|e| FabricError::Malformed {
            reason: format!("json: {e}"),
        })?;
        parse_chat_response(&v, REASONING_FIELD)
    }

    async fn stream(&self, request: CanonicalRequest) -> FabricResult<ModelAdapterStream> {
        // Secret gate first: no cloud send with blocking findings.
        refuse_secret_request(&request)?;
        let body = self.build_body(&request, true);
        let url = self.chat_url()?;
        Ok(stream_chat_once(
            self.client.clone(),
            url,
            Auth::Bearer(self.api_key.clone()),
            body,
            REASONING_FIELD,
        ))
    }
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
    use crate::model_fabric::adapters::common::{
        build_messages, classify_http, parse_response, parse_usage, MAX_STOP_SEQUENCES,
        MAX_TOOLS_PER_REQUEST,
    };
    use crate::model_fabric::canonical::{
        CachePolicy, CanonicalMessage, CanonicalRequest, CanonicalTool, CanonicalToolCall,
        ContentPart, FinishReason, ReasoningLevel,
    };
    use crate::model_fabric::descriptor::{
        Capability, CostProfile, DataClass, LatencyClass, LatencyProfile, ModelId,
        ReliabilityProfile,
    };
    use crate::model_fabric::error::FabricError;
    use serde_json::json;

    fn descriptor() -> ModelDescriptor {
        ModelDescriptor {
            id: ModelId::new("deepseek-v4-flash"),
            provider: ProviderId::new("deepseek"),
            display_name: "DeepSeek V4 Flash".into(),
            context_window: 400_000,
            max_output: 32_000,
            capabilities: vec![
                Capability::Text,
                Capability::Tools,
                Capability::ParallelTools,
                Capability::StructuredOutput,
                Capability::DeepReasoning,
                Capability::PromptCaching,
                Capability::Streaming,
            ],
            reasoning_levels: vec![
                ReasoningLevel::None,
                ReasoningLevel::Low,
                ReasoningLevel::Balanced,
                ReasoningLevel::Deep,
                ReasoningLevel::Maximum,
            ],
            accepts_images: false,
            accepts_audio: false,
            accepts_video: false,
            cost: CostProfile::flat(280_000, 1_100_000),
            latency: LatencyProfile::new(220, 700, 1_800, LatencyClass::Instant),
            reliability: ReliabilityProfile::unknown(),
            coding_score: 0.87,
            reasoning_score: 0.85,
            security_score: 0.85,
            max_data_class: DataClass::Internal,
            notes: String::new(),
        }
    }

    fn adapter() -> DeepSeekAdapter {
        DeepSeekAdapter::new(descriptor(), "sk-test").unwrap()
    }

    #[test]
    fn rejects_empty_key() {
        assert!(DeepSeekAdapter::new(descriptor(), "").is_err());
        assert!(DeepSeekAdapter::new(descriptor(), "   ").is_err());
    }

    #[test]
    fn request_timeout_defaults_to_900() {
        assert_eq!(
            adapter().request_timeout(),
            Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS)
        );
        assert_eq!(DEFAULT_REQUEST_TIMEOUT_SECS, 900);
    }

    #[test]
    fn with_request_timeout_applies_and_clamps() {
        let a = adapter().with_request_timeout(60).unwrap();
        assert_eq!(a.request_timeout(), Duration::from_secs(60));
        let floored = adapter().with_request_timeout(0).unwrap();
        assert_eq!(floored.request_timeout(), Duration::from_secs(1));
        let capped = adapter().with_request_timeout(u64::MAX).unwrap();
        assert_eq!(
            capped.request_timeout(),
            Duration::from_secs(MAX_REQUEST_TIMEOUT_SECS)
        );
    }

    // ------------------------------------------------------------------
    // Endpoint contract (P2 §5.1) — offline, no key, no network
    // ------------------------------------------------------------------
    //
    // `DEEPSEEK_BASE`'s doc records that DeepSeek publishes BOTH the
    // native base (`https://api.deepseek.com`) and the OpenAI-
    // compatible one (`https://api.deepseek.com/v1`), and that
    // `.env.example` / `crate::llm` use the `/v1` form. That is why
    // the two layers may differ without either being wrong — and why
    // the thing worth testing offline is the JOIN, not the choice.

    /// The provider-native default resolves to the documented chat
    /// endpoint.
    #[test]
    fn default_chat_url_is_the_provider_native_endpoint() {
        let a = adapter();
        assert_eq!(
            a.chat_url().expect("default base resolves"),
            "https://api.deepseek.com/chat/completions"
        );
    }

    /// The `/v1` form documented in `.env.example` — used by
    /// `crate::llm` and settable through `CODE_DEEPSEEK_BASE_URL` —
    /// must resolve to the compatible endpoint, not to a doubled or
    /// mangled path.
    #[test]
    fn v1_override_resolves_to_the_compatible_endpoint() {
        let a = adapter().with_base_url("https://api.deepseek.com/v1");
        assert_eq!(
            a.chat_url().expect("v1 base resolves"),
            "https://api.deepseek.com/v1/chat/completions"
        );
    }

    /// Trailing slashes are the operator's most likely typo. `join_url`
    /// trims them off the base; these pin that no refactor reintroduces
    /// `//chat` or `/v1/v1`.
    #[test]
    fn trailing_slash_on_the_base_is_trimmed() {
        for base in ["https://api.deepseek.com/", "https://api.deepseek.com/v1/"] {
            let url = adapter()
                .with_base_url(base)
                .chat_url()
                .unwrap_or_else(|e| panic!("{base} must resolve: {e}"));
            assert!(!url.contains("//chat"), "double slash in {url}");
            assert!(!url.contains("/v1/v1"), "doubled segment in {url}");
            assert!(url.ends_with("/chat/completions"), "got {url}");
        }
    }

    /// A self-hosted proxy is an explicitly supported configuration, so
    /// the validator must accept a plain `http` loopback.
    #[test]
    fn self_hosted_proxy_base_is_accepted() {
        let a = adapter().with_base_url("http://127.0.0.1:8080");
        assert_eq!(
            a.chat_url().expect("loopback proxy resolves"),
            "http://127.0.0.1:8080/chat/completions"
        );
    }

    /// **The fail-closed contract.** An empty base would previously join
    /// to the relative `/chat/completions` and surface as a transport
    /// fault. It must now be a typed adapter error, before any socket.
    #[test]
    fn empty_base_is_refused_with_a_typed_error() {
        for bad in ["", "   ", "\t"] {
            let err = adapter()
                .with_base_url(bad)
                .chat_url()
                .expect_err("empty base must be refused");
            assert_eq!(err.kind(), crate::model_fabric::error::ErrorKind::Adapter);
            assert!(
                !err.is_retriable(),
                "a misconfigured endpoint must not be retriable"
            );
            assert!(
                err.to_string().contains("configuration:"),
                "the reason must be visibly a configuration fault: {err}"
            );
        }
    }

    /// A base without a scheme, or with a non-HTTP scheme, would send
    /// credentials somewhere unintended — or in plaintext. Each case is
    /// named so a failure identifies the shape that regressed.
    #[test]
    fn schemeless_and_non_http_bases_are_all_refused() {
        for bad in [
            "api.deepseek.com",
            "api.deepseek.com/v1",
            "ftp://api.deepseek.com",
            "file:///etc/passwd",
            "https://",
        ] {
            let err = adapter()
                .with_base_url(bad)
                .chat_url()
                .expect_err("base without a usable http(s) host must be refused");
            assert!(
                err.to_string().contains("configuration:"),
                "{bad} produced an untyped error: {err}"
            );
        }
    }

    /// A control character in an operator-supplied base is a
    /// log-injection and request-smuggling vector.
    #[test]
    fn control_characters_in_the_base_are_refused() {
        let err = adapter()
            .with_base_url("https://api.deepseek.com/a\nb")
            .chat_url()
            .expect_err("control character must be refused");
        assert!(err.to_string().contains("control characters"), "got {err}");
    }

    /// Surrounding whitespace is trimmed rather than refused: it is a
    /// copy-paste artifact, not an attack, and refusing it would turn a
    /// working config into a hard failure.
    #[test]
    fn surrounding_whitespace_is_trimmed() {
        let a = adapter().with_base_url("  https://api.deepseek.com/v1  ");
        assert_eq!(
            a.chat_url().expect("trimmed base resolves"),
            "https://api.deepseek.com/v1/chat/completions"
        );
    }

    #[test]
    fn constructs() {
        let a = adapter();
        assert_eq!(a.provider().as_str(), "deepseek");
        assert_eq!(a.descriptor().id.as_str(), "deepseek-v4-flash");
    }

    // Wiring proof (offline-safe): the secret gate runs before any
    // transport send, so a secret-bearing request is refused with no
    // network I/O at all. A hang or connection attempt here would
    // mean the gate was bypassed.
    #[tokio::test]
    async fn complete_refuses_secret_before_send() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let req = CanonicalRequest::new(vec![CanonicalMessage::user(format!(
            "use key {secret} to deploy"
        ))]);
        let err = adapter()
            .complete(&req)
            .await
            .err()
            .expect("gate must refuse before send");
        assert!(
            matches!(err, FabricError::InvalidRequest { .. }),
            "refusal must be a contract error, never retriable"
        );
        assert!(!err.is_retriable(), "secret refusal must abort");
        assert!(
            !err.to_string().contains(secret),
            "refusal must never echo the secret"
        );
    }

    #[tokio::test]
    async fn stream_refuses_secret_before_send() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let req = CanonicalRequest::new(vec![CanonicalMessage::user(format!(
            "use key {secret} to deploy"
        ))]);
        let err = adapter()
            .stream(req)
            .await
            .err()
            .expect("gate must refuse before send");
        assert!(
            matches!(err, FabricError::InvalidRequest { .. }),
            "refusal must be a contract error, never retriable"
        );
        assert!(!err.to_string().contains(secret));
    }

    #[test]
    fn build_body_basic() {
        let a = adapter();
        let req = CanonicalRequest::new(vec![CanonicalMessage::user("hi")]);
        let body = a.build_body(&req, true);
        assert_eq!(body["model"], "deepseek-v4-flash");
        assert_eq!(body["stream"], true);
        assert_eq!(body["messages"][0]["role"], "user");
        assert_eq!(body["messages"][0]["content"], "hi");
    }

    #[test]
    fn build_body_omits_reasoning_none() {
        // Reasoning::None is mapped to "low" (the minimum DeepSeek
        // accepts) rather than omitted.
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.reasoning = ReasoningLevel::None;
        let body = a.build_body(&req, true);
        assert_eq!(body["reasoning_effort"], "low");
    }

    #[test]
    fn build_body_maps_reasoning_levels() {
        let a = adapter();

        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.reasoning = ReasoningLevel::Low;
        assert_eq!(a.build_body(&req, false)["reasoning_effort"], "low");

        req.reasoning = ReasoningLevel::Balanced;
        assert_eq!(a.build_body(&req, false)["reasoning_effort"], "medium");

        req.reasoning = ReasoningLevel::Deep;
        assert_eq!(a.build_body(&req, false)["reasoning_effort"], "high");

        req.reasoning = ReasoningLevel::Maximum;
        assert_eq!(a.build_body(&req, false)["reasoning_effort"], "high");
    }

    #[test]
    fn build_body_with_tools() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("hi")]);
        req.tools.push(CanonicalTool::new(
            "read_file",
            "read a file",
            json!({"type": "object"}),
        ));
        let body = a.build_body(&req, false);
        assert_eq!(body["tools"][0]["function"]["name"], "read_file");
        assert_eq!(body["tool_choice"], "auto");
    }

    #[test]
    fn build_body_bounds_tool_count() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("hi")]);
        for i in 0..(MAX_TOOLS_PER_REQUEST + 50) {
            req.tools.push(CanonicalTool::new(
                format!("t{i}"),
                "d",
                json!({"type": "object"}),
            ));
        }
        let body = a.build_body(&req, false);
        assert_eq!(
            body["tools"].as_array().unwrap().len(),
            MAX_TOOLS_PER_REQUEST
        );
    }

    #[test]
    fn build_body_bounds_stop_sequences() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        for i in 0..20 {
            req.stop.push(format!("stop{i}"));
        }
        let body = a.build_body(&req, false);
        assert_eq!(body["stop"].as_array().unwrap().len(), MAX_STOP_SEQUENCES);
    }

    #[test]
    fn build_body_clamps_temperature() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.temperature = Some(99.0);
        let body = a.build_body(&req, false);
        assert_eq!(body["temperature"], 2.0);

        req.temperature = Some(-1.0);
        let body = a.build_body(&req, false);
        assert_eq!(body["temperature"], 0.0);
    }

    #[test]
    fn build_body_clamps_top_p() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.top_p = Some(5.0);
        let body = a.build_body(&req, false);
        assert_eq!(body["top_p"], 1.0);
    }

    #[test]
    fn build_body_metadata_is_bounded() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        for i in 0..100 {
            req.metadata.insert(format!("k{i}"), "v".into());
        }
        let body = a.build_body(&req, false);
        assert!(body["metadata"].as_object().unwrap().len() <= 16);
    }

    #[test]
    fn build_body_disables_cache_when_requested() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.cache = CachePolicy::Disabled;
        let body = a.build_body(&req, false);
        assert_eq!(body["disable_prompt_cache"], true);
    }

    #[test]
    fn parse_usage_works() {
        let u = json!({
            "prompt_tokens": 100,
            "completion_tokens": 50,
            "completion_tokens_details": { "reasoning_tokens": 20 },
            "prompt_tokens_details": { "cached_tokens": 30 },
        });
        let p = parse_usage(Some(&u));
        assert_eq!(p.input_tokens, 100);
        assert_eq!(p.output_tokens, 50);
        assert_eq!(p.reasoning_tokens, 20);
        assert_eq!(p.cached_input_tokens, 30);
    }

    #[test]
    fn parse_usage_flat_cache_field() {
        let u = json!({
            "prompt_tokens": 100,
            "completion_tokens": 50,
            "prompt_cache_hit_tokens": 40,
            "prompt_cache_miss_tokens": 60,
        });
        let p = parse_usage(Some(&u));
        assert_eq!(p.cached_input_tokens, 40);
        assert_eq!(p.cache_write_tokens, 60);
    }

    #[test]
    fn parse_response_ok() {
        let v = json!({
            "choices": [{
                "message": { "content": "hello" },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 1, "completion_tokens": 2 }
        });
        let r = parse_response(&v, "reasoning_content").unwrap();
        assert_eq!(r.text, "hello");
        assert_eq!(r.finish_reason, FinishReason::Stop);
        assert!(r.tool_calls.is_empty());
    }

    #[test]
    fn parse_response_with_tool_calls() {
        let v = json!({
            "choices": [{
                "message": {
                    "content": "",
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": { "name": "read_file", "arguments": "{\"path\":\"x\"}" }
                    }]
                },
                "finish_reason": "tool_calls"
            }]
        });
        let r = parse_response(&v, "reasoning_content").unwrap();
        assert_eq!(r.tool_calls.len(), 1);
        assert_eq!(r.tool_calls[0].name, "read_file");
        assert_eq!(r.finish_reason, FinishReason::ToolCalls);
    }

    #[test]
    fn parse_response_preserves_reasoning_content() {
        let v = json!({
            "choices": [{
                "message": {
                    "content": "done",
                    "reasoning_content": "step 1, step 2"
                },
                "finish_reason": "stop"
            }]
        });
        let r = parse_response(&v, "reasoning_content").unwrap();
        assert_eq!(
            r.extra.get("reasoning_content").and_then(|x| x.as_str()),
            Some("step 1, step 2")
        );
    }

    #[test]
    fn parse_response_missing_choices_fails() {
        let v = json!({});
        assert!(parse_response(&v, "reasoning_content").is_err());
    }

    #[test]
    fn multimodal_message_is_converted_with_note() {
        let a = adapter();
        let mut m = CanonicalMessage::user("see this");
        m.parts.push(ContentPart::Image {
            mime_type: "image/png".into(),
            data_b64: Some("AAAA".into()),
            url: None,
        });
        let req = CanonicalRequest::new(vec![m]);
        let body = a.build_body(&req, false);
        let content = body["messages"][0]["content"].as_str().unwrap();
        assert!(content.contains("see this"));
        assert!(content.contains("does not accept multimodal"));
    }

    #[test]
    fn classify_429_is_retriable() {
        let e = classify_http(429, "slow down".into());
        assert!(e.is_retriable());
    }

    #[test]
    fn classify_500_is_retriable() {
        let e = classify_http(503, "unavailable".into());
        assert!(e.is_fatal() == false);
        assert!(e.is_retriable());
    }

    #[test]
    fn classify_400_is_fatal() {
        let e = classify_http(400, "bad request".into());
        assert!(e.is_fatal());
    }

    #[test]
    fn tool_call_message_shape() {
        let m = CanonicalMessage::tool_result("call_1", "content", false);
        let v = build_messages(&[m], "deepseek-test");
        assert_eq!(v[0]["role"], "tool");
        assert_eq!(v[0]["tool_call_id"], "call_1");
        assert_eq!(v[0]["content"], "content");
    }

    #[test]
    fn assistant_with_tool_calls_shape() {
        let mut m = CanonicalMessage::assistant("");
        m.tool_calls.push(CanonicalToolCall {
            id: "call_1".into(),
            name: "read_file".into(),
            arguments: "{}".into(),
        });
        let v = build_messages(&[m], "deepseek-test");
        assert_eq!(v[0]["role"], "assistant");
        assert_eq!(v[0]["tool_calls"][0]["function"]["name"], "read_file");
    }
}
