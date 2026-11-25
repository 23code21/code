// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// OpenAI-compatible adapter (canonical multi-model transport).
//
// One adapter, every OpenAI-compatible provider. This is the transport
// behind the "many models at once" story: Muse Spark 1.3, DeepSeek
// (generic path; the native `DeepSeekAdapter` remains the canonical
// DeepSeek transport and preserves `reasoning_content`), OpenAI, xAI,
// Mistral, Qwen, Ollama (`/v1/chat/completions`), and any free-model
// gateway that speaks `/chat/completions`.
//
// Wire parity: every byte of the request/response/stream handling
// lives in `super::common` and is shared with `deepseek`. This
// adapter contributes exactly three behaviors: the generic reasoning
// mapping (`None` omits the knob, never silently enabled), the
// configurable chat path, and the loopback-tolerant empty-key rule.
// A fix in `common` (a new usage field, a stricter bound) lands here
// automatically.
//
// What this adapter is NOT:
//
//   * It is not an Anthropic Messages adapter. Anthropic's wire
//     protocol is different (`/v1/messages`, `content` blocks). A
//     caller that points this adapter at Anthropic gets a clean
//     HTTP error, not a silent mistranslation.
//   * It is not a vision transport. Multimodal parts are dropped
//     with an explicit inline note (fail-closed, never silent).
//     Vision forwarding is roadmap, not claimed here.
//   * It does not invent models. The `ModelDescriptor` selects the
//     `model` string sent on the wire. An unknown model id produces
//     the provider's own 4xx, surfaced as `FabricError::Client`.
//
// Contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; every string is byte-capped.
//   4. Empty API keys are refused except for loopback base URLs
//      (`localhost`, `127.0.0.1`, `::1`) — the local free-model path.
//   5. Base URLs must be `http(s)://` and carry no credentials.
//   6. HTTP 429 / 5xx are retriable; every other 4xx is fatal.
//   7. Streaming emits exactly one `Done` chunk.
//   8. The adapter never logs request bodies or API keys.
//   9. The adapter never retries. The layer above owns that decision.

use anyhow::Result;
use serde_json::Value;
use std::time::Duration;

use super::common::{
    build_chat_body, classify_http, is_loopback, join_url, normalize_base_url,
    parse_response as parse_chat_response, refuse_secret_request, stream_once as stream_chat_once,
    Auth, BodyOptions, DEFAULT_CHAT_PATH, MAX_BASE_URL_BYTES, MAX_CHAT_PATH_BYTES,
};
use crate::model_fabric::adapter::{ModelAdapter, ModelAdapterStream, RequestRunner};
use crate::model_fabric::canonical::{CanonicalRequest, CanonicalResponse};
use crate::model_fabric::descriptor::{Capability, ModelDescriptor, ProviderId};
use crate::model_fabric::error::{FabricError, FabricResult};

/// Provider-native reasoning field preserved into `extra`.
const REASONING_FIELD: &str = "reasoning_content";

#[derive(Debug)]
pub struct OpenAiCompatAdapter {
    descriptor: ModelDescriptor,
    api_key: String,
    client: reqwest::Client,
    base_url: String,
    chat_path: String,
}

impl OpenAiCompatAdapter {
    /// Build an adapter for `descriptor` against `base_url`.
    ///
    /// `api_key` may be empty only when `base_url` is loopback
    /// (local free models via Ollama / local gateway). Every other
    /// empty key is refused fail-closed.
    pub fn new(
        descriptor: ModelDescriptor,
        api_key: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Result<Self> {
        let api_key = api_key.into();
        let base_url = normalize_base_url(base_url.into(), MAX_BASE_URL_BYTES)?;
        if api_key.trim().is_empty() && !is_loopback(&base_url) {
            return Err(anyhow::anyhow!(
                "OpenAI-compatible api key must be non-empty for non-loopback endpoints"
            ));
        }
        let client = RequestRunner::client()?;
        Ok(Self {
            descriptor,
            api_key,
            client,
            base_url,
            chat_path: DEFAULT_CHAT_PATH.into(),
        })
    }

    /// Override the chat path (default `/chat/completions`).
    pub fn with_chat_path(mut self, path: impl Into<String>) -> Result<Self> {
        self.chat_path = normalize_chat_path(path.into())?;
        Ok(self)
    }

    /// Override the base URL after construction.
    pub fn with_base_url(mut self, url: impl Into<String>) -> Result<Self> {
        let base_url = normalize_base_url(url.into(), MAX_BASE_URL_BYTES)?;
        if self.api_key.trim().is_empty() && !is_loopback(&base_url) {
            return Err(anyhow::anyhow!(
                "OpenAI-compatible api key must be non-empty for non-loopback endpoints"
            ));
        }
        self.base_url = base_url;
        Ok(self)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn chat_path(&self) -> &str {
        &self.chat_path
    }

    fn url(&self) -> String {
        join_url(&self.base_url, &self.chat_path)
    }

    fn build_body(&self, request: &CanonicalRequest, stream: bool) -> Value {
        // Single implementation lives in `common`; this adapter only
        // selects the generic reasoning mapping (None omits the knob).
        build_chat_body(
            &self.descriptor,
            request,
            stream,
            &BodyOptions::compat(self.descriptor.provider.as_str()),
        )
    }

    fn request_builder(&self, url: &str, body: &Value) -> reqwest::RequestBuilder {
        let b = self
            .client
            .post(url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(body);
        if self.api_key.trim().is_empty() {
            b
        } else {
            b.bearer_auth(&self.api_key)
        }
    }
}

fn normalize_chat_path(path: String) -> Result<String> {
    if path.len() > MAX_CHAT_PATH_BYTES {
        return Err(anyhow::anyhow!("chat path exceeds cap"));
    }
    let trimmed = path.trim().to_string();
    if !trimmed.starts_with('/') {
        return Err(anyhow::anyhow!("chat path must start with '/'"));
    }
    if trimmed.contains("..") || trimmed.contains('\n') || trimmed.contains(' ') {
        return Err(anyhow::anyhow!("chat path is not allowed"));
    }
    Ok(trimmed)
}

// ============================================================================
// TRAIT IMPL
// ============================================================================

#[async_trait::async_trait]
impl ModelAdapter for OpenAiCompatAdapter {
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
        if !self.descriptor.has(Capability::Text) {
            return Err(FabricError::InvalidRequest {
                reason: "descriptor lacks Text capability".into(),
            });
        }
        // Secret gate: no cloud send with blocking findings.
        refuse_secret_request(request)?;
        // Shared wire: identical body/response/usage/error handling
        // for every `/chat/completions` transport; see `common`.
        let body = self.build_body(request, false);
        let url = self.url();
        let resp = self
            .request_builder(&url, &body)
            .timeout(Duration::from_secs(900))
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
        if !self.descriptor.has(Capability::Text) {
            return Err(FabricError::InvalidRequest {
                reason: "descriptor lacks Text capability".into(),
            });
        }
        // Secret gate: no cloud send with blocking findings.
        refuse_secret_request(&request)?;
        let body = self.build_body(&request, true);
        let url = self.url();
        Ok(stream_chat_once(
            self.client.clone(),
            url,
            Auth::BearerIfPresent(self.api_key.clone()),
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
        classify_http, parse_response, parse_usage, MAX_STOP_SEQUENCES, MAX_TOOLS_PER_REQUEST,
    };
    use crate::model_fabric::canonical::{
        CanonicalMessage, CanonicalTool, ContentPart, FinishReason, ReasoningLevel,
    };
    use crate::model_fabric::descriptor::{
        CostProfile, DataClass, LatencyClass, LatencyProfile, ModelId, ReliabilityProfile,
    };
    use serde_json::json;

    fn descriptor() -> ModelDescriptor {
        ModelDescriptor {
            id: ModelId::new("muse-spark-1.3"),
            provider: ProviderId::new("spark"),
            display_name: "Muse Spark 1.3".into(),
            context_window: 128_000,
            max_output: 16_000,
            capabilities: vec![
                Capability::Text,
                Capability::Tools,
                Capability::StructuredOutput,
                Capability::Streaming,
            ],
            reasoning_levels: vec![ReasoningLevel::None],
            accepts_images: false,
            accepts_audio: false,
            accepts_video: false,
            cost: CostProfile::flat(500_000, 2_000_000),
            latency: LatencyProfile::new(500, 1_500, 6_000, LatencyClass::Fast),
            reliability: ReliabilityProfile::unknown(),
            coding_score: 0.85,
            reasoning_score: 0.85,
            security_score: 0.85,
            max_data_class: DataClass::Internal,
            notes: "test descriptor".into(),
        }
    }

    fn adapter() -> OpenAiCompatAdapter {
        OpenAiCompatAdapter::new(descriptor(), "sk-test", "https://api.example.com/v1")
            .expect("adapter builds")
    }

    #[test]
    fn rejects_empty_key_for_cloud() {
        assert!(OpenAiCompatAdapter::new(descriptor(), "", "https://api.example.com/v1").is_err());
        assert!(
            OpenAiCompatAdapter::new(descriptor(), "   ", "https://api.example.com/v1").is_err()
        );
    }

    #[test]
    fn allows_empty_key_for_loopback() {
        assert!(OpenAiCompatAdapter::new(descriptor(), "", "http://127.0.0.1:11434/v1").is_ok());
        assert!(OpenAiCompatAdapter::new(descriptor(), "", "http://localhost:11434/v1").is_ok());
    }

    #[test]
    fn rejects_non_http_base_url() {
        assert!(OpenAiCompatAdapter::new(descriptor(), "k", "ftp://host/v1").is_err());
        assert!(OpenAiCompatAdapter::new(descriptor(), "k", "example.com/v1").is_err());
    }

    #[test]
    fn rejects_embedded_credentials() {
        assert!(OpenAiCompatAdapter::new(descriptor(), "k", "https://user:pass@host/v1").is_err());
    }

    #[test]
    fn constructs() {
        let a = adapter();
        assert_eq!(a.provider().as_str(), "spark");
        assert_eq!(a.descriptor().id.as_str(), "muse-spark-1.3");
        assert_eq!(a.url(), "https://api.example.com/v1/chat/completions");
    }

    #[test]
    fn build_body_basic() {
        let a = adapter();
        let req = CanonicalRequest::new(vec![CanonicalMessage::user("hi")]);
        let body = a.build_body(&req, true);
        assert_eq!(body["model"], "muse-spark-1.3");
        assert_eq!(body["stream"], true);
        assert_eq!(body["messages"][0]["role"], "user");
        assert_eq!(body["messages"][0]["content"], "hi");
        // Reasoning None + no DeepReasoning capability → knob omitted.
        assert!(body.get("reasoning_effort").is_none());
    }

    #[test]
    fn build_body_omits_reasoning_without_capability() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.reasoning = ReasoningLevel::Maximum;
        let body = a.build_body(&req, true);
        assert!(body.get("reasoning_effort").is_none());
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
            body["tools"].as_array().map(|v| v.len()).unwrap_or(0),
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
        assert_eq!(
            body["stop"].as_array().map(|v| v.len()).unwrap_or(0),
            MAX_STOP_SEQUENCES
        );
    }

    #[test]
    fn build_body_clamps_temperature() {
        let a = adapter();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.temperature = Some(99.0);
        assert_eq!(a.build_body(&req, false)["temperature"], 2.0);
        req.temperature = Some(-1.0);
        assert_eq!(a.build_body(&req, false)["temperature"], 0.0);
    }

    #[test]
    fn parse_usage_works() {
        let u = json!({
            "prompt_tokens": 100,
            "completion_tokens": 50,
        });
        let p = parse_usage(Some(&u));
        assert_eq!(p.input_tokens, 100);
        assert_eq!(p.output_tokens, 50);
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
        let r = parse_response(&v, "reasoning_content").expect("parses");
        assert_eq!(r.text, "hello");
        assert_eq!(r.finish_reason, FinishReason::Stop);
        assert!(r.tool_calls.is_empty());
    }

    #[test]
    fn parse_response_missing_choices_fails() {
        assert!(parse_response(&json!({}), "reasoning_content").is_err());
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
        let content = body["messages"][0]["content"].as_str().unwrap_or("");
        assert!(content.contains("see this"));
        assert!(content.contains("dropped"));
    }

    #[test]
    fn classify_429_is_retriable() {
        assert!(classify_http(429, "slow".into()).is_retriable());
    }

    #[test]
    fn classify_400_is_fatal() {
        assert!(classify_http(400, "bad".into()).is_fatal());
    }

    #[test]
    fn chat_path_must_start_with_slash() {
        assert!(normalize_chat_path("chat/completions".into()).is_err());
        assert!(normalize_chat_path("/chat/completions".into()).is_ok());
    }
}
