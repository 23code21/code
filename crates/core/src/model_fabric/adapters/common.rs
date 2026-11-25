// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Shared chat-completions wire logic for every `/chat/completions`
// adapter (`deepseek`, `openai_compat`, and future native transports
// on the same wire shape).
//
// Before this module, `deepseek.rs` and `openai_compat.rs` each
// carried a private copy of: message rendering, tool rendering,
// response parsing, usage parsing, HTTP classification, and the full
// SSE streaming loop. Two copies means two drift sites: a fix in one
// (e.g. a new usage field, a stricter bound) silently misses the
// other. This module is the single implementation; both adapters
// delegate to it. Provider differences stay in the adapters:
//
//   * DeepSeek: `reasoning_content` deltas + `reasoning_effort` knob
//     (`low`/`medium`/`high`), native base URL, key always required.
//   * Compat: generic knob mapping, configurable chat path,
//     loopback-tolerant empty keys.
//
// Everything else — body shape, message shape, tool shape, response
// shape, usage shape, error classification, streaming loop, bounds —
// is shared and tested once, here.
//
// Contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; every string is byte-capped.
//   4. Multimodal parts are never silently dropped: text-only
//      rendering appends an explicit note naming the provider.
//   5. Streaming emits exactly one `Done` chunk.
//   6. HTTP 429 / 5xx are retriable; every other 4xx is fatal.
//   7. This module never logs bodies or keys, never retries, never
//      authorizes. It builds/parses/stream-parses only.
//
// Layout:
//
//     §1  Constants and bounds
//     §2  Reasoning mapping (Milo 5 levels → low/medium/high)
//     §3  Body building (shared `/chat/completions` shape)
//     §4  Message + tool rendering (text-only note)
//     §5  Response parsing (choices/message/tools/usage/extra)
//     §6  Usage parsing (prompt/completion/reasoning/cache)
//     §7  HTTP classification
//     §8  Shared SSE streaming loop
//     §9  URL validation helpers
//     §10 Tests

use futures::StreamExt;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tracing::warn;

use super::super::adapter::ModelAdapterStream;
use super::super::canonical::{
    CachePolicy, CanonicalMessage, CanonicalRequest, CanonicalResponse, CanonicalRole,
    CanonicalStreamChunk, CanonicalTool, CanonicalToolCall, CanonicalUsage, ContentPart,
    FinishReason, ReasoningLevel, ToolChoice,
};
use super::super::descriptor::{Capability, ModelDescriptor};
use super::super::error::{FabricError, FabricResult};
use super::super::stream::{parse_json, SseParser, ToolCallAccumulator};
use crate::secret_scan;

// ============================================================================
// §1 CONSTANTS AND BOUNDS
// ============================================================================

/// Maximum tool definitions forwarded per request.
pub const MAX_TOOLS_PER_REQUEST: usize = 128;

/// Maximum stop sequences forwarded per request.
pub const MAX_STOP_SEQUENCES: usize = 4;

/// Cap on accumulated tool-call arguments per call (1 MiB).
pub const MAX_TOOL_ARGS_BYTES: usize = 1 << 20;

/// Cap on accumulated streamed text per response (8 MiB).
pub const MAX_STREAM_TEXT_BYTES: usize = 8 << 20;

/// Maximum base-URL bytes accepted.
pub const MAX_BASE_URL_BYTES: usize = 2_048;

/// Maximum chat-path bytes accepted.
pub const MAX_CHAT_PATH_BYTES: usize = 256;

/// Maximum metadata entries forwarded.
pub const MAX_FORWARDED_METADATA: usize = 16;

/// Default chat-completions path.
pub const DEFAULT_CHAT_PATH: &str = "/chat/completions";

// ============================================================================
// §2 REASONING MAPPING
// ============================================================================

/// How a transport maps Milo's reasoning levels to the
/// `reasoning_effort` knob (`low`/`medium`/`high`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningMapping {
    /// DeepSeek native: `None` → `low` (explicit minimum; DeepSeek's
    /// server default is `medium`, so omitting the knob would silently
    /// enable reasoning the caller did not ask for).
    DeepSeekNative,
    /// Generic compat: `None` omits the knob entirely (never silently
    /// enabled). Only sent when the descriptor declares
    /// `DeepReasoning`.
    CompatOmitNone,
}

impl ReasoningMapping {
    /// Render the knob for `(descriptor_has_reasoning, level)`.
    /// Returns `None` when the knob must be omitted.
    pub fn knob(self, has_capability: bool, level: ReasoningLevel) -> Option<&'static str> {
        if !has_capability {
            return None;
        }
        match self {
            Self::DeepSeekNative => Some(match level {
                ReasoningLevel::None | ReasoningLevel::Low => "low",
                ReasoningLevel::Balanced => "medium",
                ReasoningLevel::Deep | ReasoningLevel::Maximum => "high",
            }),
            Self::CompatOmitNone => match level {
                ReasoningLevel::None => None,
                ReasoningLevel::Low => Some("low"),
                ReasoningLevel::Balanced => Some("medium"),
                ReasoningLevel::Deep | ReasoningLevel::Maximum => Some("high"),
            },
        }
    }
}

// ============================================================================
// §3 BODY BUILDING
// ============================================================================

/// Options controlling body construction. Keeps the two adapters'
/// one behavioral difference (reasoning mapping + multimodal note)
/// explicit at the call site.
#[derive(Debug)]
pub struct BodyOptions {
    pub mapping: ReasoningMapping,
    /// Provider name used in the multimodal-drop note.
    pub provider_note: String,
}

impl BodyOptions {
    pub fn deepseek() -> Self {
        Self {
            mapping: ReasoningMapping::DeepSeekNative,
            provider_note: "DeepSeek V4 Flash does not accept multimodal input".into(),
        }
    }

    pub fn compat(provider: &str) -> Self {
        Self {
            mapping: ReasoningMapping::CompatOmitNone,
            provider_note: format!("provider '{provider}' text-only transport in this revision"),
        }
    }
}

/// Build a `/chat/completions` body from a canonical request.
pub fn build_chat_body(
    descriptor: &ModelDescriptor,
    request: &CanonicalRequest,
    stream: bool,
    opts: &BodyOptions,
) -> Value {
    let mut body = json!({
        "model": descriptor.id.as_str(),
        "stream": stream,
    });

    body["messages"] = Value::Array(build_messages(&request.messages, &opts.provider_note));

    if !request.tools.is_empty() {
        let take = request.tools.len().min(MAX_TOOLS_PER_REQUEST);
        let tools: Vec<Value> = request.tools.iter().take(take).map(tool_to_wire).collect();
        body["tools"] = Value::Array(tools);
        body["tool_choice"] = match request.tool_choice {
            ToolChoice::Auto => json!("auto"),
            ToolChoice::None => json!("none"),
            ToolChoice::Required => json!("required"),
            ToolChoice::Named => {
                let name = request.tool_choice_name.as_deref().unwrap_or("");
                json!({"type": "function", "function": {"name": name}})
            }
        };
    }

    if let Some(knob) = opts
        .mapping
        .knob(descriptor.has(Capability::DeepReasoning), request.reasoning)
    {
        body["reasoning_effort"] = json!(knob);
    }

    if let Some(t) = request.temperature {
        body["temperature"] = json!(t.clamp(0.0, 2.0));
    }
    if let Some(p) = request.top_p {
        body["top_p"] = json!(p.clamp(0.0, 1.0));
    }
    if let Some(m) = request.max_output_tokens {
        body["max_tokens"] = json!(m);
    }

    if !request.stop.is_empty() {
        let stop: Vec<&String> = request.stop.iter().take(MAX_STOP_SEQUENCES).collect();
        body["stop"] = json!(stop);
    }

    if let Some(schema) = &request.structured_output {
        body["response_format"] = json!({
            "type": "json_object",
            "schema": schema,
        });
    }

    if request.cache == CachePolicy::Disabled {
        body["disable_prompt_cache"] = json!(true);
    }

    if !request.metadata.is_empty() {
        let mut meta = serde_json::Map::new();
        for (k, v) in request.metadata.iter().take(MAX_FORWARDED_METADATA) {
            meta.insert(k.clone(), json!(v));
        }
        body["metadata"] = Value::Object(meta);
    }

    body
}

// ============================================================================
// §4 MESSAGE + TOOL RENDERING
// ============================================================================

/// Render canonical messages to the OpenAI wire shape. Multimodal
/// parts on a text-only transport append an explicit note — never
/// silently dropped.
pub fn build_messages(messages: &[CanonicalMessage], provider_note: &str) -> Vec<Value> {
    let mut out = Vec::with_capacity(messages.len());
    for m in messages {
        let role = match m.role {
            CanonicalRole::System => "system",
            CanonicalRole::User => "user",
            CanonicalRole::Assistant => "assistant",
            CanonicalRole::Tool => "tool",
        };

        if m.role == CanonicalRole::Tool {
            let content = {
                let t = m.text();
                if t.is_empty() {
                    m.tool_result_text()
                } else {
                    t
                }
            };
            out.push(json!({
                "role": "tool",
                "tool_call_id": m.tool_call_id.clone().unwrap_or_default(),
                "content": content,
            }));
            continue;
        }

        if !m.has_multimodal() {
            let mut entry = json!({ "role": role, "content": m.text() });
            if m.role == CanonicalRole::Assistant && !m.tool_calls.is_empty() {
                entry["tool_calls"] = Value::Array(tool_calls_to_wire(&m.tool_calls));
            }
            out.push(entry);
            continue;
        }

        let mut text = m.text();
        let dropped = m
            .parts
            .iter()
            .filter(|p| !matches!(p, ContentPart::Text { .. }))
            .count();
        if dropped > 0 {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&format!(
                "[milo: {dropped} non-text part(s) dropped — {provider_note}]"
            ));
        }
        let mut entry = json!({ "role": role, "content": text });
        if m.role == CanonicalRole::Assistant && !m.tool_calls.is_empty() {
            entry["tool_calls"] = Value::Array(tool_calls_to_wire(&m.tool_calls));
        }
        out.push(entry);
    }
    out
}

pub fn tool_calls_to_wire(calls: &[CanonicalToolCall]) -> Vec<Value> {
    calls
        .iter()
        .map(|tc| {
            json!({
                "id": tc.id,
                "type": "function",
                "function": {
                    "name": tc.name,
                    "arguments": tc.arguments,
                }
            })
        })
        .collect()
}

pub fn tool_to_wire(t: &CanonicalTool) -> Value {
    json!({
        "type": "function",
        "function": {
            "name": t.name,
            "description": t.description,
            "parameters": t.parameters,
        }
    })
}

// ============================================================================
// §5 RESPONSE PARSING
// ============================================================================

/// Parse a non-streaming `/chat/completions` response.
/// `extra_reasoning_field` names the provider-native reasoning field
/// preserved into `extra` (`reasoning_content` for DeepSeek and for
/// compat servers that forward it).
pub fn parse_response(v: &Value, extra_reasoning_field: &str) -> FabricResult<CanonicalResponse> {
    let choice = v
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|c| c.first())
        .ok_or_else(|| FabricError::Malformed {
            reason: "no choices in response".into(),
        })?;

    let message = choice
        .get("message")
        .ok_or_else(|| FabricError::Malformed {
            reason: "no message in first choice".into(),
        })?;

    let text = message
        .get("content")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();

    let mut tool_calls: Vec<CanonicalToolCall> = Vec::new();
    if let Some(tcs) = message.get("tool_calls").and_then(|c| c.as_array()) {
        for tc in tcs {
            let id = tc
                .get("id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let f = tc.get("function").cloned().unwrap_or(Value::Null);
            let name = f
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string();
            let arguments = f
                .get("arguments")
                .and_then(|x| x.as_str())
                .unwrap_or("{}")
                .to_string();
            if id.is_empty() || name.is_empty() {
                continue;
            }
            tool_calls.push(CanonicalToolCall {
                id,
                name,
                arguments,
            });
        }
    }

    let finish_reason = choice
        .get("finish_reason")
        .and_then(|c| c.as_str())
        .map(FinishReason::from_str_lossy)
        .unwrap_or(FinishReason::Stop);

    let mut extra: BTreeMap<String, Value> = BTreeMap::new();
    if let Some(rc) = message.get(extra_reasoning_field) {
        extra.insert(extra_reasoning_field.into(), rc.clone());
    }

    Ok(CanonicalResponse {
        text,
        tool_calls,
        finish_reason,
        usage: parse_usage(v.get("usage")),
        extra,
    })
}

// ============================================================================
// §6 USAGE PARSING
// ============================================================================

/// Shared usage parser: prompt/completion + reasoning + cache shapes
/// (nested `*_details` plus DeepSeek's flat `prompt_cache_*` fields).
pub fn parse_usage(u: Option<&Value>) -> CanonicalUsage {
    let Some(u) = u else {
        return CanonicalUsage::empty();
    };
    CanonicalUsage {
        input_tokens: u.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0),
        output_tokens: u
            .get("completion_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        reasoning_tokens: u
            .pointer("/completion_tokens_details/reasoning_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        cached_input_tokens: u
            .pointer("/prompt_tokens_details/cached_tokens")
            .and_then(Value::as_u64)
            .or_else(|| u.get("prompt_cache_hit_tokens").and_then(Value::as_u64))
            .unwrap_or(0),
        cache_write_tokens: u
            .get("prompt_cache_miss_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    }
}

// ============================================================================
// §7 HTTP CLASSIFICATION
// ============================================================================

/// 429 / 5xx are retriable; every other 4xx is fatal.
pub fn classify_http(status: u16, body: String) -> FabricError {
    if status == 429 || (500..600).contains(&status) {
        FabricError::retriable(status, body)
    } else {
        FabricError::client(status, body)
    }
}

// ============================================================================
// §8 SHARED SSE STREAMING LOOP
// ============================================================================

/// How the request authenticates.
///
/// NOTE: no `Debug` derive on purpose — the variants carry key material
/// and a derived impl would print it into logs/crash reports. The manual
/// impl below prints only the auth *kind*.
#[derive(Clone)]
pub enum Auth {
    /// Always send `Authorization: Bearer <key>`.
    Bearer(String),
    /// Send bearer only when the key is non-empty (loopback-tolerant
    /// compat gateways).
    BearerIfPresent(String),
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // BUGFIX: never print key material. Covered by
        // `the_auth_debug_never_prints_key_material`.
        match self {
            Self::Bearer(_) => write!(f, "Bearer(<redacted>)"),
            Self::BearerIfPresent(_) => write!(f, "BearerIfPresent(<redacted>)"),
        }
    }
}

impl Auth {
    fn apply(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match self {
            Self::Bearer(k) => builder.bearer_auth(k),
            Self::BearerIfPresent(k) => {
                if k.trim().is_empty() {
                    builder
                } else {
                    builder.bearer_auth(k)
                }
            }
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Bearer(_) => "bearer",
            Self::BearerIfPresent(_) => "bearer_if_present",
        }
    }
}

/// Run one SSE streaming request. Shared by both adapters.
/// `reasoning_field` names the delta field forwarded as
/// `ReasoningDelta` (`reasoning_content` on both transports today).
pub fn stream_once(
    client: reqwest::Client,
    url: String,
    auth: Auth,
    body: Value,
    reasoning_field: &'static str,
) -> ModelAdapterStream {
    let stream = async_stream::try_stream! {
        let resp = auth
            .apply(
                client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Accept", "text/event-stream")
                    .json(&body),
            )
            .send()
            .await
            .map_err(|e| FabricError::Transport { reason: e.to_string() })?;

        let status = resp.status();
        let mut bytes = resp.bytes_stream();

        if !status.is_success() {
            let code = status.as_u16();
            let mut err_body = Vec::new();
            while let Some(chunk_res) = bytes.next().await {
                let chunk = chunk_res
                    .map_err(|e| FabricError::StreamInterrupted {
                        reason: e.to_string(),
                    })?;
                err_body.extend_from_slice(&chunk);
            }
            let text = String::from_utf8_lossy(&err_body).into_owned();
            Err(classify_http(code, text))?;
        }

        let mut sse = SseParser::new();
        let mut acc = ToolCallAccumulator::new();
        let mut saw_done = false;
        let mut text_bytes: usize = 0;
        let mut tool_arg_bytes: usize = 0;

        while let Some(chunk_res) = bytes.next().await {
            let chunk = chunk_res
                .map_err(|e| FabricError::StreamInterrupted { reason: e.to_string() })?;
            for ev in sse.push(&chunk) {
                let Some(v) = parse_json(&ev) else { continue };

                if let Some(err) = v.get("error") {
                    let msg = err
                        .get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("")
                        .to_string();
                    Err(FabricError::StreamInterrupted { reason: msg })?;
                }

                if let Some(usage) = v.get("usage") {
                    if !usage.is_null() {
                        yield CanonicalStreamChunk::Usage { usage: parse_usage(Some(usage)) };
                    }
                }

                let Some(choice) = v.pointer("/choices/0") else { continue };
                let delta = choice.get("delta").cloned().unwrap_or(Value::Null);

                if let Some(r) = delta.get(reasoning_field).and_then(|c| c.as_str()) {
                    if !r.is_empty() {
                        yield CanonicalStreamChunk::ReasoningDelta { text: r.to_string() };
                    }
                }

                if let Some(text) = delta.get("content").and_then(|c| c.as_str()) {
                    if !text.is_empty() {
                        if text_bytes.saturating_add(text.len()) > MAX_STREAM_TEXT_BYTES {
                            Err(FabricError::Bounded {
                                reason: format!(
                                    "stream text exceeded {MAX_STREAM_TEXT_BYTES} bytes"
                                ),
                            })?;
                        }
                        text_bytes = text_bytes.saturating_add(text.len());
                        yield CanonicalStreamChunk::TextDelta { text: text.to_string() };
                    }
                }

                if let Some(tcs) = delta.get("tool_calls").and_then(|c| c.as_array()) {
                    for tc in tcs {
                        let idx = u32::try_from(tc
                            .get("index")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)).unwrap_or(u32::MAX);
                        let id = tc
                            .get("id")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        let name = tc
                            .pointer("/function/name")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        let args = tc
                            .pointer("/function/arguments")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();

                        if !id.is_empty() || !name.is_empty() {
                            acc.start(idx, id.clone(), name.clone());
                            yield CanonicalStreamChunk::ToolCallStart { id, name };
                        }
                        if !args.is_empty() {
                            if tool_arg_bytes.saturating_add(args.len()) > MAX_TOOL_ARGS_BYTES {
                                Err(FabricError::Bounded {
                                    reason: format!(
                                        "tool-call arguments exceeded {MAX_TOOL_ARGS_BYTES} bytes"
                                    ),
                                })?;
                            }
                            tool_arg_bytes = tool_arg_bytes.saturating_add(args.len());
                            acc.append_arguments(idx, &args);
                            yield CanonicalStreamChunk::ToolCallDelta {
                                index: idx,
                                arguments_delta: args,
                            };
                        }
                    }
                }

                if let Some(fr) = choice.get("finish_reason").and_then(|x| x.as_str()) {
                    if !fr.is_empty() {
                        saw_done = true;
                        yield CanonicalStreamChunk::Done {
                            finish_reason: FinishReason::from_str_lossy(fr),
                        };
                    }
                }
            }
        }

        // If the server closed without a finish_reason, emit a Done
        // so downstream code always sees exactly one.
        if !saw_done {
            yield CanonicalStreamChunk::Done { finish_reason: FinishReason::Stop };
        }

        // BUGFIX: over-capacity fragments are dropped inside the
        // accumulator; without this warn a truncated tool call would
        // pass silently (same precedent as the legacy accumulator's
        // too_many warning). (UNVERIFIED.)
        if acc.dropped() > 0 {
            warn!(
                "tool-call stream dropped {} fragment(s) over capacity bounds; calls may be truncated",
                acc.dropped()
            );
        }
        let _ = acc.finish();
        let _ = auth.label();
    };

    Box::pin(stream)
}

// ============================================================================
// §9 URL VALIDATION HELPERS
// ============================================================================

/// Validate a base URL without opening a socket.
/// `http(s)://` only, no whitespace, no embedded credentials.
pub fn normalize_base_url(url: String, max_bytes: usize) -> anyhow::Result<String> {
    if url.len() > max_bytes {
        return Err(anyhow::anyhow!("base url exceeds cap"));
    }
    let trimmed = url.trim().to_string();
    if trimmed.is_empty() {
        return Err(anyhow::anyhow!("base url must be non-empty"));
    }
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains(' ') {
        return Err(anyhow::anyhow!("base url contains whitespace"));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(anyhow::anyhow!(
            "base url must start with http:// or https://"
        ));
    }
    if let Some(scheme_end) = trimmed.find("://") {
        let after = trimmed.get(scheme_end + 3..).unwrap_or_default();
        if let Some(slash) = after.find('/') {
            if after.get(..slash).unwrap_or_default().contains('@') {
                return Err(anyhow::anyhow!("base url must not embed credentials"));
            }
        } else if after.contains('@') {
            return Err(anyhow::anyhow!("base url must not embed credentials"));
        }
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// True for loopback hosts where an empty key means local models.
pub fn is_loopback(base_url: &str) -> bool {
    let lower = base_url.to_ascii_lowercase();
    lower.contains("://localhost")
        || lower.contains("://127.0.0.1")
        || lower.contains("://[::1]")
        || lower.contains("://0.0.0.0")
}

/// Join a base URL and a chat path (`/chat/completions`).
pub fn join_url(base: &str, path: &str) -> String {
    format!("{}{}", base.trim_end_matches('/'), path)
}

// ============================================================================
// §10 SECRET GATE (pre-cloud-call)
//
// Fail-closed secret backstop shared by the real adapters: scan the
// outbound request text for blocking secret findings BEFORE any
// transport sends it. The routing layer (`required_data_class`)
// steers secret content to local models; this gate is the last
// line for content that reaches a cloud transport anyway.
//
// * Scans message text parts, tool-result content, tool-call names +
//   arguments, and media URLs. Base64 blobs are skipped (entropy
//   noise, not exfiltratable text).
// * Bounded: at most `MAX_GATE_TEXT_BYTES` are scanned; anything
//   beyond refuses (cannot prove clean what was not scanned).
// * Refusal is `InvalidRequest`: a contract error, non-retriable,
//   never failover (failing over would resend the secret to
//   another provider). The reason carries counts + rule ids only;
//   `Finding` fields are redaction-safe by invariant, and the raw
//   secret never enters any string here.
// * Mock/test transports MUST NOT call this (unit fixtures use
//   synthetic secrets constantly).
// ============================================================================

/// Maximum request text scanned by the secret gate (256 KiB).
pub const MAX_GATE_TEXT_BYTES: usize = 256 * 1024;

/// Refuse a cloud-bound request whose text carries blocking secrets.
pub fn refuse_secret_request(request: &CanonicalRequest) -> FabricResult<()> {
    // Byte slices must land on UTF-8 boundaries.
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
    let mut text = String::new();
    let mut truncated = false;
    for m in &request.messages {
        for p in &m.parts {
            // Every field is followed by a newline. That is load-bearing,
            // not cosmetic: `secret_scan` anchors prefix rules on a word
            // boundary (`is_word_char` = alphanumeric or `_`), so two
            // adjacent fields pasted together ("run" + "sk-ant-...")
            // form ONE token and the real secret is then MISSED. The
            // same splice can also fabricate a match across the seam
            // that is not in the request at all. Fixed 17.10.2026 in
            // `llm::refuse_secret_request`; this is the same defect in
            // the canonical assembly.
            match p {
                ContentPart::Text { text: t } => {
                    push_capped(&mut text, &mut truncated, t);
                    push_capped(&mut text, &mut truncated, "\n");
                }
                ContentPart::ToolResult { content, .. } => {
                    push_capped(&mut text, &mut truncated, content);
                    push_capped(&mut text, &mut truncated, "\n");
                }
                ContentPart::Image { url: Some(u), .. } => {
                    push_capped(&mut text, &mut truncated, u);
                    push_capped(&mut text, &mut truncated, "\n");
                }
                ContentPart::Video { url: Some(u), .. } => {
                    push_capped(&mut text, &mut truncated, u);
                    push_capped(&mut text, &mut truncated, "\n");
                }
                ContentPart::Image { .. }
                | ContentPart::Audio { .. }
                | ContentPart::Video { .. } => {}
            }
        }
        for c in &m.tool_calls {
            push_capped(&mut text, &mut truncated, &c.name);
            push_capped(&mut text, &mut truncated, "\n");
            push_capped(&mut text, &mut truncated, &c.arguments);
            push_capped(&mut text, &mut truncated, "\n");
        }
    }
    if truncated {
        return Err(FabricError::InvalidRequest {
            reason: "refusing cloud call: request text exceeds secret-gate scan cap".into(),
        });
    }
    secret_gate_decision(&text).map_err(|reason| FabricError::InvalidRequest { reason })
}

/// The decision half of the secret gate: scan outbound request text
/// and return the refusal reason, or `Ok(())` when it is clean.
///
/// Split out of [`refuse_secret_request`] so that the canonical
/// transport in `crate::llm` can apply the *same* rule to its own
/// message type. Before this split the gate lived only inside the
/// fabric adapters, and `crate::llm::stream_chat_json_opts` — the path
/// every `Agent::run` actually takes — never called it, so the
/// documented mitigation "in all real adapter send paths" was false
/// for the agent. One decision function, no second copy of the rule.
///
/// The refusal reason carries counts and rule ids only; the raw
/// secret never enters the returned string (`Finding` is
/// redaction-safe by invariant).
pub fn secret_gate_decision(text: &str) -> Result<(), String> {
    let report = secret_scan::scan(text);
    if !report.has_blocking_findings() {
        return Ok(());
    }
    let mut rules: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
    rules.sort_unstable();
    rules.dedup();
    Err(format!(
        "refusing cloud call: {} blocking secret finding(s) (rules: {})",
        report.findings.len(),
        rules.join(",")
    ))
}

// ============================================================================
// §11 TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::model_fabric::descriptor::{
        CostProfile, DataClass, LatencyClass, LatencyProfile, ModelDescriptor, ModelId, ProviderId,
        ReliabilityProfile,
    };

    /// The auth header carries the key. Its `Debug` must not.
    ///
    /// The claim this pins was a BUGFIX marked UNVERIFIED: an auth
    /// header reached a log line through `{:?}`, and the key went with
    /// it. A `Debug` of an `Auth` is now redacted, and this test is what
    /// keeps it that way.
    #[test]
    fn the_auth_debug_never_prints_key_material() {
        let secret = "sk-do-not-log-this-key";
        for auth in [
            Auth::Bearer(secret.to_string()),
            Auth::BearerIfPresent(secret.to_string()),
        ] {
            let rendered = format!("{auth:?}");
            assert!(
                !rendered.contains(secret),
                "key material leaked: {rendered}"
            );
            assert!(rendered.contains("redacted"), "{rendered}");
        }
    }

    fn descriptor_with(caps: Vec<Capability>) -> ModelDescriptor {
        ModelDescriptor {
            id: ModelId::new("test-model"),
            provider: ProviderId::new("test"),
            display_name: "Test".into(),
            context_window: 32_000,
            max_output: 8_000,
            capabilities: caps,
            reasoning_levels: vec![ReasoningLevel::None, ReasoningLevel::Low],
            accepts_images: false,
            accepts_audio: false,
            accepts_video: false,
            cost: CostProfile::flat(1_000, 3_000),
            latency: LatencyProfile::new(200, 600, 1_500, LatencyClass::Fast),
            reliability: ReliabilityProfile::unknown(),
            coding_score: 0.5,
            reasoning_score: 0.5,
            security_score: 0.5,
            max_data_class: DataClass::Internal,
            notes: String::new(),
        }
    }

    fn reasoning_descriptor() -> ModelDescriptor {
        descriptor_with(vec![
            Capability::Text,
            Capability::Tools,
            Capability::DeepReasoning,
            Capability::Streaming,
        ])
    }

    fn plain_descriptor() -> ModelDescriptor {
        descriptor_with(vec![
            Capability::Text,
            Capability::Tools,
            Capability::Streaming,
        ])
    }

    #[test]
    fn deepseek_mapping_sends_low_for_none() {
        let d = reasoning_descriptor();
        let req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        let body = build_chat_body(&d, &req, true, &BodyOptions::deepseek());
        assert_eq!(body["reasoning_effort"], "low");
    }

    #[test]
    fn compat_mapping_omits_knob_for_none() {
        let d = reasoning_descriptor();
        let req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        let body = build_chat_body(&d, &req, true, &BodyOptions::compat("spark"));
        assert!(body.get("reasoning_effort").is_none());
    }

    #[test]
    fn compat_mapping_sends_medium_for_balanced() {
        let d = reasoning_descriptor();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.reasoning = ReasoningLevel::Balanced;
        let body = build_chat_body(&d, &req, true, &BodyOptions::compat("spark"));
        assert_eq!(body["reasoning_effort"], "medium");
    }

    #[test]
    fn no_knob_without_capability() {
        let d = plain_descriptor();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.reasoning = ReasoningLevel::Maximum;
        for opts in [BodyOptions::deepseek(), BodyOptions::compat("x")] {
            let body = build_chat_body(&d, &req, true, &opts);
            assert!(body.get("reasoning_effort").is_none());
        }
    }

    #[test]
    fn body_bounds_tools_and_stops() {
        let d = plain_descriptor();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("hi")]);
        for i in 0..(MAX_TOOLS_PER_REQUEST + 10) {
            req.tools.push(CanonicalTool::new(
                format!("t{i}"),
                "d",
                serde_json::json!({"type": "object"}),
            ));
        }
        for i in 0..20 {
            req.stop.push(format!("s{i}"));
        }
        let body = build_chat_body(&d, &req, false, &BodyOptions::compat("x"));
        assert_eq!(
            body["tools"].as_array().map(|v| v.len()).unwrap_or(0),
            MAX_TOOLS_PER_REQUEST
        );
        assert_eq!(
            body["stop"].as_array().map(|v| v.len()).unwrap_or(0),
            MAX_STOP_SEQUENCES
        );
    }

    #[test]
    fn body_clamps_temperature_and_top_p() {
        let d = plain_descriptor();
        let mut req = CanonicalRequest::new(vec![CanonicalMessage::user("x")]);
        req.temperature = Some(99.0);
        req.top_p = Some(99.0);
        let body = build_chat_body(&d, &req, false, &BodyOptions::compat("x"));
        assert_eq!(body["temperature"], 2.0);
        assert_eq!(body["top_p"], 1.0);
    }

    #[test]
    fn messages_render_tool_results() {
        let m = CanonicalMessage::tool_result("call_1", "ok", false);
        let v = build_messages(&[m], "p");
        assert_eq!(v[0]["role"], "tool");
        assert_eq!(v[0]["tool_call_id"], "call_1");
    }

    #[test]
    fn multimodal_note_names_provider() {
        let mut m = CanonicalMessage::user("see");
        m.parts.push(ContentPart::Image {
            mime_type: "image/png".into(),
            data_b64: Some("AAAA".into()),
            url: None,
        });
        let v = build_messages(&[m], "spark-note");
        let content = v[0]["content"].as_str().unwrap_or("");
        assert!(content.contains("spark-note"));
        assert!(content.contains("dropped"));
    }

    #[test]
    fn parse_response_round_trips() {
        let v = serde_json::json!({
            "choices": [{
                "message": {
                    "content": "hello",
                    "reasoning_content": "steps",
                    "tool_calls": [{
                        "id": "c1",
                        "type": "function",
                        "function": {"name": "read_file", "arguments": "{}"}
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": 3, "completion_tokens": 7}
        });
        let r = parse_response(&v, "reasoning_content").expect("parses");
        assert_eq!(r.text, "hello");
        assert_eq!(r.tool_calls.len(), 1);
        assert_eq!(r.finish_reason, FinishReason::ToolCalls);
        assert!(r.extra.contains_key("reasoning_content"));
        assert_eq!(r.usage.input_tokens, 3);
    }

    #[test]
    fn parse_response_missing_choices_fails() {
        assert!(parse_response(&serde_json::json!({}), "reasoning_content").is_err());
    }

    #[test]
    fn usage_covers_flat_cache_fields() {
        let u = serde_json::json!({
            "prompt_tokens": 10,
            "completion_tokens": 4,
            "prompt_cache_hit_tokens": 6,
            "prompt_cache_miss_tokens": 4,
        });
        let p = parse_usage(Some(&u));
        assert_eq!(p.cached_input_tokens, 6);
        assert_eq!(p.cache_write_tokens, 4);
    }

    #[test]
    fn classify_splits_retriable_and_fatal() {
        assert!(classify_http(429, "slow".into()).is_retriable());
        assert!(classify_http(503, "busy".into()).is_retriable());
        assert!(classify_http(400, "bad".into()).is_fatal());
        assert!(classify_http(401, "auth".into()).is_fatal());
    }

    #[test]
    fn url_validation_rejects_credentials_and_non_http() {
        assert!(normalize_base_url("https://u:p@h/v1".into(), 2048).is_err());
        assert!(normalize_base_url("ftp://h/v1".into(), 2048).is_err());
        assert!(
            normalize_base_url("https://api.example.com/v1/".into(), 2048)
                .expect("ok")
                .ends_with("/v1")
        );
        assert!(is_loopback("http://127.0.0.1:11434/v1"));
        assert!(!is_loopback("https://api.example.com/v1"));
        assert_eq!(
            join_url("https://h/v1/", "/chat/completions"),
            "https://h/v1/chat/completions"
        );
    }

    #[test]
    fn secret_gate_passes_clean_request() {
        let req = CanonicalRequest::new(vec![CanonicalMessage::user("Summarize this function.")]);
        assert!(refuse_secret_request(&req).is_ok());
    }

    #[test]
    fn secret_gate_refuses_known_secret() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let req = CanonicalRequest::new(vec![CanonicalMessage::user(format!(
            "deploy with key {secret} now"
        ))]);
        let err = refuse_secret_request(&req).expect_err("gate must refuse");
        assert!(
            matches!(err, FabricError::InvalidRequest { .. }),
            "refusal must be a contract error, never retriable"
        );
        assert!(!err.is_retriable(), "secret refusal must abort, not retry");
        let msg = err.to_string();
        assert!(
            !msg.contains(secret),
            "refusal reason must never echo the secret"
        );
        assert!(msg.contains("blocking secret finding"), "reason: {msg}");
    }

    #[test]
    fn secret_gate_scans_tool_results_and_call_args() {
        let hit = CanonicalMessage {
            role: CanonicalRole::Assistant,
            parts: vec![ContentPart::ToolResult {
                tool_call_id: "1".into(),
                content: "key AKIAIOSFODNN7EXAMPLE here".into(),
                is_error: false,
            }],
            tool_calls: Vec::new(),
            tool_call_id: None,
            extra: Default::default(),
        };
        let req = CanonicalRequest::new(vec![hit]);
        assert!(refuse_secret_request(&req).is_err());
        let call = CanonicalToolCall::new("1", "run", "{\"key\": \"AKIAIOSFODNN7EXAMPLE\"}");
        let req2 = CanonicalRequest::new(vec![CanonicalMessage::assistant_with_tools(
            "go",
            vec![call],
        )]);
        assert!(refuse_secret_request(&req2).is_err());
    }

    #[test]
    fn secret_gate_refuses_oversize_text() {
        let big = "x".repeat(MAX_GATE_TEXT_BYTES + 1);
        let req = CanonicalRequest::new(vec![CanonicalMessage::user(big)]);
        let err = refuse_secret_request(&req).expect_err("over-cap must refuse");
        assert!(err.to_string().contains("scan cap"));
    }
}
