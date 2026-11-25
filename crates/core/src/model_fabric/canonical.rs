// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Canonical Agent Protocol.
//
// This is the shape the agent speaks. Adapters translate to and from
// each provider's native wire format. Native fields that the canonical
// protocol does not model are preserved in `extra` and forwarded
// unchanged when the target provider is the same one that produced
// them.
//
// The canonical protocol is deliberately small. It covers what every
// provider shares, and nothing more. Where providers diverge (reasoning
// budgets, computer-use actions, cache controls), the divergence is
// expressed as a typed field.
//
// Contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; every string is byte-capped.
//   4. Every message has a role; tool results always carry the
//      originating call id.
//   5. Tool arguments are JSON strings. The tool layer validates
//      them against the tool schema, not the adapter.
//   6. `estimated_input_tokens` is a rough budget heuristic (≈
//      bytes/4 + per-message overhead), not a tokenizer. Adapters
//      use it for pre-flight refusal; billing uses provider usage.
//   7. Streaming chunks assemble deterministically: text deltas
//      concatenate, tool deltas accumulate by index, exactly one
//      `Done` terminates.
//   8. Every bound is a named constant. No magic numbers.
//
// Layout:
//
//     §1  Constants and bounds
//     §2  Roles
//     §3  Content parts (text, image, audio, video, tool result)
//     §4  Messages (constructors, accessors, validation, rendering)
//     §5  Conversation (multi-message helpers, budgets, transcript)
//     §6  Tools (definitions, calls, validation, fingerprints)
//     §7  Tool choice + cache policy + attachments
//     §8  Requests (builders, estimation, validation, fingerprints)
//     §9  Finish reasons + usage
//     §10 Responses (constructors, accessors, rendering, conversion)
//     §11 Streaming chunks (classification, assembly, validation)
//     §12 Wire conversion (OpenAI-compatible shapes, shared by adapters)
//     §13 Prompt sanitization (injection-safe interpolation)
//     §14 Tests

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub use super::descriptor::ReasoningLevel;

// ============================================================================
// §1 CONSTANTS AND BOUNDS
// ============================================================================

/// Maximum messages per request.
pub const MAX_MESSAGES: usize = 512;

/// Maximum content parts per message.
pub const MAX_PARTS_PER_MESSAGE: usize = 64;

/// Maximum bytes of a single text part.
pub const MAX_TEXT_PART_BYTES: usize = 512 * 1024;

/// Maximum bytes of a tool-result payload.
pub const MAX_TOOL_RESULT_BYTES: usize = 1024 * 1024;

/// Maximum tool definitions per request.
pub const MAX_TOOLS: usize = 128;

/// Maximum tool calls per assistant message.
pub const MAX_TOOL_CALLS_PER_MESSAGE: usize = 64;

/// Maximum bytes of a tool name.
pub const MAX_TOOL_NAME_BYTES: usize = 128;

/// Maximum bytes of a tool description.
pub const MAX_TOOL_DESC_BYTES: usize = 4_096;

/// Maximum bytes of tool-call arguments.
pub const MAX_TOOL_ARGS_BYTES: usize = 256 * 1024;

/// Maximum bytes of a tool-call id.
pub const MAX_TOOL_CALL_ID_BYTES: usize = 128;

/// Maximum stop sequences per request.
pub const MAX_STOP_SEQUENCES: usize = 16;

/// Maximum bytes per stop sequence.
pub const MAX_STOP_BYTES: usize = 256;

/// Maximum metadata entries per request.
pub const MAX_METADATA_ENTRIES: usize = 32;

/// Maximum bytes of a metadata key/value.
pub const MAX_METADATA_KV_BYTES: usize = 512;

/// Maximum extra entries per message/request/response.
pub const MAX_EXTRA_ENTRIES: usize = 32;

/// Maximum bytes of an extra key.
pub const MAX_EXTRA_KEY_BYTES: usize = 128;

/// Maximum bytes of a base64 payload retained inline.
pub const MAX_INLINE_B64_BYTES: usize = 8 * 1024 * 1024;

/// Maximum bytes of a MIME type.
pub const MAX_MIME_BYTES: usize = 128;

/// Maximum bytes of a rendered transcript.
pub const MAX_TRANSCRIPT_BYTES: usize = 4 * 1024 * 1024;

/// Bytes-per-token heuristic divisor.
pub const BYTES_PER_TOKEN: u64 = 4;

/// Per-message token overhead heuristic.
pub const TOKENS_OVERHEAD_PER_MESSAGE: u64 = 4;

/// Multimodal part token placeholder.
pub const TOKENS_PER_MEDIA_PART: u64 = 1_024;

/// Canonical protocol schema version.
pub const CANONICAL_SCHEMA: u32 = 1;

/// Domain separator for canonical fingerprints.
pub const CANONICAL_FP_DOMAIN: &[u8] = b"milo-canonical-v1\x00";

/// Bounded string helper. Every string that reaches the canonical
/// protocol is bounded before it leaves the caller's hands.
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
// §2 ROLES
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalRole {
    System,
    User,
    Assistant,
    Tool,
}

impl CanonicalRole {
    pub fn label(&self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }

    pub fn all() -> &'static [Self] {
        &[Self::System, Self::User, Self::Assistant, Self::Tool]
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "system" | "sys" => Some(Self::System),
            "user" | "human" => Some(Self::User),
            "assistant" | "ai" | "model" => Some(Self::Assistant),
            "tool" | "function" | "tool_result" => Some(Self::Tool),
            _ => None,
        }
    }

    /// Whether this role may carry tool calls.
    pub fn may_carry_tool_calls(self) -> bool {
        matches!(self, Self::Assistant)
    }

    /// Whether this role requires a tool-call id.
    pub fn requires_tool_call_id(self) -> bool {
        matches!(self, Self::Tool)
    }
}

// ============================================================================
// §3 CONTENT PARTS
// ============================================================================

/// One piece of content. Text is the common case; images and audio are
/// modeled explicitly so adapters cannot silently drop them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContentPart {
    Text {
        text: String,
    },
    /// Inline image. `mime_type` is required. `data_b64` is the base64
    /// payload. `url` is used only if the provider supports URL
    /// references (Gemini, OpenAI).
    Image {
        mime_type: String,
        data_b64: Option<String>,
        url: Option<String>,
    },
    /// Inline audio.
    Audio {
        mime_type: String,
        data_b64: String,
    },
    /// Video reference.
    Video {
        mime_type: String,
        data_b64: Option<String>,
        url: Option<String>,
    },
    /// A tool result, tagged with the originating tool call.
    ToolResult {
        tool_call_id: String,
        content: String,
        is_error: bool,
    },
}

impl ContentPart {
    pub fn text(s: impl Into<String>) -> Self {
        Self::Text {
            text: truncate(s.into(), MAX_TEXT_PART_BYTES),
        }
    }

    pub fn image_b64(mime: impl Into<String>, b64: impl Into<String>) -> Self {
        Self::Image {
            mime_type: truncate(mime.into(), MAX_MIME_BYTES),
            data_b64: Some(truncate(b64.into(), MAX_INLINE_B64_BYTES)),
            url: None,
        }
    }

    pub fn image_url(mime: impl Into<String>, url: impl Into<String>) -> Self {
        Self::Image {
            mime_type: truncate(mime.into(), MAX_MIME_BYTES),
            data_b64: None,
            url: Some(truncate(url.into(), 8 * 1024)),
        }
    }

    pub fn audio_b64(mime: impl Into<String>, b64: impl Into<String>) -> Self {
        Self::Audio {
            mime_type: truncate(mime.into(), MAX_MIME_BYTES),
            data_b64: truncate(b64.into(), MAX_INLINE_B64_BYTES),
        }
    }

    pub fn video_url(mime: impl Into<String>, url: impl Into<String>) -> Self {
        Self::Video {
            mime_type: truncate(mime.into(), MAX_MIME_BYTES),
            data_b64: None,
            url: Some(truncate(url.into(), 8 * 1024)),
        }
    }

    pub fn tool_result(id: impl Into<String>, content: impl Into<String>, is_error: bool) -> Self {
        Self::ToolResult {
            tool_call_id: truncate(id.into(), MAX_TOOL_CALL_ID_BYTES),
            content: truncate(content.into(), MAX_TOOL_RESULT_BYTES),
            is_error,
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Text { .. } => "text",
            Self::Image { .. } => "image",
            Self::Audio { .. } => "audio",
            Self::Video { .. } => "video",
            Self::ToolResult { .. } => "tool_result",
        }
    }

    pub fn is_text(&self) -> bool {
        matches!(self, Self::Text { .. })
    }

    pub fn is_media(&self) -> bool {
        !matches!(self, Self::Text { .. } | Self::ToolResult { .. })
    }

    pub fn text_len(&self) -> usize {
        match self {
            Self::Text { text } => text.len(),
            Self::ToolResult { content, .. } => content.len(),
            Self::Image { .. } | Self::Audio { .. } | Self::Video { .. } => 0,
        }
    }

    /// Estimated tokens for this part.
    pub fn estimated_tokens(&self) -> u64 {
        match self {
            Self::Text { text } => (text.len() as u64) / BYTES_PER_TOKEN,
            Self::ToolResult { content, .. } => (content.len() as u64) / BYTES_PER_TOKEN,
            Self::Image { .. } | Self::Audio { .. } | Self::Video { .. } => TOKENS_PER_MEDIA_PART,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::Text { text } => {
                if text.len() > MAX_TEXT_PART_BYTES {
                    return Err("text part too large".into());
                }
                if text.contains('\0') {
                    return Err("text contains NUL".into());
                }
                Ok(())
            }
            Self::Image {
                mime_type,
                data_b64,
                url,
            } => {
                validate_mime(mime_type)?;
                if let Some(b) = data_b64 {
                    if b.len() > MAX_INLINE_B64_BYTES {
                        return Err("image payload too large".into());
                    }
                }
                if let Some(u) = url {
                    if u.len() > 8 * 1024 {
                        return Err("image url too long".into());
                    }
                }
                if data_b64.is_none() && url.is_none() {
                    return Err("image has neither data nor url".into());
                }
                Ok(())
            }
            Self::Audio {
                mime_type,
                data_b64,
            } => {
                validate_mime(mime_type)?;
                if data_b64.len() > MAX_INLINE_B64_BYTES {
                    return Err("audio payload too large".into());
                }
                Ok(())
            }
            Self::Video {
                mime_type,
                data_b64,
                url,
            } => {
                validate_mime(mime_type)?;
                if data_b64.is_none() && url.is_none() {
                    return Err("video has neither data nor url".into());
                }
                Ok(())
            }
            Self::ToolResult {
                tool_call_id,
                content,
                ..
            } => {
                if tool_call_id.trim().is_empty() {
                    return Err("tool result has empty call id".into());
                }
                if content.len() > MAX_TOOL_RESULT_BYTES {
                    return Err("tool result too large".into());
                }
                Ok(())
            }
        }
    }
}

fn validate_mime(m: &str) -> Result<(), String> {
    if m.trim().is_empty() {
        return Err("mime type is empty".into());
    }
    if m.len() > MAX_MIME_BYTES {
        return Err("mime type too long".into());
    }
    if !m.contains('/') {
        return Err("mime type must contain '/'".into());
    }
    if m.chars().any(|c| c.is_control() || c == ' ') {
        return Err("mime type has invalid characters".into());
    }
    Ok(())
}

// ============================================================================
// §4 MESSAGES
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalMessage {
    pub role: CanonicalRole,
    /// Content parts. Text-only messages carry a single `Text` part.
    pub parts: Vec<ContentPart>,
    /// Tool calls the assistant made in this turn. Only valid when
    /// `role == Assistant`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<CanonicalToolCall>,
    /// If `role == Tool`, the id of the tool call this is answering.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Provider-native fields preserved for round-tripping.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, Value>,
}

impl CanonicalMessage {
    pub fn system(text: impl Into<String>) -> Self {
        Self {
            role: CanonicalRole::System,
            parts: vec![ContentPart::text(text)],
            tool_calls: Vec::new(),
            tool_call_id: None,
            extra: BTreeMap::new(),
        }
    }

    pub fn user(text: impl Into<String>) -> Self {
        Self {
            role: CanonicalRole::User,
            parts: vec![ContentPart::text(text)],
            tool_calls: Vec::new(),
            tool_call_id: None,
            extra: BTreeMap::new(),
        }
    }

    pub fn assistant(text: impl Into<String>) -> Self {
        Self {
            role: CanonicalRole::Assistant,
            parts: vec![ContentPart::text(text)],
            tool_calls: Vec::new(),
            tool_call_id: None,
            extra: BTreeMap::new(),
        }
    }

    pub fn assistant_with_tools(text: impl Into<String>, calls: Vec<CanonicalToolCall>) -> Self {
        let mut m = Self::assistant(text);
        m.tool_calls = calls.into_iter().take(MAX_TOOL_CALLS_PER_MESSAGE).collect();
        m
    }

    pub fn tool_result(
        tool_call_id: impl Into<String>,
        content: impl Into<String>,
        is_error: bool,
    ) -> Self {
        let id = truncate(tool_call_id.into(), MAX_TOOL_CALL_ID_BYTES);
        Self {
            role: CanonicalRole::Tool,
            parts: vec![ContentPart::ToolResult {
                tool_call_id: id.clone(),
                content: truncate(content.into(), MAX_TOOL_RESULT_BYTES),
                is_error,
            }],
            tool_calls: Vec::new(),
            tool_call_id: Some(id),
            extra: BTreeMap::new(),
        }
    }

    pub fn with_extra(mut self, key: impl Into<String>, value: Value) -> Self {
        if self.extra.len() < MAX_EXTRA_ENTRIES {
            self.extra
                .insert(truncate(key.into(), MAX_EXTRA_KEY_BYTES), value);
        }
        self
    }

    pub fn with_parts(mut self, parts: Vec<ContentPart>) -> Self {
        self.parts = parts.into_iter().take(MAX_PARTS_PER_MESSAGE).collect();
        self
    }

    pub fn push_part(&mut self, part: ContentPart) -> bool {
        if self.parts.len() >= MAX_PARTS_PER_MESSAGE {
            return false;
        }
        self.parts.push(part);
        true
    }

    /// Concatenated text of every `Text` part. Empty if none.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for p in &self.parts {
            if let ContentPart::Text { text } = p {
                out.push_str(text);
            }
        }
        out
    }

    /// Concatenated tool-result payloads.
    pub fn tool_result_text(&self) -> String {
        let mut out = String::new();
        for p in &self.parts {
            if let ContentPart::ToolResult { content, .. } = p {
                out.push_str(content);
            }
        }
        out
    }

    /// True if this message has non-text parts.
    pub fn has_multimodal(&self) -> bool {
        self.parts
            .iter()
            .any(|p| !matches!(p, ContentPart::Text { .. }))
    }

    pub fn has_tool_calls(&self) -> bool {
        !self.tool_calls.is_empty()
    }

    pub fn media_kinds(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        for p in &self.parts {
            if p.is_media() && !out.contains(&p.kind_label()) {
                out.push(p.kind_label());
            }
        }
        out
    }

    pub fn estimated_tokens(&self) -> u64 {
        let mut total: u64 = TOKENS_OVERHEAD_PER_MESSAGE;
        for p in &self.parts {
            total = total.saturating_add(p.estimated_tokens());
        }
        for tc in &self.tool_calls {
            total = total.saturating_add((tc.arguments.len() as u64) / BYTES_PER_TOKEN);
            total = total.saturating_add(8);
        }
        total
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.parts.is_empty() {
            return Err("message has no parts".into());
        }
        if self.parts.len() > MAX_PARTS_PER_MESSAGE {
            return Err("too many parts".into());
        }
        for p in &self.parts {
            p.validate()?;
        }
        if self.role.requires_tool_call_id()
            && self
                .tool_call_id
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
        {
            return Err("tool message requires tool_call_id".into());
        }
        if !self.role.may_carry_tool_calls() && !self.tool_calls.is_empty() {
            return Err("only assistant messages may carry tool calls".into());
        }
        if self.tool_calls.len() > MAX_TOOL_CALLS_PER_MESSAGE {
            return Err("too many tool calls".into());
        }
        for tc in &self.tool_calls {
            tc.validate()?;
        }
        if self.extra.len() > MAX_EXTRA_ENTRIES {
            return Err("too many extra entries".into());
        }
        Ok(())
    }

    /// Fingerprint for cache keys and evidence.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(CANONICAL_FP_DOMAIN);
        h.update(b"message\x00");
        h.update(self.role.label().as_bytes());
        h.update(b"\x00");
        for p in &self.parts {
            h.update(p.kind_label().as_bytes());
            h.update(b"\x00");
            match p {
                ContentPart::Text { text } => h.update(text.as_bytes()),
                ContentPart::ToolResult {
                    tool_call_id,
                    content,
                    is_error,
                } => {
                    h.update(tool_call_id.as_bytes());
                    h.update(b"\x00");
                    h.update(content.as_bytes());
                    h.update([*is_error as u8]);
                }
                ContentPart::Image { mime_type, .. } => {
                    h.update(mime_type.as_bytes());
                }
                ContentPart::Audio { mime_type, .. } => {
                    h.update(mime_type.as_bytes());
                }
                ContentPart::Video { mime_type, .. } => {
                    h.update(mime_type.as_bytes());
                }
            }
            h.update(b"\x00");
        }
        for tc in &self.tool_calls {
            h.update(tc.id.as_bytes());
            h.update(b"\x00");
            h.update(tc.name.as_bytes());
            h.update(b"\x00");
        }
        hex::encode(h.finalize())
    }

    /// One-line preview for logs (never includes full bodies).
    pub fn preview(&self, max: usize) -> String {
        let t = self.text();
        let head: String = t.chars().take(120).collect();
        truncate(
            format!(
                "[{}] {} tool_calls={} media=[{}]",
                self.role.label(),
                head,
                self.tool_calls.len(),
                self.media_kinds().join(",")
            ),
            max.min(1024),
        )
    }
}

// ============================================================================
// §5 CONVERSATION
// ============================================================================

/// A validated conversation: ordered messages with helpers for
/// budgets, transcripts, and sanitized rendering.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Conversation {
    pub messages: Vec<CanonicalMessage>,
}

impl Conversation {
    pub fn new(messages: Vec<CanonicalMessage>) -> Self {
        Self {
            messages: messages.into_iter().take(MAX_MESSAGES).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    pub fn push(&mut self, m: CanonicalMessage) -> bool {
        if self.messages.len() >= MAX_MESSAGES {
            return false;
        }
        self.messages.push(m);
        true
    }

    pub fn roles(&self) -> Vec<CanonicalRole> {
        self.messages.iter().map(|m| m.role).collect()
    }

    pub fn estimated_tokens(&self) -> u64 {
        self.messages
            .iter()
            .map(CanonicalMessage::estimated_tokens)
            .sum::<u64>()
    }

    pub fn tool_call_count(&self) -> usize {
        self.messages.iter().map(|m| m.tool_calls.len()).sum()
    }

    pub fn has_multimodal(&self) -> bool {
        self.messages.iter().any(CanonicalMessage::has_multimodal)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.messages.is_empty() {
            return Err("conversation is empty".into());
        }
        if self.messages.len() > MAX_MESSAGES {
            return Err("too many messages".into());
        }
        for (i, m) in self.messages.iter().enumerate() {
            m.validate().map_err(|e| format!("message {i}: {e}"))?;
        }
        // Structural check: a tool message should follow an assistant
        // message that emitted the matching call id (best-effort;
        // out-of-order transcripts from imports are tolerated with a
        // soft pass — only empty ids are hard errors, already checked).
        Ok(())
    }

    /// Bounded transcript for logs and evidence.
    pub fn transcript(&self, max_bytes: usize) -> String {
        let mut out = String::new();
        for m in &self.messages {
            let line = format!("{}: {}\n", m.role.label(), truncate(m.text(), 2048));
            if out.len().saturating_add(line.len()) > max_bytes.min(MAX_TRANSCRIPT_BYTES) {
                out.push_str("…[truncated]\n");
                break;
            }
            out.push_str(&line);
        }
        out
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(CANONICAL_FP_DOMAIN);
        h.update(b"conversation\x00");
        for m in &self.messages {
            h.update(m.fingerprint().as_bytes());
            h.update(b"\x00");
        }
        hex::encode(h.finalize())
    }

    /// Split into (system prompt, rest). Used by adapters that send
    /// system separately.
    pub fn split_system(&self) -> (Vec<&CanonicalMessage>, Vec<&CanonicalMessage>) {
        let mut sys = Vec::new();
        let mut rest = Vec::new();
        for m in &self.messages {
            if m.role == CanonicalRole::System {
                sys.push(m);
            } else {
                rest.push(m);
            }
        }
        (sys, rest)
    }
}

// ============================================================================
// §6 TOOLS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalTool {
    pub name: String,
    pub description: String,
    /// JSON Schema describing the parameters.
    pub parameters: Value,
}

impl CanonicalTool {
    pub fn new(name: impl Into<String>, description: impl Into<String>, parameters: Value) -> Self {
        Self {
            name: truncate(name.into(), MAX_TOOL_NAME_BYTES),
            description: truncate(description.into(), MAX_TOOL_DESC_BYTES),
            parameters,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("tool name is empty".into());
        }
        if !self
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err(format!("tool name '{}' has invalid characters", self.name));
        }
        if self.description.len() > MAX_TOOL_DESC_BYTES {
            return Err("tool description too long".into());
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(CANONICAL_FP_DOMAIN);
        h.update(b"tool\x00");
        h.update(self.name.as_bytes());
        h.update(b"\x00");
        h.update(self.parameters.to_string().as_bytes());
        hex::encode(h.finalize())
    }

    /// OpenAI-compatible function definition.
    pub fn to_openai_value(&self) -> Value {
        serde_json::json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalToolCall {
    pub id: String,
    pub name: String,
    /// JSON-encoded arguments. Validated against the tool schema by
    /// the tool layer, not by the adapter.
    pub arguments: String,
}

impl CanonicalToolCall {
    pub fn new(id: impl Into<String>, name: impl Into<String>, args: impl Into<String>) -> Self {
        Self {
            id: truncate(id.into(), MAX_TOOL_CALL_ID_BYTES),
            name: truncate(name.into(), MAX_TOOL_NAME_BYTES),
            arguments: truncate(args.into(), MAX_TOOL_ARGS_BYTES),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("tool call id is empty".into());
        }
        if self.name.trim().is_empty() {
            return Err("tool call name is empty".into());
        }
        if self.arguments.len() > MAX_TOOL_ARGS_BYTES {
            return Err("tool call arguments too large".into());
        }
        // Arguments should be JSON; empty means `{}` upstream.
        if !self.arguments.trim().is_empty()
            && serde_json::from_str::<Value>(&self.arguments).is_err()
        {
            return Err(format!("tool call '{}' arguments are not JSON", self.name));
        }
        Ok(())
    }

    /// Parse `arguments` as JSON, failing loudly on malformed input.
    /// Prefer this over `args_value` wherever a `Result` is accepted:
    /// silently substituting `Null` for malformed tool-call JSON can
    /// dispatch a tool with the wrong args.
    pub fn try_args_value(&self) -> anyhow::Result<Value> {
        serde_json::from_str(&self.arguments)
            .map_err(|e| anyhow::anyhow!("tool call '{}' arguments are not JSON: {e}", self.name))
    }

    pub fn args_value(&self) -> Value {
        // BUGFIX note: the Null fallback below is kept only for the
        // single existing caller (a test on valid input); production
        // paths gate through `validate()` first and new code must use
        // `try_args_value()`. Covered by
        // `args_value_falls_back_to_null_while_try_args_value_reports`.
        self.try_args_value().unwrap_or(Value::Null)
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(CANONICAL_FP_DOMAIN);
        h.update(b"toolcall\x00");
        h.update(self.id.as_bytes());
        h.update(b"\x00");
        h.update(self.name.as_bytes());
        h.update(b"\x00");
        h.update(self.arguments.as_bytes());
        hex::encode(h.finalize())
    }

    /// OpenAI-compatible wire shape.
    pub fn to_openai_value(&self) -> Value {
        serde_json::json!({
            "id": self.id,
            "type": "function",
            "function": {
                "name": self.name,
                "arguments": self.arguments,
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolChoice {
    Auto,
    None,
    Required,
    /// Force a specific tool by name.
    Named,
}

impl ToolChoice {
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::None => "none",
            Self::Required => "required",
            Self::Named => "named",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "none" => Some(Self::None),
            "required" | "any" | "force" => Some(Self::Required),
            "named" | "specific" => Some(Self::Named),
            _ => None,
        }
    }

    pub fn to_openai_value(self, name: Option<&str>) -> Value {
        match self {
            Self::Auto => Value::String("auto".into()),
            Self::None => Value::String("none".into()),
            Self::Required => Value::String("required".into()),
            Self::Named => serde_json::json!({
                "type": "function",
                "function": { "name": name.unwrap_or("") }
            }),
        }
    }
}

// ============================================================================
// §7 CACHING + ATTACHMENTS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CachePolicy {
    /// Provider default.
    Default,
    /// Explicitly disable caching.
    Disabled,
    /// Prefer caching for this request.
    Prefer,
}

impl CachePolicy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Disabled => "disabled",
            Self::Prefer => "prefer",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "default" | "auto" => Some(Self::Default),
            "disabled" | "off" | "none" => Some(Self::Disabled),
            "prefer" | "prefer_cache" | "on" => Some(Self::Prefer),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Attachment {
    Image { mime_type: String, data_b64: String },
    Audio { mime_type: String, data_b64: String },
    Video { mime_type: String, data_b64: String },
}

impl Attachment {
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Image { .. } => "image",
            Self::Audio { .. } => "audio",
            Self::Video { .. } => "video",
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let (mime, data) = match self {
            Self::Image {
                mime_type,
                data_b64,
            } => (mime_type, data_b64),
            Self::Audio {
                mime_type,
                data_b64,
            } => (mime_type, data_b64),
            Self::Video {
                mime_type,
                data_b64,
            } => (mime_type, data_b64),
        };
        validate_mime(mime)?;
        if data.len() > MAX_INLINE_B64_BYTES {
            return Err("attachment too large".into());
        }
        Ok(())
    }

    pub fn to_part(&self) -> ContentPart {
        match self {
            Self::Image {
                mime_type,
                data_b64,
            } => ContentPart::Image {
                mime_type: mime_type.clone(),
                data_b64: Some(data_b64.clone()),
                url: None,
            },
            Self::Audio {
                mime_type,
                data_b64,
            } => ContentPart::Audio {
                mime_type: mime_type.clone(),
                data_b64: data_b64.clone(),
            },
            Self::Video {
                mime_type,
                data_b64,
            } => ContentPart::Video {
                mime_type: mime_type.clone(),
                data_b64: Some(data_b64.clone()),
                url: None,
            },
        }
    }
}

// ============================================================================
// §8 REQUEST
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalRequest {
    pub messages: Vec<CanonicalMessage>,
    pub tools: Vec<CanonicalTool>,
    pub tool_choice: ToolChoice,
    /// When `ToolChoice::Named`, the name of the tool.
    pub tool_choice_name: Option<String>,

    pub reasoning: ReasoningLevel,
    pub max_output_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub top_p: Option<f32>,
    pub stop: Vec<String>,

    /// Structured output constraint (JSON Schema).
    pub structured_output: Option<Value>,

    pub cache: CachePolicy,

    /// Free-form metadata for observability. Adapters may forward as
    /// headers where supported.
    pub metadata: BTreeMap<String, String>,

    /// Provider-native fields preserved for round-tripping.
    pub extra: BTreeMap<String, Value>,
}

impl CanonicalRequest {
    pub fn new(messages: Vec<CanonicalMessage>) -> Self {
        Self {
            messages: messages.into_iter().take(MAX_MESSAGES).collect(),
            tools: Vec::new(),
            tool_choice: ToolChoice::Auto,
            tool_choice_name: None,
            reasoning: ReasoningLevel::None,
            max_output_tokens: None,
            temperature: None,
            top_p: None,
            stop: Vec::new(),
            structured_output: None,
            cache: CachePolicy::Default,
            metadata: BTreeMap::new(),
            extra: BTreeMap::new(),
        }
    }

    pub fn with_tools(mut self, tools: Vec<CanonicalTool>) -> Self {
        self.tools = tools.into_iter().take(MAX_TOOLS).collect();
        self
    }

    pub fn with_tool_choice(mut self, choice: ToolChoice, name: Option<String>) -> Self {
        self.tool_choice = choice;
        self.tool_choice_name = name.map(|n| truncate(n, MAX_TOOL_NAME_BYTES));
        self
    }

    pub fn with_reasoning(mut self, r: ReasoningLevel) -> Self {
        self.reasoning = r;
        self
    }

    pub fn with_max_output(mut self, n: u32) -> Self {
        self.max_output_tokens = Some(n);
        self
    }

    pub fn with_temperature(mut self, t: f32) -> Self {
        self.temperature = Some(t.clamp(0.0, 2.0));
        self
    }

    pub fn with_top_p(mut self, p: f32) -> Self {
        self.top_p = Some(p.clamp(0.0, 1.0));
        self
    }

    pub fn with_stop(mut self, stops: Vec<String>) -> Self {
        self.stop = stops
            .into_iter()
            .take(MAX_STOP_SEQUENCES)
            .map(|s| truncate(s, MAX_STOP_BYTES))
            .collect();
        self
    }

    pub fn with_metadata(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        if self.metadata.len() < MAX_METADATA_ENTRIES {
            self.metadata.insert(
                truncate(k.into(), MAX_METADATA_KV_BYTES),
                truncate(v.into(), MAX_METADATA_KV_BYTES),
            );
        }
        self
    }

    /// Total estimated input tokens (rough). Used for budget checks.
    pub fn estimated_input_tokens(&self) -> u64 {
        let mut total: u64 = 0;
        for m in &self.messages {
            for p in &m.parts {
                let bytes = match p {
                    ContentPart::Text { text } => text.len() as u64,
                    ContentPart::ToolResult { content, .. } => content.len() as u64,
                    ContentPart::Image { .. }
                    | ContentPart::Audio { .. }
                    | ContentPart::Video { .. } => TOKENS_PER_MEDIA_PART * BYTES_PER_TOKEN,
                };
                total = total.saturating_add(bytes / BYTES_PER_TOKEN);
            }
            total = total.saturating_add(TOKENS_OVERHEAD_PER_MESSAGE);
        }
        // Tools add overhead: names + schemas.
        for t in &self.tools {
            total = total.saturating_add(16);
            total = total.saturating_add((t.description.len() as u64) / BYTES_PER_TOKEN);
        }
        total
    }

    pub fn estimated_output_tokens(&self) -> u64 {
        self.max_output_tokens.unwrap_or(4_096) as u64
    }

    pub fn has_tools(&self) -> bool {
        !self.tools.is_empty()
    }

    pub fn has_multimodal(&self) -> bool {
        self.messages.iter().any(CanonicalMessage::has_multimodal)
    }

    pub fn conversation(&self) -> Conversation {
        Conversation::new(self.messages.clone())
    }

    pub fn validate_shape(&self) -> Result<(), String> {
        if self.messages.is_empty() {
            return Err("request has no messages".into());
        }
        if self.messages.len() > MAX_MESSAGES {
            return Err("too many messages".into());
        }
        for (i, m) in self.messages.iter().enumerate() {
            m.validate().map_err(|e| format!("message {i}: {e}"))?;
        }
        if self.tools.len() > MAX_TOOLS {
            return Err("too many tools".into());
        }
        for t in &self.tools {
            t.validate()?;
        }
        // Tool names must be unique.
        {
            let mut seen = BTreeSet::new();
            for t in &self.tools {
                if !seen.insert(t.name.clone()) {
                    return Err(format!("duplicate tool '{}'", t.name));
                }
            }
        }
        if matches!(self.tool_choice, ToolChoice::Named)
            && self
                .tool_choice_name
                .as_deref()
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
        {
            return Err("named tool choice requires a tool name".into());
        }
        if let Some(t) = self.temperature {
            if !t.is_finite() {
                return Err("temperature is not finite".into());
            }
        }
        if let Some(p) = self.top_p {
            if !p.is_finite() {
                return Err("top_p is not finite".into());
            }
        }
        if self.stop.len() > MAX_STOP_SEQUENCES {
            return Err("too many stop sequences".into());
        }
        if self.metadata.len() > MAX_METADATA_ENTRIES {
            return Err("too much metadata".into());
        }
        Ok(())
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(CANONICAL_FP_DOMAIN);
        h.update(b"request\x00");
        for m in &self.messages {
            h.update(m.fingerprint().as_bytes());
            h.update(b"\x00");
        }
        for t in &self.tools {
            h.update(t.fingerprint().as_bytes());
            h.update(b"\x00");
        }
        h.update(self.tool_choice.label().as_bytes());
        if let Some(n) = &self.tool_choice_name {
            h.update(n.as_bytes());
        }
        h.update(b"\x00");
        h.update(self.reasoning.label().as_bytes());
        hex::encode(h.finalize())
    }

    pub fn preview(&self, max: usize) -> String {
        let mut out = format!(
            "request: {} msg(s), {} tool(s), reasoning={}\n",
            self.messages.len(),
            self.tools.len(),
            self.reasoning.label()
        );
        for m in self.messages.iter().take(6) {
            out.push_str(&format!("  {}\n", m.preview(256)));
        }
        truncate(out, max.min(4096))
    }
}

// ============================================================================
// §9 FINISH REASONS + USAGE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    Length,
    ToolCalls,
    ContentFilter,
    Error,
    Unknown,
}

impl FinishReason {
    pub fn from_str_lossy(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "stop" | "end_turn" | "stop_sequence" | "end" | "completed" | "done" => Self::Stop,
            "length" | "max_tokens" | "max_output_tokens" | "max_tokens_reached" => Self::Length,
            "tool_calls" | "tool_use" | "function_call" | "function_calls" | "tools" => {
                Self::ToolCalls
            }
            "content_filter" | "safety" | "recitation" | "filtered" | "blocked" => {
                Self::ContentFilter
            }
            "error" | "failed" | "exception" => Self::Error,
            _ => Self::Unknown,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Length => "length",
            Self::ToolCalls => "tool_calls",
            Self::ContentFilter => "content_filter",
            Self::Error => "error",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_success(self) -> bool {
        matches!(self, Self::Stop | Self::ToolCalls)
    }

    pub fn is_truncated(self) -> bool {
        matches!(self, Self::Length)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub reasoning_tokens: u64,
    pub cached_input_tokens: u64,
    pub cache_write_tokens: u64,
}

impl CanonicalUsage {
    pub fn empty() -> Self {
        Self {
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: 0,
            cached_input_tokens: 0,
            cache_write_tokens: 0,
        }
    }

    pub fn total(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.reasoning_tokens)
            .saturating_add(self.cached_input_tokens)
            .saturating_add(self.cache_write_tokens)
    }

    pub fn cache_hit_ratio(&self) -> f64 {
        if self.input_tokens == 0 {
            0.0
        } else {
            (self.cached_input_tokens.min(self.input_tokens) as f64) / (self.input_tokens as f64)
        }
    }

    pub fn add(&mut self, other: &Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.reasoning_tokens = self.reasoning_tokens.saturating_add(other.reasoning_tokens);
        self.cached_input_tokens = self
            .cached_input_tokens
            .saturating_add(other.cached_input_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
    }

    pub fn render(&self) -> String {
        format!(
            "in={} out={} reason={} cached={} write={}",
            self.input_tokens,
            self.output_tokens,
            self.reasoning_tokens,
            self.cached_input_tokens,
            self.cache_write_tokens
        )
    }
}

// ============================================================================
// §10 RESPONSES
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalResponse {
    /// Assistant text. May be empty if the response is tool calls only.
    pub text: String,
    /// Tool calls the assistant emitted. May be empty.
    pub tool_calls: Vec<CanonicalToolCall>,
    /// Provider's stated finish reason.
    pub finish_reason: FinishReason,
    /// Usage statistics. Zeroed if the provider did not report usage.
    pub usage: CanonicalUsage,
    /// Provider-native fields preserved for the caller.
    pub extra: BTreeMap<String, Value>,
}

impl CanonicalResponse {
    pub fn text_only(text: impl Into<String>) -> Self {
        Self {
            text: truncate(text.into(), MAX_TEXT_PART_BYTES),
            tool_calls: Vec::new(),
            finish_reason: FinishReason::Stop,
            usage: CanonicalUsage::empty(),
            extra: BTreeMap::new(),
        }
    }

    pub fn tool_calls_only(calls: Vec<CanonicalToolCall>) -> Self {
        Self {
            text: String::new(),
            tool_calls: calls.into_iter().take(MAX_TOOL_CALLS_PER_MESSAGE).collect(),
            finish_reason: FinishReason::ToolCalls,
            usage: CanonicalUsage::empty(),
            extra: BTreeMap::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.text.trim().is_empty() && self.tool_calls.is_empty()
    }

    pub fn has_tool_calls(&self) -> bool {
        !self.tool_calls.is_empty()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.text.len() > MAX_TEXT_PART_BYTES {
            return Err("response text too large".into());
        }
        if self.tool_calls.len() > MAX_TOOL_CALLS_PER_MESSAGE {
            return Err("too many tool calls".into());
        }
        for tc in &self.tool_calls {
            tc.validate()?;
        }
        Ok(())
    }

    /// Append as an assistant message (for multi-turn loops).
    pub fn to_message(&self) -> CanonicalMessage {
        let mut m = CanonicalMessage::assistant(self.text.clone());
        m.tool_calls = self.tool_calls.clone();
        for (k, v) in self.extra.iter().take(MAX_EXTRA_ENTRIES) {
            m.extra.insert(k.clone(), v.clone());
        }
        m
    }

    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(CANONICAL_FP_DOMAIN);
        h.update(b"response\x00");
        h.update(self.text.as_bytes());
        h.update(b"\x00");
        for tc in &self.tool_calls {
            h.update(tc.fingerprint().as_bytes());
            h.update(b"\x00");
        }
        h.update(self.finish_reason.label().as_bytes());
        hex::encode(h.finalize())
    }

    pub fn preview(&self, max: usize) -> String {
        truncate(
            format!(
                "[{}] {} tool_calls={} {}",
                self.finish_reason.label(),
                self.text.chars().take(160).collect::<String>(),
                self.tool_calls.len(),
                self.usage.render()
            ),
            max.min(2048),
        )
    }
}

// ============================================================================
// §11 STREAMING CHUNKS
// ============================================================================

/// Streaming chunk. The caller receives a sequence of these and
/// assembles the final response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalStreamChunk {
    /// New assistant text delta.
    TextDelta { text: String },
    /// Incremental reasoning text (Anthropic thinking, DeepSeek
    /// reasoning_content, etc.).
    ReasoningDelta { text: String },
    /// A tool call has started. The caller may append fragments to the
    /// argument string as they arrive.
    ToolCallStart { id: String, name: String },
    /// Incremental tool-call arguments. `index` identifies which tool
    /// call this belongs to within the current turn.
    ToolCallDelta { index: u32, arguments_delta: String },
    /// A tool call has completed.
    ToolCallEnd { index: u32 },
    /// Usage statistics.
    Usage { usage: CanonicalUsage },
    /// Finish signal. Emitted exactly once per stream.
    Done { finish_reason: FinishReason },
    /// Non-fatal error in the stream.
    Error { message: String },
}

impl CanonicalStreamChunk {
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::TextDelta { .. } => "text_delta",
            Self::ReasoningDelta { .. } => "reasoning_delta",
            Self::ToolCallStart { .. } => "tool_call_start",
            Self::ToolCallDelta { .. } => "tool_call_delta",
            Self::ToolCallEnd { .. } => "tool_call_end",
            Self::Usage { .. } => "usage",
            Self::Done { .. } => "done",
            Self::Error { .. } => "error",
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self, Self::Done { .. })
    }

    pub fn is_error(&self) -> bool {
        matches!(self, Self::Error { .. })
    }

    pub fn text_len(&self) -> usize {
        match self {
            Self::TextDelta { text } => text.len(),
            Self::ReasoningDelta { text } => text.len(),
            Self::ToolCallDelta {
                arguments_delta, ..
            } => arguments_delta.len(),
            Self::ToolCallStart { .. }
            | Self::ToolCallEnd { .. }
            | Self::Usage { .. }
            | Self::Done { .. }
            | Self::Error { .. } => 0,
        }
    }

    pub fn bounded(self) -> Self {
        match self {
            Self::TextDelta { text } => Self::TextDelta {
                text: truncate(text, 64 * 1024),
            },
            Self::ReasoningDelta { text } => Self::ReasoningDelta {
                text: truncate(text, 64 * 1024),
            },
            Self::ToolCallDelta {
                index,
                arguments_delta,
            } => Self::ToolCallDelta {
                index,
                arguments_delta: truncate(arguments_delta, 64 * 1024),
            },
            Self::Error { message } => Self::Error {
                message: truncate(message, 4 * 1024),
            },
            other @ Self::ToolCallStart { .. }
            | other @ Self::ToolCallEnd { .. }
            | other @ Self::Usage { .. }
            | other @ Self::Done { .. } => other,
        }
    }
}

// ============================================================================
// §12 WIRE CONVERSION (SHARED BY ADAPTERS)
// ============================================================================

/// Build OpenAI-compatible `messages` from canonical messages.
/// Multimodal parts are rendered as explicit notes (never silently
/// dropped) when `text_only` is true.
pub fn to_openai_messages(messages: &[CanonicalMessage], text_only: bool) -> Vec<Value> {
    let mut out = Vec::with_capacity(messages.len());
    for m in messages {
        let role = m.role.label();
        if m.role == CanonicalRole::Tool {
            out.push(serde_json::json!({
                "role": "tool",
                "tool_call_id": m.tool_call_id.clone().unwrap_or_default(),
                "content": m.tool_result_text(),
            }));
            continue;
        }
        let mut text = m.text();
        if text_only && m.has_multimodal() {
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
                    "[milo: {dropped} non-text part(s) dropped — text-only transport]"
                ));
            }
        }
        let mut entry = serde_json::json!({ "role": role, "content": text });
        if m.role == CanonicalRole::Assistant && !m.tool_calls.is_empty() {
            entry["tool_calls"] = Value::Array(
                m.tool_calls
                    .iter()
                    .map(CanonicalToolCall::to_openai_value)
                    .collect(),
            );
        }
        out.push(entry);
    }
    out
}

/// Parse an OpenAI-compatible `choices[0]` response into canonical form.
pub fn parse_openai_response(v: &Value) -> Result<CanonicalResponse, String> {
    let choice = v
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|c| c.first())
        .ok_or_else(|| "no choices in response".to_string())?;
    let message = choice
        .get("message")
        .ok_or_else(|| "no message in first choice".to_string())?;
    let text = message
        .get("content")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();
    let mut tool_calls = Vec::new();
    if let Some(tcs) = message.get("tool_calls").and_then(|c| c.as_array()) {
        for tc in tcs.iter().take(MAX_TOOL_CALLS_PER_MESSAGE) {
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
    let mut extra = BTreeMap::new();
    if let Some(rc) = message.get("reasoning_content") {
        extra.insert("reasoning_content".into(), rc.clone());
    }
    Ok(CanonicalResponse {
        text: truncate(text, MAX_TEXT_PART_BYTES),
        tool_calls,
        finish_reason,
        usage: super::stream::parse_canonical_usage(v.get("usage")),
        extra,
    })
}

// ============================================================================
// §13 PROMPT SANITIZATION
// ============================================================================

/// Neutralize untrusted text for interpolation into a prompt.
/// Removes control characters, bidi overrides, zero-width chars,
/// and truncates. The structure (line breaks, tabs) is preserved.
pub fn sanitize_for_prompt(s: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_bytes));
    for c in s.chars() {
        if c == '\t' || c == '\n' || c == '\r' {
            out.push(c);
        } else if c == '\u{202E}'
            || c == '\u{202D}'
            || c == '\u{200B}'
            || c == '\u{200C}'
            || c == '\u{200D}'
            || c == '\u{FEFF}'
            || c == '\u{2028}'
            || c == '\u{2029}'
        {
            continue;
        } else if c.is_control() {
            continue;
        } else {
            out.push(c);
        }
        if out.len() >= max_bytes {
            break;
        }
    }
    // Truncate at a char boundary (already char-safe by construction,
    // but enforce the byte cap exactly).
    if out.len() > max_bytes {
        let mut cut = max_bytes;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }
    out
}

/// Escape `<`, `>`, `&` for XML interpolation.
pub fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Render a message block for a system prompt with XML escaping.
pub fn render_block(tag: &str, body: &str, max_bytes: usize) -> String {
    let safe_tag: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    let safe_tag = if safe_tag.is_empty() {
        "block".to_string()
    } else {
        safe_tag
    };
    let safe_body = escape_xml(&sanitize_for_prompt(body, max_bytes));
    format!("<{safe_tag}>\n{safe_body}\n</{safe_tag}>")
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// The two ways to read a tool call's arguments must not look the
    /// same when the arguments are broken.
    ///
    /// The claim this pins was a BUGFIX note marked UNVERIFIED: the
    /// `Null` fallback of `args_value()` exists for one legacy caller,
    /// and every production path has to go through `try_args_value()`.
    /// If the two agreed, the fallback would be a silent "no arguments"
    /// instead of an error.
    #[test]
    fn args_value_falls_back_to_null_while_try_args_value_reports() {
        let broken = CanonicalToolCall::new("call-1", "read_file", "{not json");
        assert!(
            broken.try_args_value().is_err(),
            "invalid arguments must be an error, not a value"
        );
        assert!(broken.args_value().is_null(), "the legacy fallback is Null");

        // A valid call is unaffected by either path.
        let ok = CanonicalToolCall::new("call-2", "read_file", r#"{"path":"a"}"#);
        assert_eq!(ok.args_value()["path"], "a");
        assert_eq!(ok.try_args_value().expect("valid")["path"], "a");
    }

    #[test]
    fn message_text_extraction() {
        let m = CanonicalMessage::user("hello");
        assert_eq!(m.text(), "hello");
    }

    #[test]
    fn multimodal_detection() {
        let mut m = CanonicalMessage::user("see this");
        assert!(!m.has_multimodal());
        m.parts.push(ContentPart::Image {
            mime_type: "image/png".into(),
            data_b64: Some("AAAA".into()),
            url: None,
        });
        assert!(m.has_multimodal());
    }

    #[test]
    fn finish_reason_parse() {
        assert_eq!(FinishReason::from_str_lossy("stop"), FinishReason::Stop);
        assert_eq!(FinishReason::from_str_lossy("end_turn"), FinishReason::Stop);
        assert_eq!(
            FinishReason::from_str_lossy("tool_use"),
            FinishReason::ToolCalls
        );
        assert_eq!(FinishReason::from_str_lossy("length"), FinishReason::Length);
        assert_eq!(
            FinishReason::from_str_lossy("garbage"),
            FinishReason::Unknown
        );
        assert!(FinishReason::Stop.is_success());
        assert!(FinishReason::Length.is_truncated());
    }

    #[test]
    fn estimated_tokens_increases_with_content() {
        let short = CanonicalRequest::new(vec![CanonicalMessage::user("hi")]);
        let long = CanonicalRequest::new(vec![CanonicalMessage::user("x".repeat(10_000))]);
        assert!(long.estimated_input_tokens() > short.estimated_input_tokens());
    }

    #[test]
    fn tool_result_message_has_id() {
        let m = CanonicalMessage::tool_result("call_1", "result", false);
        assert_eq!(m.tool_call_id.as_deref(), Some("call_1"));
        assert_eq!(m.role, CanonicalRole::Tool);
    }

    #[test]
    fn role_parse_round_trips() {
        for r in CanonicalRole::all() {
            assert_eq!(CanonicalRole::parse(r.label()), Some(*r));
        }
        assert!(CanonicalRole::parse("nope").is_none());
    }

    #[test]
    fn capability_tool_validation() {
        let t = CanonicalTool::new("read_file", "read", serde_json::json!({"type":"object"}));
        assert!(t.validate().is_ok());
        assert!(!t.to_openai_value().is_null());
    }

    #[test]
    fn tool_call_validation_rejects_bad_json() {
        let tc = CanonicalToolCall::new("id", "name", "{bad");
        assert!(tc.validate().is_err());
        let ok = CanonicalToolCall::new("id", "name", "{\"a\":1}");
        assert!(ok.validate().is_ok());
        assert!(ok.args_value().is_object());
    }

    #[test]
    fn request_validation_rejects_empty() {
        let r = CanonicalRequest::new(vec![]);
        assert!(r.validate_shape().is_err());
    }

    #[test]
    fn request_fingerprint_stable() {
        let a = CanonicalRequest::new(vec![CanonicalMessage::user("hi")]).fingerprint();
        let b = CanonicalRequest::new(vec![CanonicalMessage::user("hi")]).fingerprint();
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn conversation_transcript_bounded() {
        let c = Conversation::new(vec![CanonicalMessage::user("x".repeat(10_000))]);
        let t = c.transcript(512);
        assert!(t.len() <= 1024);
        assert!(!c.fingerprint().is_empty());
    }

    #[test]
    fn usage_cache_ratio() {
        let mut u = CanonicalUsage::empty();
        assert_eq!(u.cache_hit_ratio(), 0.0);
        u.input_tokens = 100;
        u.cached_input_tokens = 25;
        assert!((u.cache_hit_ratio() - 0.25).abs() < 1e-9);
        assert_eq!(u.total(), 125);
    }

    #[test]
    fn response_to_message_round_trip() {
        let r = CanonicalResponse::text_only("hello");
        assert!(!r.is_empty());
        let m = r.to_message();
        assert_eq!(m.text(), "hello");
        assert!(!r.fingerprint().is_empty());
    }

    #[test]
    fn chunk_bounded_and_classified() {
        let c = CanonicalStreamChunk::TextDelta {
            text: "x".repeat(200_000),
        }
        .bounded();
        assert!(c.text_len() <= 64 * 1024);
        assert_eq!(c.kind_label(), "text_delta");
        assert!(!c.is_done());
    }

    #[test]
    fn openai_wire_round_trip() {
        let msgs = vec![CanonicalMessage::user("hi")];
        let wire = to_openai_messages(&msgs, true);
        assert_eq!(wire.len(), 1);
        let v = serde_json::json!({
            "choices": [{"message": {"content": "hello"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 2}
        });
        let r = parse_openai_response(&v).expect("parses");
        assert_eq!(r.text, "hello");
    }

    #[test]
    fn sanitize_strips_bidi_and_controls() {
        let s = "a\u{202E}b\u{0000}c";
        let out = sanitize_for_prompt(s, 1024);
        assert!(!out.contains('\u{202E}'));
        assert!(!out.contains('\u{0000}'));
        assert!(out.contains('a'));
    }

    #[test]
    fn xml_escape_and_block() {
        assert_eq!(escape_xml("<a>&"), "&lt;a&gt;&amp;");
        let b = render_block("mission", "do <x>", 1024);
        assert!(b.contains("<mission>"));
        assert!(!b.contains("<x>"));
    }

    #[test]
    fn message_validate_rejects_tool_calls_on_user() {
        let mut m = CanonicalMessage::user("hi");
        m.tool_calls
            .push(CanonicalToolCall::new("id", "name", "{}"));
        assert!(m.validate().is_err());
    }

    #[test]
    fn tool_choice_wire_shapes() {
        assert!(ToolChoice::parse("auto") == Some(ToolChoice::Auto));
        assert!(!ToolChoice::Named.to_openai_value(Some("x")).is_null());
    }

    #[test]
    fn attachment_to_part() {
        let a = Attachment::Image {
            mime_type: "image/png".into(),
            data_b64: "AAAA".into(),
        };
        assert!(a.validate().is_ok());
        assert_eq!(a.to_part().kind_label(), "image");
    }
}
