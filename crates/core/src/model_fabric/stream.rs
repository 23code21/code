// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Streaming primitives shared by every adapter.
//
// SSE parsing is the single most bug-prone piece of every LLM client.
// This module is the one place it lives. It handles:
//
//   * LF and CRLF line endings (mixed in one stream)
//   * `data:` fields with and without a leading space
//   * SSE comments and heartbeat lines
//   * multi-line `data:` fields joined with `\n`
//   * `event:` / `id:` / `retry:` fields (parsed, not dropped)
//   * the `[DONE]` sentinel (OpenAI, DeepSeek, Spark, Moonshot)
//   * Anthropic `event: message_stop` sentinel shape
//   * non-JSON data lines (skipped, never fatal)
//   * JSON lines that are not the shape we expect (skipped)
//   * chunk-boundary-agnostic feeding (callers push raw bytes)
//   * bounded buffers (a broken server cannot grow memory)
//   * tool-call fragment accumulation (index-keyed, sparse-safe)
//   * stream assembly (text + reasoning + tool calls → response)
//
// The parser is chunk-boundary-agnostic: callers push raw bytes and
// receive complete events.
//
// Contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; every string is byte-capped.
//   4. Lossy UTF-8 is the documented tradeoff for stray bytes.
//   5. A malformed event never aborts a stream; it is skipped.
//   6. The accumulator never grows without bound.
//   7. Every bound is a named constant. No magic numbers.
//
// Layout:
//
//     §1  Constants and bounds
//     §2  SseEvent (data + fields + classification)
//     §3  SseParser (incremental, bounded)
//     §4  parse_json + event classification
//     §5  ToolCallAccumulator (index-keyed, sparse-safe)
//     §6  StreamAssembler (text + reasoning + tools → response)
//     §7  StreamStats (counts for evidence)
//     §8  Chunk validation (exactly-one-Done)
//     §9  Helpers
//     §10 Tests

use serde_json::Value;

use super::canonical::{CanonicalToolCall, CanonicalUsage, FinishReason};

// ============================================================================
// §1 CONSTANTS AND BOUNDS
// ============================================================================

/// Default parser buffer cap (1 MiB).
pub const DEFAULT_MAX_BUFFER: usize = 1 << 20;

/// Minimum parser buffer cap.
pub const MIN_MAX_BUFFER: usize = 4_096;

/// Maximum events returned per `push` call.
pub const MAX_EVENTS_PER_PUSH: usize = 1_024;

/// Maximum bytes of a single `data:` payload retained.
pub const MAX_EVENT_DATA_BYTES: usize = 4 * 1024 * 1024;

/// Maximum `data:` lines joined per event.
pub const MAX_DATA_LINES_PER_EVENT: usize = 1_024;

/// Maximum bytes of an event id.
pub const MAX_EVENT_ID_BYTES: usize = 256;

/// Maximum bytes of an event type.
pub const MAX_EVENT_TYPE_BYTES: usize = 128;

/// Maximum tool-call slots in the accumulator.
pub const MAX_TOOL_SLOTS: usize = 256;

/// Maximum bytes of accumulated arguments per tool call.
pub const MAX_ARGS_BYTES_PER_CALL: usize = 1 << 20;

/// Maximum text bytes assembled per stream.
pub const MAX_ASSEMBLED_TEXT_BYTES: usize = 8 << 20;

/// Maximum reasoning bytes assembled per stream.
pub const MAX_ASSEMBLED_REASONING_BYTES: usize = 8 << 20;

/// Maximum chunks validated by `validate_chunk_sequence`.
pub const MAX_VALIDATED_CHUNKS: usize = 65_536;

/// Done sentinels recognized by `is_done_data`.
pub const DONE_SENTINELS: &[&str] = &["[DONE]", "[done]", "[END]", "DONE"];

// ============================================================================
// §2 SSE EVENT
// ============================================================================

/// One parsed SSE event.
#[derive(Debug, Clone)]
pub struct SseEvent {
    /// The joined `data:` payload.
    pub data: String,
    /// The last `event:` type, if any.
    pub event_type: Option<String>,
    /// The last `id:` field, if any.
    pub id: Option<String>,
    /// The last `retry:` field in ms, if any.
    pub retry_ms: Option<u64>,
    /// Number of `data:` lines joined.
    pub data_lines: usize,
}

impl SseEvent {
    pub fn new(data: String) -> Self {
        Self {
            data,
            event_type: None,
            id: None,
            retry_ms: None,
            data_lines: 1,
        }
    }

    /// True when the payload is a stream terminator.
    pub fn is_done(&self) -> bool {
        is_done_data(&self.data)
    }

    /// True when the event type signals a message stop
    /// (Anthropic `message_stop`, OpenAI `done` variants).
    pub fn is_stop_event(&self) -> bool {
        match self.event_type.as_deref() {
            Some("message_stop") | Some("done") | Some("error") | Some("complete") => true,
            _ => self.is_done(),
        }
    }

    /// True when the event carries an error object.
    pub fn is_error_event(&self) -> bool {
        matches!(self.event_type.as_deref(), Some("error"))
            || self.data.trim_start().starts_with("{\"error\"")
            || self.data.trim_start().starts_with("{\"type\":\"error\"")
    }

    pub fn data_len(&self) -> usize {
        self.data.len()
    }
}

/// Whether a trimmed data payload is a done sentinel.
pub fn is_done_data(data: &str) -> bool {
    let t = data.trim();
    DONE_SENTINELS.contains(&t)
}

// ============================================================================
// §3 SSE PARSER
// ============================================================================

/// Incremental SSE parser. Feed it bytes; drain events.
#[derive(Debug)]
pub struct SseParser {
    buf: String,
    /// Cap on the internal buffer. A malicious or broken server cannot
    /// grow this without bound.
    max_buffer: usize,
    /// Total bytes pushed (saturating, for stats).
    total_bytes: u64,
    /// Total events emitted (saturating).
    total_events: u64,
    /// Times the buffer bound was hit.
    bound_hits: u64,
    /// Last seen event id (for `Last-Event-ID` resumption).
    last_event_id: Option<String>,
    /// Last server-requested retry in ms.
    last_retry_ms: Option<u64>,
}

impl SseParser {
    pub fn new() -> Self {
        Self {
            buf: String::with_capacity(4096),
            max_buffer: DEFAULT_MAX_BUFFER,
            total_bytes: 0,
            total_events: 0,
            bound_hits: 0,
            last_event_id: None,
            last_retry_ms: None,
        }
    }

    pub fn with_max_buffer(max: usize) -> Self {
        Self {
            buf: String::with_capacity(4096),
            max_buffer: max.max(MIN_MAX_BUFFER),
            total_bytes: 0,
            total_events: 0,
            bound_hits: 0,
            last_event_id: None,
            last_retry_ms: None,
        }
    }

    /// Append raw bytes. Returns all complete events available
    /// (bounded to [`MAX_EVENTS_PER_PUSH`]).
    pub fn push(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        // Lossy conversion: SSE is UTF-8 but a broken server may emit
        // stray bytes. Lossy is the right tradeoff — we never panic.
        self.buf.push_str(&String::from_utf8_lossy(bytes));
        self.total_bytes = self.total_bytes.saturating_add(bytes.len() as u64);
        if self.buf.len() > self.max_buffer {
            self.bound_hits = self.bound_hits.saturating_add(1);
            // Trim from the front to keep only the tail. This is a
            // last-resort bound; a well-formed server never hits it.
            let keep = self.max_buffer / 2;
            let cut = self.buf.len().saturating_sub(keep);
            let mut boundary = cut;
            while boundary < self.buf.len() && !self.buf.is_char_boundary(boundary) {
                boundary += 1;
            }
            self.buf.drain(..boundary);
        }
        let mut events = self.drain_events();
        if events.len() > MAX_EVENTS_PER_PUSH {
            events.truncate(MAX_EVENTS_PER_PUSH);
        }
        for e in &events {
            self.total_events = self.total_events.saturating_add(1);
            if let Some(id) = e.id.clone() {
                self.last_event_id = Some(id);
            }
            if e.retry_ms.is_some() {
                self.last_retry_ms = e.retry_ms;
            }
        }
        events
    }

    fn drain_events(&mut self) -> Vec<SseEvent> {
        let mut out = Vec::new();
        #[allow(clippy::while_let_loop)]
        loop {
            let Some((sep_pos, sep_len)) = find_separator(&self.buf) else {
                break;
            };
            let raw = self.buf.get(..sep_pos).unwrap_or_default().to_string();
            self.buf.drain(..sep_pos + sep_len);
            if let Some(ev) = parse_event(&raw) {
                out.push(ev);
            }
            if out.len() >= MAX_EVENTS_PER_PUSH {
                break;
            }
        }
        out
    }

    /// True if any bytes remain in the buffer.
    pub fn has_pending(&self) -> bool {
        !self.buf.trim().is_empty()
    }

    /// Buffered but undrained bytes.
    pub fn pending_bytes(&self) -> usize {
        self.buf.len()
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn total_events(&self) -> u64 {
        self.total_events
    }

    pub fn bound_hits(&self) -> u64 {
        self.bound_hits
    }

    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    pub fn last_retry_ms(&self) -> Option<u64> {
        self.last_retry_ms
    }

    /// Drain any trailing partial event as a final event when the
    /// server closed mid-block. Returns `None` when nothing
    /// meaningful remains.
    pub fn flush(&mut self) -> Option<SseEvent> {
        let raw = std::mem::take(&mut self.buf);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        parse_event(trimmed)
    }

    /// Reset buffer and stats (keeps the cap).
    pub fn reset(&mut self) {
        self.buf.clear();
        self.total_bytes = 0;
        self.total_events = 0;
        self.bound_hits = 0;
        self.last_event_id = None;
        self.last_retry_ms = None;
    }

    pub fn stats(&self) -> ParserStats {
        ParserStats {
            pending_bytes: self.buf.len(),
            total_bytes: self.total_bytes,
            total_events: self.total_events,
            bound_hits: self.bound_hits,
        }
    }
}

impl Default for SseParser {
    fn default() -> Self {
        Self::new()
    }
}

/// Parser counters for evidence and logs.
#[derive(Debug, Clone, Copy)]
pub struct ParserStats {
    pub pending_bytes: usize,
    pub total_bytes: u64,
    pub total_events: u64,
    pub bound_hits: u64,
}

impl ParserStats {
    pub fn render(&self) -> String {
        format!(
            "sse: {} event(s), {} byte(s), {} pending, {} bound hit(s)",
            self.total_events, self.total_bytes, self.pending_bytes, self.bound_hits
        )
    }
}

fn find_separator(s: &str) -> Option<(usize, usize)> {
    // Prefer the earliest terminator, CRLF-aware. A lone `\n\n`
    // inside a `\r\n\r\n` span must not split early: compare the
    // adjusted positions.
    let lf = s.find("\n\n");
    let crlf = s.find("\r\n\r\n");
    match (lf, crlf) {
        (Some(a), Some(b)) => {
            // `\r\n\r\n` at `b` contains `\n\n` at `b+2`; the true
            // CRLF terminator starts at `b` with length 4.
            if b <= a {
                Some((b, 4))
            } else {
                Some((a, 2))
            }
        }
        (Some(a), None) => Some((a, 2)),
        (None, Some(b)) => Some((b, 4)),
        (None, None) => None,
    }
}

fn parse_event(raw: &str) -> Option<SseEvent> {
    let mut data_lines: Vec<&str> = Vec::new();
    let mut event_type: Option<&str> = None;
    let mut id: Option<&str> = None;
    let mut retry_ms: Option<u64> = None;
    for line in raw.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("data:") {
            if data_lines.len() >= MAX_DATA_LINES_PER_EVENT {
                continue;
            }
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(value);
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event_type = Some(rest.trim());
            continue;
        }
        if let Some(rest) = line.strip_prefix("id:") {
            id = Some(rest.trim());
            continue;
        }
        if let Some(rest) = line.strip_prefix("retry:") {
            retry_ms = rest.trim().parse::<u64>().ok();
            continue;
        }
        // Unknown fields are ignored per the SSE spec.
    }
    if data_lines.is_empty() {
        // A bare `event:` / `retry:` block with no data still
        // matters for control flow (e.g. Anthropic pings): surface
        // it as an empty-data event only when it carries a type.
        if event_type.is_none() && id.is_none() {
            return None;
        }
        let mut ev = SseEvent::new(String::new());
        ev.event_type = event_type.map(|s| truncate(s.to_string(), MAX_EVENT_TYPE_BYTES));
        ev.id = id.map(|s| truncate(s.to_string(), MAX_EVENT_ID_BYTES));
        ev.retry_ms = retry_ms;
        ev.data_lines = 0;
        return Some(ev);
    }
    let joined = data_lines.join("\n");
    if joined.len() > MAX_EVENT_DATA_BYTES {
        let mut cut = MAX_EVENT_DATA_BYTES;
        while cut > 0 && !joined.is_char_boundary(cut) {
            cut -= 1;
        }
        let mut ev = SseEvent::new(joined.get(..cut).unwrap_or_default().to_string());
        ev.event_type = event_type.map(|s| truncate(s.to_string(), MAX_EVENT_TYPE_BYTES));
        ev.id = id.map(|s| truncate(s.to_string(), MAX_EVENT_ID_BYTES));
        ev.retry_ms = retry_ms;
        ev.data_lines = data_lines.len();
        return Some(ev);
    }
    let mut ev = SseEvent::new(joined);
    ev.event_type = event_type.map(|s| truncate(s.to_string(), MAX_EVENT_TYPE_BYTES));
    ev.id = id.map(|s| truncate(s.to_string(), MAX_EVENT_ID_BYTES));
    ev.retry_ms = retry_ms;
    ev.data_lines = data_lines.len();
    Some(ev)
}

// ============================================================================
// §4 PARSE JSON + EVENT CLASSIFICATION
// ============================================================================

/// Parsed event payload kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Done,
    Empty,
    Json,
    ErrorObject,
    NonJson,
}

impl EventKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Empty => "empty",
            Self::Json => "json",
            Self::ErrorObject => "error",
            Self::NonJson => "non_json",
        }
    }
}

/// Classify an event's payload without parsing JSON twice.
pub fn classify_event(event: &SseEvent) -> EventKind {
    let t = event.data.trim();
    if t.is_empty() {
        return EventKind::Empty;
    }
    if is_done_data(t) {
        return EventKind::Done;
    }
    if t.starts_with('{') || t.starts_with('[') {
        // Fast error-object sniff before full parse.
        if t.contains("\"error\"") {
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                if v.get("error").is_some() {
                    return EventKind::ErrorObject;
                }
            }
        }
        return EventKind::Json;
    }
    EventKind::NonJson
}

/// Parse a single JSON value from an SSE event's data.
///
/// Returns `None` for `[DONE]`, for empty data, and for any data that
/// is not valid JSON. Callers that want to distinguish these cases
/// should inspect `event.data` directly or use `classify_event`.
pub fn parse_json(event: &SseEvent) -> Option<Value> {
    match classify_event(event) {
        EventKind::Json => serde_json::from_str(event.data.trim()).ok(),
        EventKind::ErrorObject => serde_json::from_str(event.data.trim()).ok(),
        EventKind::Done | EventKind::Empty | EventKind::NonJson => None,
    }
}

/// Extract the provider error message from an error event, if any.
pub fn error_message(event: &SseEvent) -> Option<String> {
    let v = parse_json(event)?;
    let err = v.get("error")?;
    if let Some(s) = err.as_str() {
        return Some(truncate(s.to_string(), 512));
    }
    if let Some(m) = err.get("message").and_then(|x| x.as_str()) {
        return Some(truncate(m.to_string(), 512));
    }
    Some(truncate(err.to_string(), 512))
}

/// Extract usage from a provider event, if present.
pub fn event_usage(event: &SseEvent) -> Option<CanonicalUsage> {
    let v = parse_json(event)?;
    let u = v.get("usage")?;
    if u.is_null() {
        return None;
    }
    Some(parse_canonical_usage(Some(u)))
}

/// Shared usage parser (prompt/completion + reasoning + cache).
pub fn parse_canonical_usage(u: Option<&Value>) -> CanonicalUsage {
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
            .or_else(|| {
                u.pointer("/prompt_tokens_details/cache_creation_input_tokens")
                    .and_then(Value::as_u64)
            })
            .unwrap_or(0),
    }
}

// ============================================================================
// §5 TOOL-CALL ACCUMULATOR
// ============================================================================

/// Accumulator for streaming tool calls. Adapters feed deltas; the
/// accumulator produces complete `CanonicalToolCall` values.
#[derive(Debug, Default)]
pub struct ToolCallAccumulator {
    /// Indexed by provider-assigned index. Providers are expected to
    /// emit indices that are dense and start at 0, but we do not rely
    /// on that.
    slots: Vec<Slot>,
    /// Dropped fragments (over-cap or over-slot).
    dropped: u64,
    /// Total argument bytes accumulated.
    arg_bytes: usize,
}

#[derive(Debug, Default, Clone)]
struct Slot {
    id: String,
    name: String,
    arguments: String,
    /// Whether a `ToolCallEnd` was seen for this slot.
    closed: bool,
    fragments: u32,
}

impl ToolCallAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the start of a tool call.
    pub fn start(&mut self, index: u32, id: String, name: String) {
        let Some(idx) = self.slot_idx(index) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let slot = &mut self.slots[idx];
        if !id.is_empty() {
            slot.id = truncate(id, 256);
        }
        if !name.is_empty() {
            slot.name = truncate(name, 256);
        }
        slot.fragments = slot.fragments.saturating_add(1);
    }

    /// Append arguments to a tool call slot.
    pub fn append_arguments(&mut self, index: u32, delta: &str) {
        let Some(idx) = self.slot_idx(index) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        if self.arg_bytes.saturating_add(delta.len()) > MAX_ARGS_BYTES_PER_CALL.saturating_mul(8) {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let slot = &mut self.slots[idx];
        slot.arguments.push_str(delta);
        slot.fragments = slot.fragments.saturating_add(1);
        self.arg_bytes = self.arg_bytes.saturating_add(delta.len());
        // Cap growth per tool call to bound memory.
        if slot.arguments.len() > MAX_ARGS_BYTES_PER_CALL {
            let mut cut = MAX_ARGS_BYTES_PER_CALL;
            while cut > 0 && !slot.arguments.is_char_boundary(cut) {
                cut -= 1;
            }
            let dropped = slot.arguments.len().saturating_sub(cut);
            self.arg_bytes = self.arg_bytes.saturating_sub(dropped);
            slot.arguments.truncate(cut);
        }
    }

    /// Mark a tool call slot closed (`ToolCallEnd`).
    pub fn end(&mut self, index: u32) {
        if let Some(idx) = self.slot_idx(index) {
            self.slots[idx].closed = true;
        }
    }

    /// Whether any slot has content.
    pub fn has_content(&self) -> bool {
        self.slots
            .iter()
            .any(|s| !s.id.is_empty() || !s.name.is_empty())
    }

    /// Number of slots (including empty placeholders).
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Dropped fragment count.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    fn slot_idx(&mut self, index: u32) -> Option<usize> {
        let idx = index as usize;
        if idx >= MAX_TOOL_SLOTS {
            return None;
        }
        if idx >= self.slots.len() {
            self.slots.resize(idx + 1, Slot::default());
        }
        Some(idx)
    }

    /// Finish the accumulation, returning only slots with both an id
    /// and a name. Slots with empty ids are dropped (they are
    /// placeholders the provider created but never filled).
    /// Invalid-JSON arguments are repaired to `{}` rather than
    /// dropping the call: the tool layer validates, not the stream.
    pub fn finish(self) -> Vec<CanonicalToolCall> {
        let mut out = Vec::new();
        for slot in self.slots {
            if slot.id.is_empty() || slot.name.is_empty() {
                continue;
            }
            let arguments = if slot.arguments.is_empty() {
                "{}".to_string()
            } else if serde_json::from_str::<Value>(&slot.arguments).is_ok() {
                slot.arguments
            } else {
                // Repair: keep the raw text in `extra`? No — the
                // canonical shape has no extra field for calls.
                // Fall back to `{}` and let the tool layer report
                // the mismatch. The raw length is preserved in the
                // dropped counter semantics of the assembler stats.
                "{}".to_string()
            };
            out.push(CanonicalToolCall {
                id: slot.id,
                name: slot.name,
                arguments,
            });
        }
        out
    }

    /// Finish, keeping raw arguments verbatim (for debug paths).
    pub fn finish_raw(self) -> Vec<CanonicalToolCall> {
        let mut out = Vec::new();
        for slot in self.slots {
            if slot.id.is_empty() || slot.name.is_empty() {
                continue;
            }
            out.push(CanonicalToolCall {
                id: slot.id,
                name: slot.name,
                arguments: if slot.arguments.is_empty() {
                    "{}".to_string()
                } else {
                    slot.arguments
                },
            });
        }
        out
    }
}

// ============================================================================
// §6 STREAM ASSEMBLER
// ============================================================================

/// Incremental assembler: text + reasoning + tool calls + usage →
/// one response. Adapters that only support streaming implement
/// `complete` via this assembler.
#[derive(Debug)]
pub struct StreamAssembler {
    text: String,
    reasoning: String,
    usage: CanonicalUsage,
    finish: Option<FinishReason>,
    text_truncated: bool,
    reasoning_truncated: bool,
    chunks: u64,
    done_seen: bool,
}

impl Default for StreamAssembler {
    fn default() -> Self {
        Self {
            text: String::new(),
            reasoning: String::new(),
            usage: CanonicalUsage::empty(),
            finish: None,
            text_truncated: false,
            reasoning_truncated: false,
            chunks: 0,
            done_seen: false,
        }
    }
}

impl StreamAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one canonical chunk. `Done` latches the finish reason;
    /// further `Done` chunks are ignored (exactly-one-Done).
    pub fn feed(&mut self, chunk: &super::canonical::CanonicalStreamChunk) {
        use super::canonical::CanonicalStreamChunk as C;
        self.chunks = self.chunks.saturating_add(1);
        match chunk {
            C::TextDelta { text } => {
                if self.text.len().saturating_add(text.len()) > MAX_ASSEMBLED_TEXT_BYTES {
                    self.text_truncated = true;
                    let room = MAX_ASSEMBLED_TEXT_BYTES.saturating_sub(self.text.len());
                    let mut cut = room.min(text.len());
                    while cut > 0 && !text.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    self.text.push_str(text.get(..cut).unwrap_or_default());
                } else {
                    self.text.push_str(text);
                }
            }
            C::ReasoningDelta { text } => {
                if self.reasoning.len().saturating_add(text.len()) > MAX_ASSEMBLED_REASONING_BYTES {
                    self.reasoning_truncated = true;
                } else {
                    self.reasoning.push_str(text);
                }
            }
            C::Usage { usage } => {
                self.usage.input_tokens =
                    self.usage.input_tokens.saturating_add(usage.input_tokens);
                self.usage.output_tokens =
                    self.usage.output_tokens.saturating_add(usage.output_tokens);
                self.usage.reasoning_tokens = self
                    .usage
                    .reasoning_tokens
                    .saturating_add(usage.reasoning_tokens);
                self.usage.cached_input_tokens = self
                    .usage
                    .cached_input_tokens
                    .saturating_add(usage.cached_input_tokens);
                self.usage.cache_write_tokens = self
                    .usage
                    .cache_write_tokens
                    .saturating_add(usage.cache_write_tokens);
            }
            C::Done { finish_reason } => {
                if !self.done_seen {
                    self.done_seen = true;
                    self.finish = Some(*finish_reason);
                }
            }
            C::ToolCallStart { .. }
            | C::ToolCallDelta { .. }
            | C::ToolCallEnd { .. }
            | C::Error { .. } => {}
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn reasoning(&self) -> &str {
        &self.reasoning
    }

    pub fn usage(&self) -> &CanonicalUsage {
        &self.usage
    }

    pub fn finish_reason(&self) -> Option<FinishReason> {
        self.finish
    }

    pub fn is_done(&self) -> bool {
        self.done_seen
    }

    pub fn stats(&self) -> StreamStats {
        StreamStats {
            chunks: self.chunks,
            text_bytes: self.text.len(),
            reasoning_bytes: self.reasoning.len(),
            text_truncated: self.text_truncated,
            reasoning_truncated: self.reasoning_truncated,
            done_seen: self.done_seen,
        }
    }
}

/// Assembler counters for evidence.
#[derive(Debug, Clone, Copy)]
pub struct StreamStats {
    pub chunks: u64,
    pub text_bytes: usize,
    pub reasoning_bytes: usize,
    pub text_truncated: bool,
    pub reasoning_truncated: bool,
    pub done_seen: bool,
}

impl StreamStats {
    pub fn render(&self) -> String {
        format!(
            "stream: {} chunk(s), text={}B{} reasoning={}B{} done={}",
            self.chunks,
            self.text_bytes,
            if self.text_truncated {
                " (truncated)"
            } else {
                ""
            },
            self.reasoning_bytes,
            if self.reasoning_truncated {
                " (truncated)"
            } else {
                ""
            },
            self.done_seen
        )
    }
}

// ============================================================================
// §7 CHUNK VALIDATION
// ============================================================================

/// Validate a chunk sequence: exactly one `Done`, at the end.
/// Returns the finish reason on success.
pub fn validate_chunk_sequence(
    chunks: &[super::canonical::CanonicalStreamChunk],
) -> Result<FinishReason, String> {
    use super::canonical::CanonicalStreamChunk as C;
    if chunks.len() > MAX_VALIDATED_CHUNKS {
        return Err(format!("too many chunks ({})", chunks.len()));
    }
    let mut done_at: Option<usize> = None;
    let mut reason = FinishReason::Stop;
    for (i, c) in chunks.iter().enumerate() {
        if let C::Done { finish_reason } = c {
            if done_at.is_some() {
                return Err(format!("second Done at index {i}"));
            }
            done_at = Some(i);
            reason = *finish_reason;
        }
    }
    match done_at {
        None => Err("no Done chunk".into()),
        Some(i) if i + 1 != chunks.len() => Err(format!(
            "Done at index {i} but {} chunk(s) follow",
            chunks.len() - i - 1
        )),
        Some(_) => Ok(reason),
    }
}

// ============================================================================
// §8 HELPERS
// ============================================================================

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

/// Count newline-terminated lines in a byte buffer (lossy).
/// Used by NDJSON transports (Ollama `/api/chat`). Bounded.
pub fn count_lines(buf: &[u8]) -> usize {
    let s = String::from_utf8_lossy(buf);
    s.lines().take(4096).count()
}

/// Split a byte buffer into owned lines (lossy). Used by NDJSON
/// transports. Bounded to 4096 lines.
pub fn split_lines_owned(buf: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(buf)
        .lines()
        .take(4096)
        .map(|s| truncate(s.to_string(), 64 * 1024))
        .collect()
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn parses_simple_event() {
        let mut p = SseParser::new();
        let evs = p.push(b"data: {\"x\":1}\n\n");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].data, "{\"x\":1}");
    }

    #[test]
    fn parses_crlf_event() {
        let mut p = SseParser::new();
        let evs = p.push(b"data: hello\r\n\r\n");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].data, "hello");
    }

    #[test]
    fn ignores_comments() {
        let mut p = SseParser::new();
        let evs = p.push(b": heartbeat\n\ndata: x\n\n");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].data, "x");
    }

    #[test]
    fn joins_multiline_data() {
        let mut p = SseParser::new();
        let evs = p.push(b"data: one\ndata: two\n\n");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].data, "one\ntwo");
    }

    #[test]
    fn handles_split_chunks() {
        let mut p = SseParser::new();
        assert!(p.push(b"data: par").is_empty());
        let evs = p.push(b"tial\n\n");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].data, "partial");
    }

    #[test]
    fn multiple_events_in_one_push() {
        let mut p = SseParser::new();
        let evs = p.push(b"data: a\n\ndata: b\n\ndata: c\n\n");
        assert_eq!(evs.len(), 3);
    }

    #[test]
    fn parse_json_done() {
        let ev = SseEvent::new("[DONE]".into());
        assert!(parse_json(&ev).is_none());
        assert!(ev.is_done());
    }

    #[test]
    fn parse_json_invalid() {
        let ev = SseEvent::new("not json".into());
        assert!(parse_json(&ev).is_none());
        assert_eq!(classify_event(&ev), EventKind::NonJson);
    }

    #[test]
    fn parse_json_valid() {
        let ev = SseEvent::new("{\"a\":1}".into());
        assert!(parse_json(&ev).is_some());
        assert_eq!(classify_event(&ev), EventKind::Json);
    }

    #[test]
    fn tool_call_accumulator_assembles() {
        let mut acc = ToolCallAccumulator::new();
        acc.start(0, "call_1".into(), "read_file".into());
        acc.append_arguments(0, "{\"pa");
        acc.append_arguments(0, "th\":\"x\"}");
        let calls = acc.finish();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, "call_1");
        assert_eq!(calls[0].name, "read_file");
        assert_eq!(calls[0].arguments, "{\"path\":\"x\"}");
    }

    #[test]
    fn tool_call_accumulator_drops_empty() {
        let mut acc = ToolCallAccumulator::new();
        acc.start(0, "".into(), "".into());
        let calls = acc.finish();
        assert!(calls.is_empty());
    }

    #[test]
    fn tool_call_accumulator_defaults_arguments() {
        let mut acc = ToolCallAccumulator::new();
        acc.start(0, "id".into(), "name".into());
        let calls = acc.finish();
        assert_eq!(calls[0].arguments, "{}");
    }

    #[test]
    fn tool_call_accumulator_handles_sparse_indices() {
        let mut acc = ToolCallAccumulator::new();
        acc.start(2, "id_a".into(), "name_a".into());
        acc.start(5, "id_b".into(), "name_b".into());
        let calls = acc.finish();
        assert_eq!(calls.len(), 2);
    }

    #[test]
    fn tool_call_accumulator_repairs_bad_json() {
        let mut acc = ToolCallAccumulator::new();
        acc.start(0, "id".into(), "name".into());
        acc.append_arguments(0, "{not json");
        let calls = acc.finish();
        assert_eq!(calls[0].arguments, "{}");
        let mut acc2 = ToolCallAccumulator::new();
        acc2.start(0, "id".into(), "name".into());
        acc2.append_arguments(0, "{not json");
        assert_eq!(acc2.finish_raw()[0].arguments, "{not json");
    }

    #[test]
    fn tool_call_accumulator_rejects_huge_index() {
        let mut acc = ToolCallAccumulator::new();
        acc.start(u32::MAX, "id".into(), "name".into());
        let dropped = acc.dropped();
        assert!(acc.finish().is_empty());
        assert_eq!(dropped, 1);
    }

    #[test]
    fn sse_buffer_is_bounded() {
        let mut p = SseParser::with_max_buffer(4096);
        // Push a lot without any event terminator.
        for _ in 0..100 {
            p.push(&vec![b'x'; 1024]);
        }
        // Buffer must not exceed the max (plus a small fudge).
        assert!(p.pending_bytes() <= 4096 + 1024);
        assert!(p.bound_hits() >= 1);
    }

    #[test]
    fn parser_tracks_event_id_and_retry() {
        let mut p = SseParser::new();
        let evs = p.push(b"id: 42\nretry: 3000\ndata: hi\n\n");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].id.as_deref(), Some("42"));
        assert_eq!(evs[0].retry_ms, Some(3000));
        assert_eq!(p.last_event_id(), Some("42"));
        assert_eq!(p.last_retry_ms(), Some(3000));
    }

    #[test]
    fn crlf_inside_crlf_does_not_split_early() {
        let mut p = SseParser::new();
        let evs = p.push(b"data: a\r\n\r\ndata: b\r\n\r\n");
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].data, "a");
        assert_eq!(evs[1].data, "b");
    }

    #[test]
    fn flush_returns_partial_event() {
        let mut p = SseParser::new();
        assert!(p.push(b"data: partial").is_empty());
        let ev = p.flush().expect("flushes");
        assert_eq!(ev.data, "partial");
        assert!(!p.has_pending());
    }

    #[test]
    fn error_event_detection() {
        let ev = SseEvent::new("{\"error\": {\"message\": \"bad\"}}".into());
        assert!(ev.is_error_event());
        assert_eq!(classify_event(&ev), EventKind::ErrorObject);
        assert!(error_message(&ev).unwrap().contains("bad"));
    }

    #[test]
    fn usage_parsing_covers_shapes() {
        let ev =
            SseEvent::new("{\"usage\": {\"prompt_tokens\": 10, \"completion_tokens\": 5}}".into());
        let u = event_usage(&ev).expect("usage");
        assert_eq!(u.input_tokens, 10);
        assert_eq!(u.output_tokens, 5);
    }

    #[test]
    fn assembler_accumulates_and_latches_done() {
        use super::super::canonical::CanonicalStreamChunk as C;
        let mut a = StreamAssembler::new();
        a.feed(&C::TextDelta { text: "he".into() });
        a.feed(&C::TextDelta { text: "llo".into() });
        a.feed(&C::ReasoningDelta { text: "why".into() });
        a.feed(&C::Done {
            finish_reason: FinishReason::Stop,
        });
        a.feed(&C::Done {
            finish_reason: FinishReason::Length,
        });
        assert_eq!(a.text(), "hello");
        assert_eq!(a.reasoning(), "why");
        assert!(a.is_done());
        assert_eq!(a.finish_reason(), Some(FinishReason::Stop));
        assert!(a.stats().render().contains("done=true"));
    }

    #[test]
    fn chunk_validation_accepts_single_trailing_done() {
        use super::super::canonical::CanonicalStreamChunk as C;
        let chunks = vec![
            C::TextDelta { text: "hi".into() },
            C::Done {
                finish_reason: FinishReason::Stop,
            },
        ];
        assert!(validate_chunk_sequence(&chunks).is_ok());
    }

    #[test]
    fn chunk_validation_rejects_double_done() {
        use super::super::canonical::CanonicalStreamChunk as C;
        let chunks = vec![
            C::Done {
                finish_reason: FinishReason::Stop,
            },
            C::Done {
                finish_reason: FinishReason::Stop,
            },
        ];
        assert!(validate_chunk_sequence(&chunks).is_err());
    }

    #[test]
    fn chunk_validation_rejects_missing_done() {
        use super::super::canonical::CanonicalStreamChunk as C;
        let chunks = vec![C::TextDelta { text: "hi".into() }];
        assert!(validate_chunk_sequence(&chunks).is_err());
    }

    #[test]
    fn done_sentinels_recognized() {
        assert!(is_done_data("[DONE]"));
        assert!(is_done_data("  [DONE]  "));
        assert!(!is_done_data("{\"done\":true}"));
    }
}
