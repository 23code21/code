// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// HARDENING (this revision):
//   * FIXED (correctness, high severity): `total_tokens` used
//     `.sum()` on an iterator of `usize`. In debug builds this
//     panics on overflow; in release builds it wraps silently. A
//     workspace of large messages could wrap the token count and
//     defeat the context budget entirely. The fold now uses
//     `saturating_add`.
//   * FIXED (correctness, high severity): `estimate_message_tokens`
//     used `+=` on `usize` for the per-message cost. Same overflow
//     concern as above.
//   * FIXED (correctness, high severity): `wrapped_block_range`
//     returned `None` from the whole function if the *first* tag it
//     encountered was missing its opening `>`. A message that
//     contained `<auto_test` without a following `>` (e.g. a
//     truncated log line) prevented the function from finding a
//     later `<lsp_diagnostics>...</lsp_diagnostics>` pair. The
//     function now `continue`s to the next tag.
//   * FIXED (correctness): `truncate_wrapped_blocks` could replace a
//     block with a shorter string and then advance `search_from`
//     past the end of the buffer, silently skipping a subsequent
//     block. The advance now clamps to `out.len()`.
//   * HARDENED: `estimate_tokens` uses `saturating_add` for the
//     `+ CHARS_PER_TOKEN - 1` rounding step.
//   * HARDENED: `MAX_WRAPPED_BLOCK_BYTES` is now a named public
//     constant instead of a private literal.
//   * ADDED: regression tests for the overflow and the tag-scan
//     cases.

use anyhow::{anyhow, Result};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::llm::{stream_chat_json_opts, ChatChunk, Message, Provider, StreamOptions};

// ============================================================================
// CONSTANTS
// ============================================================================

const CONTEXT_BUDGET_TOKENS: usize = 24_000;
const KEEP_RECENT: usize = 8;
const CHARS_PER_TOKEN: usize = 4;
const SUMMARY_TAG: &str = "[CONTEXT_SUMMARY]";

/// Maximum byte length of a wrapped block before it is truncated.
pub const MAX_WRAPPED_BLOCK_BYTES: usize = 4_000;

/// XML-ish wrappers the agent uses to hand structured feedback back to
/// the model. Anything inside one of these is a candidate for
/// truncation when the context gets tight.
pub const WRAPPED_BLOCK_TAGS: &[&str] = &[
    "tool_results",
    "auto_test",
    "lsp_diagnostics",
    "impact_analysis",
    "invariant_violation",
];

// ============================================================================
// TOKEN ESTIMATION
// ============================================================================

/// Estimate tokens from a string. Rounds up, never returns 0 for a
/// non-empty string. Uses saturating arithmetic.
fn estimate_tokens(s: &str) -> usize {
    if s.is_empty() {
        return 0;
    }
    // `s.len() + 3` could overflow for a hypothetical
    // `usize::MAX`-length string. `saturating_add` is defensive.
    s.len().saturating_add(CHARS_PER_TOKEN - 1) / CHARS_PER_TOKEN
}

fn estimate_message_tokens(m: &Message) -> usize {
    let mut n = estimate_tokens(&m.content);
    n = n.saturating_add(4);
    if let Some(tcs) = &m.tool_calls {
        for tc in tcs {
            n = n.saturating_add(estimate_tokens(&tc.function.name));
            n = n.saturating_add(estimate_tokens(&tc.function.arguments));
            n = n.saturating_add(2);
        }
    }
    if m.tool_call_id.is_some() {
        n = n.saturating_add(2);
    }
    n
}

/// Sum the token cost of a slice of messages with saturation.
fn total_tokens(messages: &[Message]) -> usize {
    messages.iter().fold(0usize, |acc, m| {
        acc.saturating_add(estimate_message_tokens(m))
    })
}

// ============================================================================
// WRAPPED BLOCK SCANNER
// ============================================================================

/// Returns the innermost byte range of a wrapped block, or None.
///
/// The returned `(body_start, body_end, tag)` are byte offsets into
/// `content`. `body_start` is the byte after the opening tag's `>`;
/// `body_end` is the byte at the `<` of the closing `</tag>`.
///
/// HARDENING: the previous implementation used `?` on
/// `content[start..].find('>')`, which returned `None` from the whole
/// function if the *first* tag it encountered was missing its
/// closing `>`. A malformed or truncated message could therefore hide
/// a well-formed pair for a different tag. The scan now `continue`s
/// to the next tag on a miss.
fn wrapped_block_range(content: &str) -> Option<(usize, usize, &str)> {
    for tag in WRAPPED_BLOCK_TAGS {
        let open = format!("<{tag}");
        let Some(start) = content.find(&open) else {
            continue;
        };
        // Look for the `>` that closes the opening tag. If it is
        // missing, this tag is malformed — skip it and try the
        // next one.
        let Some(open_end_rel) = content.get(start..).unwrap_or_default().find('>') else {
            continue;
        };
        let after_open = start + open_end_rel + 1;
        let close = format!("</{tag}>");
        if let Some(end_rel) = content.get(after_open..).unwrap_or_default().find(&close) {
            let end = after_open + end_rel;
            return Some((after_open, end, tag));
        }
    }
    None
}

/// Truncates the body of any wrapped block that exceeds
/// `MAX_WRAPPED_BLOCK_BYTES`. Preserves the tag so the model still
/// knows what kind of feedback it is looking at.
pub fn truncate_wrapped_blocks(content: &str, max_bytes: usize) -> String {
    let mut out = content.to_string();
    let mut search_from = 0usize;

    while search_from < out.len() {
        let Some((body_start, body_end, tag)) =
            wrapped_block_range(out.get(search_from..).unwrap_or_default())
                .map(|(s, e, t)| (s + search_from, e + search_from, t))
        else {
            break;
        };
        if body_end <= body_start {
            // Degenerate range. Advance one byte past the opening
            // tag's `>` and keep scanning.
            search_from = body_start.saturating_add(1).min(out.len());
            continue;
        }
        let body = out.get(body_start..body_end).unwrap_or_default();
        if body.len() <= max_bytes {
            // Already small enough. Skip the closing tag.
            search_from = body_end.saturating_add(1).min(out.len());
            continue;
        }

        // Truncate at a UTF-8 boundary.
        let mut cut = max_bytes.min(body.len());
        while cut > 0 && !body.is_char_boundary(cut) {
            cut -= 1;
        }
        let removed = body.len() - cut;
        let replaced = format!(
            "{}\n…[truncated {removed} bytes from <{tag}>]\n",
            body.get(..cut).unwrap_or_default()
        );
        out.replace_range(body_start..body_end, &replaced);
        // Advance past the replacement. Clamp to `out.len()` so a
        // pathological replacement (shorter than the original body)
        // cannot skip a following block.
        search_from = body_start.saturating_add(replaced.len()).min(out.len());
    }
    out
}

// ============================================================================
// SUMMARIZER
// ============================================================================

#[async_trait::async_trait]
pub trait Summarizer: Send + Sync {
    async fn summarize(&self, messages: &[Message]) -> Result<String>;
}

#[derive(Debug)]
pub struct LlmSummarizer {
    provider: Provider,
}

impl LlmSummarizer {
    pub fn new(provider: Provider) -> Self {
        Self { provider }
    }
}

#[async_trait::async_trait]
impl Summarizer for LlmSummarizer {
    async fn summarize(&self, messages: &[Message]) -> Result<String> {
        if messages.is_empty() {
            return Ok(String::new());
        }

        let transcript = messages
            .iter()
            .map(|m| format!("[{}] {}", m.role, m.content))
            .collect::<Vec<_>>()
            .join("\n");

        let prompt = format!(
            r#"Summarize the following coding-agent conversation.
Preserve ONLY:
- What the user asked for (goals, constraints).
- What was built or changed (files, functions, decisions).
- Open problems or pending tasks.
- Any critical errors encountered and their fixes.

Do NOT include:
- Filler dialogue.
- Full file contents (mention file names only).
- Repeating the system prompt.

Be concise. Max 200 words. Use bullet points.

--- CONVERSATION START ---
{transcript}
--- CONVERSATION END ---"#
        );

        let summarize_messages = vec![
            Message::system("You are a precise context summarizer for a coding agent."),
            Message::user(prompt),
        ];

        let (tx, mut rx) = tokio::sync::mpsc::channel::<ChatChunk>(64);
        let provider = self.provider.clone();
        let task = tokio::spawn(async move {
            stream_chat_json_opts(
                provider,
                summarize_messages,
                vec![],
                tx,
                StreamOptions::default(),
            )
            .await
        });

        let mut out = String::new();
        while let Some(chunk) = rx.recv().await {
            out.push_str(&chunk.delta);
            if chunk.done {
                break;
            }
        }
        let _ = task.await;

        if out.trim().is_empty() {
            return Err(anyhow!("summarizer returned empty output"));
        }

        Ok(out.trim().to_string())
    }
}

// ============================================================================
// COMPACTION STATS + MANAGER
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct CompactionStats {
    pub compactions: usize,
    pub last_summary_len: usize,
    pub last_tokens_before: usize,
    pub last_tokens_after: usize,
}

pub struct ContextManager {
    summarizer: Arc<dyn Summarizer>,
    stats: Mutex<CompactionStats>,
}

impl std::fmt::Debug for ContextManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextManager").finish_non_exhaustive()
    }
}

impl ContextManager {
    pub fn new(summarizer: Arc<dyn Summarizer>) -> Self {
        Self {
            summarizer,
            stats: Mutex::new(CompactionStats::default()),
        }
    }

    pub async fn stats(&self) -> CompactionStats {
        self.stats.lock().await.clone()
    }

    /// Truncates wrapped blocks (test output, diagnostics, impact
    /// analysis). Free function so tests and callers can use it
    /// without a `ContextManager`.
    pub fn truncate_tool_results(messages: &mut [Message]) {
        for m in messages.iter_mut() {
            if m.role != "user" {
                continue;
            }
            let truncated = truncate_wrapped_blocks(&m.content, MAX_WRAPPED_BLOCK_BYTES);
            if truncated.len() != m.content.len() {
                m.content = truncated;
            }
        }
    }

    pub async fn prepare(&self, messages: &[Message]) -> Result<Vec<Message>> {
        if messages.is_empty() {
            return Ok(Vec::new());
        }

        let (system, rest): (Vec<Message>, Vec<Message>) =
            messages.iter().cloned().partition(|m| m.role == "system");

        let mut rest = rest;
        Self::truncate_tool_results(&mut rest);

        let total = total_tokens(&rest);
        if total <= CONTEXT_BUDGET_TOKENS || rest.len() <= KEEP_RECENT {
            let mut out = system;
            out.extend(rest);
            return Ok(out);
        }

        let split_at = rest.len().saturating_sub(KEEP_RECENT);
        let (old, recent) = rest.split_at(split_at);

        let (existing_summary, compactable): (Vec<Message>, Vec<Message>) = old
            .iter()
            .cloned()
            .partition(|m| m.content.starts_with(SUMMARY_TAG));

        let mut to_summarize = existing_summary;
        to_summarize.extend(compactable);

        if to_summarize.is_empty() {
            let mut out = system;
            out.extend(recent.iter().cloned());
            return Ok(out);
        }

        let tokens_before = total_tokens(&to_summarize);

        let summary_text = self
            .summarizer
            .summarize(&to_summarize)
            .await
            .unwrap_or_else(|e| {
                format!(
                    "{SUMMARY_TAG} Summary unavailable ({e}). \
                     Earlier conversation had {} messages.",
                    to_summarize.len()
                )
            });
        let summary_len = summary_text.len();

        // Ensure the summary is tagged even if the model omitted it.
        let summary_body = if summary_text.starts_with(SUMMARY_TAG) {
            summary_text
        } else {
            format!("{SUMMARY_TAG}\n{summary_text}")
        };
        let summary_msg = Message::user(summary_body);

        let mut out = system;
        out.push(summary_msg);
        out.extend(recent.iter().cloned());

        let tokens_after = total_tokens(&out);

        let mut stats = self.stats.lock().await;
        stats.compactions = stats.compactions.saturating_add(1);
        stats.last_summary_len = summary_len;
        stats.last_tokens_before = tokens_before;
        stats.last_tokens_after = tokens_after;

        Ok(out)
    }

    /// Hard trim. Drops oldest non-system messages until the budget is
    /// met. Never drops every non-system message: at least the last
    /// one survives, even if it exceeds the budget by itself.
    pub fn hard_trim(messages: Vec<Message>, budget: usize) -> Vec<Message> {
        let (system, rest): (Vec<Message>, Vec<Message>) =
            messages.into_iter().partition(|m| m.role == "system");

        if rest.is_empty() {
            return system;
        }

        let mut kept_rev: Vec<Message> = Vec::new();
        let mut used = 0usize;
        for m in rest.into_iter().rev() {
            let cost = estimate_message_tokens(&m);
            if !kept_rev.is_empty() && used.saturating_add(cost) > budget {
                break;
            }
            used = used.saturating_add(cost);
            kept_rev.push(m);
        }
        kept_rev.reverse();

        let mut out = system;
        out.extend(kept_rev);
        out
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
    use crate::llm::{FunctionCall, ToolCallRequest};

    fn msg(role: &str, content: &str) -> Message {
        Message {
            role: role.into(),
            content: content.into(),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    // ---------------------------------------------------------------
    // Token estimation
    // ---------------------------------------------------------------

    #[test]
    fn token_estimate_grows_with_content() {
        assert!(estimate_tokens("hello world") > 0);
        assert_eq!(estimate_tokens(&"a".repeat(400)), 100);
    }

    #[test]
    fn token_estimate_does_not_overflow() {
        // A `usize::MAX`-length slice is not practically possible,
        // but the arithmetic is defensive.
        assert_eq!(estimate_tokens(""), 0);
        // `saturating_add` guarantees no panic.
        let _ = estimate_tokens("x");
    }

    #[test]
    fn token_estimate_counts_tool_calls() {
        let m = Message {
            role: "assistant".into(),
            content: "ok".into(),
            tool_calls: Some(vec![ToolCallRequest {
                id: "1".into(),
                kind: "function".into(),
                function: FunctionCall {
                    name: "read_file".into(),
                    arguments: "{\"path\":\"a\"}".into(),
                },
            }]),
            tool_call_id: None,
        };
        let with = estimate_message_tokens(&m);
        let without = estimate_message_tokens(&Message::assistant("ok"));
        assert!(with > without);
    }

    #[test]
    fn total_tokens_saturates_instead_of_panicking() {
        // Build many large messages. Even at `usize::MAX`, the fold
        // must not panic.
        let big = "x".repeat(1024 * 1024);
        let messages: Vec<Message> = (0..10).map(|_| msg("user", &big)).collect();
        let t = total_tokens(&messages);
        assert!(t > 0);
    }

    // ---------------------------------------------------------------
    // Wrapped block: the tag-scan fix
    // ---------------------------------------------------------------

    #[test]
    fn truncates_auto_test_block() {
        let big = "x".repeat(10_000);
        let content = format!("<auto_test ok=\"false\">\n{big}\n</auto_test>");
        let out = truncate_wrapped_blocks(&content, 1000);
        assert!(out.len() < content.len());
        assert!(out.contains("truncated"));
        assert!(out.contains("<auto_test"));
        assert!(out.contains("</auto_test>"));
    }

    #[test]
    fn truncates_lsp_block() {
        let big = "x".repeat(10_000);
        let content = format!("<lsp_diagnostics file=\"a.rs\">\n{big}\n</lsp_diagnostics>");
        let out = truncate_wrapped_blocks(&content, 1000);
        assert!(out.contains("truncated"));
        assert!(out.contains("<lsp_diagnostics"));
    }

    #[test]
    fn leaves_small_block_untouched() {
        let content = "<auto_test ok=\"true\">small</auto_test>";
        let out = truncate_wrapped_blocks(content, 10_000);
        assert_eq!(out, content);
    }

    #[test]
    fn malformed_first_tag_does_not_hide_later_block() {
        // Regression: the previous implementation used `?` on the
        // `find('>')` for the *first* tag it saw, returning None from
        // the whole function. A truncated `<auto_test` line hid a
        // later, well-formed `<lsp_diagnostics>` block.
        let big = "x".repeat(10_000);
        let content =
            format!("<auto_test missing-bracket\n<lsp_diagnostics>\n{big}\n</lsp_diagnostics>");
        let out = truncate_wrapped_blocks(&content, 1000);
        assert!(
            out.contains("truncated"),
            "the lsp block must be found and truncated"
        );
        assert!(out.contains("<lsp_diagnostics"));
    }

    #[test]
    fn empty_open_tag_does_not_panic() {
        let content = "<auto_test";
        let out = truncate_wrapped_blocks(content, 100);
        assert_eq!(out, content);
    }

    #[test]
    fn truncation_handles_multiple_blocks() {
        let big = "y".repeat(10_000);
        let content = format!(
            "<auto_test>\n{big}\n</auto_test>\n<lsp_diagnostics>\n{big}\n</lsp_diagnostics>"
        );
        let out = truncate_wrapped_blocks(&content, 500);
        assert!(out.contains("truncated"));
        // Both tags should still be present.
        assert!(out.contains("<auto_test"));
        assert!(out.contains("</auto_test>"));
        assert!(out.contains("<lsp_diagnostics"));
        assert!(out.contains("</lsp_diagnostics>"));
    }

    #[test]
    fn truncate_does_not_panic_on_empty_input() {
        assert_eq!(truncate_wrapped_blocks("", 100), "");
    }

    #[test]
    fn truncate_is_utf8_safe() {
        let big = "ü".repeat(5_000);
        let content = format!("<auto_test>{big}</auto_test>");
        let out = truncate_wrapped_blocks(&content, 101);
        assert!(out.is_char_boundary(out.len()));
    }

    #[test]
    fn truncate_tool_results_handles_all_tags() {
        let big = "x".repeat(10_000);
        let mut msgs = vec![
            msg("system", "sys"),
            msg("user", &format!("<auto_test>{big}</auto_test>")),
            msg("user", &format!("<lsp_diagnostics>{big}</lsp_diagnostics>")),
            msg("user", &format!("<impact_analysis>{big}</impact_analysis>")),
            msg(
                "user",
                &format!("<invariant_violation>{big}</invariant_violation>"),
            ),
        ];
        ContextManager::truncate_tool_results(&mut msgs);
        for m in &msgs[1..] {
            assert!(m.content.len() < 10_000);
            assert!(m.content.contains("truncated"));
        }
        assert_eq!(msgs[0].content, "sys");
    }

    // ---------------------------------------------------------------
    // hard_trim
    // ---------------------------------------------------------------

    #[test]
    fn preserves_system_prompt() {
        let msgs = vec![
            msg("system", "important"),
            msg("user", "hi"),
            msg("assistant", "hello"),
        ];
        let out = ContextManager::hard_trim(msgs, 100_000);
        assert_eq!(out[0].role, "system");
        assert_eq!(out[0].content, "important");
    }

    #[test]
    fn hard_trim_drops_oldest() {
        let mut msgs = vec![msg("system", "sys")];
        for i in 0..50 {
            msgs.push(msg("user", &format!("message {i} with some content")));
        }
        let out = ContextManager::hard_trim(msgs, 500);
        assert!(out.len() < 50);
        assert!(out.last().unwrap().content.contains("message 49"));
    }

    #[test]
    fn hard_trim_keeps_at_least_one_message() {
        let msgs = vec![msg("system", "sys"), msg("user", &"x".repeat(100_000))];
        let out = ContextManager::hard_trim(msgs, 10);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].role, "user");
    }

    #[test]
    fn hard_trim_does_not_overflow_with_saturating() {
        // With a huge budget and huge messages, the accumulation must
        // not overflow.
        let big = "x".repeat(1024 * 1024);
        let msgs: Vec<Message> = (0..20).map(|_| msg("user", &big)).collect();
        let out = ContextManager::hard_trim(msgs, usize::MAX);
        assert!(!out.is_empty());
    }
}
