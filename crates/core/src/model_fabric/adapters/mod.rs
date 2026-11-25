// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// The adapter module exposes the canonical transports:
//
//   * `deepseek`      — native DeepSeek transport (preserves
//                       `reasoning_content`, maps `reasoning_effort`).
//                       Canonical for DeepSeek.
//   * `openai_compat` — generic OpenAI-compatible `/chat/completions`
//                       transport. Canonical for Muse Spark 1.3,
//                       Moonshot/Kimi, OpenAI, xAI, Mistral, Qwen,
//                       Ollama `/v1`, and every free-model gateway
//                       that speaks `/chat/completions`.
//   * `common`        — shared `/chat/completions` wire logic (body,
//                       messages, tools, response, usage, HTTP
//                       classification, SSE streaming, URL validation).
//                       Both transports delegate here so a fix lands
//                       once and holds everywhere.
//
// Additional providers are added here as new entries — no other file
// in the fabric changes.

pub mod common;
pub mod deepseek;
pub mod openai_compat;

pub use common::{
    build_chat_body, build_messages, classify_http, is_loopback, join_url, normalize_base_url,
    parse_response, parse_usage, stream_once, tool_calls_to_wire, tool_to_wire, Auth, BodyOptions,
    ReasoningMapping,
};
pub use deepseek::DeepSeekAdapter;
pub use openai_compat::OpenAiCompatAdapter;
