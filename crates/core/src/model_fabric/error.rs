// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Fabric errors — the canonical failure vocabulary for every model
// transport in the system.
//
// This module is the single place where a provider failure becomes a
// typed, bounded, retry-aware value. Every adapter (`deepseek`,
// `openai_compat`, future native adapters) maps its transport failure
// through this module. Every layer above the fabric (`model_router`,
// `model_fallback`, `model_council`, `model_ensemble`, `agent`,
// `orchestrator`) matches on this module to decide what to do next.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded; every string is byte-capped.
//   4. Errors are classified once, at construction:
//      retriable (429 / 5xx / transport / interrupted) vs fatal
//      (4xx / contract / malformed / bounded / cancelled).
//   5. Bodies are truncated to [`MAX_BODY_BYTES`] and redacted for
//      secret shapes before they are stored. An error value never
//      carries a raw API key, bearer token, or credential.
//   6. Deterministic: the same inputs produce byte-identical reports.
//   7. Every bound is a named constant. There are no magic numbers.
//   8. The public enum shape is stable: existing variants are never
//      removed or reordered in a way that breaks matching call sites.
//      New behavior is added via new methods, new helper types, and
//      new constructors — never by changing what an existing variant
//      means.
//
// Layout of this file:
//
//     §1  Constants and bounds
//     §2  Core error enum + result alias (stable API)
//     §3  Classification (retriable / fatal / cancelled)
//     §4  Constructors (bounded, redacted)
//     §5  HTTP mapping (status → decision)
//     §6  Retry policy (bounded exponential backoff + budget)
//     §7  Retry budget (per-chain attempt accounting)
//     §8  Redaction (secret shapes stripped from bodies)
//     §9  Error kind (stable machine label for metrics)
//     §10 Error report (structured, serializable, fingerprinted)
//     §11 Fingerprinting (domain-separated SHA-256)
//     §12 Rendering (human-readable, bounded)
//     §13 Conversion helpers (`anyhow`, `std::io`, strings)
//     §14 Tests (classification, bounds, policy, redaction, report)

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::descriptor::{ModelId, ProviderId};

// ============================================================================
// §1 CONSTANTS AND BOUNDS
// ============================================================================

/// Maximum bytes retained from a provider HTTP body inside an error.
pub const MAX_BODY_BYTES: usize = 512;

/// Maximum bytes of a reason string inside an error.
pub const MAX_REASON_BYTES: usize = 512;

/// Maximum bytes of a rendered error string.
pub const MAX_RENDER_BYTES: usize = 4 * 1024;

/// Maximum bytes of a redacted preview.
pub const MAX_PREVIEW_BYTES: usize = 256;

/// Maximum retry attempts recommended by the default policy.
pub const DEFAULT_MAX_RETRIES: u32 = 3;

/// Hard cap on retry attempts accepted by any policy in this module.
pub const HARD_MAX_RETRIES: u32 = 32;

/// Minimum backoff between retries.
pub const MIN_BACKOFF_MS: u64 = 250;

/// Maximum backoff between retries.
pub const MAX_BACKOFF_MS: u64 = 8_000;

/// Base backoff for exponential growth.
pub const BASE_BACKOFF_MS: u64 = 500;

/// Jitter window applied to backoff (deterministic, hash-derived).
pub const BACKOFF_JITTER_MS: u64 = 125;

/// Maximum attempts tracked by a [`RetryBudget`].
pub const MAX_BUDGET_ATTEMPTS: u32 = 64;

/// Domain separator for error fingerprints.
pub const FINGERPRINT_DOMAIN: &[u8] = b"milo-fabric-error-v1\x00";

/// Schema version for [`ErrorReport`] serialization.
pub const ERROR_REPORT_SCHEMA: u32 = 1;

// ============================================================================
// §2 CORE ERROR ENUM + RESULT ALIAS (STABLE API)
// ============================================================================

pub type FabricResult<T> = Result<T, FabricError>;

#[derive(Debug, Clone)]
pub enum FabricError {
    /// The provider id has no registered adapter.
    NoAdapter(ProviderId),
    /// The model id is not in the registry.
    UnknownModel(ModelId),
    /// No model satisfies the requirements.
    NoMatchingModel { reason: String },
    /// The request violates the model's contract (e.g. context too
    /// large, capability missing).
    InvalidRequest { reason: String },
    /// The provider returned an HTTP 4xx that is not retriable.
    Client { status: u16, body: String },
    /// The provider returned an HTTP 429 or 5xx. Retriable.
    Retriable { status: u16, body: String },
    /// Transport error (DNS, TLS, connection reset). Retriable.
    Transport { reason: String },
    /// The provider returned a body that does not parse.
    Malformed { reason: String },
    /// The stream was interrupted.
    StreamInterrupted { reason: String },
    /// The adapter's internal conversion failed.
    Adapter { reason: String },
    /// Caller cancelled.
    Cancelled,
    /// A bounded resource limit was exceeded (e.g. too many retries).
    Bounded { reason: String },
}

// ============================================================================
// §3 CLASSIFICATION
// ============================================================================

/// Stable machine label for metrics, logs, and dashboards.
/// Unlike `Display` (human text), the kind is a fixed snake_case
/// string that never changes for an existing variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    NoAdapter,
    UnknownModel,
    NoMatchingModel,
    InvalidRequest,
    Client,
    Retriable,
    Transport,
    Malformed,
    StreamInterrupted,
    Adapter,
    Cancelled,
    Bounded,
}

impl ErrorKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::NoAdapter => "no_adapter",
            Self::UnknownModel => "unknown_model",
            Self::NoMatchingModel => "no_matching_model",
            Self::InvalidRequest => "invalid_request",
            Self::Client => "client",
            Self::Retriable => "retriable",
            Self::Transport => "transport",
            Self::Malformed => "malformed",
            Self::StreamInterrupted => "stream_interrupted",
            Self::Adapter => "adapter",
            Self::Cancelled => "cancelled",
            Self::Bounded => "bounded",
        }
    }

    /// Severity rank for log routing. Higher is more severe.
    pub fn severity_rank(self) -> u8 {
        match self {
            Self::Cancelled => 0,
            Self::NoMatchingModel | Self::UnknownModel | Self::NoAdapter => 1,
            Self::InvalidRequest | Self::Bounded => 2,
            Self::Retriable | Self::Transport | Self::StreamInterrupted => 3,
            Self::Client | Self::Malformed | Self::Adapter => 4,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::NoAdapter,
            Self::UnknownModel,
            Self::NoMatchingModel,
            Self::InvalidRequest,
            Self::Client,
            Self::Retriable,
            Self::Transport,
            Self::Malformed,
            Self::StreamInterrupted,
            Self::Adapter,
            Self::Cancelled,
            Self::Bounded,
        ]
    }
}

impl FabricError {
    /// The stable machine kind of this error.
    pub fn kind(&self) -> ErrorKind {
        match self {
            Self::NoAdapter(_) => ErrorKind::NoAdapter,
            Self::UnknownModel(_) => ErrorKind::UnknownModel,
            Self::NoMatchingModel { .. } => ErrorKind::NoMatchingModel,
            Self::InvalidRequest { .. } => ErrorKind::InvalidRequest,
            Self::Client { .. } => ErrorKind::Client,
            Self::Retriable { .. } => ErrorKind::Retriable,
            Self::Transport { .. } => ErrorKind::Transport,
            Self::Malformed { .. } => ErrorKind::Malformed,
            Self::StreamInterrupted { .. } => ErrorKind::StreamInterrupted,
            Self::Adapter { .. } => ErrorKind::Adapter,
            Self::Cancelled => ErrorKind::Cancelled,
            Self::Bounded { .. } => ErrorKind::Bounded,
        }
    }

    /// True if the caller may retry the same request.
    pub fn is_retriable(&self) -> bool {
        matches!(
            self,
            Self::Retriable { .. } | Self::Transport { .. } | Self::StreamInterrupted { .. }
        )
    }

    /// True if the caller should not retry.
    pub fn is_fatal(&self) -> bool {
        !self.is_retriable() && !matches!(self, Self::Cancelled)
    }

    /// True if the caller cancelled.
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }

    /// True if the error is a contract violation by the caller
    /// (bad model id, bad request, unknown provider).
    pub fn is_contract(&self) -> bool {
        matches!(
            self,
            Self::NoAdapter(_)
                | Self::UnknownModel(_)
                | Self::NoMatchingModel { .. }
                | Self::InvalidRequest { .. }
        )
    }

    /// True if the error came from the provider wire (HTTP or parse).
    pub fn is_wire(&self) -> bool {
        matches!(
            self,
            Self::Client { .. }
                | Self::Retriable { .. }
                | Self::Malformed { .. }
                | Self::StreamInterrupted { .. }
                | Self::Transport { .. }
        )
    }

    /// Optional HTTP status for error-mapping layers.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Client { status, .. } => Some(*status),
            Self::Retriable { status, .. } => Some(*status),
            Self::NoAdapter(_)
            | Self::UnknownModel(_)
            | Self::NoMatchingModel { .. }
            | Self::InvalidRequest { .. }
            | Self::Transport { .. }
            | Self::Malformed { .. }
            | Self::StreamInterrupted { .. }
            | Self::Adapter { .. }
            | Self::Cancelled
            | Self::Bounded { .. } => None,
        }
    }

    /// Retry decision for this error under the default policy.
    pub fn retry_decision(&self) -> RetryDecision {
        RetryPolicy::default().decide(self, 0)
    }

    /// Structured report for logs, evidence, and metrics.
    pub fn report(&self, provider: &str, model: &str) -> ErrorReport {
        ErrorReport::new(self, provider, model)
    }
}

// ============================================================================
// §4 CONSTRUCTORS (BOUNDED, REDACTED)
// ============================================================================

impl FabricError {
    pub fn retriable(status: u16, body: impl Into<String>) -> Self {
        Self::Retriable {
            status,
            body: redact_and_truncate(body.into(), MAX_BODY_BYTES),
        }
    }

    pub fn client(status: u16, body: impl Into<String>) -> Self {
        Self::Client {
            status,
            body: redact_and_truncate(body.into(), MAX_BODY_BYTES),
        }
    }

    pub fn transport(reason: impl Into<String>) -> Self {
        Self::Transport {
            reason: redact_and_truncate(reason.into(), MAX_REASON_BYTES),
        }
    }

    pub fn malformed(reason: impl Into<String>) -> Self {
        Self::Malformed {
            reason: redact_and_truncate(reason.into(), MAX_REASON_BYTES),
        }
    }

    pub fn stream_interrupted(reason: impl Into<String>) -> Self {
        Self::StreamInterrupted {
            reason: redact_and_truncate(reason.into(), MAX_REASON_BYTES),
        }
    }

    pub fn adapter(reason: impl Into<String>) -> Self {
        Self::Adapter {
            reason: redact_and_truncate(reason.into(), MAX_REASON_BYTES),
        }
    }

    pub fn bounded(reason: impl Into<String>) -> Self {
        Self::Bounded {
            reason: redact_and_truncate(reason.into(), MAX_REASON_BYTES),
        }
    }

    pub fn invalid_request(reason: impl Into<String>) -> Self {
        Self::InvalidRequest {
            reason: redact_and_truncate(reason.into(), MAX_REASON_BYTES),
        }
    }

    pub fn no_matching_model(reason: impl Into<String>) -> Self {
        Self::NoMatchingModel {
            reason: redact_and_truncate(reason.into(), MAX_REASON_BYTES),
        }
    }

    /// Short human preview, bounded, redacted. Safe for logs.
    pub fn preview(&self) -> String {
        truncate(self.to_string(), MAX_PREVIEW_BYTES)
    }
}

// ============================================================================
// §5 HTTP MAPPING
// ============================================================================

/// Map an HTTP status + body to a typed error.
/// 429 and 5xx are retriable; everything else 4xx is fatal.
/// Unknown statuses (>= 600 or < 100) are treated as fatal client
/// errors — never silently retried.
pub fn classify_http(status: u16, body: String) -> FabricError {
    if status == 429 || (500..600).contains(&status) {
        FabricError::retriable(status, body)
    } else {
        FabricError::client(status, body)
    }
}

/// Whether an HTTP status is retriable under the fabric contract.
pub fn is_retriable_status(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

/// Whether an HTTP status is a client contract error.
pub fn is_client_status(status: u16) -> bool {
    (400..500).contains(&status) && status != 429
}

/// Suggest a backoff for an HTTP status. `None` for non-retriable.
pub fn backoff_for_status(status: u16, attempt: u32) -> Option<Duration> {
    if !is_retriable_status(status) {
        return None;
    }
    // 429 backs off longer than 5xx: the provider is explicitly
    // asking us to slow down. 503 backs off longer than 500: it
    // usually carries a `Retry-After` the caller could not parse.
    let base = match status {
        429 => 2_000,
        503 => 1_500,
        502 | 504 => 1_000,
        _ => BASE_BACKOFF_MS,
    };
    Some(exponential_backoff(base, attempt))
}

/// Parse a `Retry-After` header value (seconds or HTTP date).
/// Returns `None` when the value is absent or unparseable; the
/// caller falls back to exponential backoff. Bounded: values over
/// one hour are clamped.
pub fn parse_retry_after(value: Option<&str>) -> Option<Duration> {
    let v = value?.trim();
    if v.is_empty() {
        return None;
    }
    // Delta-seconds form.
    if let Ok(secs) = v.parse::<u64>() {
        return Some(Duration::from_secs(secs.min(3_600)));
    }
    // HTTP-date form is accepted best-effort: we look for a plausible
    // 4-digit year and treat the value as "retry soon" (30s) rather
    // than failing. A full date parser is out of scope for the
    // error module; the retry layer owns precise scheduling.
    if v.len() >= 16 && v.chars().any(|c| c.is_ascii_digit()) {
        return Some(Duration::from_secs(30));
    }
    None
}

// ============================================================================
// §6 RETRY POLICY
// ============================================================================

/// What the retry layer should do with an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryDecision {
    /// Retry the same request after `backoff`.
    RetryAfter { backoff_ms: u64 },
    /// Do not retry the same request; the fallback layer may try a
    /// different model.
    Failover,
    /// Do not retry at all.
    Abort,
    /// The caller cancelled; propagate immediately.
    Cancelled,
}

impl RetryDecision {
    pub fn label(self) -> &'static str {
        match self {
            Self::RetryAfter { .. } => "retry_after",
            Self::Failover => "failover",
            Self::Abort => "abort",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn should_retry(self) -> bool {
        matches!(self, Self::RetryAfter { .. })
    }

    pub fn backoff(self) -> Option<Duration> {
        match self {
            Self::RetryAfter { backoff_ms } => Some(Duration::from_millis(backoff_ms)),
            Self::Failover | Self::Abort | Self::Cancelled => None,
        }
    }
}

/// Bounded retry policy. Deterministic: the same (error, attempt)
/// produces the same decision. Jitter is hash-derived, not random.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    /// When true, retriable errors are retried on the same model.
    /// When false, retriable errors immediately become `Failover`
    /// (the fallback layer picks the next candidate).
    pub retry_same_model: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: DEFAULT_MAX_RETRIES,
            base_backoff_ms: BASE_BACKOFF_MS,
            max_backoff_ms: MAX_BACKOFF_MS,
            retry_same_model: true,
        }
    }
}

impl RetryPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_retries(mut self, n: u32) -> Self {
        self.max_retries = n.min(HARD_MAX_RETRIES);
        self
    }

    pub fn with_base_backoff_ms(mut self, ms: u64) -> Self {
        self.base_backoff_ms = ms.clamp(MIN_BACKOFF_MS, MAX_BACKOFF_MS);
        self
    }

    pub fn with_max_backoff_ms(mut self, ms: u64) -> Self {
        self.max_backoff_ms = ms.clamp(MIN_BACKOFF_MS, MAX_BACKOFF_MS);
        self
    }

    pub fn without_same_model_retry(mut self) -> Self {
        self.retry_same_model = false;
        self
    }

    pub fn interactive() -> Self {
        Self {
            max_retries: 1,
            base_backoff_ms: MIN_BACKOFF_MS,
            max_backoff_ms: 2_000,
            retry_same_model: true,
        }
    }

    pub fn batch() -> Self {
        Self {
            max_retries: 6,
            base_backoff_ms: BASE_BACKOFF_MS,
            max_backoff_ms: MAX_BACKOFF_MS,
            retry_same_model: true,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.max_retries > HARD_MAX_RETRIES {
            return Err(format!("max_retries exceeds {HARD_MAX_RETRIES}"));
        }
        if self.base_backoff_ms < MIN_BACKOFF_MS || self.base_backoff_ms > MAX_BACKOFF_MS {
            return Err("base_backoff_ms out of range".into());
        }
        if self.max_backoff_ms < self.base_backoff_ms {
            return Err("max_backoff_ms below base_backoff_ms".into());
        }
        Ok(())
    }

    /// Decide what to do with `err` at zero-indexed `attempt`.
    /// `attempt` is the number of retries already spent on this
    /// model. The decision is deterministic.
    pub fn decide(&self, err: &FabricError, attempt: u32) -> RetryDecision {
        if err.is_cancelled() {
            return RetryDecision::Cancelled;
        }
        if !err.is_retriable() {
            // Contract errors abort. Wire 4xx fails over: a different
            // model may accept the request (e.g. a capability the
            // first provider lacks is a 400 there and valid elsewhere
            // only when the request is re-shaped — the fallback layer
            // decides; we signal failover, not silent retry).
            return match err.kind() {
                ErrorKind::Client | ErrorKind::Malformed => RetryDecision::Failover,
                ErrorKind::NoAdapter
                | ErrorKind::UnknownModel
                | ErrorKind::NoMatchingModel
                | ErrorKind::InvalidRequest
                | ErrorKind::Retriable
                | ErrorKind::Transport
                | ErrorKind::StreamInterrupted
                | ErrorKind::Adapter
                | ErrorKind::Cancelled
                | ErrorKind::Bounded => RetryDecision::Abort,
            };
        }
        if !self.retry_same_model {
            return RetryDecision::Failover;
        }
        if attempt >= self.max_retries {
            return RetryDecision::Failover;
        }
        let backoff = self.backoff_for(err, attempt);
        RetryDecision::RetryAfter {
            backoff_ms: u64::try_from(backoff.as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
        }
    }

    /// Backoff for a retriable error at `attempt`.
    pub fn backoff_for(&self, err: &FabricError, attempt: u32) -> Duration {
        let base = match err {
            FabricError::Retriable { status, .. } => match *status {
                429 => self.base_backoff_ms.saturating_mul(4),
                503 => self.base_backoff_ms.saturating_mul(3),
                502 | 504 => self.base_backoff_ms.saturating_mul(2),
                _ => self.base_backoff_ms,
            },
            FabricError::Transport { .. } => self.base_backoff_ms,
            FabricError::StreamInterrupted { .. } => self.base_backoff_ms.saturating_mul(2),
            FabricError::NoAdapter(_)
            | FabricError::UnknownModel(_)
            | FabricError::NoMatchingModel { .. }
            | FabricError::InvalidRequest { .. }
            | FabricError::Client { .. }
            | FabricError::Malformed { .. }
            | FabricError::Adapter { .. }
            | FabricError::Cancelled
            | FabricError::Bounded { .. } => self.base_backoff_ms,
        };
        let grown = exponential_backoff_capped(base, attempt, self.max_backoff_ms);
        // Deterministic jitter from (kind, attempt): ±JITTER/2.
        let jitter = deterministic_jitter(err.kind(), attempt);
        grown
            .saturating_add(jitter)
            .min(Duration::from_millis(self.max_backoff_ms))
    }
}

/// 2^attempt growth from `base`, capped at [`MAX_BACKOFF_MS`].
pub fn exponential_backoff(base_ms: u64, attempt: u32) -> Duration {
    exponential_backoff_capped(base_ms, attempt, MAX_BACKOFF_MS)
}

fn exponential_backoff_capped(base_ms: u64, attempt: u32, cap_ms: u64) -> Duration {
    let shift = attempt.min(10);
    let factor = 1u64.checked_shl(shift).unwrap_or(1 << 10);
    let ms = base_ms
        .saturating_mul(factor)
        .min(cap_ms)
        .max(MIN_BACKOFF_MS);
    Duration::from_millis(ms)
}

/// Deterministic jitter in `[0, BACKOFF_JITTER_MS]` from (kind, attempt).
fn deterministic_jitter(kind: ErrorKind, attempt: u32) -> Duration {
    let mut h = Sha256::new();
    h.update(FINGERPRINT_DOMAIN);
    h.update(b"jitter\x00");
    h.update(kind.label().as_bytes());
    h.update(b"\x00");
    h.update(attempt.to_le_bytes());
    let digest = h.finalize();
    let v = u16::from_le_bytes([digest[0], digest[1]]) as u64;
    Duration::from_millis(v % (BACKOFF_JITTER_MS.saturating_add(1)))
}

// ============================================================================
// §7 RETRY BUDGET
// ============================================================================

/// Per-chain attempt accounting. The fallback layer owns one budget
/// per mission chain: every attempt consumes from it, and exhaustion
/// becomes `Bounded` rather than an unbounded loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryBudget {
    pub max_attempts: u32,
    pub spent: u32,
    pub retriable_spent: u32,
    pub fatal_seen: u32,
}

impl RetryBudget {
    pub fn new(max_attempts: u32) -> Self {
        Self {
            max_attempts: max_attempts.clamp(1, MAX_BUDGET_ATTEMPTS),
            spent: 0,
            retriable_spent: 0,
            fatal_seen: 0,
        }
    }

    pub fn remaining(&self) -> u32 {
        self.max_attempts.saturating_sub(self.spent)
    }

    pub fn is_exhausted(&self) -> bool {
        self.spent >= self.max_attempts
    }

    /// Record an attempt. Returns `Err(Bounded)` when the budget is
    /// exhausted — the caller must stop, not wrap around.
    pub fn record(&mut self, err: Option<&FabricError>) -> Result<(), FabricError> {
        if self.is_exhausted() {
            return Err(FabricError::bounded(format!(
                "retry budget exhausted after {} attempts",
                self.spent
            )));
        }
        self.spent = self.spent.saturating_add(1);
        match err {
            None => {}
            Some(e) if e.is_retriable() => {
                self.retriable_spent = self.retriable_spent.saturating_add(1);
            }
            Some(_) => {
                self.fatal_seen = self.fatal_seen.saturating_add(1);
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "budget {}/{} spent (retriable={}, fatal={})",
            self.spent, self.max_attempts, self.retriable_spent, self.fatal_seen
        )
    }
}

// ============================================================================
// §8 REDACTION
// ============================================================================

/// Truncate at a UTF-8 boundary.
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

/// Redact secret shapes, then truncate. The order matters: redact
/// first so a secret is never preserved by truncation cutting around
/// it, then truncate to the cap.
fn redact_and_truncate(s: String, max: usize) -> String {
    truncate(redact_secrets(&s), max)
}

/// Replace credential-like substrings with `[redacted]`.
/// Conservative: false positives are acceptable, false negatives
/// are not. Covers bearer tokens, `sk-*` keys, `ghp_*`/`gho_*`,
/// `xoxb-*`, AWS `AKIA*`, Google `AIza*`, and `password=...` /
/// `api_key=...` assignments. The function is pure and bounded.
pub fn redact_secrets(s: &str) -> String {
    let mut out = s.to_string();
    // Bounded passes over known prefixes.
    for prefix in [
        "sk-",
        "sk-ant-",
        "ghp_",
        "gho_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "AIza",
        "hf_",
        "replicate-",
    ] {
        out = redact_prefix_token(&out, prefix);
    }
    out = redact_assignment(&out, "password");
    out = redact_assignment(&out, "passwd");
    out = redact_assignment(&out, "api_key");
    out = redact_assignment(&out, "apikey");
    out = redact_assignment(&out, "secret");
    out = redact_assignment(&out, "token");
    out = redact_bearer(&out);
    out
}

/// Redact `prefix + token chars` runs.
fn redact_prefix_token(s: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let bytes = s.as_bytes();
    while i < s.len() {
        if s.get(i..).unwrap_or_default().starts_with(prefix) {
            let mut j = i + prefix.len();
            let mut consumed = 0usize;
            while j < s.len() && consumed < 64 {
                let c = bytes[j] as char;
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    j += 1;
                    consumed += 1;
                } else {
                    break;
                }
            }
            if consumed >= 4 {
                out.push_str(prefix);
                out.push_str("[redacted]");
                i = j;
                continue;
            }
        }
        // Push one char (UTF-8 safe).
        let ch = s.get(i..).unwrap_or_default().chars().next().unwrap_or('?');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Redact `name = value` / `name: value` assignments.
fn redact_assignment(s: &str, name: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let needle_eq = format!("{name}=");
    let needle_colon = format!("{name}:");
    let mut out = s.to_string();
    for needle in [needle_eq, needle_colon] {
        let mut search_from = 0usize;
        #[allow(clippy::while_let_loop)]
        loop {
            let Some(pos) = lower.get(search_from..).unwrap_or_default().find(&needle) else {
                break;
            };
            let abs = search_from + pos;
            // Replace the value run after the needle with [redacted].
            let val_start = abs + needle.len();
            let mut val_end = val_start;
            let bytes = out.as_bytes();
            // Skip opening quote / whitespace.
            while val_end < out.len()
                && (bytes[val_end] == b' ' || bytes[val_end] == b'"' || bytes[val_end] == b'\'')
            {
                val_end += 1;
            }
            let mut consumed = 0usize;
            while val_end < out.len() && consumed < 64 {
                let c = bytes[val_end] as char;
                if c.is_ascii_alphanumeric()
                    || c == '_'
                    || c == '-'
                    || c == '.'
                    || c == '/'
                    || c == '+'
                    || c == '='
                {
                    val_end += 1;
                    consumed += 1;
                } else {
                    break;
                }
            }
            if consumed >= 4 {
                out.replace_range(val_start..val_end, "[redacted]");
                break;
            }
            search_from = abs + needle.len().max(1);
            if search_from >= lower.len() {
                break;
            }
        }
    }
    out
}

/// Redact `Bearer <token>` headers.
fn redact_bearer(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < s.len() {
        if s.get(i..).unwrap_or_default().starts_with("Bearer ")
            || s.get(i..).unwrap_or_default().starts_with("bearer ")
        {
            out.push_str(s.get(i..i + 7).unwrap_or_default());
            let mut j = i + 7;
            let mut consumed = 0usize;
            while j < s.len() && consumed < 64 {
                let c = s.as_bytes()[j] as char;
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    j += 1;
                    consumed += 1;
                } else {
                    break;
                }
            }
            if consumed >= 4 {
                out.push_str("[redacted]");
                i = j;
                continue;
            }
        }
        let ch = s.get(i..).unwrap_or_default().chars().next().unwrap_or('?');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

// ============================================================================
// §9 / §10 ERROR REPORT
// ============================================================================

/// Structured, serializable error report for evidence, audit, and
/// metrics. Never carries raw secrets: bodies are redacted at
/// construction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorReport {
    pub schema: u32,
    pub kind: ErrorKind,
    pub provider: String,
    pub model: String,
    pub status: Option<u16>,
    pub message: String,
    pub retriable: bool,
    pub fatal: bool,
    pub decision: RetryDecision,
    pub fingerprint: String,
}

impl ErrorReport {
    pub fn new(err: &FabricError, provider: &str, model: &str) -> Self {
        let message = redact_and_truncate(err.to_string(), MAX_RENDER_BYTES.min(1024));
        let fp = fingerprint_error(err, provider, model);
        Self {
            schema: ERROR_REPORT_SCHEMA,
            kind: err.kind(),
            provider: truncate(provider.to_string(), 64),
            model: truncate(model.to_string(), 128),
            status: err.status(),
            message,
            retriable: err.is_retriable(),
            fatal: err.is_fatal(),
            decision: err.retry_decision(),
            fingerprint: fp,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "fabric error [{}] {}:{}",
            self.kind.label(),
            self.provider,
            self.model
        ));
        if let Some(s) = self.status {
            out.push_str(&format!(" status={s}"));
        }
        out.push_str(&format!(
            " retriable={} decision={} fp={}",
            self.retriable,
            self.decision.label(),
            self.fingerprint
                .get(..self.fingerprint.len().min(16))
                .unwrap_or_default()
        ));
        out.push_str(&format!("\n  {}", self.message));
        truncate(out, MAX_RENDER_BYTES)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{}".into())
    }
}

// ============================================================================
// §11 FINGERPRINTING
// ============================================================================

/// Domain-separated fingerprint over (kind, status, provider, model,
/// redacted message prefix). Two identical failures produce the same
/// fingerprint; a single-byte difference in kind/status/message
/// produces a different one. Used for dedup in logs and metrics.
pub fn fingerprint_error(err: &FabricError, provider: &str, model: &str) -> String {
    let mut h = Sha256::new();
    h.update(FINGERPRINT_DOMAIN);
    h.update(err.kind().label().as_bytes());
    h.update(b"\x00");
    if let Some(s) = err.status() {
        h.update(s.to_le_bytes());
    } else {
        h.update(b"no-status");
    }
    h.update(b"\x00");
    h.update(provider.as_bytes());
    h.update(b"\x00");
    h.update(model.as_bytes());
    h.update(b"\x00");
    let msg = redact_and_truncate(err.to_string(), 256);
    h.update(msg.as_bytes());
    hex::encode(h.finalize())
}

// ============================================================================
// §12 RENDERING + DISPLAY
// ============================================================================

impl fmt::Display for FabricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAdapter(p) => write!(f, "no adapter registered for provider '{p}'"),
            Self::UnknownModel(m) => write!(f, "unknown model '{m}'"),
            Self::NoMatchingModel { reason } => {
                write!(f, "no matching model: {reason}")
            }
            Self::InvalidRequest { reason } => {
                write!(f, "invalid request: {reason}")
            }
            Self::Client { status, body } => {
                write!(f, "provider returned {status}: {body}")
            }
            Self::Retriable { status, body } => {
                write!(f, "provider returned {status} (retriable): {body}")
            }
            Self::Transport { reason } => write!(f, "transport error: {reason}"),
            Self::Malformed { reason } => write!(f, "malformed provider body: {reason}"),
            Self::StreamInterrupted { reason } => {
                write!(f, "stream interrupted: {reason}")
            }
            Self::Adapter { reason } => write!(f, "adapter error: {reason}"),
            Self::Cancelled => write!(f, "cancelled"),
            Self::Bounded { reason } => write!(f, "bounded limit: {reason}"),
        }
    }
}

impl std::error::Error for FabricError {}

// ============================================================================
// §13 CONVERSION HELPERS
// ============================================================================
//
// NOTE: No manual `From<FabricError> for anyhow::Error` impl.
// `anyhow` already provides a blanket `impl<E: StdError> From<E>`.
// `FabricError` implements `std::error::Error`, so `?` and
// `anyhow!` conversions work without a conflicting impl (E0119).

/// Build a transport error from a `reqwest` error.
pub fn transport_from_reqwest(e: &reqwest::Error) -> FabricError {
    // Timeouts and connection errors are retriable; builder and
    // redirect errors are fatal adapter errors.
    if e.is_timeout() || e.is_connect() || e.is_body() || e.is_decode() {
        FabricError::transport(format!("http: {e}"))
    } else if e.is_builder() || e.is_redirect() {
        FabricError::adapter(format!("http client: {e}"))
    } else {
        FabricError::transport(format!("http: {e}"))
    }
}

/// Build a malformed error from a JSON parse failure.
pub fn malformed_from_json(e: &serde_json::Error, context: &str) -> FabricError {
    FabricError::malformed(format!("{context}: {e}"))
}

// ============================================================================
// §14 TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn retriable_classification() {
        assert!(FabricError::Retriable {
            status: 429,
            body: "".into()
        }
        .is_retriable());
        assert!(FabricError::Retriable {
            status: 500,
            body: "".into()
        }
        .is_retriable());
        assert!(!FabricError::Client {
            status: 400,
            body: "".into()
        }
        .is_retriable());
        assert!(FabricError::Transport {
            reason: "reset".into()
        }
        .is_retriable());
    }

    #[test]
    fn fatal_classification() {
        assert!(FabricError::Client {
            status: 400,
            body: "".into()
        }
        .is_fatal());
        assert!(!FabricError::Cancelled.is_fatal());
    }

    #[test]
    fn truncates_long_bodies() {
        let e = FabricError::client(400, "x".repeat(10_000));
        if let FabricError::Client { body, .. } = e {
            assert!(body.len() <= 512);
        } else {
            unreachable!();
        }
    }

    #[test]
    fn kind_labels_are_stable() {
        assert_eq!(ErrorKind::Retriable.label(), "retriable");
        assert_eq!(ErrorKind::Client.label(), "client");
        assert_eq!(ErrorKind::Cancelled.label(), "cancelled");
        assert_eq!(ErrorKind::all().len(), 12);
    }

    #[test]
    fn kind_of_each_variant() {
        assert_eq!(
            FabricError::NoAdapter(ProviderId::new("x")).kind(),
            ErrorKind::NoAdapter
        );
        assert_eq!(
            FabricError::UnknownModel(ModelId::new("m")).kind(),
            ErrorKind::UnknownModel
        );
        assert_eq!(FabricError::Cancelled.kind(), ErrorKind::Cancelled);
    }

    #[test]
    fn contract_and_wire_predicates() {
        assert!(FabricError::NoAdapter(ProviderId::new("x")).is_contract());
        assert!(FabricError::invalid_request("bad").is_contract());
        assert!(!FabricError::client(400, "b").is_contract());
        assert!(FabricError::client(400, "b").is_wire());
        assert!(FabricError::transport("t").is_wire());
        assert!(!FabricError::Cancelled.is_wire());
    }

    #[test]
    fn classify_http_splits_correctly() {
        assert!(classify_http(429, "slow".into()).is_retriable());
        assert!(classify_http(500, "e".into()).is_retriable());
        assert!(classify_http(503, "e".into()).is_retriable());
        assert!(classify_http(400, "bad".into()).is_fatal());
        assert!(classify_http(401, "unauth".into()).is_fatal());
        assert!(classify_http(404, "nf".into()).is_fatal());
    }

    #[test]
    fn status_predicates() {
        assert!(is_retriable_status(429));
        assert!(is_retriable_status(500));
        assert!(!is_retriable_status(400));
        assert!(is_client_status(400));
        assert!(!is_client_status(429));
        assert!(!is_client_status(500));
    }

    #[test]
    fn backoff_for_status_none_when_fatal() {
        assert!(backoff_for_status(400, 0).is_none());
        assert!(backoff_for_status(429, 0).is_some());
        assert!(backoff_for_status(500, 0).is_some());
    }

    #[test]
    fn retry_after_parses_seconds() {
        assert_eq!(
            parse_retry_after(Some("120")),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            parse_retry_after(Some("99999")),
            Some(Duration::from_secs(3_600))
        );
        assert_eq!(parse_retry_after(None), None);
        assert_eq!(parse_retry_after(Some("")), None);
    }

    #[test]
    fn retry_policy_default_decides() {
        let p = RetryPolicy::default();
        let r = FabricError::retriable(503, "busy");
        assert!(matches!(p.decide(&r, 0), RetryDecision::RetryAfter { .. }));
        let c = FabricError::client(400, "bad");
        assert_eq!(p.decide(&c, 0), RetryDecision::Failover);
        assert_eq!(
            p.decide(&FabricError::Cancelled, 0),
            RetryDecision::Cancelled
        );
    }

    #[test]
    fn retry_policy_exhausts_to_failover() {
        let p = RetryPolicy::default().with_max_retries(1);
        let r = FabricError::retriable(500, "e");
        assert!(p.decide(&r, 0).should_retry());
        assert_eq!(p.decide(&r, 1), RetryDecision::Failover);
    }

    #[test]
    fn retry_policy_without_same_model_fails_over() {
        let p = RetryPolicy::default().without_same_model_retry();
        let r = FabricError::retriable(500, "e");
        assert_eq!(p.decide(&r, 0), RetryDecision::Failover);
    }

    #[test]
    fn retry_policy_validates() {
        assert!(RetryPolicy::default().validate().is_ok());
        let mut p = RetryPolicy::default();
        p.max_backoff_ms = 1;
        assert!(p.validate().is_err());
    }

    #[test]
    fn backoff_grows_and_caps() {
        let a = exponential_backoff(BASE_BACKOFF_MS, 0);
        let b = exponential_backoff(BASE_BACKOFF_MS, 1);
        let c = exponential_backoff(BASE_BACKOFF_MS, 2);
        assert!(a <= b);
        assert!(b <= c);
        assert!(exponential_backoff(BASE_BACKOFF_MS, 100) <= Duration::from_millis(MAX_BACKOFF_MS));
    }

    #[test]
    fn jitter_is_deterministic_and_bounded() {
        let a = deterministic_jitter(ErrorKind::Transport, 3);
        let b = deterministic_jitter(ErrorKind::Transport, 3);
        assert_eq!(a, b);
        assert!(a <= Duration::from_millis(BACKOFF_JITTER_MS));
    }

    #[test]
    fn budget_records_and_exhausts() {
        let mut b = RetryBudget::new(2);
        assert!(!b.is_exhausted());
        b.record(Some(&FabricError::transport("t")))
            .expect("records");
        b.record(Some(&FabricError::client(400, "c")))
            .expect("records");
        assert!(b.is_exhausted());
        assert!(b.record(None).is_err());
        assert_eq!(b.remaining(), 0);
        assert!(b.render().contains("2/2"));
    }

    #[test]
    fn redaction_strips_bearer_and_keys() {
        let s = "Authorization: Bearer sk-abcdef1234567890 and password=supersecretvalue123";
        let r = redact_secrets(s);
        assert!(!r.contains("abcdef1234567890"));
        assert!(!r.contains("supersecretvalue123"));
        assert!(r.contains("[redacted]"));
    }

    #[test]
    fn redaction_strips_github_and_aws_shapes() {
        let s = "key ghp_abcdefghij12345678901234567890123456 and AKIAIOSFODNN7EXAMPLEKEY extra";
        let r = redact_secrets(s);
        assert!(!r.contains("ghp_abcdefghij"));
        assert!(r.contains("[redacted]"));
    }

    #[test]
    fn report_is_redacted_and_fingerprinted() {
        let e = FabricError::client(401, "Bearer sk-secretvalue1234567890 here");
        let rep = e.report("deepseek", "deepseek-v4-flash");
        assert_eq!(rep.kind, ErrorKind::Client);
        assert_eq!(rep.status, Some(401));
        assert!(!rep.message.contains("secretvalue1234567890"));
        assert_eq!(rep.fingerprint.len(), 64);
        let rep2 = e.report("deepseek", "deepseek-v4-flash");
        assert_eq!(rep.fingerprint, rep2.fingerprint);
    }

    #[test]
    fn preview_is_bounded() {
        let e = FabricError::transport("x".repeat(10_000));
        assert!(e.preview().len() <= MAX_PREVIEW_BYTES + 64);
    }

    #[test]
    fn malformed_helper_names_context() {
        let e = serde_json::from_str::<serde_json::Value>("{bad").unwrap_err();
        let f = malformed_from_json(&e, "response");
        assert!(f.to_string().contains("response"));
    }

    #[test]
    fn decision_labels_stable() {
        assert_eq!(
            RetryDecision::RetryAfter { backoff_ms: 1 }.label(),
            "retry_after"
        );
        assert_eq!(RetryDecision::Failover.label(), "failover");
        assert_eq!(RetryDecision::Abort.label(), "abort");
        assert_eq!(RetryDecision::Cancelled.label(), "cancelled");
    }

    #[test]
    fn truncated_bodies_never_exceed_cap() {
        let e = FabricError::retriable(503, "y".repeat(5_000));
        if let FabricError::Retriable { body, .. } = e {
            assert!(body.len() <= MAX_BODY_BYTES);
        } else {
            unreachable!();
        }
    }
}
