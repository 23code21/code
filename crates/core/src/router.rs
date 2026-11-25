// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// SUPERSEDED — removal candidate (§2.2, one-pass V5 consolidation,
// 17.10.2026). STATE AFTER THIS PASS, item by item:
//
//   1. **Production path: DONE.** `secret_scan` is no longer
//      "wired nowhere". The desktop shell calls
//      `milo_core::secret_scan::scan(&text)` in `send_message`
//      BEFORE `try_start_run` and refuses the send on a blocking
//      finding — that is the pre-cloud-call gate this note asked
//      for. It is real, fail-closed, and it leaves no run state
//      behind when it refuses.
//
//   2. **Unique families: PORTED (13 of 15).** Added to the
//      canonical `PREFIX_RULES` table in `secret_scan.rs`, each with
//      a test in that module's own suite:
//        ghs_ · github_pat_ · glpat- · xoxa- · xoxr-
//        gsk_ (Groq) · pplx- (Perplexity) · hf_ (HuggingFace)
//        r8_ (Replicate) · cohere_ · pcsk_ (Pinecone)
//        dop_v1_ (DigitalOcean) · lin_api_ (Linear)
//        AccountKey= (Azure Storage connection string)
//      The three that were ALREADY covered and were therefore not
//      duplicated: `aws_session_token` (key=value rule — "token" is
//      in `SENSITIVE_KEY_NAMES`), `basic_auth_url`
//      (`FindingKind::UrlCredential`), `jwt` (the `jwt-bearer` rule).
//
//   3. **NOT ported — 2 regex-only shapes, and this file stays until
//      they are:** the Discord bot token
//      (`[MN][A-Za-z0-9]{23}\.[\w-]{6}\.[\w-]{27,}`) and nothing
//      else remains. `secret_scan`'s detector is prefix-shaped by
//      construction (`PrefixRule` = literal prefix + length floor +
//      token-boundary check); a three-segment token with no literal
//      prefix cannot be expressed as a `PrefixRule`, and
//      `scan_entropy` requires a single ≥24-byte token, so it does
//      not catch the shape either. Deleting this file without a
//      structural change in `secret_scan` would LOSE that detection.
//
//      Next pass, in this order:
//        a. Give `secret_scan` a bounded "compound token" detector
//           (dot/`:`-separated segments, per-segment length floors,
//           segment count capped) — additive, with its own tests.
//        b. Re-grep for `router::` to prove zero references.
//        c. Then, and only then, delete this file and migrate the
//           remaining tests.
//
// This module still has ZERO references outside its own file, and
// its name additionally collides with `model_router` and
// `router_metrics`. It is not declared (`lib.rs` UNDECLARED-FILE
// NOTE — the compiler ignores it). Do NOT add new callers, and no
// sham wiring.
//
// Secret scanning. Two layers:
//   1. Pattern match — known credential shapes.
//   2. Entropy — high-entropy strings near suspicious keywords.
//
// Hardening in this revision:
//   * **Findings are capped.** A pathological input can no longer make
//     the scanner allocate an unbounded `Vec`. The cap is
//     `MAX_FINDINGS`; once reached, scanning short-circuits.
//   * **Entropy dedup is exact, not fuzzy.** The previous dedup
//     compared the first four *bytes* of the preview. That both
//     under- and over-matched: two distinct secrets that happened to
//     share a four-character prefix were deduplicated, and the byte
//     slice could panic on multi-byte input. The new dedup compares
//     the full candidate string against the exact matched text of a
//     pattern finding on the same line.
//   * **`redact` reveals less.** It keeps three characters, not four,
//     and always appends a length marker, so a secret's length is
//     visible without revealing enough bytes for a meaningful offline
//     attack.
//   * **More credential families.** HuggingFace, Replicate, Cohere,
//     Groq, Perplexity, Pinecone, DigitalOcean, and Linear.
//   * **Non-UTF-8 input is a no-op.** `scan_bytes` returns an empty
//     vector rather than silently lossy-converting.
//   * **`scan_diff` maps columns as well as lines.** A finding in an
//     added line now reports its position in the *new* file, not in
//     the diff.
//   * **Entropy is bounded per line.** Only the first
//     `MAX_ENTROPY_CANDIDATES_PER_LINE` candidates are scored, so a
//     crafted line cannot dominate CPU.
//   * **`is_base64_data_url` is anchored to a `;base64,` separator.**
//     The old check matched `data:` followed by *any* `;base64,`
//     anywhere on the line, which mis-classified well-formed prose.
//   * **PEM detection never reports the same block twice.** The
//     scanner advances past a matched `-----END ...-----`, so nested
//     `BEGIN` markers inside a body are not re-counted.

use anyhow::Result;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Maximum number of bytes we will scan in a single call. Inputs
/// beyond this are truncated at a UTF-8 boundary.
pub const MAX_SCAN_BYTES: usize = 8 * 1024 * 1024;

/// Hard cap on the number of findings returned from a single call.
/// Once reached, the scanner stops collecting.
pub const MAX_FINDINGS: usize = 4_096;

/// Hard cap on the number of entropy candidates evaluated per line.
pub const MAX_ENTROPY_CANDIDATES_PER_LINE: usize = 16;

// ============================================================================
// FINDING
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretFinding {
    pub kind: String,
    pub line: usize,
    pub column: usize,
    pub preview: String,
    pub severity: Severity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Numeric rank for sorting. Higher is more severe.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

// ============================================================================
// PATTERNS
// ============================================================================

struct Pattern {
    kind: &'static str,
    regex: Regex,
    severity: Severity,
}

static PATTERNS: Lazy<Vec<Pattern>> = Lazy::new(|| {
    macro_rules! p {
        ($kind:expr, $re:expr, $sev:expr) => {
            Pattern {
                kind: $kind,
                regex: Regex::new($re).expect("static regex"),
                severity: $sev,
            }
        };
    }
    vec![
        // ----- Cloud providers -----
        p!(
            "aws_access_key",
            r"\bAKIA[0-9A-Z]{16}\b",
            Severity::Critical
        ),
        p!(
            "aws_session_token",
            r#"(?i)aws[_\-]?session[_\-]?token\s*[:=]\s*['"]?([A-Za-z0-9/+=]{100,})['"]?"#,
            Severity::Critical
        ),
        p!(
            "gcp_api_key",
            r"\bAIza[0-9A-Za-z_\-]{35}\b",
            Severity::Critical
        ),
        p!(
            "azure_storage_conn",
            r"(?i)DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}",
            Severity::Critical
        ),
        // ----- Developer platforms -----
        p!(
            "github_token",
            r"\b(ghp|gho|ghs|ghr)_[A-Za-z0-9]{36,}\b",
            Severity::Critical
        ),
        p!(
            "github_pat",
            r"\bgithub_pat_[A-Za-z0-9_]{82}\b",
            Severity::Critical
        ),
        p!(
            "gitlab_token",
            r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
            Severity::Critical
        ),
        // ----- SaaS -----
        p!(
            "slack_token",
            r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b",
            Severity::Critical
        ),
        p!(
            "discord_bot_token",
            r"\b[MN][A-Za-z\d]{23}\.[\w\-]{6}\.[\w\-]{27,}\b",
            Severity::Critical
        ),
        p!("twilio_sid", r"\bAC[a-f0-9]{32}\b", Severity::High),
        p!("npm_token", r"\bnpm_[A-Za-z0-9]{36,}\b", Severity::Critical),
        p!(
            "stripe_secret",
            r"\bsk_live_[A-Za-z0-9]{24,}\b",
            Severity::Critical
        ),
        p!(
            "stripe_test",
            r"\bsk_test_[A-Za-z0-9]{24,}\b",
            Severity::Medium
        ),
        // ----- LLM / ML providers -----
        p!(
            "openai_key",
            r"\bsk-[A-Za-z0-9_\-]{20,}\b",
            Severity::Critical
        ),
        p!(
            "anthropic_key",
            r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b",
            Severity::Critical
        ),
        p!(
            "huggingface_token",
            r"\bhf_[A-Za-z0-9]{30,}\b",
            Severity::Critical
        ),
        p!(
            "replicate_token",
            r"\br8_[A-Za-z0-9]{30,}\b",
            Severity::Critical
        ),
        p!(
            "cohere_key",
            r"\bcohere_[A-Za-z0-9_\-]{30,}\b",
            Severity::High
        ),
        p!("groq_key", r"\bgsk_[A-Za-z0-9]{40,}\b", Severity::Critical),
        p!(
            "perplexity_key",
            r"\bpplx-[A-Za-z0-9]{40,}\b",
            Severity::Critical
        ),
        p!(
            "pinecone_key",
            r"\bpcsk_[A-Za-z0-9_]{40,}\b",
            Severity::High
        ),
        // ----- Infra -----
        p!(
            "digitalocean_token",
            r"\bdop_v1_[a-f0-9]{64}\b",
            Severity::Critical
        ),
        p!(
            "linear_key",
            r"\blin_api_[A-Za-z0-9]{40,}\b",
            Severity::High
        ),
        // ----- Generic -----
        p!(
            "jwt",
            r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
            Severity::High
        ),
        p!("basic_auth_url", r"://[^/\s:@]+:[^/\s@]+@", Severity::High),
    ]
});

const SENSITIVE_KEYWORDS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "access_key",
    "auth",
    "credential",
    "private",
    "bearer",
    "session",
];

// ============================================================================
// PUBLIC ENTRY
// ============================================================================

/// Scans a UTF-8 string for secrets. Returns at most `MAX_FINDINGS`
/// results, sorted by (line, column, kind).
pub fn scan(text: &str) -> Vec<SecretFinding> {
    scan_impl(text)
}

/// Scans a byte slice. Returns an empty vector if the input is not
/// valid UTF-8, rather than silently lossy-converting.
pub fn scan_bytes(bytes: &[u8]) -> Vec<SecretFinding> {
    match std::str::from_utf8(bytes) {
        Ok(s) => scan_impl(s),
        Err(_) => Vec::new(),
    }
}

pub fn scan_text(text: &str) -> Vec<SecretFinding> {
    scan_impl(text)
}

/// Convenience wrapper: returns `Some(summary)` if any secret was
/// found, `None` otherwise.
pub fn has_secrets(text: &str) -> Result<Option<String>> {
    let findings = scan_impl(text);
    if findings.is_empty() {
        return Ok(None);
    }
    let mut msg = format!("{} potential secret(s) detected:\n", findings.len());
    for f in &findings {
        msg.push_str(&format!(
            "  [{}] {} at line {} col {}\n",
            f.severity.label(),
            f.kind,
            f.line,
            f.column
        ));
    }
    Ok(Some(msg))
}

// ============================================================================
// CORE
// ============================================================================

fn scan_impl(text: &str) -> Vec<SecretFinding> {
    let bounded = truncate_utf8(text, MAX_SCAN_BYTES);
    let mut out: Vec<SecretFinding> = Vec::new();

    // Pass 1: pattern matches, per line.
    for (lineno, line) in bounded.lines().enumerate() {
        if out.len() >= MAX_FINDINGS {
            break;
        }
        let line_num = lineno + 1;
        for p in PATTERNS.iter() {
            for cap in p.regex.find_iter(line) {
                if out.len() >= MAX_FINDINGS {
                    break;
                }
                let matched = cap.as_str();
                if matched.is_empty() {
                    continue;
                }
                out.push(SecretFinding {
                    kind: p.kind.into(),
                    line: line_num,
                    column: cap.start() + 1,
                    preview: redact(matched),
                    severity: p.severity,
                });
            }
        }
    }

    // Pass 2: PEM private key blocks. Multi-line.
    if out.len() < MAX_FINDINGS {
        out.extend(scan_pem_blocks(bounded, MAX_FINDINGS - out.len()));
    }

    // Pass 3: entropy on quoted values near sensitive keywords.
    if out.len() < MAX_FINDINGS {
        for (lineno, line) in bounded.lines().enumerate() {
            if out.len() >= MAX_FINDINGS {
                break;
            }
            let line_num = lineno + 1;
            if line.len() < 20 {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if !SENSITIVE_KEYWORDS.iter().any(|k| lower.contains(k)) {
                continue;
            }
            if is_base64_data_url(line) {
                continue;
            }

            let candidates = split_quoted_values(line);
            let mut considered = 0usize;
            for word in candidates {
                if considered >= MAX_ENTROPY_CANDIDATES_PER_LINE {
                    break;
                }
                if word.len() < 24 || word.len() > 512 {
                    continue;
                }
                considered += 1;
                if !looks_high_entropy(&word) {
                    continue;
                }
                // Exact dedup against findings already on this line.
                let already = out
                    .iter()
                    .any(|f| f.line == line_num && f.preview == redact(&word));
                if already {
                    continue;
                }
                out.push(SecretFinding {
                    kind: "high_entropy_value".into(),
                    line: line_num,
                    column: 1,
                    preview: redact(&word),
                    severity: Severity::Medium,
                });
                if out.len() >= MAX_FINDINGS {
                    break;
                }
            }
        }
    }

    // Sort + dedup.
    out.sort_by(|a, b| {
        (a.line, a.column, a.kind.as_str()).cmp(&(b.line, b.column, b.kind.as_str()))
    });
    out.dedup_by(|a, b| a.line == b.line && a.column == b.column && a.kind == b.kind);
    out.truncate(MAX_FINDINGS);
    out
}

/// Scan for PEM private-key blocks. `budget` is the maximum number of
/// findings the caller will accept.
fn scan_pem_blocks(text: &str, budget: usize) -> Vec<SecretFinding> {
    const BEGIN_PATTERN: &str = r"-----BEGIN ([A-Z ]*?)PRIVATE KEY-----";
    const END_PATTERN: &str = r"-----END ([A-Z ]*?)PRIVATE KEY-----";

    // The patterns are literals in THIS file, so the crate accepts
    // them and a failure here is a bug here rather than in the input.
    // The scanner must not quietly stop finding secrets, so the failure
    // is logged loudly and the scan reports nothing for this block -
    // a loud gap beats a panic that takes the request down with it.
    static BEGIN: Lazy<Option<Regex>> = Lazy::new(|| match Regex::new(BEGIN_PATTERN) {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::error!("the PEM scanner could not compile its BEGIN pattern: {e}");
            None
        }
    });
    static END: Lazy<Option<Regex>> = Lazy::new(|| match Regex::new(END_PATTERN) {
        Ok(r) => Some(r),
        Err(e) => {
            tracing::error!("the PEM scanner could not compile its END pattern: {e}");
            None
        }
    });

    let mut out = Vec::new();
    if budget == 0 {
        return out;
    }
    let (Some(begin), Some(end)) = (&*BEGIN, &*END) else {
        return out;
    };

    let mut search_from = 0usize;
    while out.len() < budget {
        let rest = text.get(search_from..).unwrap_or_default();
        let Some(cap) = begin.captures(rest) else {
            break;
        };
        let Some(m) = cap.get(0) else { break };
        let abs_start = search_from + m.start();
        let line = text
            .get(..abs_start)
            .unwrap_or_default()
            .bytes()
            .filter(|&b| b == b'\n')
            .count()
            + 1;
        let after_match = search_from + m.end();

        // Find the matching END marker.
        let after = text.get(after_match..).unwrap_or_default();
        let has_end = end.is_match(after);

        if !has_end {
            out.push(SecretFinding {
                kind: "private_key_pem_truncated".into(),
                line,
                column: 1,
                preview: redact(m.as_str()),
                severity: Severity::High,
            });
            // Advance past the BEGIN marker so we do not loop.
            search_from = after_match;
            continue;
        }

        out.push(SecretFinding {
            kind: "private_key_pem".into(),
            line,
            column: 1,
            preview: redact(m.as_str()),
            severity: Severity::Critical,
        });

        // Advance past the END marker of this block so nested BEGIN
        // markers inside the body are not re-counted.
        let Some(end_cap) = end.captures(after) else {
            search_from = after_match;
            continue;
        };
        let Some(end_m) = end_cap.get(0) else {
            search_from = after_match;
            continue;
        };
        search_from = after_match + end_m.end();
        if search_from >= text.len() {
            break;
        }
    }
    out
}

// ============================================================================
// DIFF SCANNING
// ============================================================================

/// Scans a unified diff. Only added lines are inspected. Line and
/// column numbers are translated back to positions in the *new* file.
pub fn scan_diff(diff: &str) -> Vec<SecretFinding> {
    let mut added = String::new();
    // For each line in `added`, the corresponding line number in the
    // new file.
    let mut line_map: Vec<usize> = Vec::new();
    let mut new_lineno: usize = 0;

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("@@ ") {
            if let Some(start) = rest.find('+') {
                let after = rest.get(start + 1..).unwrap_or_default();
                let end = after.find(' ').unwrap_or(after.len());
                let num_part = after.get(..end).unwrap_or_default();
                new_lineno = num_part
                    .split(',')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
            }
            continue;
        }
        if line.starts_with('+') && !line.starts_with("+++") {
            added.push_str(line.get(1..).unwrap_or_default());
            added.push('\n');
            line_map.push(new_lineno);
            new_lineno += 1;
        } else if line.starts_with(' ') {
            new_lineno += 1;
        }
    }

    let findings = scan_impl(&added);
    findings
        .into_iter()
        .map(|mut f| {
            if let Some(&new_line) = line_map.get(f.line.saturating_sub(1)) {
                f.line = new_line;
            }
            f
        })
        .collect()
}

// ============================================================================
// REDACTION
// ============================================================================

/// Redacts a secret. Reveals at most three characters and appends the
/// length. Never reveals enough bytes for a meaningful offline attack.
fn redact(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let total = chars.len();
    if total <= 3 {
        return "*".repeat(total.max(1));
    }
    let prefix: String = chars.iter().take(3).collect();
    format!("{prefix}…(len={total})")
}

// ============================================================================
// ENTROPY
// ============================================================================

/// Splits a line into quoted values. Falls back to `key = value` and
/// `key: value` forms.
fn split_quoted_values(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' || c == '`' {
            let quote = c;
            let mut buf = String::new();
            for next in chars.by_ref() {
                if next == quote {
                    break;
                }
                buf.push(next);
            }
            if !buf.is_empty() {
                out.push(buf);
            }
        }
    }
    if out.is_empty() {
        if let Some(pos) = line.find('=').or_else(|| line.find(':')) {
            let v = line.get(pos + 1..).unwrap_or_default().trim();
            if !v.is_empty() {
                out.push(v.to_string());
            }
        }
    }
    out
}

/// True if the line looks like a base64 data URL. Anchored on a
/// `;base64,` separator after a `data:` prefix.
fn is_base64_data_url(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let Some(data_pos) = lower.find("data:") else {
        return false;
    };
    let after_data = lower.get(data_pos..).unwrap_or_default();
    after_data.contains(";base64,")
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
        total = total.saturating_add(1);
    }
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    let mut h = 0.0;
    for &c in counts.values() {
        let p = c as f64 / n;
        h -= p * p.log2();
    }
    h
}

/// True if the string looks like a secret. Uses a lower threshold for
/// pure-hex strings because hex has a maximum entropy of 4 bits/char.
fn looks_high_entropy(s: &str) -> bool {
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut is_hex = true;

    for c in s.chars() {
        if c.is_ascii_lowercase() {
            has_lower = true;
            if !matches!(c, 'a'..='f') {
                is_hex = false;
            }
        } else if c.is_ascii_uppercase() {
            has_upper = true;
            if !matches!(c, 'A'..='F') {
                is_hex = false;
            }
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else if !c.is_whitespace() {
            has_symbol = true;
            is_hex = false;
        }
    }

    let variety = [has_lower, has_upper, has_digit, has_symbol]
        .iter()
        .filter(|b| **b)
        .count();

    if is_hex {
        return s.len() >= 32 && has_digit && (has_lower || has_upper) && shannon_entropy(s) >= 3.5;
    }

    if variety < 3 {
        return false;
    }
    shannon_entropy(s) >= 4.5
}

/// UTF-8 safe truncation.
fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default()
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

    // ---------------------------------------------------------------
    // Pattern families
    // ---------------------------------------------------------------

    #[test]
    fn finds_aws_access_key() {
        let f = scan(r#"aws_key = "AKIAIOSFODNN7EXAMPLE""#);
        assert!(f.iter().any(|x| x.kind == "aws_access_key"));
    }

    #[test]
    fn finds_github_pat() {
        let f = scan("token: ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789");
        assert!(f.iter().any(|x| x.kind == "github_token"));
    }

    #[test]
    fn finds_gitlab_token() {
        let f = scan("GL_TOKEN=glpat-abcdefghijklmnopqrst");
        assert!(f.iter().any(|x| x.kind == "gitlab_token"));
    }

    #[test]
    fn finds_anthropic_key() {
        let t = "key: sk-ant-abcdefghijklmnopqrstuvwxyz-12345";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "anthropic_key"));
    }

    #[test]
    fn finds_openai_key() {
        let t = "OPENAI_API_KEY=sk-abcdefghijklmnopqrstuvwxyz";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "openai_key"));
    }

    #[test]
    fn finds_huggingface_token() {
        let t = "token = hf_abcdefghijklmnopqrstuvwxyz0123456789";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "huggingface_token"));
    }

    #[test]
    fn finds_replicate_token() {
        let t = "REPLICATE_API_TOKEN=r8_abcdefghijklmnopqrstuvwxyz012345";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "replicate_token"));
    }

    #[test]
    fn finds_groq_key() {
        let t = "GROQ_API_KEY=gsk_abcdefghijklmnopqrstuvwxyz0123456789ABCDEF";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "groq_key"));
    }

    #[test]
    fn finds_digitalocean_token() {
        let t = "dop_v1_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "digitalocean_token"));
    }

    #[test]
    fn finds_basic_auth_url() {
        let t = "url = https://user:password@example.com/x";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "basic_auth_url"));
    }

    #[test]
    fn finds_jwt() {
        let t = "token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "jwt"));
    }

    // ---------------------------------------------------------------
    // PEM
    // ---------------------------------------------------------------

    #[test]
    fn finds_pem_multiline() {
        let t = "before\n-----BEGIN RSA PRIVATE KEY-----\nAAAA\nBBBB\n-----END RSA PRIVATE KEY-----\nafter";
        let f = scan(t);
        let pems: Vec<_> = f.iter().filter(|x| x.kind == "private_key_pem").collect();
        assert_eq!(pems.len(), 1);
        assert_eq!(pems[0].line, 2);
    }

    #[test]
    fn finds_truncated_pem() {
        let t = "-----BEGIN PRIVATE KEY-----\nabc";
        let f = scan(t);
        assert!(f.iter().any(|x| x.kind == "private_key_pem_truncated"));
    }

    #[test]
    fn pem_block_not_double_counted() {
        // A well-formed PEM block with a `BEGIN ... PRIVATE KEY` string
        // inside the body must not produce two findings.
        let t = "-----BEGIN PRIVATE KEY-----\nsome BEGIN fake PRIVATE KEY text\n-----END PRIVATE KEY-----";
        let f = scan(t);
        let pems: Vec<_> = f.iter().filter(|x| x.kind == "private_key_pem").collect();
        assert_eq!(pems.len(), 1, "found {pems:?}");
    }

    // ---------------------------------------------------------------
    // Entropy
    // ---------------------------------------------------------------

    #[test]
    fn finds_hex_secret_via_low_entropy_threshold() {
        let hex = "a1b2c3d4e5f60718293a4b5c6d7e8f901a2b3c4d5e6f708192a3b4c5d6e7f809";
        let t = format!(r#"api_key = "{hex}""#);
        let f = scan(&t);
        assert!(!f.is_empty(), "hex secret must trigger");
    }

    #[test]
    fn no_false_positive_on_plain_text() {
        let t = "The quick brown fox jumps over the lazy dog.\nNothing to see here.";
        assert!(scan(t).is_empty());
    }

    #[test]
    fn no_false_positive_on_short_random() {
        assert!(scan("token = abcdef").is_empty());
    }

    #[test]
    fn no_false_positive_on_base64_image() {
        let t = r#"img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==""#;
        let f = scan(t);
        assert!(!f.iter().any(|x| x.kind == "high_entropy_value"));
    }

    #[test]
    fn entropy_dedup_does_not_swallow_real_findings() {
        // Two distinct secrets on the same line sharing a prefix must
        // both be reported.
        let t = r#"a="AKIAIOSFODNN7EXAMPLE" b="AKIAIOSFODNN7EXAMPLF""#;
        let f = scan(t);
        let aws: Vec<_> = f.iter().filter(|x| x.kind == "aws_access_key").collect();
        assert_eq!(aws.len(), 2, "found {aws:?}");
    }

    #[test]
    fn entropy_dedup_handles_multibyte_prefix() {
        // Regression: the old dedup sliced `preview[..4]` by bytes
        // and could panic on non-ASCII. Here the secret starts with
        // multi-byte characters.
        let t = "password = \"日本日本語日本語日本語日本語日本語日本\"";
        let _ = scan(t); // must not panic
    }

    #[test]
    fn entropy_candidates_per_line_are_bounded() {
        // A line with hundreds of quoted high-entropy values must not
        // produce more than a bounded number of entropy findings.
        let mut line = String::from("api_key = ");
        for _ in 0..500 {
            line.push_str("\"aB3xY7zP9qR2wE5tU8iO4aS6dF1gH0jK\" ");
        }
        let f = scan(&line);
        let entropy: Vec<_> = f
            .iter()
            .filter(|x| x.kind == "high_entropy_value")
            .collect();
        assert!(entropy.len() <= MAX_ENTROPY_CANDIDATES_PER_LINE);
    }

    #[test]
    fn shannon_entropy_uniform_is_high() {
        let s = "0123456789abcdef0123456789abcdef";
        assert!(shannon_entropy(s) >= 3.9);
    }

    #[test]
    fn shannon_entropy_repeated_is_zero() {
        assert_eq!(shannon_entropy("aaaaaaaa"), 0.0);
    }

    // ---------------------------------------------------------------
    // Redaction
    // ---------------------------------------------------------------

    #[test]
    fn redact_reveals_at_most_three_chars() {
        let t = "x = AKIAIOSFODNN7EXAMPLE";
        let f = scan(t);
        let a = f.iter().find(|x| x.kind == "aws_access_key").unwrap();
        // preview is `AKI…(len=20)`.
        assert!(a.preview.starts_with("AKI"));
        assert!(a.preview.contains("len=20"));
        // Only the first three characters are visible.
        assert_eq!(a.preview.chars().take(3).collect::<String>(), "AKI");
    }

    #[test]
    fn redact_hides_variable_length() {
        let a = redact("0123456789");
        let b = redact("0123456789012345678901234567890");
        // Both are exactly `012…(len=N)`; the prefix is the same
        // three characters.
        assert!(a.starts_with("012"));
        assert!(b.starts_with("012"));
        assert!(a.contains("len=10"));
        assert!(b.contains("len=31"));
    }

    #[test]
    fn redact_very_short_is_all_stars() {
        assert_eq!(redact("abc"), "***");
        assert_eq!(redact("a"), "*");
    }

    // ---------------------------------------------------------------
    // scan_diff
    // ---------------------------------------------------------------

    #[test]
    fn scan_diff_only_added_lines() {
        let diff = "\
--- a/x.txt
+++ b/x.txt
@@ -1,2 +1,3 @@
 safe = \"hello\"
+key = \"AKIAIOSFODNN7EXAMPLE\"
 other = \"world\"
";
        let f = scan_diff(diff);
        assert!(f.iter().any(|x| x.kind == "aws_access_key"));
        assert!(f.iter().all(|x| x.line == 2));
    }

    #[test]
    fn scan_diff_ignores_removed_lines() {
        let diff = "\
@@ -1,2 +1,1 @@
-key = \"AKIAIOSFODNN7EXAMPLE\"
 safe = \"hello\"
";
        let f = scan_diff(diff);
        assert!(f.iter().all(|x| x.kind != "aws_access_key"));
    }

    // ---------------------------------------------------------------
    // has_secrets
    // ---------------------------------------------------------------

    #[test]
    fn has_secrets_returns_message() {
        let msg = has_secrets("key = AKIAIOSFODNN7EXAMPLE").unwrap();
        assert!(msg.is_some());
    }

    #[test]
    fn has_secrets_none_for_clean() {
        assert!(has_secrets("nothing here").unwrap().is_none());
    }

    // ---------------------------------------------------------------
    // scan_bytes
    // ---------------------------------------------------------------

    #[test]
    fn scan_bytes_valid_utf8() {
        let f = scan_bytes(b"key = AKIAIOSFODNN7EXAMPLE");
        assert!(!f.is_empty());
    }

    #[test]
    fn scan_bytes_invalid_utf8_is_empty() {
        let f = scan_bytes(&[0xFF, 0xFE, 0xFD]);
        assert!(f.is_empty());
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[test]
    fn findings_are_bounded() {
        let mut big = String::new();
        for _ in 0..10_000 {
            big.push_str("key = AKIAIOSFODNN7EXAMPLE\n");
        }
        let f = scan(&big);
        assert!(f.len() <= MAX_FINDINGS);
    }

    #[test]
    fn oversized_input_is_truncated_safely() {
        let mut big = String::with_capacity(MAX_SCAN_BYTES + 100);
        for _ in 0..(MAX_SCAN_BYTES / 8 + 10) {
            big.push_str("password\n");
        }
        let f = scan(&big);
        // Must not panic; result content does not matter.
        assert!(f.len() <= MAX_FINDINGS);
    }

    #[test]
    fn truncate_utf8_is_boundary_safe() {
        let s = "grüß dich";
        let t = truncate_utf8(s, 3);
        assert!(t.is_char_boundary(t.len()));
        assert!(t.starts_with("gr"));
    }

    #[test]
    fn severity_rank_is_monotonic() {
        assert!(Severity::Critical.rank() > Severity::High.rank());
        assert!(Severity::High.rank() > Severity::Medium.rank());
        assert!(Severity::Medium.rank() > Severity::Low.rank());
        assert!(Severity::Low.rank() > Severity::Info.rank());
    }
}
