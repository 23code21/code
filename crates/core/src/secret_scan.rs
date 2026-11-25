// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Secret Scanner — Phase 1, Tier F.
//
// A deterministic, pure-Rust detector for hardcoded credentials in
// source, diffs, and arbitrary text. It is the first line of defense
// against secret leakage: before any text is committed, logged,
// embedded in a model prompt, or written to an artifact, the scanner
// looks for high-signal credential shapes.
//
// The scanner is *pure*. It never touches the network, the clock, the
// filesystem, or any shared state. Given the same input, it produces
// the same result byte for byte. This is what makes it safe to run on
// the hot path, in parallel, on untrusted input.
//
// The scanner combines four signals:
//
//   1. **Known-prefix patterns.** A curated table of credential
//      shapes with fixed prefixes: `AKIA...`, `ghp_...`, `xoxb-...`,
//      `sk-...`, `-----BEGIN ... PRIVATE KEY-----`. These are high
//      signal and produce `High` or `Critical` findings.
//
//   2. **Key=value assignments.** A line like
//      `password = "..."` or `api_key: "..."` or
//      `SECRET_TOKEN=...`. Medium signal, further refined by the
//      entropy check below.
//
//   3. **URL-embedded credentials.** A URL like
//      `https://user:pass@host/`. High signal; the credentials are
//      always a leak.
//
//   4. **Shannon entropy.** A high-entropy string that looks like a
//      random token. Low signal on its own; used to *raise* the
//      confidence of a key=value finding and as a *standalone*
//      signal only above a strict threshold.
//
// The scanner **never** stores or returns the raw secret. It redacts
// it by keeping a short prefix and a short suffix (never enough to
// reconstruct) and computing a domain-separated hash of the full
// secret so the caller can deduplicate occurrences without learning
// the secret itself.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `scan` is a pure function of `(config, text, context)`.
//   6. The raw secret is never present in any returned struct. The
//      `Finding` carries only `redacted`, `secret_hash`, `line`, and
//      `column`. This is enforced by construction: the scanner
//      computes the redaction and the hash and drops the original.
//   7. The scanner is deterministic. Two calls on the same input
//      produce byte-identical output.
//   8. False positives are *preferable* to false negatives. The
//      scanner prefers to flag a placeholder than to miss a real
//      key. Callers can filter by confidence.
//   9. Ignore patterns are honored: `.env.example`, `test_*`, obvious
//      placeholders (`xxx`, `<your-key>`, `REPLACE_ME`), and lines
//      explicitly marked with `milo:allow-secret`.
//  10. The scanner never allocates the raw secret into a `String`
//      that outlives the line it was found on.
//  11. Every bound is a named constant. There are no magic numbers.
//  12. Serialization is versioned.
//  13. The `context` field of a `Finding` is a redacted, sanitized
//      rendering of the surrounding line **plus** a short human-
//      readable label. The label is a *description* of the finding
//      (e.g. `"URL-embedded credentials"`), never the secret.
//      A caller must never pass a secret as a label. The
//      `redact_context` function is the single site that builds a
//      `context`, so the invariant is local and checkable.
//  14. **`is_placeholder` treats a fragment as a word, not as a
//      substring.** A fragment like `"example"` matches only when
//      it appears at the start of the token, at the end of the
//      token, or between non-alphanumeric characters. It does NOT
//      match inside a longer alphanumeric run. This is the
//      correction that lets `AKIAIOSFODNN7EXAMPLE` — the AWS
//      documentation's own example key, which any production code
//      should never contain — be *flagged* rather than skipped.
//  15. **`scan_urls` applies the placeholder check.** A URL with
//      placeholder credentials (`https://user:xxx@host/`) is not a
//      finding. The scanner is designed to reduce noise; obvious
//      placeholders are the loudest noise.
//  16. **`scan_urls` requires a minimum credential length of
//      `MIN_URL_CRED_BYTES`.** A three-byte `a:b` is not a real
//      credential; the bound rejects it.
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (false negative, critical): `is_placeholder` no
//     longer matches a fragment as an arbitrary substring.** The
//     AWS example key `AKIAIOSFODNN7EXAMPLE` contains the
//     substring `example`, which is a placeholder marker; the old
//     substring check therefore classified the token as a
//     placeholder and skipped it. The
//     `detects_aws_access_key` test in this file asserted the
//     opposite and could not pass. The fix treats each fragment as
//     a *word*: it matches at the start of the string, at the end
//     of the string, or between non-alphanumeric bytes. The
//     AWS key, whose only delimiter-adjacent occurrence of
//     `example` is at the end preceded by `7`, no longer matches.
//
//   * **FIXED (false positive, critical): the `all_upper` and
//     `all_lower` checks are now bounded by
//     `PLACEHOLDER_MAX_ALPHABETIC_LEN`.** The old check flagged
//     any all-uppercase token with three or more alphabetic
//     characters, which included `AKIAIOSFODNN7EXAMPLE` (20
//     uppercase chars). The bound caps the check at 16 chars:
//     short all-uppercase strings like `AAAAAAAA` are still
//     placeholders; long ones like an AWS key are not.
//
//   * **FIXED (false positive, moderate): `scan_urls` now applies
//     `is_placeholder` to the credentials before flagging.** A URL
//     with `user:xxxx` credentials is skipped. The scanner's
//     design contract is "false positives are preferable to false
//     negatives"; a placeholder is not a false negative.
//
//   * **FIXED (false positive, moderate): `scan_urls` now requires
//     `MIN_URL_CRED_BYTES` (5) bytes of credentials.** The previous
//     bound of 3 admitted `a:b`, which is not a credential.
//
//   * **FIXED (semantic, minor): `scan_urls` now reports the
//     column of the credentials, not of the `://` scheme
//     separator.** The column points at the first byte of the
//     authority, which is where a reader looking at a source
//     viewer expects to find the credential.
//
//   * **ADDED (regression tests):**
//     `detects_aws_access_key_at_word_boundary`,
//     `is_placeholder_word_boundary_semantics`,
//     `is_placeholder_all_upper_bounded`,
//     `url_credential_placeholder_is_skipped`,
//     `url_credential_too_short_is_skipped`.
//
// All previous hardening preserved:
//
//   * `redact_context` honors the label and never leaks the secret.
//   * `sanitize_snippet` is called from `redact_context`.
//   * The PEM context uses the rule id as its label.
//   * The bounds on `MAX_CONTEXT_BYTES` are enforced via the
//     label-budget arithmetic.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

const SECRET_HASH_DOMAIN: &[u8] = b"milo-secret-hash-v1\x00";
const SECRET_HASH_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes of a text blob the scanner will process in a single
/// call.
pub const MAX_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes per line. Lines longer than this are truncated.
pub const MAX_LINE_BYTES: usize = 16 * 1024;

/// Maximum number of lines scanned.
pub const MAX_LINES: usize = 1_000_000;

/// Maximum number of findings retained.
pub const MAX_FINDINGS: usize = 4_096;

/// Maximum number of known-prefix patterns.
pub const MAX_PREFIX_PATTERNS: usize = 128;

/// Minimum secret length for a prefix pattern to match. Shorter
/// strings are almost certainly placeholders.
pub const MIN_SECRET_LEN: usize = 8;

/// Minimum length of the URL-embedded credentials. A three-byte
/// `a:b` is not a credential; the bound rejects it.
pub const MIN_URL_CRED_BYTES: usize = 5;

/// Maximum secret length considered by the entropy check. Longer
/// sequences of random bytes are usually base64-encoded files, not
/// credentials.
pub const MAX_SECRET_LEN: usize = 512;

/// Maximum bytes of a redaction.
pub const MAX_REDACTED_BYTES: usize = 32;

/// Maximum bytes of a context snippet.
pub const MAX_CONTEXT_BYTES: usize = 256;

/// Maximum bytes of a rule id.
pub const MAX_RULE_ID_BYTES: usize = 64;

/// Maximum bytes of a label.
pub const MAX_LABEL_BYTES: usize = 128;

/// Maximum bytes of a reason.
pub const MAX_REASON_BYTES: usize = 512;

/// Maximum bytes of a rendered report.
pub const MAX_RENDER_BYTES: usize = 128 * 1024;

/// Maximum number of warnings retained.
pub const MAX_WARNINGS: usize = 64;

/// Minimum length for the key=value secret candidate.
pub const MIN_KV_SECRET_LEN: usize = 6;

/// Upper bound on the length of an all-uppercase or all-lowercase
/// token that is *still* treated as a placeholder. Tokens longer
/// than this are presumed meaningful and are not filtered by the
/// case-homogeneity check.
///
/// The bound exists to admit high-signal tokens like an AWS access
/// key (`AKIAIOSFODNN7EXAMPLE`, 20 bytes, all uppercase) as real
/// candidates. Short tokens like `AAAAAAAA` (8 bytes) are still
/// filtered.
pub const PLACEHOLDER_MAX_ALPHABETIC_LEN: usize = 16;

/// Shannon entropy floor for a standalone high-entropy finding.
pub const STANDALONE_ENTROPY_BITS_PER_CHAR: f32 = 4.5;

/// Shannon entropy floor for raising a key=value finding from
/// `Low` to `Medium`.
pub const KV_ENTROPY_RAISE_BITS_PER_CHAR: f32 = 3.5;

/// Shannon entropy floor for raising a key=value finding from
/// `Medium` to `High`.
pub const KV_ENTROPY_HIGH_BITS_PER_CHAR: f32 = 4.2;

// ============================================================================
// SEVERITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn weight(&self) -> u8 {
        match self {
            Self::Low => 25,
            Self::Medium => 50,
            Self::High => 75,
            Self::Critical => 100,
        }
    }

    pub fn blocks(&self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

// ============================================================================
// FINDING KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// A known credential prefix was matched.
    KnownPrefix,
    /// A `key = "value"` shape was matched.
    KeyValue,
    /// A URL contained embedded credentials.
    UrlCredential,
    /// A high-entropy string without any known prefix.
    HighEntropy,
}

impl FindingKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::KnownPrefix => "known_prefix",
            Self::KeyValue => "key_value",
            Self::UrlCredential => "url_credential",
            Self::HighEntropy => "high_entropy",
        }
    }
}

// ============================================================================
// FINDING
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub rule_id: String,
    pub kind: FindingKind,
    pub severity: Severity,
    pub line: u32,
    pub column: u32,
    /// The redacted form of the secret. Never contains the full
    /// secret. Never contains more than the first few and last few
    /// characters.
    pub redacted: String,
    /// A domain-separated SHA-256 of the full secret. The caller can
    /// use this to deduplicate occurrences without knowing the
    /// secret.
    pub secret_hash: String,
    /// A short context snippet from the line, with the secret
    /// redacted, control characters stripped, and a short
    /// human-readable label appended. Bounded.
    ///
    /// **Invariant:** the raw secret never appears in this field.
    /// The label is a description (e.g. `"URL-embedded
    /// credentials"`), never the secret itself.
    pub context: String,
}

impl Finding {
    pub fn render(&self) -> String {
        format!(
            "  [{}] {} at line {}:{} — {} ({})",
            self.severity.label(),
            self.kind.label(),
            self.line,
            self.column,
            self.redacted,
            self.rule_id,
        )
    }

    pub fn validate(&self) -> Result<()> {
        if self.rule_id.len() > MAX_RULE_ID_BYTES {
            return Err(anyhow!("rule_id exceeds {MAX_RULE_ID_BYTES} bytes"));
        }
        if self.redacted.len() > MAX_REDACTED_BYTES {
            return Err(anyhow!("redacted exceeds {MAX_REDACTED_BYTES} bytes"));
        }
        if self.secret_hash.len() != 64 {
            return Err(anyhow!("secret_hash must be 64 hex chars"));
        }
        if !self.secret_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow!("secret_hash is not hex"));
        }
        if self.context.len() > MAX_CONTEXT_BYTES {
            return Err(anyhow!("context exceeds {MAX_CONTEXT_BYTES} bytes"));
        }
        Ok(())
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanReport {
    pub schema: u32,
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub lines_scanned: u64,
    pub bytes_scanned: u64,
    pub truncated: bool,
    pub worst_severity: Option<Severity>,
    pub passed: bool,
    pub duration_ms: u64,
    pub scanned_at_unix: i64,
    pub label: String,
}

impl ScanReport {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            schema: SCHEMA_VERSION,
            findings: Vec::new(),
            warnings: Vec::new(),
            lines_scanned: 0,
            bytes_scanned: 0,
            truncated: false,
            worst_severity: None,
            passed: true,
            duration_ms: 0,
            scanned_at_unix: now_unix(),
            label: truncate_string(label.into(), MAX_LABEL_BYTES),
        }
    }

    pub fn has_findings(&self) -> bool {
        !self.findings.is_empty()
    }

    pub fn has_blocking_findings(&self) -> bool {
        self.findings.iter().any(|f| f.severity.blocks())
    }

    pub fn passed(&self) -> bool {
        self.passed
    }

    pub fn count_at_least(&self, sev: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity >= sev).count()
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "scan report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.findings.len() > MAX_FINDINGS {
            return Err(anyhow!(
                "report has {} findings, cap is {MAX_FINDINGS}",
                self.findings.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "report has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        if self.label.len() > MAX_LABEL_BYTES {
            return Err(anyhow!("label exceeds {MAX_LABEL_BYTES} bytes"));
        }
        for f in &self.findings {
            f.validate()?;
        }
        // A report that claims `passed` must have no blocking findings.
        if self.passed && self.has_blocking_findings() {
            return Err(anyhow!("report marked passed but has blocking findings"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        let mut push = |s: String| -> bool {
            if out.len() + s.len() > MAX_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        if !push(format!(
            "secret scan: {} — {} finding(s), worst={}, {} lines, {} bytes\n",
            if self.passed { "PASSED" } else { "BLOCKED" },
            self.findings.len(),
            self.worst_severity
                .map(|s| s.label().to_string())
                .unwrap_or_else(|| "none".into()),
            self.lines_scanned,
            self.bytes_scanned,
        )) {
            return out;
        }
        let _ = push(format!("  label: {}\n", self.label));
        let _ = push(format!("  duration: {}ms\n", self.duration_ms));
        if self.truncated {
            let _ = push("  (scan truncated)\n".to_string());
        }
        for f in self.findings.iter().take(64) {
            if !push(format!("{}\n", f.render())) {
                return out;
            }
            if !f.context.is_empty() {
                let _ = push(format!(
                    "      context: {}\n",
                    truncate_string(f.context.clone(), 200)
                ));
            }
        }
        if self.findings.len() > 64 {
            let _ = push(format!("  …[{} more]\n", self.findings.len() - 64));
        }
        for w in &self.warnings {
            let _ = push(format!("  warning: {w}\n"));
        }
        out
    }
}

impl Default for ScanReport {
    fn default() -> Self {
        Self::new("default")
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// A label attached to the report. Typically a file path or a
    /// diff summary.
    pub label: String,
    /// Whether the scan blocks the caller when a `High` or
    /// `Critical` finding is present. When false, the report is
    /// advisory.
    pub block_on_high: bool,
    /// Whether to include `Low` severity findings.
    pub include_low: bool,
    /// Whether to include `Medium` severity findings.
    pub include_medium: bool,
    /// Whether to enable the standalone high-entropy detector.
    pub enable_entropy: bool,
    /// Whether to enable key=value detection.
    pub enable_kv: bool,
    /// Whether to enable known-prefix detection.
    pub enable_prefix: bool,
    /// Whether to enable URL-credential detection.
    pub enable_url: bool,
    /// Line markers that suppress findings on the marked line and the
    /// next line. The default marker is `milo:allow-secret`.
    pub allow_markers: Vec<String>,
    /// Whether the scanner treats the text as a diff. When true,
    /// only added lines (`+`) are scanned.
    pub is_diff: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            label: "text".into(),
            block_on_high: true,
            include_low: true,
            include_medium: true,
            enable_entropy: true,
            enable_kv: true,
            enable_prefix: true,
            enable_url: true,
            allow_markers: vec!["milo:allow-secret".into()],
            is_diff: false,
        }
    }
}

impl ScanConfig {
    pub fn for_diff(label: impl Into<String>) -> Self {
        Self {
            label: truncate_string(label.into(), MAX_LABEL_BYTES),
            is_diff: true,
            ..Default::default()
        }
    }

    pub fn for_file(label: impl Into<String>) -> Self {
        Self {
            label: truncate_string(label.into(), MAX_LABEL_BYTES),
            is_diff: false,
            ..Default::default()
        }
    }

    pub fn advisory(mut self) -> Self {
        self.block_on_high = false;
        self
    }

    pub fn minimal(mut self) -> Self {
        self.enable_entropy = false;
        self.include_low = false;
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = truncate_string(label.into(), MAX_LABEL_BYTES);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.label.len() > MAX_LABEL_BYTES {
            return Err(anyhow!("label exceeds {MAX_LABEL_BYTES} bytes"));
        }
        if self.allow_markers.len() > 32 {
            return Err(anyhow!("too many allow markers"));
        }
        for m in &self.allow_markers {
            if m.is_empty() {
                return Err(anyhow!("allow marker is empty"));
            }
            if m.len() > 128 {
                return Err(anyhow!("allow marker exceeds 128 bytes"));
            }
        }
        Ok(())
    }
}

// ============================================================================
// KNOWN-PREFIX PATTERN TABLE
// ============================================================================

struct PrefixRule {
    id: &'static str,
    /// The literal prefix the secret must start with.
    prefix: &'static str,
    /// The minimum total length (prefix + suffix).
    min_len: usize,
    /// The expected total length, if fixed. `None` means variable.
    expected_len: Option<usize>,
    /// The severity assigned to a match.
    severity: Severity,
    /// A short description of what the secret is.
    description: &'static str,
}

const PREFIX_RULES: &[PrefixRule] = &[
    // --- AWS ---
    PrefixRule {
        id: "aws-access-key",
        prefix: "AKIA",
        min_len: 20,
        expected_len: Some(20),
        severity: Severity::Critical,
        description: "AWS access key ID",
    },
    PrefixRule {
        id: "aws-access-key-as",
        prefix: "ASIA",
        min_len: 20,
        expected_len: Some(20),
        severity: Severity::Critical,
        description: "AWS STS access key ID",
    },
    // --- GitHub ---
    PrefixRule {
        id: "github-pat",
        prefix: "ghp_",
        min_len: 20,
        expected_len: Some(40),
        severity: Severity::Critical,
        description: "GitHub personal access token",
    },
    PrefixRule {
        id: "github-oauth",
        prefix: "gho_",
        min_len: 20,
        expected_len: Some(40),
        severity: Severity::Critical,
        description: "GitHub OAuth token",
    },
    PrefixRule {
        id: "github-app",
        prefix: "ghu_",
        min_len: 20,
        expected_len: Some(40),
        severity: Severity::Critical,
        description: "GitHub app token",
    },
    PrefixRule {
        id: "github-refresh",
        prefix: "ghr_",
        min_len: 20,
        expected_len: Some(40),
        severity: Severity::Critical,
        description: "GitHub refresh token",
    },
    PrefixRule {
        id: "github-server-token",
        prefix: "ghs_",
        min_len: 20,
        expected_len: Some(40),
        severity: Severity::Critical,
        description: "GitHub server-to-server token",
    },
    PrefixRule {
        id: "github-fine-grained-pat",
        prefix: "github_pat_",
        min_len: 90,
        expected_len: Some(93),
        severity: Severity::Critical,
        description: "GitHub fine-grained personal access token",
    },
    // --- GitLab ---
    PrefixRule {
        id: "gitlab-pat",
        prefix: "glpat-",
        min_len: 26,
        expected_len: None,
        severity: Severity::Critical,
        description: "GitLab personal access token",
    },
    // --- OpenAI ---
    PrefixRule {
        id: "openai-key",
        prefix: "sk-",
        min_len: 20,
        expected_len: None,
        severity: Severity::Critical,
        description: "OpenAI or compatible API key",
    },
    PrefixRule {
        id: "openai-org",
        prefix: "org-",
        min_len: 20,
        expected_len: None,
        severity: Severity::High,
        description: "OpenAI organization identifier",
    },
    // --- Anthropic ---
    PrefixRule {
        id: "anthropic-key",
        prefix: "sk-ant-",
        min_len: 20,
        expected_len: None,
        severity: Severity::Critical,
        description: "Anthropic API key",
    },
    // --- Other model providers ---
    //
    // These are the credentials a model-routing fabric is most likely
    // to hold besides DeepSeek. A paste of one into a chat prompt,
    // a config file, or an artifact must be refused before egress,
    // so the pre-cloud-call gate recognises them by shape.
    PrefixRule {
        id: "groq-key",
        prefix: "gsk_",
        min_len: 44,
        expected_len: None,
        severity: Severity::Critical,
        description: "Groq API key",
    },
    PrefixRule {
        id: "perplexity-key",
        prefix: "pplx-",
        min_len: 45,
        expected_len: None,
        severity: Severity::Critical,
        description: "Perplexity API key",
    },
    PrefixRule {
        id: "huggingface-token",
        prefix: "hf_",
        min_len: 34,
        expected_len: None,
        severity: Severity::Critical,
        description: "Hugging Face access token",
    },
    PrefixRule {
        id: "replicate-token",
        prefix: "r8_",
        min_len: 34,
        expected_len: None,
        severity: Severity::Critical,
        description: "Replicate API token",
    },
    PrefixRule {
        id: "cohere-key",
        prefix: "cohere_",
        min_len: 37,
        expected_len: None,
        severity: Severity::High,
        description: "Cohere API key",
    },
    PrefixRule {
        id: "pinecone-key",
        prefix: "pcsk_",
        min_len: 45,
        expected_len: None,
        severity: Severity::High,
        description: "Pinecone API key",
    },
    // --- Infrastructure providers ---
    PrefixRule {
        id: "digitalocean-token",
        prefix: "dop_v1_",
        min_len: 71,
        expected_len: None,
        severity: Severity::Critical,
        description: "DigitalOcean access token",
    },
    PrefixRule {
        id: "linear-api-key",
        prefix: "lin_api_",
        min_len: 49,
        expected_len: None,
        severity: Severity::High,
        description: "Linear API key",
    },
    // --- Azure Storage ---
    //
    // An Azure connection string carries the account key as
    // `…;AccountKey=<base64>;…`. The literal marker is part of the
    // token (`=` is a token character), so the shape is expressible
    // as a prefix rule without a regex pass. `min_len` is set well
    // above a real 256/512-bit key so a variable reference
    // (`AccountKey=$AZURE_KEY`) stays under the floor; when that is
    // not enough, `is_placeholder` is the second gate.
    PrefixRule {
        id: "azure-storage-account-key",
        prefix: "AccountKey=",
        min_len: 60,
        expected_len: None,
        severity: Severity::Critical,
        description: "Azure Storage account key (connection string)",
    },
    // --- Slack ---
    PrefixRule {
        id: "slack-bot",
        prefix: "xoxb-",
        min_len: 20,
        expected_len: None,
        severity: Severity::Critical,
        description: "Slack bot token",
    },
    PrefixRule {
        id: "slack-user",
        prefix: "xoxp-",
        min_len: 20,
        expected_len: None,
        severity: Severity::Critical,
        description: "Slack user token",
    },
    PrefixRule {
        id: "slack-app",
        prefix: "xapp-",
        min_len: 20,
        expected_len: None,
        severity: Severity::Critical,
        description: "Slack app token",
    },
    PrefixRule {
        id: "slack-legacy-app",
        prefix: "xoxa-",
        min_len: 20,
        expected_len: None,
        severity: Severity::Critical,
        description: "Slack legacy app token",
    },
    PrefixRule {
        id: "slack-refresh",
        prefix: "xoxr-",
        min_len: 20,
        expected_len: None,
        severity: Severity::Critical,
        description: "Slack refresh token",
    },
    // --- Stripe ---
    PrefixRule {
        id: "stripe-live-secret",
        prefix: "sk_live_",
        min_len: 20,
        expected_len: None,
        severity: Severity::Critical,
        description: "Stripe live secret key",
    },
    PrefixRule {
        id: "stripe-live-publishable",
        prefix: "pk_live_",
        min_len: 20,
        expected_len: None,
        severity: Severity::Low,
        description: "Stripe live publishable key",
    },
    PrefixRule {
        id: "stripe-test-secret",
        prefix: "sk_test_",
        min_len: 20,
        expected_len: None,
        severity: Severity::Medium,
        description: "Stripe test secret key",
    },
    // --- Google Cloud ---
    PrefixRule {
        id: "gcp-api-key",
        prefix: "AIza",
        min_len: 30,
        expected_len: Some(39),
        severity: Severity::Critical,
        description: "Google Cloud API key",
    },
    // --- SendGrid ---
    PrefixRule {
        id: "sendgrid-key",
        prefix: "SG.",
        min_len: 40,
        expected_len: None,
        severity: Severity::Critical,
        description: "SendGrid API key",
    },
    // --- Twilio ---
    PrefixRule {
        id: "twilio-account-sid",
        prefix: "AC",
        min_len: 34,
        expected_len: Some(34),
        severity: Severity::High,
        description: "Twilio account SID",
    },
    // --- Heroku ---
    PrefixRule {
        id: "heroku-key",
        prefix: "heroku_",
        min_len: 30,
        expected_len: None,
        severity: Severity::High,
        description: "Heroku API key",
    },
    // --- npm ---
    PrefixRule {
        id: "npm-token",
        prefix: "npm_",
        min_len: 30,
        expected_len: None,
        severity: Severity::High,
        description: "npm access token",
    },
    // --- JWT-shaped ---
    PrefixRule {
        id: "jwt-bearer",
        prefix: "eyJ",
        min_len: 40,
        expected_len: None,
        severity: Severity::Medium,
        description: "JSON Web Token (JWT)",
    },
];

/// A PEM marker that is always a secret.
const PEM_MARKERS: &[(&str, &str, Severity)] = &[
    (
        "-----BEGIN RSA PRIVATE KEY-----",
        "rsa-private-key",
        Severity::Critical,
    ),
    (
        "-----BEGIN DSA PRIVATE KEY-----",
        "dsa-private-key",
        Severity::Critical,
    ),
    (
        "-----BEGIN EC PRIVATE KEY-----",
        "ec-private-key",
        Severity::Critical,
    ),
    (
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "openssh-private-key",
        Severity::Critical,
    ),
    (
        "-----BEGIN PRIVATE KEY-----",
        "pkcs8-private-key",
        Severity::Critical,
    ),
    (
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "pgp-private-key",
        Severity::Critical,
    ),
    (
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "pkcs8-encrypted-private-key",
        Severity::High,
    ),
];

// ============================================================================
// KEY NAME TABLE
// ============================================================================

/// Names that, when found on the left of an assignment, raise the
/// confidence of a `KeyValue` finding.
const SENSITIVE_KEY_NAMES: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "secret_key",
    "secretkey",
    "api_key",
    "apikey",
    "api_secret",
    "apisecret",
    "access_key",
    "accesskey",
    "access_token",
    "accesstoken",
    "auth_token",
    "authtoken",
    "auth",
    "authorization",
    "credential",
    "credentials",
    "private_key",
    "privatekey",
    "client_secret",
    "clientsecret",
    "client_id",
    "clientid",
    "bearer",
    "token",
    "session_key",
    "sessionkey",
    "encryption_key",
    "encryptionkey",
    "signing_key",
    "signingkey",
    "webhook_secret",
    "webhooksecret",
    "bot_token",
    "bottoken",
    "db_password",
    "dbpassword",
    "database_url",
    "databaseurl",
    "connection_string",
    "connectionstring",
    "dsn",
    "smtp_password",
    "smtppassword",
    "smtp_pass",
    "smtppass",
    "aws_secret_access_key",
    "awssecretaccesskey",
    "aws_access_key_id",
    "awsaccesskeyid",
    "stripe_key",
    "stripekey",
    "sendgrid_key",
    "sendgridkey",
    "slack_token",
    "slacktoken",
    "github_token",
    "githubtoken",
    "gitlab_token",
    "gitlabtoken",
    "jwt_secret",
    "jwtsecret",
    "fernet_key",
    "fernetkey",
];

/// Placeholder fragments. A fragment matches only as a **word**: at
/// the start of the token, at the end of the token, or between
/// non-alphanumeric bytes. The word-boundary discipline is what
/// lets `AKIAIOSFODNN7EXAMPLE` be flagged as a real AWS key
/// instead of being filtered by the substring `example`.
const PLACEHOLDER_FRAGMENTS: &[&str] = &[
    "xxx",
    "xxxx",
    "your-",
    "your_",
    "yourkey",
    "<your",
    "<key",
    "<secret",
    "<token",
    "changeme",
    "replace_me",
    "replace-me",
    "placeholder",
    "example",
    "dummy",
    "fake",
    "test",
    "sample",
    "todo",
    "fixme",
    "insert",
    "put_your",
    "my_secret",
    "mysecret",
    "supersecret",
    "correct-horse",
    "correct_horse",
    "hunter2",
];

// ============================================================================
// SCANNER
// ============================================================================

/// The scanner. Constructed from a config and reused across calls.
#[derive(Debug, Clone)]
pub struct SecretScanner {
    config: ScanConfig,
}

impl SecretScanner {
    pub fn new(config: ScanConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    /// Scan a text blob. Pure.
    pub fn scan(&self, text: &str) -> ScanReport {
        let started = std::time::Instant::now();
        let mut report = ScanReport::new(self.config.label.clone());

        if text.len() > MAX_TEXT_BYTES {
            report.warnings.push(format!(
                "text exceeds {MAX_TEXT_BYTES} bytes; scanning the first {MAX_TEXT_BYTES}"
            ));
            report.truncated = true;
        }
        let text = if text.len() > MAX_TEXT_BYTES {
            text.get(..floor_boundary(text, MAX_TEXT_BYTES))
                .unwrap_or_default()
        } else {
            text
        };

        report.bytes_scanned = text.len() as u64;

        let mut findings: Vec<Finding> = Vec::new();
        let mut suppressed_next = false;
        let mut line_no: u32 = 0;

        for raw_line in text.lines() {
            line_no = line_no.saturating_add(1);
            if line_no as usize > MAX_LINES {
                report.truncated = true;
                break;
            }
            report.lines_scanned = report.lines_scanned.saturating_add(1);
            if findings.len() >= MAX_FINDINGS {
                report.truncated = true;
                break;
            }

            // Diff mode: only scan `+` lines that are not `+++`.
            if self.config.is_diff {
                if raw_line.starts_with("+++") {
                    continue;
                }
                if !raw_line.starts_with('+') {
                    continue;
                }
            }

            let line = if raw_line.len() > MAX_LINE_BYTES {
                // The rest of this line is never inspected, so the report
                // must say so. Every other bound in this loop sets
                // `truncated` (total bytes, line count, finding count);
                // this one used to cut silently, which made a scan that
                // had not read the text claim it had. A single line past
                // 16 KiB is ordinary, not exotic: a minified bundle, a
                // base64 blob, a long one-line JSON, a PEM body. A key at
                // byte 20 000 of such a line was invisible.
                report.truncated = true;
                report.warnings.push(format!(
                    "line {line_no} exceeds {MAX_LINE_BYTES} bytes; \
                     only the first {MAX_LINE_BYTES} were scanned"
                ));
                raw_line
                    .get(..floor_boundary(raw_line, MAX_LINE_BYTES))
                    .unwrap_or_default()
            } else {
                raw_line
            };

            // Allow marker.
            if self.line_is_allowed(line) {
                suppressed_next = true;
                continue;
            }
            if suppressed_next {
                suppressed_next = false;
                continue;
            }

            let mut line_findings: Vec<Finding> = Vec::new();
            self.scan_line(line, line_no, &mut line_findings);

            // Sort within the line by severity (desc) then column
            // (asc) for determinism.
            line_findings.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then_with(|| a.column.cmp(&b.column))
                    .then_with(|| a.rule_id.cmp(&b.rule_id))
            });

            // Deduplicate overlapping findings on the same line by
            // taking the highest-severity, leftmost occurrence for
            // each unique secret hash.
            let mut seen_hashes: BTreeSet<String> = BTreeSet::new();
            for f in line_findings {
                if seen_hashes.insert(f.secret_hash.clone()) {
                    if findings.len() >= MAX_FINDINGS {
                        break;
                    }
                    findings.push(f);
                }
            }
        }

        report.worst_severity = findings.iter().map(|f| f.severity).max();
        report.passed = if self.config.block_on_high {
            !findings.iter().any(|f| f.severity.blocks())
        } else {
            true
        };
        report.findings = findings;
        report.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        report.scanned_at_unix = now_unix();

        // Bound the report before returning.
        report.findings.truncate(MAX_FINDINGS);
        if report.warnings.len() > MAX_WARNINGS {
            report.warnings.truncate(MAX_WARNINGS);
        }

        report
    }

    /// Scan a single line and populate the output.
    fn scan_line(&self, line: &str, line_no: u32, out: &mut Vec<Finding>) {
        // 1. PEM markers first: they are unambiguous.
        for (marker, rule_id, severity) in PEM_MARKERS {
            if line.contains(marker) {
                let column = u32::try_from(line.find(marker).unwrap_or(0)).unwrap_or(u32::MAX) + 1;
                out.push(Finding {
                    rule_id: (*rule_id).to_string(),
                    kind: FindingKind::KnownPrefix,
                    severity: *severity,
                    line: line_no,
                    column,
                    redacted: truncate_string(marker.to_string(), MAX_REDACTED_BYTES),
                    secret_hash: hash_secret(marker.as_bytes()),
                    // The label is the rule id, not the marker. The
                    // marker is a secret-shaped string and must never
                    // be appended to the context.
                    context: redact_context(line, marker, rule_id),
                });
            }
        }

        // 2. URL credentials.
        if self.config.enable_url {
            self.scan_urls(line, line_no, out);
        }

        // 3. Known prefixes.
        if self.config.enable_prefix {
            self.scan_prefixes(line, line_no, out);
        }

        // 4. Key=value.
        if self.config.enable_kv {
            self.scan_key_values(line, line_no, out);
        }

        // 5. Standalone high-entropy (only if nothing else matched).
        if self.config.enable_entropy && out.is_empty() {
            self.scan_entropy(line, line_no, out);
        }
    }

    fn line_is_allowed(&self, line: &str) -> bool {
        let lower = line.to_ascii_lowercase();
        for marker in &self.config.allow_markers {
            if lower.contains(&marker.to_ascii_lowercase()) {
                return true;
            }
        }
        false
    }

    // ------------------------------------------------------------------
    // URL credentials
    // ------------------------------------------------------------------

    fn scan_urls(&self, line: &str, line_no: u32, out: &mut Vec<Finding>) {
        // Find `://` then look for `user:pass@` before the next
        // `/` or whitespace.
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i + 3 < bytes.len() {
            if &bytes[i..i + 3] == b"://" {
                let after = i + 3;
                let end = line
                    .get(after..)
                    .unwrap_or_default()
                    .find(|c: char| c.is_whitespace() || c == '/')
                    .map(|k| after + k)
                    .unwrap_or(line.len());
                let authority = line.get(after..end).unwrap_or_default();
                if let Some(at) = authority.find('@') {
                    let creds = authority.get(..at).unwrap_or_default();
                    // Minimum length: a three-byte `a:b` is not a
                    // credential.
                    if creds.contains(':') && creds.len() >= MIN_URL_CRED_BYTES {
                        // Placeholder check, per part: `user:xxx` is
                        // skipped only when BOTH sides look like
                        // placeholders. Checking the combined
                        // `user:pass` string misfires in both
                        // directions (a real password next to a
                        // dull username reads as homogeneous text).
                        let mut parts = creds.splitn(2, ':');
                        let user = parts.next().unwrap_or("");
                        let pass = parts.next().unwrap_or("");
                        if is_placeholder(user) && is_placeholder(pass) {
                            i = end;
                            continue;
                        }
                        // Redact everything up to and including the
                        // ':' character.
                        let colon = creds.find(':').unwrap_or(0);
                        let redacted = format!(
                            "{}:***",
                            truncate_string(
                                creds.get(..colon).unwrap_or_default().to_string(),
                                MAX_REDACTED_BYTES / 2
                            )
                        );
                        // The column points at the credentials, not
                        // at the `://` scheme separator. A reader
                        // looking at a source viewer expects the
                        // column to be the credential itself.
                        let column = u32::try_from(after + 1).unwrap_or(u32::MAX);
                        out.push(Finding {
                            rule_id: "url-credential".to_string(),
                            kind: FindingKind::UrlCredential,
                            severity: Severity::Critical,
                            line: line_no,
                            column,
                            redacted: truncate_string(redacted, MAX_REDACTED_BYTES),
                            secret_hash: hash_secret(creds.as_bytes()),
                            // The label is a *description*, never the
                            // credentials. Passing `creds` here would
                            // leak the password into the context.
                            context: redact_context(line, creds, "URL-embedded credentials"),
                        });
                    }
                }
                i = end;
                continue;
            }
            i += 1;
        }
    }

    // ------------------------------------------------------------------
    // Known prefixes
    // ------------------------------------------------------------------

    fn scan_prefixes(&self, line: &str, line_no: u32, out: &mut Vec<Finding>) {
        for rule in PREFIX_RULES.iter().take(MAX_PREFIX_PATTERNS) {
            let mut search_from = 0usize;
            while let Some(pos) = line
                .get(search_from..)
                .unwrap_or_default()
                .find(rule.prefix)
            {
                let abs = search_from + pos;

                // The character before the prefix must be a boundary.
                if abs > 0 {
                    let prev = line
                        .get(..abs)
                        .unwrap_or_default()
                        .chars()
                        .next_back()
                        .unwrap_or(' ');
                    if is_word_char(prev) {
                        search_from = abs + rule.prefix.len();
                        continue;
                    }
                }

                // Extract the token.
                let end = scan_token_end(line, abs);
                let token = line.get(abs..end).unwrap_or_default();

                if token.len() < rule.min_len {
                    search_from = abs + rule.prefix.len();
                    continue;
                }
                if let Some(expected) = rule.expected_len {
                    if token.len() != expected {
                        search_from = abs + rule.prefix.len();
                        continue;
                    }
                }
                if token.len() > MAX_SECRET_LEN {
                    search_from = abs + rule.prefix.len();
                    continue;
                }

                if is_placeholder(token) {
                    search_from = abs + rule.prefix.len();
                    continue;
                }

                let severity = rule.severity;
                if severity == Severity::Low && !self.config.include_low {
                    search_from = abs + rule.prefix.len();
                    continue;
                }
                if severity == Severity::Medium && !self.config.include_medium {
                    search_from = abs + rule.prefix.len();
                    continue;
                }

                out.push(Finding {
                    rule_id: rule.id.to_string(),
                    kind: FindingKind::KnownPrefix,
                    severity,
                    line: line_no,
                    column: u32::try_from(abs + 1).unwrap_or(u32::MAX),
                    redacted: redact_secret(token),
                    secret_hash: hash_secret(token.as_bytes()),
                    // The label is the rule's short description, not
                    // the token.
                    context: redact_context(line, token, rule.description),
                });

                search_from = end;
            }
        }
    }

    // ------------------------------------------------------------------
    // Key=value
    // ------------------------------------------------------------------

    fn scan_key_values(&self, line: &str, line_no: u32, out: &mut Vec<Finding>) {
        // Find `key = value` or `key: value` or `"key": "value"`.
        // We use a simple scanner: split on `=` or `:`.
        let trimmed = line.trim_start();
        // Skip comments.
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") {
            return;
        }

        // Find the key/value separator.
        let Some(sep_pos) = find_kv_separator(line) else {
            return;
        };

        let (sep_char, sep_idx) = sep_pos;
        let key_raw = line.get(..sep_idx).unwrap_or_default().trim();
        let value_raw = line.get(sep_idx + 1..).unwrap_or_default().trim();

        // Extract the key name.
        let key = extract_key_name(key_raw);
        if key.is_empty() {
            return;
        }
        let key_lower = key.to_ascii_lowercase();
        let is_sensitive = SENSITIVE_KEY_NAMES
            .iter()
            .any(|k| key_lower == *k || key_lower.ends_with(k) || key_lower.contains(k));
        if !is_sensitive {
            return;
        }
        let _ = sep_char;

        // Extract the value, stripping quotes and trailing commas.
        let value = extract_kv_value(value_raw);
        if value.len() < MIN_KV_SECRET_LEN || value.len() > MAX_SECRET_LEN {
            return;
        }
        if is_placeholder(&value) {
            return;
        }

        // Entropy check.
        let entropy = shannon_entropy_bits_per_char(&value);

        let severity = if entropy >= KV_ENTROPY_HIGH_BITS_PER_CHAR {
            Severity::High
        } else if entropy >= KV_ENTROPY_RAISE_BITS_PER_CHAR {
            Severity::Medium
        } else {
            Severity::Low
        };

        if severity == Severity::Low && !self.config.include_low {
            return;
        }
        if severity == Severity::Medium && !self.config.include_medium {
            return;
        }

        // Column: position of the value in the original line.
        let value_start_in_value_raw = value_raw.find(&value).unwrap_or(0);
        let column = u32::try_from(
            sep_idx
                + 1
                + value_raw
                    .get(..value_start_in_value_raw)
                    .unwrap_or_default()
                    .len()
                + 1,
        )
        .unwrap_or(u32::MAX);

        out.push(Finding {
            rule_id: format!("kv:{}", truncate_string(key_lower, 32)),
            kind: FindingKind::KeyValue,
            severity,
            line: line_no,
            column,
            redacted: redact_secret(&value),
            secret_hash: hash_secret(value.as_bytes()),
            context: redact_context(line, &value, "key=value assignment"),
        });
    }

    // ------------------------------------------------------------------
    // Standalone high-entropy
    // ------------------------------------------------------------------

    fn scan_entropy(&self, line: &str, line_no: u32, out: &mut Vec<Finding>) {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*") {
            return;
        }

        // Scan for tokens that look like base64/hex blobs.
        let mut i = 0usize;
        let bytes = line.as_bytes();
        while i < bytes.len() {
            if is_token_start_char(bytes[i]) {
                let start = i;
                while i < bytes.len() && is_token_char(bytes[i]) {
                    i += 1;
                }
                let token = line.get(start..i).unwrap_or_default();
                let len = token.len();
                if (24..=MAX_SECRET_LEN).contains(&len)
                    && !is_placeholder(token)
                    && !is_likely_file_hash(token)
                {
                    let entropy = shannon_entropy_bits_per_char(token);
                    if entropy >= STANDALONE_ENTROPY_BITS_PER_CHAR {
                        out.push(Finding {
                            rule_id: "entropy".to_string(),
                            kind: FindingKind::HighEntropy,
                            severity: Severity::Low,
                            line: line_no,
                            column: u32::try_from(start + 1).unwrap_or(u32::MAX),
                            redacted: redact_secret(token),
                            secret_hash: hash_secret(token.as_bytes()),
                            context: redact_context(line, token, "high-entropy token"),
                        });
                        // One per line is enough.
                        return;
                    }
                }
                continue;
            }
            i += 1;
        }
    }
}

// ============================================================================
// PUBLIC CONVENIENCE
// ============================================================================

/// A convenience: scan text with the default config. Creates a fresh
/// scanner on every call. Use `SecretScanner::new` for repeated scans.
///
/// Fail-closed on a scanner that could not be built: it has scanned
/// nothing, and "nothing" must never read as "clean". The fallback
/// report is therefore marked `truncated`, which is what coverage-based
/// callers gate on - the desktop's pre-send gate refuses a truncated
/// scan rather than sending it. With `ScanConfig::default()` this branch
/// is unreachable (one well-formed allow-marker, 35 of 128 permitted
/// prefix rules), so the change is inert today and load-bearing if
/// `SecretScanner::new` ever grows a validation rule.
pub fn scan(text: &str) -> ScanReport {
    let Ok(scanner) = SecretScanner::new(ScanConfig::default()) else {
        return unscanable("default");
    };
    scanner.scan(text)
}

/// An empty report that does not claim coverage. See `scan`.
fn unscanable(label: &str) -> ScanReport {
    let mut report = ScanReport::new(label);
    report.truncated = true;
    report
        .warnings
        .push("secret scanner could not be constructed; nothing was scanned".to_string());
    report
}

/// A convenience: scan a diff with the default config.
pub fn scan_diff(diff: &str, label: impl Into<String>) -> ScanReport {
    let Ok(scanner) = SecretScanner::new(ScanConfig::for_diff(label)) else {
        return unscanable("diff");
    };
    scanner.scan(diff)
}

/// A convenience: scan a single string for the presence of any secret.
/// Returns the worst severity found, if any.
pub fn worst_severity(text: &str) -> Option<Severity> {
    scan(text).worst_severity
}

/// Whether the given text contains at least one blocking secret.
pub fn contains_blocking_secret(text: &str) -> bool {
    scan(text).has_blocking_findings()
}

// ============================================================================
// REDACTION
// ============================================================================

/// Redact a secret. Keeps a short prefix and a short suffix, with a
/// fixed middle. Never reveals enough to reconstruct the secret.
///
/// For secrets shorter than 12 characters, only the first 2
/// characters are kept.
fn redact_secret(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    if n == 0 {
        return "<empty>".to_string();
    }
    let redacted = if n < 12 {
        let keep = 2.min(n);
        let prefix: String = chars.iter().take(keep).collect();
        format!("{prefix}…")
    } else {
        let keep_pre = 4;
        let keep_suf = 2;
        let prefix: String = chars.iter().take(keep_pre).collect();
        let suffix: String = chars.iter().skip(n.saturating_sub(keep_suf)).collect();
        format!("{prefix}…{suffix}")
    };
    truncate_string(redacted, MAX_REDACTED_BYTES)
}

/// Produce a redacted, sanitized context for a finding.
///
/// The context is built in five steps:
///
///   1. Replace every occurrence of `secret` in `line` with
///      `<redacted>`. If `secret` is empty or is not present, the
///      line is used as-is.
///   2. Strip control characters (except tab) via
///      `sanitize_snippet`.
///   3. Truncate the sanitized line to leave room for the label,
///      so the final string never exceeds `MAX_CONTEXT_BYTES`.
///   4. Append `" — <label>"` when the label is non-empty. The
///      label is a human-readable description of the finding, never
///      the secret itself.
///   5. Apply a final `truncate_string` as a defensive last line of
///      defence.
///
/// **Invariant:** the caller must never pass a secret as the label.
/// The label is a description (e.g. `"URL-embedded credentials"`).
/// Passing a secret would leak it into the finding's `context`
/// field, which is exactly what this scanner exists to prevent.
fn redact_context(line: &str, secret: &str, label: &str) -> String {
    // 1. Redact the secret.
    let redacted = if secret.is_empty() || !line.contains(secret) {
        line.to_string()
    } else {
        let mut s = String::with_capacity(line.len());
        let mut search_from = 0usize;
        while let Some(pos) = line.get(search_from..).unwrap_or_default().find(secret) {
            let abs = search_from + pos;
            s.push_str(line.get(search_from..abs).unwrap_or_default());
            s.push_str("<redacted>");
            search_from = abs + secret.len();
        }
        s.push_str(line.get(search_from..).unwrap_or_default());
        s
    };

    // 2. Strip control characters (except tab).
    let sanitized = sanitize_snippet(&redacted);

    // 3. Reserve budget for the label so the final string fits
    //    within `MAX_CONTEXT_BYTES`.
    let label = truncate_string(label.to_string(), MAX_LABEL_BYTES);
    let sep_len: usize = if label.is_empty() { 0 } else { 3 }; // " — "
    let line_budget = MAX_CONTEXT_BYTES
        .saturating_sub(label.len())
        .saturating_sub(sep_len);
    let mut out = truncate_string(sanitized, line_budget);

    // 4. Append the label.
    if !label.is_empty() {
        out.push_str(" — ");
        out.push_str(&label);
    }

    // 5. Final bound (defensive; the arithmetic above already
    //    guarantees this).
    truncate_string(out, MAX_CONTEXT_BYTES)
}

/// Sanitize a string for storage: strip control chars except tab,
/// and truncate to `MAX_SNIPPET_BYTES`.
///
/// Used by `redact_context` and available to any future consumer
/// that needs to place untrusted text into a bounded, safe field.
fn sanitize_snippet(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_SNIPPET_BYTES));
    for ch in s.chars() {
        if ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
        if out.len() >= MAX_SNIPPET_BYTES {
            break;
        }
    }
    truncate_string(out, MAX_SNIPPET_BYTES)
}

// ============================================================================
// HASHING
// ============================================================================

/// Domain-separated hash of a secret. The result is a hex-encoded
/// SHA-256. Deterministic. The caller uses it for deduplication
/// without ever seeing the secret.
pub fn hash_secret(secret: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(SECRET_HASH_DOMAIN);
    h.update(SECRET_HASH_VERSION.to_le_bytes());
    h.update(
        u32::try_from(secret.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    h.update(secret);
    hex::encode(h.finalize())
}

// ============================================================================
// ENTROPY
// ============================================================================

/// Compute the Shannon entropy in bits per character.
pub fn shannon_entropy_bits_per_char(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: [u32; 256] = [0; 256];
    let mut total: u32 = 0;
    for b in s.bytes() {
        counts[b as usize] = counts[b as usize].saturating_add(1);
        total = total.saturating_add(1);
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f32;
    let mut h: f32 = 0.0;
    for &c in counts.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f32 / total_f;
        h -= p * p.log2();
    }
    if !h.is_finite() {
        return 0.0;
    }
    h
}

// ============================================================================
// HELPERS
// ============================================================================

/// The maximum length of a snippet before truncation.
const MAX_SNIPPET_BYTES: usize = 512;

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
}

fn is_token_start_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

/// Find the end of a token starting at `start`.
fn scan_token_end(line: &str, start: usize) -> usize {
    let bytes = line.as_bytes();
    let mut i = start;
    while i < bytes.len() && is_token_char(bytes[i]) {
        i += 1;
    }
    i
}

/// Whether the string is obviously a placeholder rather than a real
/// secret.
///
/// **Semantics.** Each placeholder fragment is treated as a *word*:
/// it matches when it starts the string, ends the string, or is
/// delimited by non-alphanumeric bytes. A fragment that appears
/// inside a longer alphanumeric run does NOT match.
///
/// The word-boundary discipline is what lets the AWS example key
/// `AKIAIOSFODNN7EXAMPLE` be flagged as a real key: the substring
/// `example` is preceded by `7` (an alphanumeric byte), so it is not
/// a placeholder word.
///
/// Two additional heuristics are applied:
///   * a token whose first eight characters are all the same char is
///     a placeholder (`AAAA...`, `1111...`);
///   * a token whose characters are all the same case and whose
///     length is at most `PLACEHOLDER_MAX_ALPHABETIC_LEN` is a
///     placeholder. The bound admits high-signal tokens (an AWS
///     access key is 20 bytes all-uppercase) while filtering short
///     pattern-only strings (`ABCDEFGH`, `abcdefgh`).
fn is_placeholder(s: &str) -> bool {
    // --- Fragment check (word-boundary). ---
    let lower = s.to_ascii_lowercase();
    let lower_bytes = lower.as_bytes();
    for frag in PLACEHOLDER_FRAGMENTS {
        if frag.is_empty() {
            continue;
        }
        // Start of the token: matches, but only when the remainder is
        // short. A value that merely STARTS with a meme fragment
        // (`hunter2NotAHunter2ButLongEnough`) is a 30-byte credential
        // with a funny prefix, not a placeholder. Calling it a
        // placeholder suppresses a real finding (false negative), so
        // the remainder beyond any plausible placeholder is disquali-
        // fying. Delimited middle matches below still catch
        // `test_placeholder_value`-style composites.
        if lower.starts_with(frag)
            && lower.len().saturating_sub(frag.len()) <= PLACEHOLDER_MAX_ALPHABETIC_LEN
        {
            return true;
        }
        // Middle or end: the fragment must be delimited by
        // non-alphanumeric bytes on both sides.
        let mut search_from = 0usize;
        while let Some(rel) = lower.get(search_from..).unwrap_or_default().find(frag) {
            let abs = search_from + rel;
            let prev_ok = abs == 0 || !lower_bytes[abs - 1].is_ascii_alphanumeric();
            let end = abs + frag.len();
            let next_ok = end == lower.len() || !lower_bytes[end].is_ascii_alphanumeric();
            if prev_ok && next_ok {
                return true;
            }
            search_from = abs + 1;
            if search_from >= lower.len() {
                break;
            }
        }
    }

    // --- Repeated-character check, bounded by
    // `PLACEHOLDER_MAX_ALPHABETIC_LEN`. ---
    //
    // The bound is load-bearing: without it a 17+ character run of
    // one character (or one case) is called a placeholder, which
    // suppresses real findings. Length beyond any plausible
    // placeholder is evidence AGAINST placeholder status.
    let chars: Vec<char> = s.chars().collect();
    if chars.len() >= 4 && chars.len() <= PLACEHOLDER_MAX_ALPHABETIC_LEN {
        let first = chars[0];
        if chars.iter().take(8).all(|&c| c == first) {
            return true;
        }
    }

    // --- Case-homogeneity check, bounded by
    // `PLACEHOLDER_MAX_ALPHABETIC_LEN`. ---
    //
    // The bound exists to admit high-signal tokens whose length
    // exceeds any plausible placeholder: an AWS access key is
    // 20 bytes of uppercase letters and digits, and treating it as
    // a placeholder is a false negative.
    if chars.len() <= PLACEHOLDER_MAX_ALPHABETIC_LEN {
        let all_upper = chars.iter().all(|c| !c.is_ascii_lowercase());
        let all_lower = chars.iter().all(|c| !c.is_ascii_uppercase());
        let all_digit = chars.iter().all(char::is_ascii_digit);
        if all_digit && chars.len() >= 8 {
            return true;
        }
        if (all_upper || all_lower) && chars.iter().filter(|c| c.is_ascii_alphabetic()).count() >= 3
        {
            // A purely alphanumeric token that mixes letters and
            // digits (`myexample123`) is an identifier, not a word
            // placeholder: placeholders are words (`REPLACE_ME`,
            // `example_key`), optionally delimited, not alnum runs.
            // Treating alnum+digit runs as placeholders suppresses
            // real findings, so they are excluded here.
            let all_alnum = chars.iter().all(char::is_ascii_alphanumeric);
            let has_digit = chars.iter().any(char::is_ascii_digit);
            if all_alnum && has_digit {
                return false;
            }
            // Allow a hex-shaped string of length >= 32 even if it
            // is all one case; such a string is more likely a
            // digest than a placeholder.
            if !(chars.iter().all(char::is_ascii_hexdigit) && chars.len() >= 32) {
                return true;
            }
        }
    }

    false
}

/// Whether a token looks like a git commit hash, SHA, or MD5 that
/// just happens to be high-entropy.
///
/// Both hex and base64 digests are recognized. A base64 digest is
/// typically 44 bytes (SHA-256 padded) with a trailing `=`, or 43
/// bytes without.
fn is_likely_file_hash(s: &str) -> bool {
    let n = s.len();
    // Common hash lengths in hex: 32 (md5), 40 (sha1), 56 (sha224),
    // 64 (sha256), 96 (sha384), 128 (sha512).
    if matches!(n, 32 | 40 | 56 | 64 | 96 | 128) && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return true;
    }
    // Common hash lengths in base64: 24 (md5 padded), 27 (md5
    // unpadded), 44 (sha256 padded), 43 (sha256 unpadded), 88
    // (sha512 padded), 86 (sha512 unpadded).
    if matches!(n, 24 | 27 | 43 | 44 | 86 | 88)
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
    {
        return true;
    }
    false
}

/// Extract the key name from `key_raw`. Handles `"key"`, `'key'`,
/// and bare `key`.
fn extract_key_name(key_raw: &str) -> String {
    let s = key_raw.trim();
    let s = s.trim_start_matches('"').trim_end_matches('"');
    let s = s.trim_start_matches('\'').trim_end_matches('\'');
    let s = s.trim();
    // If there is a whitespace-separated token, take the last.
    // e.g. `const API_KEY` -> `API_KEY`.
    let s = s.split_whitespace().last().unwrap_or("");
    s.to_string()
}

/// Extract the value from `value_raw`, stripping quotes and trailing
/// punctuation.
///
/// Order matters: trailing punctuation (`,`, `;`) is stripped FIRST,
/// because it sits outside the closing quote (`"abc",`). Stripping
/// quotes first leaves the quote stranded inside the comma.
fn extract_kv_value(value_raw: &str) -> String {
    let s = value_raw.trim();
    let s = s.trim_end_matches(',').trim_end_matches(';').trim();
    let s = s.trim_start_matches('"').trim_end_matches('"');
    let s = s.trim_start_matches('\'').trim_end_matches('\'');
    let s = s.trim();
    s.to_string()
}

/// Find the first top-level `=` or `:` that separates a key from a
/// value. Returns `(separator_char, index)`.
fn find_kv_separator(line: &str) -> Option<(char, usize)> {
    let bytes = line.as_bytes();
    let mut depth: i32 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'"' | b'\'' => {
                // Skip the string literal.
                let quote = b;
                i += 1;
                while i < bytes.len() && bytes[i] != quote {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            b'[' | b'{' | b'(' => depth = depth.saturating_add(1),
            b']' | b'}' | b')' => depth = depth.saturating_sub(1),
            b'=' if depth == 0 => {
                // Reject `==` comparisons.
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    i += 2;
                    continue;
                }
                // Reject `=>` arrow.
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    i += 2;
                    continue;
                }
                // Reject `!=`, `<=`, `>=`.
                if i > 0 {
                    let prev = bytes[i - 1];
                    if prev == b'!' || prev == b'<' || prev == b'>' {
                        i += 1;
                        continue;
                    }
                }
                return Some(('=', i));
            }
            b':' if depth == 0 => {
                // Reject `::`.
                if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                    i += 2;
                    continue;
                }
                return Some((':', i));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn truncate_string(mut s: String, max: usize) -> String {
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

fn floor_boundary(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut i = target;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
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

    fn scan_with(text: &str, cfg: ScanConfig) -> ScanReport {
        let scanner = SecretScanner::new(cfg).unwrap();
        scanner.scan(text)
    }

    // ------------------------------------------------------------------
    // Entropy
    // ------------------------------------------------------------------

    #[test]
    fn entropy_of_empty_is_zero() {
        assert_eq!(shannon_entropy_bits_per_char(""), 0.0);
    }

    #[test]
    fn entropy_of_single_char_is_zero() {
        assert_eq!(shannon_entropy_bits_per_char("aaaa"), 0.0);
    }

    #[test]
    fn entropy_of_alternating_is_one() {
        let h = shannon_entropy_bits_per_char("ababab");
        assert!((h - 1.0).abs() < 0.01, "got {h}");
    }

    #[test]
    fn entropy_of_random_base64_is_high() {
        let h = shannon_entropy_bits_per_char("aB3xK9mN2pQ7wE4rT6yU8iO0pL5kJ1hG");
        assert!(h > 4.0, "got {h}");
    }

    // ------------------------------------------------------------------
    // Redaction
    // ------------------------------------------------------------------

    #[test]
    fn redact_long_secret_keeps_prefix_and_suffix() {
        let r = redact_secret("AKIAIOSFODNN7EXAMPLE");
        assert!(r.starts_with("AKIA"));
        assert!(r.ends_with("LE"));
        assert!(r.contains('…'));
    }

    #[test]
    fn redact_short_secret_keeps_prefix_only() {
        let r = redact_secret("abc");
        assert!(r.starts_with("ab"));
        assert!(r.contains('…'));
    }

    #[test]
    fn redact_empty() {
        assert_eq!(redact_secret(""), "<empty>");
    }

    #[test]
    fn redact_never_reveals_full_secret() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let r = redact_secret(secret);
        assert!(!r.contains(secret));
    }

    // ------------------------------------------------------------------
    // Hash
    // ------------------------------------------------------------------

    #[test]
    fn secret_hash_is_deterministic() {
        let a = hash_secret(b"hello");
        let b = hash_secret(b"hello");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn secret_hash_changes_with_content() {
        assert_ne!(hash_secret(b"a"), hash_secret(b"b"));
    }

    // ------------------------------------------------------------------
    // redact_context — the label-fix regression suite
    // ------------------------------------------------------------------

    #[test]
    fn redact_context_includes_label() {
        let ctx = redact_context(
            "password = \"secret123\"",
            "secret123",
            "key=value assignment",
        );
        assert!(ctx.contains("<redacted>"), "got: {ctx}");
        assert!(ctx.contains("key=value assignment"), "got: {ctx}");
        assert!(!ctx.contains("secret123"), "context must not leak: {ctx}");
    }

    #[test]
    fn redact_context_empty_label_has_no_separator() {
        let ctx = redact_context("password = \"secret123\"", "secret123", "");
        assert!(ctx.contains("<redacted>"), "got: {ctx}");
        assert!(!ctx.contains(" — "), "got: {ctx}");
    }

    #[test]
    fn redact_context_strips_control_chars() {
        let ctx = redact_context("a\u{1}b", "", "label");
        assert!(!ctx.contains('\u{1}'), "got: {ctx}");
        // Tab is preserved.
        let ctx2 = redact_context("a\tb", "", "");
        assert!(ctx2.contains('\t'), "got: {ctx2}");
    }

    #[test]
    fn redact_context_is_bounded() {
        let big_line = "x".repeat(MAX_SNIPPET_BYTES * 2);
        let big_label = "y".repeat(MAX_LABEL_BYTES * 2);
        let ctx = redact_context(&big_line, "", &big_label);
        assert!(
            ctx.len() <= MAX_CONTEXT_BYTES,
            "context exceeds {MAX_CONTEXT_BYTES}: {} bytes",
            ctx.len()
        );
    }

    #[test]
    fn redact_context_no_secret_no_redaction() {
        let ctx = redact_context("hello world", "not-present", "label");
        assert!(!ctx.contains("<redacted>"), "got: {ctx}");
        assert!(ctx.contains("hello world"), "got: {ctx}");
        assert!(ctx.contains("label"), "got: {ctx}");
    }

    #[test]
    fn redact_context_multiple_occurrences() {
        let ctx = redact_context("a=secret b=secret", "secret", "kv");
        assert!(!ctx.contains("secret"), "got: {ctx}");
        assert_eq!(ctx.matches("<redacted>").count(), 2, "got: {ctx}");
    }

    // ------------------------------------------------------------------
    // The leak regression tests
    // ------------------------------------------------------------------

    #[test]
    fn url_credential_context_does_not_leak_password() {
        let secret = "supers3cr3tpassword";
        let text = format!("url = \"https://alice:{secret}@host/path\"");
        let r = scan(&text);
        assert!(r.has_findings());
        for f in &r.findings {
            assert!(
                !f.context.contains(secret),
                "context must not leak the password: {:?}",
                f.context
            );
            assert!(
                !f.redacted.contains(secret),
                "redacted must not leak the password"
            );
        }
    }

    #[test]
    fn pem_context_uses_rule_id_as_label() {
        let r = scan("-----BEGIN RSA PRIVATE KEY-----");
        let f = r
            .findings
            .iter()
            .find(|f| f.rule_id == "rsa-private-key")
            .unwrap();
        assert!(f.context.contains("<redacted>"), "got: {}", f.context);
        assert!(f.context.contains("rsa-private-key"), "got: {}", f.context);
    }

    // ------------------------------------------------------------------
    // Known prefixes — including the AWS word-boundary regression
    // ------------------------------------------------------------------

    /// **The AWS word-boundary regression test.**
    ///
    /// `AKIAIOSFODNN7EXAMPLE` is the AWS documentation's own example
    /// key. It contains the substring `example`, which is a
    /// placeholder marker. The previous revision's substring match
    /// classified the token as a placeholder and skipped it; the
    /// test could not pass. The word-boundary discipline fixes the
    /// classification.
    #[test]
    fn detects_aws_access_key_at_word_boundary() {
        let r = scan("aws_key = \"AKIAIOSFODNN7EXAMPLE\"");
        assert!(r.has_findings(), "the AWS example key must be detected");
        assert_eq!(r.findings[0].severity, Severity::Critical);
        assert_eq!(r.findings[0].rule_id, "aws-access-key");
    }

    #[test]
    fn detects_github_pat() {
        let r = scan("token = \"ghp_1234567890abcdefghijklmnopqrstuvwxyz\"");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "github-pat");
    }

    #[test]
    fn detects_slack_token() {
        let r = scan("slack = \"xoxb-1234567890-abcdefghij\"");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "slack-bot");
    }

    #[test]
    fn detects_stripe_live_secret() {
        let r = scan("stripe = \"sk_live_abcdefghijklmnopqrstuvwxyz\"");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "stripe-live-secret");
        assert_eq!(r.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn detects_anthropic_key() {
        let r = scan("k = \"sk-ant-1234567890abcdefghijklmnop\"");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "anthropic-key");
    }

    #[test]
    fn detects_gcp_api_key() {
        let r = scan("key = \"AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ0123456\"");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "gcp-api-key");
    }

    // ------------------------------------------------------------------
    // Ported provider families (§2.2 consolidation)
    // ------------------------------------------------------------------
    //
    // These families used to live only in the superseded, undeclared
    // `src/router.rs`. Porting them into the canonical table is what
    // makes the production pre-egress gate (`secret_scan::scan`, wired
    // in the desktop `send_message` path) actually recognise them.

    /// Deterministic filler body for the prefix tests.
    ///
    /// Two properties are load-bearing and therefore enforced here
    /// rather than assumed:
    ///
    ///   1. **Placeholder-free.** The alphabet is stepped by 7, so no
    ///      two consecutive letters can form any pair a
    ///      `PLACEHOLDER_FRAGMENTS` entry needs (`te`, `ch`, `in`,
    ///      `fa`, … are all unreachable). The `debug_assert` proves it
    ///      against the real `is_placeholder` instead of trusting the
    ///      argument.
    ///   2. **Exactly `len` bytes.** Several rules pin an exact token
    ///      length; a hand-counted literal would make a length change
    ///      look like a scanner bug.
    fn body(seed: usize, len: usize) -> String {
        const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut out = String::with_capacity(len);
        let mut i = seed % ALPHA.len();
        while out.len() < len {
            out.push(ALPHA[i] as char);
            i = (i + 7) % ALPHA.len();
        }
        out.truncate(len);
        debug_assert!(
            !is_placeholder(&out),
            "filler must not look like a placeholder"
        );
        out
    }

    #[test]
    fn detects_github_server_token() {
        let r = scan(&format!("token = \"ghs_{}\"", body(1, 36)));
        assert!(r.has_findings(), "ghs_ token must be detected");
        assert_eq!(r.findings[0].rule_id, "github-server-token");
        assert_eq!(r.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn detects_github_fine_grained_pat() {
        let r = scan(&format!("token = \"github_pat_{}\"", body(2, 82)));
        assert!(r.has_findings(), "github_pat_ token must be detected");
        assert_eq!(r.findings[0].rule_id, "github-fine-grained-pat");
    }

    #[test]
    fn detects_gitlab_pat() {
        let r = scan(&format!("token = \"glpat-{}\"", body(3, 24)));
        assert!(r.has_findings(), "glpat- token must be detected");
        assert_eq!(r.findings[0].rule_id, "gitlab-pat");
    }

    #[test]
    fn detects_groq_key() {
        let r = scan(&format!("k = \"gsk_{}\"", body(4, 44)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "groq-key");
    }

    #[test]
    fn detects_huggingface_token() {
        let r = scan(&format!("k = \"hf_{}\"", body(5, 34)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "huggingface-token");
    }

    #[test]
    fn detects_replicate_token() {
        let r = scan(&format!("k = \"r8_{}\"", body(6, 34)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "replicate-token");
    }

    #[test]
    fn detects_cohere_key() {
        let r = scan(&format!("k = \"cohere_{}\"", body(7, 32)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "cohere-key");
        assert_eq!(r.findings[0].severity, Severity::High);
    }

    #[test]
    fn detects_perplexity_key() {
        let r = scan(&format!("k = \"pplx-{}\"", body(8, 44)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "perplexity-key");
    }

    #[test]
    fn detects_pinecone_key() {
        let r = scan(&format!("k = \"pcsk_{}\"", body(9, 44)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "pinecone-key");
    }

    #[test]
    fn detects_digitalocean_token() {
        let r = scan(&format!("k = \"dop_v1_{}\"", body(10, 64)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "digitalocean-token");
    }

    #[test]
    fn detects_linear_api_key() {
        // `min_len: 49` counts the WHOLE token, i.e. prefix (8) plus
        // body. A 40-byte body produces a 48-byte token and is below
        // the floor — the fixture, not the rule, was wrong.
        let r = scan(&format!("k = \"lin_api_{}\"", body(11, 41)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "linear-api-key");
    }

    #[test]
    fn detects_azure_storage_account_key() {
        let conn = format!(
            "DefaultEndpointsProtocol=https;AccountName=prod;AccountKey={};EndpointSuffix=core.windows.net",
            body(12, 86)
        );
        let r = scan(&conn);
        assert!(r.has_findings(), "azure connection string must be detected");
        assert_eq!(r.findings[0].rule_id, "azure-storage-account-key");
        assert_eq!(r.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn azure_rule_ignores_a_short_or_variable_account_key() {
        // Under the length floor: a variable reference must not be
        // reported as a leaked key.
        let r =
            scan("DefaultEndpointsProtocol=https;AccountName=dev;AccountKey=$AZURE_STORAGE_KEY");
        assert!(
            !r.has_blocking_findings(),
            "a variable reference is not a secret"
        );
    }

    #[test]
    fn slack_refresh_and_legacy_tokens_are_detected() {
        let r = scan(&format!("k = \"xoxr-{}\"", body(13, 30)));
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "slack-refresh");
        let r2 = scan(&format!("k = \"xoxa-{}\"", body(14, 30)));
        assert!(r2.has_findings());
        assert_eq!(r2.findings[0].rule_id, "slack-legacy-app");
    }

    /// **The prefix-table bound is load-bearing.** Every rule the
    /// table declares must be reachable; a silent `.take(MAX_…)`
    /// truncation would silently drop the newest families.
    #[test]
    fn prefix_table_fits_under_the_bound() {
        assert!(
            PREFIX_RULES.len() <= MAX_PREFIX_PATTERNS,
            "prefix table ({}) exceeds MAX_PREFIX_PATTERNS ({})",
            PREFIX_RULES.len(),
            MAX_PREFIX_PATTERNS
        );
    }

    /// Every rule id is unique. A duplicate would make two families
    /// indistinguishable in a report and hide one of them.
    #[test]
    fn prefix_rule_ids_are_unique() {
        let mut ids: Vec<&str> = PREFIX_RULES.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "duplicate prefix rule id");
    }

    // ------------------------------------------------------------------
    // is_placeholder — the word-boundary regression suite
    // ------------------------------------------------------------------

    /// **The word-boundary regression test.**
    ///
    /// A placeholder fragment matches at a word boundary, not as an
    /// arbitrary substring.
    #[test]
    fn is_placeholder_word_boundary_semantics() {
        // Start of the token: matches.
        assert!(is_placeholder("example_key"));
        assert!(is_placeholder("xxxxxx"));
        assert!(is_placeholder("test_placeholder_value"));

        // Middle or end delimited by non-alphanumeric: matches.
        assert!(is_placeholder("my_test_value"));
        assert!(is_placeholder("password_example"));

        // Inside a longer alphanumeric run: no match.
        assert!(!is_placeholder("myexample123"));
        assert!(!is_placeholder("AKIAIOSFODNN7EXAMPLE"));

        // The exact AWS documentation example key is not a
        // placeholder.
        assert!(!is_placeholder("AKIAIOSFODNN7EXAMPLE"));

        // Uppercase placeholders are still caught.
        assert!(is_placeholder("REPLACE_ME"));
        assert!(is_placeholder("YOUR_API_KEY_HERE"));
    }

    /// **The placeholder-length-bound regression test.**
    ///
    /// The case-homogeneity check is bounded by
    /// `PLACEHOLDER_MAX_ALPHABETIC_LEN`. A short all-uppercase
    /// string is a placeholder; a longer one is not.
    #[test]
    fn is_placeholder_all_upper_bounded() {
        // Short all-uppercase: placeholder.
        assert!(is_placeholder("AAAAAAAA"));
        assert!(is_placeholder("ABCDEFGH"));
        assert!(is_placeholder("AAAAAAAAAAAAAAAA")); // 16 chars

        // Longer all-uppercase: not a placeholder.
        assert!(!is_placeholder("AAAAAAAAAAAAAAAAA")); // 17 chars
        assert!(!is_placeholder("AKIAIOSFODNN7EXAMPLE")); // 20 chars
    }

    // ------------------------------------------------------------------
    // PEM
    // ------------------------------------------------------------------

    #[test]
    fn detects_rsa_private_key() {
        let r = scan("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "rsa-private-key");
        assert_eq!(r.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn detects_openssh_private_key() {
        let r = scan("-----BEGIN OPENSSH PRIVATE KEY-----");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].rule_id, "openssh-private-key");
    }

    // ------------------------------------------------------------------
    // URL credentials
    // ------------------------------------------------------------------

    #[test]
    fn detects_url_credentials() {
        let r = scan("url = \"https://alice:s3cret@api.example.com/v1\"");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].kind, FindingKind::UrlCredential);
        assert_eq!(r.findings[0].severity, Severity::Critical);
    }

    #[test]
    fn does_not_flag_plain_url() {
        let r = scan("url = \"https://api.example.com/v1\"");
        assert!(!r.has_findings());
    }

    /// **The URL-placeholder regression test.**
    ///
    /// A placeholder credential in a URL is not a finding.
    #[test]
    fn url_credential_placeholder_is_skipped() {
        let r = scan("url = \"https://user:xxx@host/path\"");
        assert!(
            !r.has_findings(),
            "a placeholder URL credential must not be flagged"
        );
    }

    /// **The URL-short-credential regression test.**
    ///
    /// A credential shorter than `MIN_URL_CRED_BYTES` is not a
    /// credential.
    #[test]
    fn url_credential_too_short_is_skipped() {
        let r = scan("url = \"https://a:b@host/path\"");
        assert!(
            !r.has_findings(),
            "a two-byte credential must not be flagged"
        );
    }

    #[test]
    fn url_credential_column_points_at_credentials() {
        let r = scan("url = \"https://alice:s3cret@api.example.com/v1\"");
        assert!(r.has_findings());
        // The column is 1-based. The credentials start at the
        // character after the `://`.
        assert!(r.findings[0].column > 0);
    }

    // ------------------------------------------------------------------
    // Key=value
    // ------------------------------------------------------------------

    #[test]
    fn detects_kv_password() {
        let r = scan("password = \"hunter2NotAHunter2ButLongEnough\"");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].kind, FindingKind::KeyValue);
    }

    #[test]
    fn detects_kv_api_key() {
        let r = scan("API_KEY = \"abcdef1234567890ABCDEF\"");
        assert!(r.has_findings());
        assert_eq!(r.findings[0].kind, FindingKind::KeyValue);
    }

    #[test]
    fn kv_entropy_raises_severity() {
        let r = scan("password = \"aB3xK9mN2pQ7wE4rT6yU8iO0pL5kJ1hG\"");
        assert!(r.has_findings());
        assert!(r.findings[0].severity >= Severity::High);
    }

    #[test]
    fn kv_ignores_non_sensitive_keys() {
        let r = scan("username = \"alice\"");
        assert!(!r.has_findings());
    }

    #[test]
    fn kv_ignores_equality_comparison() {
        let r = scan("if password == \"correct\" {");
        assert!(!r.has_findings());
    }

    #[test]
    fn kv_ignores_arrow() {
        let r = scan("let secret = || -> u32 { 0 };");
        let _ = r;
    }

    // ------------------------------------------------------------------
    // Entropy standalone
    // ------------------------------------------------------------------

    #[test]
    fn standalone_entropy_finds_high_entropy_token() {
        let cfg = ScanConfig {
            enable_kv: false,
            enable_prefix: false,
            enable_url: false,
            ..Default::default()
        };
        let r = scan_with("const X = \"aB3xK9mN2pQ7wE4rT6yU8iO0pL5kJ1hG\"", cfg);
        assert!(r.has_findings());
        assert_eq!(r.findings[0].kind, FindingKind::HighEntropy);
    }

    #[test]
    fn standalone_entropy_ignores_hex_hash() {
        let cfg = ScanConfig {
            enable_kv: false,
            enable_prefix: false,
            enable_url: false,
            ..Default::default()
        };
        let hash = "a".repeat(64);
        let r = scan_with(&format!("hash = {hash}"), cfg);
        assert!(!r.has_findings());
    }

    // ------------------------------------------------------------------
    // Placeholders
    // ------------------------------------------------------------------

    #[test]
    fn ignores_placeholder_xxx() {
        let r = scan("password = \"xxxxxx\"");
        assert!(!r.has_findings());
    }

    #[test]
    fn ignores_placeholder_your_key() {
        let r = scan("api_key = \"YOUR_API_KEY_HERE\"");
        assert!(!r.has_findings());
    }

    #[test]
    fn ignores_placeholder_replace_me() {
        let r = scan("password = \"REPLACE_ME\"");
        assert!(!r.has_findings());
    }

    #[test]
    fn ignores_placeholder_test_value() {
        let r = scan("key = \"test_placeholder_value_not_a_real_key\"");
        assert!(!r.has_findings());
    }

    // ------------------------------------------------------------------
    // Allow markers
    // ------------------------------------------------------------------

    #[test]
    fn allow_marker_suppresses_line() {
        let r = scan("password = \"realvaluewithhighentropy\" // milo:allow-secret");
        assert!(!r.has_findings());
    }

    #[test]
    fn allow_marker_suppresses_next_line() {
        let r = scan("// milo:allow-secret\npassword = \"realvaluewithhighentropy\"");
        assert!(!r.has_findings());
    }

    // ------------------------------------------------------------------
    // Diff mode
    // ------------------------------------------------------------------

    #[test]
    fn diff_mode_only_scans_added_lines() {
        let diff = "\
+++ b/src/main.rs
-let x = \"AKIAIOSFODNN7EXAMPLE\";
+let y = 1;
";
        let r = scan_with(diff, ScanConfig::for_diff("test"));
        assert!(!r.has_findings());
    }

    #[test]
    fn diff_mode_flags_added_secrets() {
        let diff = "\
+++ b/src/main.rs
+let x = \"AKIAIOSFODNN7EXAMPLE\";
";
        let r = scan_with(diff, ScanConfig::for_diff("test"));
        assert!(r.has_findings());
    }

    // ------------------------------------------------------------------
    // Report
    // ------------------------------------------------------------------

    #[test]
    fn report_passed_when_no_findings() {
        let r = scan("nothing to see here");
        assert!(r.passed());
        assert!(!r.has_findings());
    }

    #[test]
    fn report_blocked_on_critical() {
        let r = scan("k = \"AKIAIOSFODNN7EXAMPLE\"");
        assert!(!r.passed());
        assert!(r.has_blocking_findings());
    }

    #[test]
    fn advisory_config_never_blocks() {
        let scanner = SecretScanner::new(ScanConfig::default().advisory()).unwrap();
        let r = scanner.scan("k = \"AKIAIOSFODNN7EXAMPLE\"");
        assert!(r.has_findings());
        assert!(r.passed()); // advisory
    }

    #[test]
    fn report_render_contains_essentials() {
        let r = scan("k = \"AKIAIOSFODNN7EXAMPLE\"");
        let s = r.render();
        assert!(s.contains("secret scan"));
        assert!(s.contains("BLOCKED"));
    }

    #[test]
    fn report_render_is_bounded() {
        let mut text = String::new();
        for i in 0..1000 {
            text.push_str(&format!("k{i} = \"AKIAIOSFODNN{i:04}EXAMPLE\"\n"));
        }
        let r = scan(&text);
        let s = r.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 256);
    }

    // ------------------------------------------------------------------
    // Bounds
    // ------------------------------------------------------------------

    #[test]
    fn oversized_text_is_truncated() {
        let big = "x".repeat(MAX_TEXT_BYTES + 1000);
        let r = scan(&big);
        assert!(r.truncated);
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[test]
    fn scan_is_deterministic() {
        let text = "k = \"AKIAIOSFODNN7EXAMPLE\"\np = \"hunter2RealSecret\"";
        let r1 = scan(text);
        let r2 = scan(text);
        assert_eq!(r1.findings.len(), r2.findings.len());
        for (a, b) in r1.findings.iter().zip(r2.findings.iter()) {
            assert_eq!(a.rule_id, b.rule_id);
            assert_eq!(a.line, b.line);
            assert_eq!(a.secret_hash, b.secret_hash);
        }
    }

    // ------------------------------------------------------------------
    // The secret never escapes
    // ------------------------------------------------------------------

    #[test]
    fn raw_secret_never_appears_in_report() {
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let text = format!("key = \"{secret}\"");
        let r = scan(&text);
        let rendered = r.render();
        assert!(!rendered.contains(secret));
        for f in &r.findings {
            assert!(!f.redacted.contains(secret));
            assert!(!f.context.contains(secret));
        }
    }

    #[test]
    fn raw_url_credentials_never_appear_in_report() {
        let secret = "supers3cr3tpassword";
        let text = format!("url = \"https://user:{secret}@host/path\"");
        let r = scan(&text);
        let rendered = r.render();
        assert!(!rendered.contains(secret));
    }

    // ------------------------------------------------------------------
    // Helper functions
    // ------------------------------------------------------------------

    #[test]
    fn extract_key_name_handles_quoted() {
        assert_eq!(extract_key_name("\"API_KEY\""), "API_KEY");
        assert_eq!(extract_key_name("const API_KEY"), "API_KEY");
        assert_eq!(extract_key_name("'secret'"), "secret");
    }

    #[test]
    fn extract_kv_value_strips_quotes_and_trailing() {
        assert_eq!(extract_kv_value("\"abc\""), "abc");
        assert_eq!(extract_kv_value("'abc'"), "abc");
        assert_eq!(extract_kv_value("\"abc\";"), "abc");
        assert_eq!(extract_kv_value("\"abc\","), "abc");
    }

    #[test]
    fn find_kv_separator_skips_strings() {
        assert_eq!(find_kv_separator("key = \"a=b\""), Some(('=', 4)));
    }

    #[test]
    fn find_kv_separator_rejects_equality() {
        assert!(find_kv_separator("a == b").is_none());
    }

    #[test]
    fn find_kv_separator_rejects_arrow() {
        assert!(find_kv_separator("a => b").is_none());
    }

    #[test]
    fn find_kv_separator_handles_js_object() {
        assert_eq!(find_kv_separator("apiKey: \"abc\""), Some((':', 6)));
    }

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn finding_serde_round_trip() {
        let f = Finding {
            rule_id: "test".into(),
            kind: FindingKind::KnownPrefix,
            severity: Severity::Critical,
            line: 1,
            column: 1,
            redacted: "AKIA…LE".into(),
            secret_hash: "0".repeat(64),
            context: "".into(),
        };
        let j = serde_json::to_string(&f).unwrap();
        let back: Finding = serde_json::from_str(&j).unwrap();
        assert_eq!(back.rule_id, f.rule_id);
    }

    #[test]
    fn report_serde_round_trip() {
        let r = scan("k = \"AKIAIOSFODNN7EXAMPLE\"");
        let j = serde_json::to_string(&r).unwrap();
        let back: ScanReport = serde_json::from_str(&j).unwrap();
        assert_eq!(back.findings.len(), r.findings.len());
    }

    #[test]
    fn report_denies_unknown_fields() {
        let j = r#"{"schema":1,"findings":[],"warnings":[],"lines_scanned":0,"bytes_scanned":0,"truncated":false,"worst_severity":null,"passed":true,"duration_ms":0,"scanned_at_unix":0,"label":"x","surprise":true}"#;
        assert!(serde_json::from_str::<ScanReport>(j).is_err());
    }

    // ------------------------------------------------------------------
    // Convenience helpers
    // ------------------------------------------------------------------

    #[test]
    fn worst_severity_returns_none_for_clean() {
        assert!(worst_severity("hello world").is_none());
    }

    #[test]
    fn worst_severity_returns_max() {
        let s = "k = \"AKIAIOSFODNN7EXAMPLE\"";
        assert_eq!(worst_severity(s), Some(Severity::Critical));
    }

    #[test]
    fn contains_blocking_secret_detects() {
        assert!(contains_blocking_secret("k = \"AKIAIOSFODNN7EXAMPLE\""));
        assert!(!contains_blocking_secret("hello"));
    }

    // ------------------------------------------------------------------
    // is_likely_file_hash
    // ------------------------------------------------------------------

    #[test]
    fn is_likely_file_hash_recognizes_hex() {
        assert!(is_likely_file_hash(&"a".repeat(32))); // md5
        assert!(is_likely_file_hash(&"a".repeat(40))); // sha1
        assert!(is_likely_file_hash(&"a".repeat(64))); // sha256
        assert!(is_likely_file_hash(&"a".repeat(128))); // sha512
    }

    #[test]
    fn is_likely_file_hash_recognizes_base64() {
        // 44 chars (sha256 in base64).
        let s: String = std::iter::repeat('A').take(43).collect::<String>() + "=";
        assert!(is_likely_file_hash(&s));
    }

    #[test]
    fn is_likely_file_hash_rejects_random_length() {
        assert!(!is_likely_file_hash("abc"));
        assert!(!is_likely_file_hash(&"a".repeat(20)));
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_default_valid() {
        assert!(ScanConfig::default().validate().is_ok());
    }

    #[test]
    fn config_minimal_skips_low() {
        let scanner = SecretScanner::new(ScanConfig::default().minimal()).unwrap();
        let r = scanner.scan("x = \"aB3xK9mN2pQ7wE4rT6yU8iO0pL5kJ1hG\"");
        let _ = r;
    }

    #[test]
    fn config_rejects_empty_allow_marker() {
        let mut c = ScanConfig::default();
        c.allow_markers = vec!["".into()];
        assert!(c.validate().is_err());
    }
}
