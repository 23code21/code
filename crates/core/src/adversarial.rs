// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Adversarial Engineering — Phase 1, Tier D.
//
// An LLM-backed adversarial tester with a deterministic pattern
// scanner as fallback. Its job is to look at a diff and try to find
// a *concrete* way to break the change. It does not report style
// preferences. It does not suggest improvements. It reports the
// smallest input, sequence, or condition that makes the change fail,
// crash, leak, corrupt, or behave incorrectly.
//
// Two entry points:
//
//   1. `Attacker::attack(&diff)` — the async, LLM-backed path used
//      by `agent_wiring_v2`. It runs the pattern scanner first, then
//      asks the model for a deeper analysis, deduplicates, and
//      produces an `AttackReport`.
//
//   2. `parse_findings(text)` — a pure parser used by the
//      orchestrator to extract findings from an attacker agent's
//      text output. It understands two shapes:
//        * `<findings>[ ... ]</findings>` (preferred)
//        * a bare JSON array `[ ... ]` (fallback)
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The attack report is fail-closed: High and Critical findings
//      block, and a single category that blocks alone blocks even if
//      the severity table would not.
//   6. `parse_findings` is a pure function. No I/O, no clock, no
//      randomness. Given the same text it produces the same vector.
//   7. The pattern scanner is pure Rust. It cannot be influenced by
//      the model, by network state, or by any external input.
//   8. The model's claimed severity is never trusted verbatim. The
//      attacker re-derives the minimum severity from the category
//      and only *raises*, never lowers.
//   9. The diff is bounded at file boundaries before it reaches the
//      model. Truncation is recorded in the report.
//  10. The attacker never mutates the diff, the workspace, or any
//      shared state.
//  11. The attacker never claims a finding it cannot describe. Every
//      finding has a non-empty `summary` and a non-empty `trigger`.
//  12. Every phase is wall-clock bounded. A hung model cannot pin
//      the attacker.
//  13. Every enum has an exhaustive `label()` and `parse()`. Adding
//      a variant forces an update at every match site.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::llm::{stream_chat_json_opts, ChatChunk, Message, Provider, StreamOptions};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes of the diff fed to the model.
pub const MAX_DIFF_BYTES: usize = 128 * 1024;

/// Maximum bytes of the diff stored in a finding's excerpt.
pub const MAX_EXCERPT_BYTES: usize = 512;

/// Maximum length of a finding's summary.
pub const MAX_SUMMARY_BYTES: usize = 512;

/// Maximum length of a finding's trigger description.
pub const MAX_TRIGGER_BYTES: usize = 1_024;

/// Maximum length of a finding's consequence description.
pub const MAX_CONSEQUENCE_BYTES: usize = 1_024;

/// Maximum length of a finding's file path.
pub const MAX_FILE_BYTES: usize = 1_024;

/// Maximum length of a finding's rule id.
pub const MAX_RULE_ID_BYTES: usize = 128;

/// Maximum number of findings retained per attack.
pub const MAX_FINDINGS: usize = 256;

/// Maximum number of pattern rules applied per diff.
pub const MAX_PATTERN_RULES: usize = 256;

/// Maximum lines scanned per file.
pub const MAX_LINES_PER_FILE: usize = 8 * 1024;

/// Maximum files scanned per diff.
pub const MAX_FILES_PER_DIFF: usize = 256;

/// Model timeout for a single attack.
pub const DEFAULT_ATTACK_TIMEOUT_SECS: u64 = 90;

/// Hard cap.
pub const HARD_ATTACK_TIMEOUT_SECS: u64 = 900;

/// Maximum bytes of the model's raw output.
pub const MAX_MODEL_OUTPUT_BYTES: usize = 256 * 1024;

/// Maximum length of the report summary.
pub const MAX_REPORT_SUMMARY_BYTES: usize = 2_048;

/// Maximum length of the rendered report.
pub const MAX_REPORT_RENDER_BYTES: usize = 32 * 1024;

/// Maximum number of source kinds retained per finding.
pub const MAX_SOURCES_PER_FINDING: usize = 4;

// ============================================================================
// SEVERITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl AttackSeverity {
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

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Self::Low,
            "high" => Self::High,
            "critical" | "crit" | "severe" => Self::Critical,
            _ => Self::Medium,
        }
    }

    /// Whether this severity blocks on its own, without a threshold.
    pub fn blocks_alone(&self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

// ============================================================================
// CATEGORY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackCategory {
    /// Authentication or authorization bypass, injection, XSS,
    /// command injection, path traversal.
    Security,
    /// Algorithmic or state-machine errors that produce wrong
    /// results.
    Logic,
    /// Races, deadlocks, unsynchronized access.
    Concurrency,
    /// Corruption, loss, or inconsistent persistence.
    DataIntegrity,
    /// Unbounded or super-linear behavior.
    Performance,
    /// Breaking changes to a public interface, protocol, or data
    /// format.
    ApiCompat,
}

impl AttackCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Logic => "logic",
            Self::Concurrency => "concurrency",
            Self::DataIntegrity => "data_integrity",
            Self::Performance => "performance",
            Self::ApiCompat => "api_compat",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "security" | "sec" | "injection" | "auth" => Self::Security,
            "concurrency" | "race" | "deadlock" => Self::Concurrency,
            "data_integrity" | "data-integrity" | "integrity" => Self::DataIntegrity,
            "performance" | "perf" => Self::Performance,
            "api_compat" | "api-compat" | "api" | "breaking" => Self::ApiCompat,
            _ => Self::Logic,
        }
    }

    /// The attacker's authoritative minimum severity for this
    /// category. A model's claimed severity is never allowed to go
    /// below this floor.
    pub fn min_severity(&self) -> AttackSeverity {
        match self {
            Self::Security => AttackSeverity::High,
            Self::Concurrency => AttackSeverity::High,
            Self::DataIntegrity => AttackSeverity::High,
            Self::Logic => AttackSeverity::Medium,
            Self::ApiCompat => AttackSeverity::Medium,
            Self::Performance => AttackSeverity::Low,
        }
    }

    /// Whether a finding in this category blocks on its own.
    pub fn blocks_alone(&self) -> bool {
        matches!(
            self,
            Self::Security | Self::DataIntegrity | Self::Concurrency
        )
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Security,
            Self::Logic,
            Self::Concurrency,
            Self::DataIntegrity,
            Self::Performance,
            Self::ApiCompat,
        ]
    }
}

// ============================================================================
// FINDING
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttackFinding {
    pub category: AttackCategory,
    pub severity: AttackSeverity,
    pub summary: String,
    pub trigger: String,
    pub consequence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Which sources produced this finding. Set by the attacker
    /// during deduplication; a finding confirmed by both the pattern
    /// scanner and the model carries both sources.
    #[serde(default)]
    pub sources: Vec<FindingSource>,
    /// An optional short excerpt of the offending code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excerpt: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSource {
    Pattern,
    Model,
}

impl AttackFinding {
    /// Build a minimal finding. `severity` is set to the category's
    /// floor.
    pub fn new(
        category: AttackCategory,
        summary: impl Into<String>,
        trigger: impl Into<String>,
        consequence: impl Into<String>,
    ) -> Self {
        Self {
            category,
            severity: category.min_severity(),
            summary: truncate_string(summary.into(), MAX_SUMMARY_BYTES),
            trigger: truncate_string(trigger.into(), MAX_TRIGGER_BYTES),
            consequence: truncate_string(consequence.into(), MAX_CONSEQUENCE_BYTES),
            file: None,
            line: None,
            sources: Vec::new(),
            excerpt: None,
        }
    }

    /// Set the severity, but never below the category floor.
    pub fn with_claimed_severity(mut self, claimed: AttackSeverity) -> Self {
        let floor = self.category.min_severity();
        self.severity = if claimed > floor { claimed } else { floor };
        self
    }

    pub fn with_file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(truncate_string(file.into(), MAX_FILE_BYTES));
        self
    }

    pub fn with_line(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    pub fn with_source(mut self, source: FindingSource) -> Self {
        if !self.sources.contains(&source) && self.sources.len() < MAX_SOURCES_PER_FINDING {
            self.sources.push(source);
        }
        self
    }

    pub fn with_excerpt(mut self, excerpt: impl Into<String>) -> Self {
        self.excerpt = Some(truncate_string(excerpt.into(), MAX_EXCERPT_BYTES));
        self
    }

    /// Validate the finding's bounds and invariants.
    pub fn validate(&self) -> Result<()> {
        if self.summary.trim().is_empty() {
            return Err(anyhow!("finding summary is empty"));
        }
        if self.summary.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!("finding summary exceeds {MAX_SUMMARY_BYTES} bytes"));
        }
        if self.trigger.trim().is_empty() {
            return Err(anyhow!("finding trigger is empty"));
        }
        if self.trigger.len() > MAX_TRIGGER_BYTES {
            return Err(anyhow!("finding trigger exceeds {MAX_TRIGGER_BYTES} bytes"));
        }
        if self.consequence.trim().is_empty() {
            return Err(anyhow!("finding consequence is empty"));
        }
        if self.consequence.len() > MAX_CONSEQUENCE_BYTES {
            return Err(anyhow!(
                "finding consequence exceeds {MAX_CONSEQUENCE_BYTES} bytes"
            ));
        }
        if let Some(f) = &self.file {
            if f.len() > MAX_FILE_BYTES {
                return Err(anyhow!("finding file exceeds {MAX_FILE_BYTES} bytes"));
            }
        }
        if let Some(e) = &self.excerpt {
            if e.len() > MAX_EXCERPT_BYTES {
                return Err(anyhow!("finding excerpt exceeds {MAX_EXCERPT_BYTES} bytes"));
            }
        }
        if self.severity < self.category.min_severity() {
            return Err(anyhow!(
                "finding severity {} is below the category floor {}",
                self.severity.label(),
                self.category.min_severity().label(),
            ));
        }
        if self.sources.len() > MAX_SOURCES_PER_FINDING {
            return Err(anyhow!(
                "finding has {} sources, cap is {MAX_SOURCES_PER_FINDING}",
                self.sources.len()
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let location = match (&self.file, self.line) {
            (Some(f), Some(l)) => format!(" ({f}:{l})"),
            (Some(f), None) => format!(" ({f})"),
            _ => String::new(),
        };
        let sources = if self.sources.is_empty() {
            String::new()
        } else {
            let list: Vec<&str> = self
                .sources
                .iter()
                .map(|s| match s {
                    FindingSource::Pattern => "pattern",
                    FindingSource::Model => "model",
                })
                .collect();
            format!(" [{}]", list.join(","))
        };
        format!(
            "[{}] {}: {}{}{}",
            self.severity.label(),
            self.category.label(),
            self.summary,
            location,
            sources,
        )
    }

    /// A stable identity for deduplication. Two findings with the
    /// same (category, file, line, normalized summary) are the same
    /// finding.
    fn dedup_key(&self) -> (AttackCategory, Option<String>, Option<u32>, String) {
        (
            self.category,
            self.file.clone(),
            self.line,
            normalize_summary(&self.summary),
        )
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttackReport {
    pub summary: String,
    pub findings: Vec<AttackFinding>,
    pub blocked: bool,
    pub truncated: bool,
    pub scanned: bool,
    pub model_reviewed: bool,
    pub worst_severity: Option<AttackSeverity>,
    pub started_at_unix: i64,
    pub duration_ms: u64,
}

impl Default for AttackReport {
    fn default() -> Self {
        Self {
            summary: String::new(),
            findings: Vec::new(),
            blocked: false,
            truncated: false,
            scanned: false,
            model_reviewed: false,
            worst_severity: None,
            started_at_unix: now_unix(),
            duration_ms: 0,
        }
    }
}

impl AttackReport {
    /// Whether the report recommends blocking the change.
    pub fn should_block(&self) -> bool {
        self.blocked
    }

    pub fn count_at_least(&self, sev: AttackSeverity) -> usize {
        self.findings.iter().filter(|f| f.severity >= sev).count()
    }

    pub fn count_category(&self, cat: AttackCategory) -> usize {
        self.findings.iter().filter(|f| f.category == cat).count()
    }

    pub fn security_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.category == AttackCategory::Security)
            .count()
    }

    pub fn validate(&self) -> Result<()> {
        if self.summary.len() > MAX_REPORT_SUMMARY_BYTES {
            return Err(anyhow!(
                "report summary exceeds {MAX_REPORT_SUMMARY_BYTES} bytes"
            ));
        }
        if self.findings.len() > MAX_FINDINGS {
            return Err(anyhow!(
                "report has {} findings, cap is {MAX_FINDINGS}",
                self.findings.len()
            ));
        }
        for f in &self.findings {
            f.validate()?;
        }
        // Blocked reports must have at least one finding.
        if self.blocked && self.findings.is_empty() {
            return Err(anyhow!("a blocked report must have at least one finding"));
        }
        Ok(())
    }

    /// Render the report as a bounded string, suitable for embedding
    /// in a `RoleRejected` event.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        let mut push = |s: String| -> bool {
            if out.len() + s.len() > MAX_REPORT_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        if !push(format!(
            "adversarial: {} ({} finding(s), worst={})\n",
            if self.blocked { "BLOCKED" } else { "cleared" },
            self.findings.len(),
            self.worst_severity
                .map(|s| s.label().to_string())
                .unwrap_or_else(|| "none".into()),
        )) {
            return out;
        }
        if !self.summary.is_empty() {
            let _ = push(format!("  {}\n", self.summary));
        }
        if self.truncated {
            let _ = push("  (diff was truncated)\n".to_string());
        }
        if !self.model_reviewed && self.scanned {
            let _ = push("  (model review unavailable; pattern scan only)\n".to_string());
        }
        for f in self.findings.iter().take(32) {
            if !push(format!("  {}\n", f.render())) {
                return out;
            }
        }
        if self.findings.len() > 32 {
            let _ = push(format!("  …[{} more]\n", self.findings.len() - 32));
        }
        out
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct AttackerConfig {
    /// Whether the model review runs.
    pub use_model: bool,
    /// Whether the pattern scanner runs.
    pub use_pattern_scan: bool,
    /// The severity threshold at which a single finding blocks.
    pub block_threshold: AttackSeverity,
    /// Cumulative weight budget before the report blocks.
    pub block_weight_budget: u32,
    /// Finding count threshold before the report blocks.
    pub block_finding_count: usize,
    /// Model timeout.
    pub timeout_secs: u64,
    /// Whether the pattern scan result is returned when the model
    /// fails.
    pub fallback_to_pattern: bool,
}

impl Default for AttackerConfig {
    fn default() -> Self {
        Self {
            use_model: true,
            use_pattern_scan: true,
            block_threshold: AttackSeverity::High,
            block_weight_budget: 150,
            block_finding_count: 15,
            timeout_secs: DEFAULT_ATTACK_TIMEOUT_SECS,
            fallback_to_pattern: true,
        }
    }
}

impl AttackerConfig {
    /// Deterministic pattern scan only. No model.
    pub fn pattern_only() -> Self {
        Self {
            use_model: false,
            use_pattern_scan: true,
            ..Default::default()
        }
    }

    /// Maximum signal. Lower thresholds, longer timeout.
    pub fn paranoid() -> Self {
        Self {
            use_model: true,
            use_pattern_scan: true,
            block_threshold: AttackSeverity::Medium,
            block_weight_budget: 75,
            block_finding_count: 3,
            timeout_secs: HARD_ATTACK_TIMEOUT_SECS,
            fallback_to_pattern: true,
        }
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.clamp(1, HARD_ATTACK_TIMEOUT_SECS);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if !self.use_model && !self.use_pattern_scan {
            return Err(anyhow!(
                "attacker config disables both the model and the pattern scanner; \
                 an attack would have no way to find anything"
            ));
        }
        if self.timeout_secs == 0 || self.timeout_secs > HARD_ATTACK_TIMEOUT_SECS {
            return Err(anyhow!("timeout_secs out of range: {}", self.timeout_secs));
        }
        Ok(())
    }
}

// ============================================================================
// ATTACKER
// ============================================================================

#[derive(Debug)]
pub struct Attacker {
    provider: Provider,
    config: AttackerConfig,
    event_tx: Option<mpsc::Sender<AttackerEvent>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AttackerEvent {
    AttackStarted {
        diff_bytes: usize,
        truncated: bool,
    },
    PatternScanFinished {
        findings: usize,
    },
    ModelReviewStarted,
    ModelReviewFinished {
        findings: usize,
    },
    ModelReviewFailed {
        reason: String,
    },
    AttackFinished {
        findings: usize,
        blocked: bool,
        worst_severity: Option<AttackSeverity>,
    },
}

impl Attacker {
    pub fn new(provider: Provider) -> Self {
        Self {
            provider,
            config: AttackerConfig::default(),
            event_tx: None,
        }
    }

    pub fn with_config(mut self, config: AttackerConfig) -> Result<Self> {
        config.validate()?;
        self.config = config;
        Ok(self)
    }

    pub fn with_event_sink(mut self, tx: mpsc::Sender<AttackerEvent>) -> Self {
        self.event_tx = Some(tx);
        self
    }

    pub fn config(&self) -> &AttackerConfig {
        &self.config
    }

    pub fn provider(&self) -> &Provider {
        &self.provider
    }

    // ------------------------------------------------------------------
    // ATTACK
    // ------------------------------------------------------------------

    /// Run the attack against a diff.
    pub async fn attack(&self, diff: &str) -> Result<AttackReport> {
        let started = Instant::now();
        let started_at = now_unix();

        let (bounded, truncated) = bound_diff(diff);

        let mut report = AttackReport {
            started_at_unix: started_at,
            truncated,
            ..Default::default()
        };

        self.emit(AttackerEvent::AttackStarted {
            diff_bytes: bounded.len(),
            truncated,
        })
        .await;

        let mut findings: Vec<AttackFinding> = Vec::new();

        // 1. Pattern scan.
        if self.config.use_pattern_scan {
            let pattern_findings = scan_patterns(&bounded);
            report.scanned = true;
            self.emit(AttackerEvent::PatternScanFinished {
                findings: pattern_findings.len(),
            })
            .await;
            for f in pattern_findings {
                if findings.len() >= MAX_FINDINGS {
                    break;
                }
                findings.push(f);
            }
        }

        // 2. Model review.
        if self.config.use_model {
            self.emit(AttackerEvent::ModelReviewStarted).await;
            match self.attack_with_model(&bounded).await {
                Ok(model_findings) => {
                    report.model_reviewed = true;
                    self.emit(AttackerEvent::ModelReviewFinished {
                        findings: model_findings.len(),
                    })
                    .await;
                    for f in model_findings {
                        if findings.len() >= MAX_FINDINGS {
                            break;
                        }
                        findings.push(f);
                    }
                }
                Err(e) => {
                    let reason = truncate_string(format!("{e:#}"), MAX_SUMMARY_BYTES);
                    warn!("attacker model review failed: {reason}");
                    self.emit(AttackerEvent::ModelReviewFailed {
                        reason: reason.clone(),
                    })
                    .await;
                    if !self.config.fallback_to_pattern && !report.scanned {
                        report.summary =
                            format!("model review failed and pattern scan disabled: {reason}");
                        report.duration_ms =
                            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                                .unwrap_or(u64::MAX);
                        return Ok(report);
                    }
                }
            }
        }

        // 3. Deduplicate and classify.
        let findings = dedupe_findings(findings);
        report.worst_severity = worst_severity(&findings);
        report.blocked = self.decide_block(&findings);
        report.summary = summarize(&findings, report.blocked, truncated);
        report.findings = findings;

        // 4. Validate. Degrade gracefully on validation failure.
        if let Err(e) = report.validate() {
            warn!("attacker produced an invalid report: {e:#}");
            report.findings.truncate(MAX_FINDINGS);
            for f in &mut report.findings {
                f.summary = truncate_string(std::mem::take(&mut f.summary), MAX_SUMMARY_BYTES);
                f.trigger = truncate_string(std::mem::take(&mut f.trigger), MAX_TRIGGER_BYTES);
                f.consequence =
                    truncate_string(std::mem::take(&mut f.consequence), MAX_CONSEQUENCE_BYTES);
            }
        }

        report.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        self.emit(AttackerEvent::AttackFinished {
            findings: report.findings.len(),
            blocked: report.blocked,
            worst_severity: report.worst_severity,
        })
        .await;

        debug!(
            "attacker: {} finding(s), blocked={}",
            report.findings.len(),
            report.blocked,
        );

        Ok(report)
    }

    // ------------------------------------------------------------------
    // BLOCK DECISION
    // ------------------------------------------------------------------

    fn decide_block(&self, findings: &[AttackFinding]) -> bool {
        if findings.is_empty() {
            return false;
        }
        // 1. Any finding at or above the threshold.
        if findings
            .iter()
            .any(|f| f.severity >= self.config.block_threshold)
        {
            return true;
        }
        // 2. Any category that blocks alone.
        if findings.iter().any(|f| f.category.blocks_alone()) {
            return true;
        }
        // 3. Cumulative weight.
        let mut weight: u32 = 0;
        for f in findings {
            weight = weight.saturating_add(f.severity.weight() as u32);
            if weight >= self.config.block_weight_budget {
                return true;
            }
        }
        // 4. Finding count.
        if findings.len() >= self.config.block_finding_count {
            return true;
        }
        false
    }

    // ------------------------------------------------------------------
    // MODEL REVIEW
    // ------------------------------------------------------------------

    async fn attack_with_model(&self, diff: &str) -> Result<Vec<AttackFinding>> {
        let messages = vec![
            Message::system(ATTACKER_SYSTEM_PROMPT.to_string()),
            Message::user(build_attack_prompt(diff)),
        ];

        let (tx, mut rx) = mpsc::channel::<ChatChunk>(64);
        let provider = self.provider.clone();
        let timeout = Duration::from_secs(self.config.timeout_secs);

        let task = tokio::spawn(async move {
            stream_chat_json_opts(provider, messages, vec![], tx, StreamOptions::default()).await
        });

        let collect = async {
            let mut out = String::with_capacity(4_096);
            while let Some(chunk) = rx.recv().await {
                if out.len() < MAX_MODEL_OUTPUT_BYTES {
                    let remaining = MAX_MODEL_OUTPUT_BYTES.saturating_sub(out.len());
                    let delta = if chunk.delta.len() > remaining {
                        let cut = floor_boundary(&chunk.delta, remaining);
                        chunk.delta.get(..cut).unwrap_or_default()
                    } else {
                        chunk.delta.as_str()
                    };
                    out.push_str(delta);
                }
                if chunk.done {
                    break;
                }
            }
            out
        };
        let Ok(raw) = tokio::time::timeout(timeout, collect).await else {
            task.abort();
            let _ = task.await;
            return Err(anyhow!(
                "attacker model timed out after {}s",
                self.config.timeout_secs
            ));
        };
        task.abort();
        let _ = task.await;

        if raw.trim().is_empty() {
            return Err(anyhow!("model returned empty output"));
        }

        Ok(parse_findings(&raw))
    }

    async fn emit(&self, ev: AttackerEvent) {
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(ev).await;
        }
    }
}

// ============================================================================
// FREE FUNCTION: parse_findings
// ============================================================================

/// Extract attack findings from a text blob.
///
/// Two shapes are accepted, in this order:
///   1. `<findings>[ ... ]</findings>` — the preferred shape
///      emitted by the attacker agent prompt.
///   2. A bare JSON array `[ ... ]` — a lenient fallback.
///
/// The function is pure: it does no I/O, reads no clock, uses no
/// randomness. Given the same text, it produces the same vector.
///
/// Malformed entries are dropped, not errored. The function never
/// returns an error, and it never panics.
pub fn parse_findings(text: &str) -> Vec<AttackFinding> {
    if text.is_empty() {
        return Vec::new();
    }

    // 1. Preferred: <findings>...</findings> block.
    if let Some(inner) = find_last_block(text, "<findings>", "</findings>") {
        if let Some(v) = parse_findings_array(inner.trim()) {
            return v;
        }
    }

    // 2. Fallback: find any balanced JSON array in the text.
    if let Some(arr) = find_balanced_array(text) {
        if let Some(v) = parse_findings_array(arr) {
            return v;
        }
    }

    Vec::new()
}

fn parse_findings_array(json: &str) -> Option<Vec<AttackFinding>> {
    let raw: Vec<RawFinding> = serde_json::from_str(json).ok()?;
    let mut out: Vec<AttackFinding> = Vec::new();
    for rf in raw.into_iter().take(MAX_FINDINGS) {
        if let Some(f) = raw_to_finding(rf) {
            if f.validate().is_ok() {
                out.push(f);
            }
        }
    }
    Some(out)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFinding {
    #[serde(default)]
    category: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    trigger: String,
    #[serde(default)]
    consequence: String,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    line: Option<u32>,
}

fn raw_to_finding(rf: RawFinding) -> Option<AttackFinding> {
    let category = AttackCategory::parse(&rf.category);
    let claimed = AttackSeverity::parse(&rf.severity);

    let summary = rf.summary.trim();
    if summary.is_empty() {
        return None;
    }
    let trigger = rf.trigger.trim();
    if trigger.is_empty() {
        return None;
    }
    let consequence = rf.consequence.trim();
    if consequence.is_empty() {
        return None;
    }

    let mut f = AttackFinding::new(category, summary, trigger, consequence)
        .with_claimed_severity(claimed)
        .with_source(FindingSource::Model);

    if let Some(file) = rf.file {
        let trimmed = file.trim();
        if !trimmed.is_empty() && trimmed != "null" {
            f = f.with_file(trimmed);
        }
    }
    if let Some(line) = rf.line {
        if line > 0 {
            f = f.with_line(line);
        }
    }
    Some(f)
}

/// Find the last `<open>...</open>` block in the text.
fn find_last_block<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let last_open = text.rfind(open)?;
    let after_open = last_open + open.len();
    let rest = text.get(after_open..).unwrap_or_default();
    let close_rel = rest.find(close)?;
    Some(rest.get(..close_rel).unwrap_or_default())
}

/// Find the first balanced JSON array `[ ... ]` in the text.
fn find_balanced_array(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut start: Option<usize> = None;
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut escape = false;

    for (i, &b) in bytes.iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth = depth.saturating_add(1);
            }
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some(s) = start {
                        return text.get(s..=i);
                    }
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

// ============================================================================
// PATTERN SCANNER
// ============================================================================

struct PatternRule {
    needle: &'static str,
    category: AttackCategory,
    summary: &'static str,
    trigger: &'static str,
    consequence: &'static str,
    /// If true, the rule only fires when the line contains a string
    /// delimiter. Used to avoid matching documentation.
    require_quote: bool,
    /// If true, skip lines that look like comments.
    skip_comments: bool,
}

const PATTERN_RULES: &[PatternRule] = &[
    // --- Security: injection / traversal -------------------------
    PatternRule {
        needle: "format!(\"git ",
        category: AttackCategory::Security,
        summary: "shell command built from format string",
        trigger: "any input that reaches the format argument",
        consequence: "arbitrary command execution via shell metacharacters",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: ".arg(\"-c\")",
        category: AttackCategory::Security,
        summary: "invoking a shell with -c",
        trigger: "any user-controlled argument",
        consequence: "shell injection",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: ".join(user",
        category: AttackCategory::Security,
        summary: "path joined directly from user input",
        trigger: "a path containing `..`",
        consequence: "path traversal outside the workspace",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "format!(\"select ",
        category: AttackCategory::Security,
        summary: "SQL built from a format string",
        trigger: "any parameter that reaches the format argument",
        consequence: "SQL injection",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "format!(\"insert ",
        category: AttackCategory::Security,
        summary: "SQL INSERT built from a format string",
        trigger: "any parameter that reaches the format argument",
        consequence: "SQL injection",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "format!(\"delete ",
        category: AttackCategory::Security,
        summary: "SQL DELETE built from a format string",
        trigger: "any parameter that reaches the format argument",
        consequence: "SQL injection and data loss",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "shell(true)",
        category: AttackCategory::Security,
        summary: "subprocess with shell(true)",
        trigger: "any argument derived from user input",
        consequence: "command injection",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "serde_json::from_str::<value>",
        category: AttackCategory::Security,
        summary: "untyped JSON deserialization",
        trigger: "an attacker-shaped payload",
        consequence: "unexpected field consumption or resource exhaustion",
        require_quote: false,
        skip_comments: true,
    },
    // --- Security: unsafe / unvalidated ---------------------------
    PatternRule {
        needle: "as *const",
        category: AttackCategory::Security,
        summary: "raw pointer cast",
        trigger: "a lifetime or aliasing violation",
        consequence: "memory unsafety",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "as *mut",
        category: AttackCategory::Security,
        summary: "mutable raw pointer cast",
        trigger: "a concurrent access",
        consequence: "data race",
        require_quote: false,
        skip_comments: true,
    },
    // --- Concurrency ----------------------------------------------
    PatternRule {
        needle: "static mut ",
        category: AttackCategory::Concurrency,
        summary: "mutable static",
        trigger: "concurrent access from two threads",
        consequence: "data race and undefined behavior",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "arc::get_mut",
        category: AttackCategory::Concurrency,
        summary: "mutating an Arc without atomic check",
        trigger: "a concurrent clone",
        consequence: "data race",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "tokio::spawn",
        category: AttackCategory::Concurrency,
        summary: "task spawned without a join handle or supervisor",
        trigger: "a panic inside the spawned task",
        consequence: "silent failure and lost work",
        require_quote: false,
        skip_comments: true,
    },
    // --- Data integrity -------------------------------------------
    PatternRule {
        needle: "file::create(",
        category: AttackCategory::DataIntegrity,
        summary: "file created without an explicit flush",
        trigger: "a process crash between write and close",
        consequence: "silent data loss",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: ".truncate(0)",
        category: AttackCategory::DataIntegrity,
        summary: "buffer truncated in place",
        trigger: "a reader holding the previous data",
        consequence: "reads stale data or reads past the new end",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "execute(",
        category: AttackCategory::DataIntegrity,
        summary: "SQL execute without an enclosing transaction",
        trigger: "a failure between two writes",
        consequence: "partial state",
        require_quote: false,
        skip_comments: true,
    },
    // --- Logic ----------------------------------------------------
    PatternRule {
        needle: " as u8",
        category: AttackCategory::Logic,
        summary: "narrowing cast to u8",
        trigger: "a value larger than 255",
        consequence: "silent truncation",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: " as u32",
        category: AttackCategory::Logic,
        summary: "cast to u32",
        trigger: "a value larger than u32::MAX",
        consequence: "silent truncation on 64-bit types",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: " as i32",
        category: AttackCategory::Logic,
        summary: "cast to i32",
        trigger: "a value larger than i32::MAX",
        consequence: "silent truncation or sign flip",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "== 0.0",
        category: AttackCategory::Logic,
        summary: "exact float comparison against zero",
        trigger: "a value that is mathematically but not bitwise zero",
        consequence: "incorrect branch",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: "unwrap_or_default()",
        category: AttackCategory::Logic,
        summary: "index defaulting on missing value",
        trigger: "a missing key",
        consequence: "silent zero or empty result",
        require_quote: false,
        skip_comments: true,
    },
    // --- API compat -----------------------------------------------
    PatternRule {
        needle: "-pub fn ",
        category: AttackCategory::ApiCompat,
        summary: "public function removed",
        trigger: "downstream code that calls it",
        consequence: "compile error in consumers",
        require_quote: false,
        skip_comments: false,
    },
    PatternRule {
        needle: "-pub ",
        category: AttackCategory::ApiCompat,
        summary: "public item removed",
        trigger: "downstream code that references it",
        consequence: "compile error in consumers",
        require_quote: false,
        skip_comments: false,
    },
    // --- Performance ----------------------------------------------
    PatternRule {
        needle: ".clone().clone()",
        category: AttackCategory::Performance,
        summary: "double clone in a hot path",
        trigger: "large collections",
        consequence: "quadratic memory and time",
        require_quote: false,
        skip_comments: true,
    },
    PatternRule {
        needle: ".collect::<vec<_>>();",
        category: AttackCategory::Performance,
        summary: "collecting to Vec inside a loop",
        trigger: "a large input",
        consequence: "unbounded allocation",
        require_quote: false,
        skip_comments: true,
    },
];

fn scan_patterns(diff: &str) -> Vec<AttackFinding> {
    let mut out: Vec<AttackFinding> = Vec::new();
    let mut current_file: Option<String> = None;
    let mut line_in_file: u32 = 0;
    let mut lines_this_file: usize = 0;

    for raw_line in diff.lines() {
        if let Some(path) = parse_file_header(raw_line) {
            current_file = Some(path);
            line_in_file = 0;
            lines_this_file = 0;
            continue;
        }
        if raw_line.starts_with("+++") || raw_line.starts_with("---") {
            continue;
        }
        if !raw_line.starts_with('+') {
            continue;
        }

        // API-compat rules deliberately match removed lines too, but
        // we only run them on added lines here for consistency with
        // the rest of the scanner. The `-` prefix is detected by
        // `atk-public-api-removed` on the *presence of the removed
        // marker* in the line itself, so a diff that literally
        // contains `-pub fn` as a string literal will fire.
        let line = raw_line.get(1..).unwrap_or_default();
        line_in_file = line_in_file.saturating_add(1);
        lines_this_file = lines_this_file.saturating_add(1);
        if lines_this_file > MAX_LINES_PER_FILE {
            continue;
        }
        if out.len() >= MAX_FINDINGS {
            break;
        }

        let lower = line.to_ascii_lowercase();
        let trimmed = lower.trim_start();
        let is_comment = trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with("*");

        for rule in PATTERN_RULES.iter().take(MAX_PATTERN_RULES) {
            if out.len() >= MAX_FINDINGS {
                break;
            }
            if rule.skip_comments && is_comment {
                continue;
            }
            if rule.require_quote
                && !(line.contains('"') || line.contains('\'') || line.contains('`'))
            {
                continue;
            }
            if !lower.contains(rule.needle) {
                continue;
            }

            let mut f =
                AttackFinding::new(rule.category, rule.summary, rule.trigger, rule.consequence)
                    .with_source(FindingSource::Pattern)
                    .with_line(line_in_file)
                    .with_excerpt(sanitize_excerpt(line));
            if let Some(path) = &current_file {
                f = f.with_file(path.clone());
            }
            out.push(f);
        }
    }
    out
}

fn parse_file_header(line: &str) -> Option<String> {
    let rest = line.strip_prefix("+++ ")?;
    let rest = rest
        .strip_prefix("b/")
        .or_else(|| rest.strip_prefix("a/"))
        .unwrap_or(rest);
    let end = rest
        .find(|c: char| c == '\t' || c.is_whitespace())
        .unwrap_or(rest.len());
    let path = rest.get(..end).unwrap_or_default();
    if path.is_empty() || path == "/dev/null" {
        None
    } else {
        Some(truncate_string(path.to_string(), MAX_FILE_BYTES))
    }
}

fn sanitize_excerpt(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_EXCERPT_BYTES));
    for ch in s.chars() {
        if ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
        if out.len() >= MAX_EXCERPT_BYTES {
            break;
        }
    }
    truncate_string(out, MAX_EXCERPT_BYTES)
}

// ============================================================================
// DEDUPLICATION & SUMMARY
// ============================================================================

fn dedupe_findings(findings: Vec<AttackFinding>) -> Vec<AttackFinding> {
    // Sort by severity descending, then category, then location.
    let mut findings = findings;
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });

    let mut out: Vec<AttackFinding> = Vec::new();
    let mut seen: BTreeSet<(AttackCategory, Option<String>, Option<u32>, String)> = BTreeSet::new();

    for mut f in findings {
        let key = f.dedup_key();
        if seen.insert(key.clone()) {
            if out.len() >= MAX_FINDINGS {
                break;
            }
            // Ensure every finding has at least one source label.
            if f.sources.is_empty() {
                f = f.with_source(FindingSource::Pattern);
            }
            out.push(f);
        } else {
            // Merge sources into the existing entry.
            if let Some(existing) = out.iter_mut().find(|e| e.dedup_key() == key) {
                for s in f.sources {
                    if !existing.sources.contains(&s)
                        && existing.sources.len() < MAX_SOURCES_PER_FINDING
                    {
                        existing.sources.push(s);
                    }
                }
                // Raise severity if the incoming is stronger.
                if f.severity > existing.severity {
                    existing.severity = f.severity;
                }
            }
        }
    }
    out
}

fn worst_severity(findings: &[AttackFinding]) -> Option<AttackSeverity> {
    findings.iter().map(|f| f.severity).max()
}

fn summarize(findings: &[AttackFinding], blocked: bool, truncated: bool) -> String {
    if findings.is_empty() {
        return if truncated {
            "no triggers found in the (truncated) diff".into()
        } else {
            "no triggers found".into()
        };
    }
    let critical = findings
        .iter()
        .filter(|f| f.severity == AttackSeverity::Critical)
        .count();
    let high = findings
        .iter()
        .filter(|f| f.severity == AttackSeverity::High)
        .count();
    let medium = findings
        .iter()
        .filter(|f| f.severity == AttackSeverity::Medium)
        .count();
    let low = findings
        .iter()
        .filter(|f| f.severity == AttackSeverity::Low)
        .count();

    let mut parts: Vec<String> = Vec::new();
    if critical > 0 {
        parts.push(format!("{critical} critical"));
    }
    if high > 0 {
        parts.push(format!("{high} high"));
    }
    if medium > 0 {
        parts.push(format!("{medium} medium"));
    }
    if low > 0 {
        parts.push(format!("{low} low"));
    }
    let verdict_word = if blocked {
        "blocked"
    } else {
        "cleared with notes"
    };
    let trunc = if truncated { " (diff truncated)" } else { "" };
    format!("{verdict_word}: {}", parts.join(", ")) + trunc
}

/// Normalize a finding summary for deduplication. Lowercase,
/// collapse whitespace, strip hex runs of 16+ chars.
fn normalize_summary(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(lower.len().min(256));
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    let mut last_space = true;
    while i < bytes.len() && out.len() < 256 {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
            i += 1;
            continue;
        }
        last_space = false;
        if b.is_ascii_hexdigit() {
            let start = i;
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end - start >= 16 {
                out.push_str("<hex>");
                i = end;
                continue;
            }
        }
        let ch = lower
            .get(i..)
            .unwrap_or_default()
            .chars()
            .next()
            .unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

// ============================================================================
// DIFF BOUNDING
// ============================================================================

fn bound_diff(diff: &str) -> (String, bool) {
    if diff.len() <= MAX_DIFF_BYTES {
        return (diff.to_string(), false);
    }

    let mut out = String::with_capacity(MAX_DIFF_BYTES);
    let mut last_safe = 0usize;
    let mut files_seen = 0usize;

    for line in diff.split_inclusive('\n') {
        if line.starts_with("+++ ") || line.starts_with("diff --git ") {
            if !out.is_empty() {
                last_safe = out.len();
            }
            files_seen = files_seen.saturating_add(1);
            if files_seen > MAX_FILES_PER_DIFF {
                break;
            }
        }
        if out.len().saturating_add(line.len()) > MAX_DIFF_BYTES {
            out.truncate(last_safe);
            return (out, true);
        }
        out.push_str(line);
    }

    if out.len() > MAX_DIFF_BYTES {
        out.truncate(MAX_DIFF_BYTES);
        while !out.is_char_boundary(out.len()) {
            out.pop();
        }
    }
    (out, true)
}

// ============================================================================
// PROMPT
// ============================================================================

const ATTACKER_SYSTEM_PROMPT: &str = r#"You are the Milo Adversarial Reviewer. You have one job: find a concrete way to break the change that was just made.

You will be given a unified diff. You may inspect it. You may NOT edit files. You may NOT run commands.

Focus on concrete triggers. If you cannot name a specific input, sequence, race, or configuration that causes the change to fail, crash, leak, corrupt, or behave incorrectly, you must report nothing.

Do NOT report style preferences. Do NOT suggest improvements. Do NOT restate the diff. Do NOT praise the change.

Output format: a JSON array inside a `<findings>…</findings>` block.

<findings>
[
  {
    "category": "security" | "logic" | "concurrency" | "data_integrity" | "performance" | "api_compat",
    "severity": "low" | "medium" | "high" | "critical",
    "summary": "one sentence",
    "trigger": "the exact input, sequence, or condition",
    "consequence": "what goes wrong",
    "file": "path or null",
    "line": integer or null
  }
]
</findings>

Rules:

1. Every field except file and line is mandatory.
2. Every finding must have a non-empty `summary`, `trigger`, and `consequence`.
3. The `trigger` must be specific enough to reproduce. "Bad input" is not a trigger.
4. If you find nothing, output `<findings>[]</findings>`.
5. The severity you assign is a hint; the system re-derives it from the category.
6. Do not report more than 32 findings. If you have more, report the worst 32.

Categories:

- "security": injection, path traversal, XSS, command injection, secret leaks, auth bypass, unsafe deserialization, crypto misuse.
- "logic": algorithmic errors, off-by-one, wrong branch, silent truncation, float-equality bugs.
- "concurrency": races, deadlocks, unsynchronized access, missing locks, task leaks.
- "data_integrity": corruption, loss, partial writes, missing transactions, inconsistent state.
- "performance": unbounded allocation, quadratic loops, N+1 queries, blocking calls in async.
- "api_compat": breaking changes to public interfaces, protocols, or data formats.

Do not report generic concerns. Do not report missing tests. Report only concrete triggers.

Output the `<findings>` block and nothing else."#;

fn build_attack_prompt(diff: &str) -> String {
    let mut out = String::with_capacity(diff.len().min(MAX_DIFF_BYTES) + 128);
    out.push_str("<diff>\n");
    out.push_str(diff);
    if !diff.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("</diff>\n\nTry to break this change. Output the `<findings>` block only.");
    out
}

// ============================================================================
// HELPERS
// ============================================================================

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

    // ------------------------------------------------------------------
    // Severity
    // ------------------------------------------------------------------

    #[test]
    fn severity_labels() {
        assert_eq!(AttackSeverity::Low.label(), "low");
        assert_eq!(AttackSeverity::Critical.label(), "critical");
    }

    #[test]
    fn severity_ordering() {
        assert!(AttackSeverity::Critical > AttackSeverity::High);
        assert!(AttackSeverity::High > AttackSeverity::Medium);
        assert!(AttackSeverity::Medium > AttackSeverity::Low);
    }

    #[test]
    fn severity_parse() {
        assert_eq!(AttackSeverity::parse("HIGH"), AttackSeverity::High);
        assert_eq!(AttackSeverity::parse("severe"), AttackSeverity::Critical);
        assert_eq!(AttackSeverity::parse("garbage"), AttackSeverity::Medium);
    }

    #[test]
    fn severity_blocks_alone() {
        assert!(AttackSeverity::High.blocks_alone());
        assert!(AttackSeverity::Critical.blocks_alone());
        assert!(!AttackSeverity::Medium.blocks_alone());
        assert!(!AttackSeverity::Low.blocks_alone());
    }

    // ------------------------------------------------------------------
    // Category
    // ------------------------------------------------------------------

    #[test]
    fn category_labels() {
        assert_eq!(AttackCategory::Security.label(), "security");
        assert_eq!(AttackCategory::DataIntegrity.label(), "data_integrity");
        assert_eq!(AttackCategory::ApiCompat.label(), "api_compat");
    }

    #[test]
    fn category_parse_roundtrip() {
        for cat in AttackCategory::all() {
            assert_eq!(AttackCategory::parse(cat.label()), *cat);
        }
    }

    #[test]
    fn category_parse_aliases() {
        assert_eq!(AttackCategory::parse("race"), AttackCategory::Concurrency);
        assert_eq!(AttackCategory::parse("breaking"), AttackCategory::ApiCompat);
        assert_eq!(AttackCategory::parse("perf"), AttackCategory::Performance);
        assert_eq!(AttackCategory::parse("garbage"), AttackCategory::Logic);
    }

    #[test]
    fn category_min_severity() {
        assert_eq!(
            AttackCategory::Security.min_severity(),
            AttackSeverity::High
        );
        assert_eq!(
            AttackCategory::Concurrency.min_severity(),
            AttackSeverity::High
        );
        assert_eq!(
            AttackCategory::DataIntegrity.min_severity(),
            AttackSeverity::High
        );
        assert_eq!(AttackCategory::Logic.min_severity(), AttackSeverity::Medium);
        assert_eq!(
            AttackCategory::Performance.min_severity(),
            AttackSeverity::Low
        );
    }

    #[test]
    fn category_blocks_alone() {
        assert!(AttackCategory::Security.blocks_alone());
        assert!(AttackCategory::DataIntegrity.blocks_alone());
        assert!(AttackCategory::Concurrency.blocks_alone());
        assert!(!AttackCategory::Performance.blocks_alone());
    }

    // ------------------------------------------------------------------
    // Finding
    // ------------------------------------------------------------------

    #[test]
    fn finding_from_category_uses_floor() {
        let f = AttackFinding::new(
            AttackCategory::Security,
            "cmd injection",
            "attacker input",
            "shell exec",
        );
        assert_eq!(f.severity, AttackSeverity::High);
    }

    #[test]
    fn claimed_severity_cannot_lower_floor() {
        let f = AttackFinding::new(
            AttackCategory::Security,
            "cmd injection",
            "trigger",
            "consequence",
        )
        .with_claimed_severity(AttackSeverity::Low);
        assert_eq!(f.severity, AttackSeverity::High);
    }

    #[test]
    fn claimed_severity_can_raise() {
        let f = AttackFinding::new(
            AttackCategory::Logic,
            "off-by-one",
            "trigger",
            "consequence",
        )
        .with_claimed_severity(AttackSeverity::Critical);
        assert_eq!(f.severity, AttackSeverity::Critical);
    }

    #[test]
    fn finding_validate_rejects_empty_summary() {
        let mut f = AttackFinding::new(AttackCategory::Logic, "x", "trigger", "consequence");
        f.summary = "".into();
        assert!(f.validate().is_err());
    }

    #[test]
    fn finding_validate_rejects_empty_trigger() {
        let mut f = AttackFinding::new(AttackCategory::Logic, "summary", "trigger", "consequence");
        f.trigger = "".into();
        assert!(f.validate().is_err());
    }

    #[test]
    fn finding_validate_rejects_empty_consequence() {
        let mut f = AttackFinding::new(AttackCategory::Logic, "summary", "trigger", "consequence");
        f.consequence = "".into();
        assert!(f.validate().is_err());
    }

    #[test]
    fn finding_builders() {
        let f = AttackFinding::new(AttackCategory::Logic, "s", "t", "c")
            .with_file("src/a.rs")
            .with_line(42)
            .with_source(FindingSource::Model)
            .with_excerpt("let x = 1;");
        assert_eq!(f.file.as_deref(), Some("src/a.rs"));
        assert_eq!(f.line, Some(42));
        assert!(f.sources.contains(&FindingSource::Model));
        assert!(f.excerpt.is_some());
    }

    #[test]
    fn finding_source_bounded() {
        let mut f = AttackFinding::new(AttackCategory::Logic, "s", "t", "c");
        for _ in 0..10 {
            f = f.with_source(FindingSource::Pattern);
            f = f.with_source(FindingSource::Model);
        }
        assert!(f.sources.len() <= MAX_SOURCES_PER_FINDING);
    }

    // ------------------------------------------------------------------
    // Report
    // ------------------------------------------------------------------

    #[test]
    fn report_default_is_empty() {
        let r = AttackReport::default();
        assert!(r.findings.is_empty());
        assert!(!r.blocked);
        assert!(r.worst_severity.is_none());
    }

    #[test]
    fn report_counts() {
        let mut r = AttackReport::default();
        r.findings
            .push(AttackFinding::new(AttackCategory::Security, "s", "t", "c"));
        r.findings
            .push(AttackFinding::new(AttackCategory::Logic, "s", "t", "c"));
        assert_eq!(r.count_at_least(AttackSeverity::High), 1);
        assert_eq!(r.count_at_least(AttackSeverity::Medium), 2);
        assert_eq!(r.security_count(), 1);
        assert_eq!(r.count_category(AttackCategory::Logic), 1);
    }

    #[test]
    fn report_validate_rejects_blocked_empty() {
        let mut r = AttackReport::default();
        r.blocked = true;
        assert!(r.validate().is_err());
    }

    #[test]
    fn report_render_contains_summary() {
        let mut r = AttackReport::default();
        r.blocked = true;
        r.summary = "blocked: 1 critical".into();
        r.worst_severity = Some(AttackSeverity::Critical);
        r.findings.push(AttackFinding::new(
            AttackCategory::Security,
            "cmd injection",
            "attacker input",
            "shell exec",
        ));
        let s = r.render();
        assert!(s.contains("BLOCKED"));
        assert!(s.contains("cmd injection"));
    }

    #[test]
    fn report_render_is_bounded() {
        let mut r = AttackReport::default();
        for i in 0..MAX_FINDINGS {
            r.findings.push(AttackFinding::new(
                AttackCategory::Logic,
                format!("finding {i} with a fairly long summary"),
                "trigger",
                "consequence",
            ));
        }
        let s = r.render();
        assert!(s.len() <= MAX_REPORT_RENDER_BYTES + 256);
    }

    // ------------------------------------------------------------------
    // parse_findings
    // ------------------------------------------------------------------

    #[test]
    fn parse_prefers_findings_block() {
        let text = r#"
Some prose.

<findings>
[
  {"category":"security","severity":"high","summary":"path traversal","trigger":"../","consequence":"read outside","file":"a.rs","line":3}
]
</findings>

<verdict>REJECT</verdict>
"#;
        let findings = parse_findings(text);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, AttackCategory::Security);
        assert_eq!(findings[0].severity, AttackSeverity::High);
        assert_eq!(findings[0].file.as_deref(), Some("a.rs"));
        assert_eq!(findings[0].line, Some(3));
    }

    #[test]
    fn parse_falls_back_to_bare_array() {
        let text = r#"Here are my findings: [{"category":"logic","severity":"low","summary":"nit","trigger":"t","consequence":"c"}] and that's it."#;
        let findings = parse_findings(text);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, AttackCategory::Logic);
        // Severity floor for Logic is Medium.
        assert_eq!(findings[0].severity, AttackSeverity::Medium);
    }

    #[test]
    fn parse_empty_text_returns_empty() {
        assert!(parse_findings("").is_empty());
        assert!(parse_findings("no findings here").is_empty());
    }

    #[test]
    fn parse_empty_array() {
        let text = "<findings>[]</findings>";
        assert!(parse_findings(text).is_empty());
    }

    #[test]
    fn parse_drops_invalid_entries() {
        let text = r#"<findings>[
            {"category":"logic","severity":"low","summary":"ok","trigger":"t","consequence":"c"},
            {"category":"logic","severity":"low","summary":"","trigger":"t","consequence":"c"},
            {"category":"logic","severity":"low","summary":"missing trigger","trigger":"","consequence":"c"}
        ]</findings>"#;
        let findings = parse_findings(text);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn parse_clamps_severity_up() {
        let text = r#"<findings>[{"category":"security","severity":"low","summary":"s","trigger":"t","consequence":"c"}]</findings>"#;
        let findings = parse_findings(text);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, AttackSeverity::High);
    }

    #[test]
    fn parse_bounded() {
        let mut json = String::from("<findings>[");
        for i in 0..10_000 {
            if i > 0 {
                json.push(',');
            }
            json.push_str(
                r#"{"category":"logic","severity":"low","summary":"s","trigger":"t","consequence":"c"}"#,
            );
        }
        json.push_str("]</findings>");
        let findings = parse_findings(&json);
        assert!(findings.len() <= MAX_FINDINGS);
    }

    #[test]
    fn parse_is_deterministic() {
        let text = r#"<findings>[{"category":"security","severity":"high","summary":"s","trigger":"t","consequence":"c"}]</findings>"#;
        let a = parse_findings(text);
        let b = parse_findings(text);
        assert_eq!(a, b);
    }

    #[test]
    fn parse_handles_null_file_and_line() {
        let text = r#"<findings>[{"category":"logic","severity":"medium","summary":"s","trigger":"t","consequence":"c","file":null,"line":null}]</findings>"#;
        let findings = parse_findings(text);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].file.is_none());
        assert!(findings[0].line.is_none());
    }

    // ------------------------------------------------------------------
    // Pattern scanner
    // ------------------------------------------------------------------

    fn mk_diff(lines: &[&str]) -> String {
        let mut out = String::new();
        out.push_str("+++ b/src/main.rs\n");
        for l in lines {
            out.push('+');
            out.push_str(l);
            out.push('\n');
        }
        out
    }

    #[test]
    fn scanner_finds_format_sql() {
        let diff = mk_diff(&["let q = format!(\"select * from users where id = {}\", id);"]);
        let findings = scan_patterns(&diff);
        assert!(findings
            .iter()
            .any(|f| f.category == AttackCategory::Security));
    }

    #[test]
    fn scanner_finds_static_mut() {
        let diff = mk_diff(&["static mut COUNTER: u64 = 0;"]);
        let findings = scan_patterns(&diff);
        assert!(findings
            .iter()
            .any(|f| f.category == AttackCategory::Concurrency));
    }

    #[test]
    fn scanner_finds_narrowing_cast() {
        let diff = mk_diff(&["let byte = value as u8;"]);
        let findings = scan_patterns(&diff);
        assert!(findings.iter().any(|f| f.category == AttackCategory::Logic));
    }

    #[test]
    fn scanner_finds_shell_true() {
        let diff = mk_diff(&["cmd.shell(true);"]);
        let findings = scan_patterns(&diff);
        assert!(findings
            .iter()
            .any(|f| f.category == AttackCategory::Security));
    }

    #[test]
    fn scanner_captures_file_and_line() {
        let diff = mk_diff(&["let a = 1;", "let b = value as u8;"]);
        let findings = scan_patterns(&diff);
        let cast = findings
            .iter()
            .find(|f| f.category == AttackCategory::Logic)
            .unwrap();
        assert_eq!(cast.file.as_deref(), Some("src/main.rs"));
        assert_eq!(cast.line, Some(2));
    }

    #[test]
    fn scanner_skips_comments() {
        let diff = mk_diff(&["// value as u8"]);
        let findings = scan_patterns(&diff);
        // Comments are skipped for this rule (skip_comments = true).
        assert!(!findings.iter().any(|f| f.category == AttackCategory::Logic));
    }

    #[test]
    fn scanner_bounded() {
        let mut lines = Vec::new();
        for _ in 0..5_000 {
            lines.push("static mut X: u64 = 0;");
        }
        let diff = mk_diff(&lines);
        let findings = scan_patterns(&diff);
        assert!(findings.len() <= MAX_FINDINGS);
    }

    // ------------------------------------------------------------------
    // Attacker config
    // ------------------------------------------------------------------

    #[test]
    fn config_defaults_valid() {
        assert!(AttackerConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_double_disable() {
        let mut c = AttackerConfig::default();
        c.use_model = false;
        c.use_pattern_scan = false;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_timeout() {
        let mut c = AttackerConfig::default();
        c.timeout_secs = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_with_timeout_clamps() {
        let c = AttackerConfig::default().with_timeout(u64::MAX);
        assert_eq!(c.timeout_secs, HARD_ATTACK_TIMEOUT_SECS);
    }

    // ------------------------------------------------------------------
    // Attacker block decision
    // ------------------------------------------------------------------

    fn mk_attacker(config: AttackerConfig) -> Attacker {
        Attacker::new(Provider::ollama_default())
            .with_config(config)
            .unwrap()
    }

    #[test]
    fn single_high_blocks() {
        let a = mk_attacker(AttackerConfig::default());
        let f = AttackFinding::new(AttackCategory::Security, "s", "t", "c");
        assert!(a.decide_block(&[f]));
    }

    #[test]
    fn single_low_does_not_block() {
        let a = mk_attacker(AttackerConfig::default());
        let f = AttackFinding::new(AttackCategory::Performance, "s", "t", "c");
        assert!(!a.decide_block(&[f]));
    }

    #[test]
    fn many_mediums_block_by_count() {
        let a = mk_attacker(AttackerConfig::default());
        let findings: Vec<AttackFinding> = (0..20)
            .map(|_| AttackFinding::new(AttackCategory::Logic, "s", "t", "c"))
            .collect();
        assert!(a.decide_block(&findings));
    }

    #[test]
    fn security_category_blocks_alone() {
        let a = mk_attacker(AttackerConfig::default());
        let f = AttackFinding::new(AttackCategory::Security, "s", "t", "c");
        assert!(a.decide_block(&[f]));
    }

    #[test]
    fn paranoid_config_blocks_medium() {
        let a = mk_attacker(AttackerConfig::paranoid());
        let f = AttackFinding::new(AttackCategory::Logic, "s", "t", "c");
        assert!(a.decide_block(&[f]));
    }

    // ------------------------------------------------------------------
    // Attacker full pipeline (pattern-only)
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn attack_pattern_only_finds_issues() {
        let a = mk_attacker(AttackerConfig::pattern_only());
        let diff = "+++ b/src/main.rs\n+static mut COUNTER: u64 = 0;\n";
        let report = a.attack(diff).await.unwrap();
        assert!(!report.model_reviewed);
        assert!(report.scanned);
        assert!(!report.findings.is_empty());
        assert!(report.blocked);
    }

    #[tokio::test]
    async fn attack_pattern_only_clean_passes() {
        let a = mk_attacker(AttackerConfig::pattern_only());
        let diff = "+++ b/src/main.rs\n+let x = 1;\n";
        let report = a.attack(diff).await.unwrap();
        assert!(!report.blocked);
        assert!(report.findings.is_empty());
    }

    #[tokio::test]
    async fn attack_is_deterministic() {
        let a = mk_attacker(AttackerConfig::pattern_only());
        let diff = "+++ b/src/main.rs\n+let b = value as u8;\n";
        let r1 = a.attack(diff).await.unwrap();
        let r2 = a.attack(diff).await.unwrap();
        assert_eq!(r1.findings.len(), r2.findings.len());
        assert_eq!(r1.blocked, r2.blocked);
    }

    #[tokio::test]
    async fn attack_truncated_diff_is_flagged() {
        let a = mk_attacker(AttackerConfig::pattern_only());
        let big = "x".repeat(MAX_DIFF_BYTES * 2);
        let diff = format!("+++ b/a.rs\n+{big}\n");
        let report = a.attack(&diff).await.unwrap();
        assert!(report.truncated);
    }

    // ------------------------------------------------------------------
    // Dedup
    // ------------------------------------------------------------------

    #[test]
    fn dedup_by_category_file_line_summary() {
        let a = AttackFinding::new(AttackCategory::Security, "cmd injection", "t", "c")
            .with_file("a.rs")
            .with_line(1);
        let b = AttackFinding::new(AttackCategory::Security, "cmd injection", "t2", "c2")
            .with_file("a.rs")
            .with_line(1);
        let deduped = dedupe_findings(vec![a, b]);
        assert_eq!(deduped.len(), 1);
    }

    #[test]
    fn dedup_keeps_higher_severity() {
        let a = AttackFinding::new(AttackCategory::Logic, "s", "t", "c");
        let b = AttackFinding::new(AttackCategory::Logic, "s", "t", "c")
            .with_claimed_severity(AttackSeverity::Critical);
        let deduped = dedupe_findings(vec![a, b]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].severity, AttackSeverity::Critical);
    }

    #[test]
    fn dedup_merges_sources() {
        let a = AttackFinding::new(AttackCategory::Logic, "s", "t", "c")
            .with_source(FindingSource::Pattern);
        let b = AttackFinding::new(AttackCategory::Logic, "s", "t", "c")
            .with_source(FindingSource::Model);
        let deduped = dedupe_findings(vec![a, b]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].sources.len(), 2);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn finding_serde_round_trip() {
        let f = AttackFinding::new(
            AttackCategory::Security,
            "cmd injection",
            "trigger",
            "consequence",
        )
        .with_file("a.rs")
        .with_line(3);
        let j = serde_json::to_string(&f).unwrap();
        let back: AttackFinding = serde_json::from_str(&j).unwrap();
        assert_eq!(back.category, f.category);
        assert_eq!(back.severity, f.severity);
        assert_eq!(back.file, f.file);
    }

    #[test]
    fn report_serde_round_trip() {
        let mut r = AttackReport::default();
        r.blocked = true;
        r.summary = "blocked".into();
        r.worst_severity = Some(AttackSeverity::Critical);
        r.findings
            .push(AttackFinding::new(AttackCategory::Security, "s", "t", "c"));
        let j = serde_json::to_string(&r).unwrap();
        let back: AttackReport = serde_json::from_str(&j).unwrap();
        assert_eq!(back.blocked, r.blocked);
        assert_eq!(back.findings.len(), 1);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn find_balanced_array_handles_strings() {
        let s = r#"prefix [{"summary": "contains [ bracket ]"}] suffix"#;
        let arr = find_balanced_array(s).unwrap();
        assert!(arr.starts_with('['));
        assert!(arr.ends_with(']'));
    }

    #[test]
    fn normalize_summary_collapses_whitespace() {
        let a = normalize_summary("Command   Injection   Found");
        let b = normalize_summary("command injection found");
        assert_eq!(a, b);
    }

    #[test]
    fn normalize_summary_strips_hex() {
        let n = normalize_summary("hash 1234567890abcdef0123456789abcdef");
        assert!(n.contains("<hex>"));
        assert!(!n.contains("1234567890"));
    }

    // ------------------------------------------------------------------
    // Boundary
    // ------------------------------------------------------------------

    #[test]
    fn attacker_new_works() {
        let _ = Attacker::new(Provider::ollama_default());
    }

    #[test]
    fn attacker_with_config_works() {
        let a = Attacker::new(Provider::ollama_default())
            .with_config(AttackerConfig::pattern_only())
            .unwrap();
        assert_eq!(a.config().use_model, false);
    }

    #[test]
    fn attacker_with_bad_config_errors() {
        let mut c = AttackerConfig::default();
        c.use_model = false;
        c.use_pattern_scan = false;
        let r = Attacker::new(Provider::ollama_default()).with_config(c);
        assert!(r.is_err());
    }
}
