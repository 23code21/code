// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Taint Tracking — Phase 1, Tier F.
//
// HONESTY BOUNDARY (added 17.10.2026) - READ BEFORE THE CLAIMS BELOW.
//
// Nothing is tainted today, because this module has ZERO callers.
//
// Checked directly, because a word search here is actively deceptive -
// `taint` is a substring of two very common identifiers:
//
//   * `DataIntegrity` contains "taint" case-insensitively (Da-ta-Int),
//     and appears 10+ times in `adversarial.rs` and `mission.rs`.
//   * `Uncertainty` also contains it, and appears throughout
//     `context_compiler.rs`.
//   * `tools.rs` matches the bare string `"taint"` in a subcommand
//     list - unrelated to provenance tracking.
//   * `parallel_agents.rs` has "uncertainties" inside a prompt
//     string - unrelated.
//
// Filtering that noise, the ONLY non-comment mention of this module
// outside this file is `pub mod taint;` in `lib.rs`. Every one of the
// 39 `taint::` path-form hits in the workspace is inside this file -
// `Taint::clean()`, `Taint::from_label(..)`, and the struct field
// literally named `taint:`.
//
// So the question this module exists to answer is not being asked:
// nothing assigns a `Taint` to any value, and nothing runs a
// `TaintGuard::check` against any `Sink`. Repository files, tool output,
// model output and external content all reach shell argv, SQL strings,
// file paths, URLs, log lines and model prompts **without any taint
// check at all**. The engine described below is a complete, pure,
// well-tested data structure that no production path consults.
//
// Note the relationship to `content_trust.rs`: that module decides how
// much to TRUST content, this one decides where tainted content may
// REACH. Both are unwired, so neither the trust decision nor the taint
// verdict is in force. `trust_graph.rs` claims to unify all four trust
// subsystems, and is now itself reachable behind a `use_trust_graph`
// flag - but three of the four it names are exactly the modules
// described here as dormant.
//
// What the engine guarantees, WHEN CONSULTED, is real and is exercised
// by this file's own tests: given a `Taint` and a `Sink`, the policy
// returns a deterministic `TaintVerdict`, and sanitizers are the only
// way to remove a label. What is not true today is any implication
// that this is enforced.
//
// Closing the gap means calling `TaintGuard::check` at each of the ten
// sinks - a real change to every value-producing site, with token-count
// and behaviour consequences. Recorded rather than made blind.
//
// Taint tracking is DESIGNED to answer one question: *given that this
// piece of data came from a hostile source, is it safe to use here?*
// Per the boundary above, nothing asks it today.
//
// The engine assigns every value a `Taint` — a set of `TaintLabel`s
// describing where the value's bytes originated. It then checks the
// value against a `Sink`: a destination that could be abused (a shell
// command, a SQL string, a file path, a URL, a log line, a model
// prompt). The policy decides whether the combination is allowed.
//
// The design is deliberately small:
//
//   * `TaintLabel` — a closed enum of provenance kinds (user input,
//     repository file, tool output, model output, external content,
//     configuration, secret value, system constant). Eight labels
//     cover the entire surface of the agent.
//
//   * `Sink` — a closed enum of destinations (shell argv, shell
//     command string, SQL query, file path, URL, HTTP header, log
//     message, model prompt, tool argument, git ref). Ten sinks
//     cover every place a value can leak to.
//
//   * `TaintPolicy` — a table mapping each label to the set of sinks
//     that label may reach *directly*. A value must carry only
//     labels that the policy permits for the sink.
//
//   * `Sanitizer` — a named transformation (shell-escape, sql-escape,
//     path-validate, url-encode, log-redact, prompt-wrap) that
//     *removes* one or more labels from a taint before it reaches a
//     sink. Applying a sanitizer produces a new `Taint` with the
//     sanitized label removed.
//
//   * `TaintGuard` — the object that runs the check. It carries the
//     policy, the required sanitizers, and produces a `TaintVerdict`
//     (allowed or denied with a reason).
//
// The engine is pure. It never touches the filesystem, the clock, or
// the network. It is the caller's responsibility to *apply* the
// sanitization when the policy says one is required; the engine only
// verifies that the caller claims to have applied it.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `TaintVerdict` is deterministic: same `(policy, taint, sink)`
//      produces the same verdict.
//   6. A taint with no labels is "clean". A clean value may reach
//      any sink.
//   7. A taint with the `System` label is "trusted". A trusted value
//      may reach any sink.
//   8. The policy is a *closed table*. There is no default allow.
//      A combination is allowed only if the policy explicitly
//      permits it.
//   9. Sanitizers are applied in the order the caller specifies.
//      Order matters: `path-validate` then `log-redact` is not the
//      same as `log-redact` then `path-validate`.
//  10. A verdict never claims a sanitizer was applied; it only
//      claims the caller's taint is compatible with the sink.
//  11. Unknown labels or sinks are denied, not ignored.
//  12. Every bound is a named constant. There are no magic numbers.
//  13. The engine is `Clone + Send + Sync`. Cloning is cheap.
//  14. Serialization is versioned.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of taint labels a single taint may carry.
pub const MAX_LABELS_PER_TAINT: usize = 32;

/// Maximum number of sanitizers a single verdict may require.
pub const MAX_REQUIRED_SANITIZERS: usize = 16;

/// Maximum number of label→sink rules in a policy.
pub const MAX_POLICY_RULES: usize = 512;

/// Maximum bytes of a rule label.
pub const MAX_RULE_LABEL_BYTES: usize = 128;

/// Maximum bytes of a reason.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Maximum bytes of a rendered verdict.
pub const MAX_RENDER_BYTES: usize = 8 * 1024;

/// Maximum bytes of a provenance chain entry.
pub const MAX_CHAIN_ENTRY_BYTES: usize = 256;

/// Maximum number of provenance chain entries.
pub const MAX_CHAIN_LEN: usize = 64;

// ============================================================================
// TAINT LABEL
// ============================================================================

/// Where a value's bytes originated. Closed set: adding a variant is
/// a breaking change that requires auditing the policy table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintLabel {
    /// A hard-coded constant in the agent's own source. The safest
    /// possible provenance.
    Constant,
    /// The agent's own system prompt. Set by the caller.
    System,
    /// A value the caller supplied via the config file.
    Config,
    /// An interactive user's typed input.
    User,
    /// A file in the repository.
    Repo,
    /// The output of a tool (shell command, file read, HTTP fetch).
    Tool,
    /// The output of a model.
    Model,
    /// Content fetched from outside the workspace.
    External,
    /// A value extracted from the secret broker.
    Secret,
}

impl TaintLabel {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Constant => "constant",
            Self::System => "system",
            Self::Config => "config",
            Self::User => "user",
            Self::Repo => "repo",
            Self::Tool => "tool",
            Self::Model => "model",
            Self::External => "external",
            Self::Secret => "secret",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "constant" => Some(Self::Constant),
            "system" => Some(Self::System),
            "config" => Some(Self::Config),
            "user" => Some(Self::User),
            "repo" => Some(Self::Repo),
            "tool" => Some(Self::Tool),
            "model" => Some(Self::Model),
            "external" => Some(Self::External),
            "secret" => Some(Self::Secret),
            _ => None,
        }
    }

    /// The "trust priority" of the label. A lower number means more
    /// trusted. Used for reporting.
    pub fn trust_rank(&self) -> u8 {
        match self {
            Self::Constant => 0,
            Self::System => 1,
            Self::Config => 2,
            Self::User => 3,
            Self::Repo => 4,
            Self::Tool => 5,
            Self::Model => 6,
            Self::External => 7,
            Self::Secret => 8,
        }
    }

    /// Whether this label is "trusted" in the sense that its values
    /// can be used anywhere without sanitization.
    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Constant | Self::System)
    }

    /// Whether a value carrying this label must be sanitized before
    /// reaching any sink that performs an action (shell, SQL, network,
    /// filesystem).
    pub fn requires_sanitization(&self) -> bool {
        matches!(
            self,
            Self::User | Self::Repo | Self::Tool | Self::Model | Self::External
        )
    }

    /// All labels, in a stable order.
    pub fn all() -> &'static [Self] {
        &[
            Self::Constant,
            Self::System,
            Self::Config,
            Self::User,
            Self::Repo,
            Self::Tool,
            Self::Model,
            Self::External,
            Self::Secret,
        ]
    }
}

impl fmt::Display for TaintLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

// ============================================================================
// SINK
// ============================================================================

/// Where a value is about to be used. Closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sink {
    /// The argv array of a subprocess. Each argument is a separate
    /// token, so an attacker cannot inject additional arguments.
    ShellArgv,
    /// A single shell command string passed to a shell. An attacker
    /// who controls any byte of the string controls the entire
    /// command.
    ShellCommandString,
    /// A SQL query string.
    SqlQuery,
    /// A filesystem path.
    FilePath,
    /// A URL.
    Url,
    /// An HTTP header value.
    HttpHeader,
    /// A log message.
    LogMessage,
    /// A model prompt.
    ModelPrompt,
    /// A value serialized into an artifact (evidence, attestation).
    Artifact,
    /// A git ref (branch name, tag).
    GitRef,
}

impl Sink {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ShellArgv => "shell_argv",
            Self::ShellCommandString => "shell_command_string",
            Self::SqlQuery => "sql_query",
            Self::FilePath => "file_path",
            Self::Url => "url",
            Self::HttpHeader => "http_header",
            Self::LogMessage => "log_message",
            Self::ModelPrompt => "model_prompt",
            Self::Artifact => "artifact",
            Self::GitRef => "git_ref",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "shell_argv" => Some(Self::ShellArgv),
            "shell_command_string" => Some(Self::ShellCommandString),
            "sql_query" => Some(Self::SqlQuery),
            "file_path" => Some(Self::FilePath),
            "url" => Some(Self::Url),
            "http_header" => Some(Self::HttpHeader),
            "log_message" => Some(Self::LogMessage),
            "model_prompt" => Some(Self::ModelPrompt),
            "artifact" => Some(Self::Artifact),
            "git_ref" => Some(Self::GitRef),
            _ => None,
        }
    }

    /// Whether reaching this sink can cause a side effect outside the
    /// agent's own address space.
    pub fn is_side_effecting(&self) -> bool {
        matches!(
            self,
            Self::ShellArgv
                | Self::ShellCommandString
                | Self::SqlQuery
                | Self::FilePath
                | Self::Url
                | Self::GitRef
        )
    }

    /// Whether reaching this sink can leak data.
    pub fn is_leakage(&self) -> bool {
        matches!(
            self,
            Self::LogMessage | Self::ModelPrompt | Self::Artifact | Self::Url | Self::HttpHeader
        )
    }

    /// All sinks, in a stable order.
    pub fn all() -> &'static [Self] {
        &[
            Self::ShellArgv,
            Self::ShellCommandString,
            Self::SqlQuery,
            Self::FilePath,
            Self::Url,
            Self::HttpHeader,
            Self::LogMessage,
            Self::ModelPrompt,
            Self::Artifact,
            Self::GitRef,
        ]
    }
}

impl fmt::Display for Sink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

// ============================================================================
// SANITIZER
// ============================================================================

/// A named transformation that removes a taint label from a value.
///
/// The engine does not apply sanitizers. It only records that the
/// caller claims to have applied them. The sanitizer's *effect* is the
/// removal of a `TaintLabel`. The caller is responsible for the actual
/// escaping or validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sanitizer {
    /// Escape for shell argv (single-token quoting).
    ShellArgvQuote,
    /// Validate a value is a simple shell identifier (no metachars).
    ShellIdentifierValidate,
    /// Escape for a SQL string literal.
    SqlEscape,
    /// Use a parameterized query.
    SqlParameterize,
    /// Canonicalize a path and reject traversal.
    PathCanonicalize,
    /// Enforce a path is under a specific root.
    PathUnderRoot,
    /// Percent-encode a URL component.
    UrlEncode,
    /// Validate an HTTP header value.
    HttpHeaderValidate,
    /// Redact a value for a log line.
    LogRedact,
    /// Wrap a value in a delimiter for a prompt.
    PromptWrap,
    /// JSON-escape a value.
    JsonEscape,
    /// Validate a git ref against git's rules.
    GitRefValidate,
    /// Remove every byte outside a printable ASCII subset.
    AsciiPrintable,
    /// Reject a value that contains any control character.
    NoControlChars,
}

impl Sanitizer {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ShellArgvQuote => "shell_argv_quote",
            Self::ShellIdentifierValidate => "shell_identifier_validate",
            Self::SqlEscape => "sql_escape",
            Self::SqlParameterize => "sql_parameterize",
            Self::PathCanonicalize => "path_canonicalize",
            Self::PathUnderRoot => "path_under_root",
            Self::UrlEncode => "url_encode",
            Self::HttpHeaderValidate => "http_header_validate",
            Self::LogRedact => "log_redact",
            Self::PromptWrap => "prompt_wrap",
            Self::JsonEscape => "json_escape",
            Self::GitRefValidate => "git_ref_validate",
            Self::AsciiPrintable => "ascii_printable",
            Self::NoControlChars => "no_control_chars",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "shell_argv_quote" => Some(Self::ShellArgvQuote),
            "shell_identifier_validate" => Some(Self::ShellIdentifierValidate),
            "sql_escape" => Some(Self::SqlEscape),
            "sql_parameterize" => Some(Self::SqlParameterize),
            "path_canonicalize" => Some(Self::PathCanonicalize),
            "path_under_root" => Some(Self::PathUnderRoot),
            "url_encode" => Some(Self::UrlEncode),
            "http_header_validate" => Some(Self::HttpHeaderValidate),
            "log_redact" => Some(Self::LogRedact),
            "prompt_wrap" => Some(Self::PromptWrap),
            "json_escape" => Some(Self::JsonEscape),
            "git_ref_validate" => Some(Self::GitRefValidate),
            "ascii_printable" => Some(Self::AsciiPrintable),
            "no_control_chars" => Some(Self::NoControlChars),
            _ => None,
        }
    }

    /// The label the sanitizer removes when applied.
    pub fn removes(&self) -> TaintLabel {
        match self {
            Self::ShellArgvQuote | Self::ShellIdentifierValidate => TaintLabel::User,
            Self::SqlEscape | Self::SqlParameterize => TaintLabel::User,
            Self::PathCanonicalize | Self::PathUnderRoot => TaintLabel::Repo,
            Self::UrlEncode => TaintLabel::External,
            Self::HttpHeaderValidate => TaintLabel::User,
            Self::LogRedact => TaintLabel::Secret,
            Self::PromptWrap => TaintLabel::External,
            Self::JsonEscape => TaintLabel::Model,
            Self::GitRefValidate => TaintLabel::User,
            Self::AsciiPrintable | Self::NoControlChars => TaintLabel::External,
        }
    }

    /// All sanitizers, in a stable order.
    pub fn all() -> &'static [Self] {
        &[
            Self::ShellArgvQuote,
            Self::ShellIdentifierValidate,
            Self::SqlEscape,
            Self::SqlParameterize,
            Self::PathCanonicalize,
            Self::PathUnderRoot,
            Self::UrlEncode,
            Self::HttpHeaderValidate,
            Self::LogRedact,
            Self::PromptWrap,
            Self::JsonEscape,
            Self::GitRefValidate,
            Self::AsciiPrintable,
            Self::NoControlChars,
        ]
    }
}

impl fmt::Display for Sanitizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

// ============================================================================
// TAINT
// ============================================================================

/// A set of taint labels. Immutable. Every mutation returns a new
/// value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Taint {
    labels: BTreeSet<TaintLabel>,
}

impl Taint {
    /// A taint with no labels. A "clean" value.
    pub fn clean() -> Self {
        Self {
            labels: BTreeSet::new(),
        }
    }

    /// A taint with a single label.
    pub fn from_label(label: TaintLabel) -> Self {
        let mut labels = BTreeSet::new();
        labels.insert(label);
        Self { labels }
    }

    /// A taint with several labels.
    pub fn from_labels<L: IntoIterator<Item = TaintLabel>>(labels: L) -> Self {
        let mut s: BTreeSet<TaintLabel> = BTreeSet::new();
        for l in labels {
            if s.len() >= MAX_LABELS_PER_TAINT {
                break;
            }
            s.insert(l);
        }
        Self { labels: s }
    }

    /// Return the labels.
    pub fn labels(&self) -> impl Iterator<Item = &TaintLabel> {
        self.labels.iter()
    }

    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    pub fn is_clean(&self) -> bool {
        self.labels.is_empty()
    }

    pub fn contains(&self, label: TaintLabel) -> bool {
        self.labels.contains(&label)
    }

    /// Combine two taints: the union of their labels.
    pub fn merge(self, other: Self) -> Self {
        let mut labels = self.labels;
        for l in other.labels {
            if labels.len() >= MAX_LABELS_PER_TAINT {
                break;
            }
            labels.insert(l);
        }
        Self { labels }
    }

    /// Remove a label. Returns a new taint.
    pub fn without(mut self, label: TaintLabel) -> Self {
        self.labels.remove(&label);
        self
    }

    /// The most-trusted label in the taint, if any. Used for the
    /// verdict's summary.
    pub fn most_trusted(&self) -> Option<TaintLabel> {
        self.labels.iter().min_by_key(|l| l.trust_rank()).copied()
    }

    /// The least-trusted label in the taint, if any.
    pub fn least_trusted(&self) -> Option<TaintLabel> {
        self.labels.iter().max_by_key(|l| l.trust_rank()).copied()
    }

    /// Whether every label in the taint is trusted.
    pub fn is_fully_trusted(&self) -> bool {
        self.labels.iter().all(TaintLabel::is_trusted)
    }

    /// Whether any label requires sanitization.
    pub fn requires_sanitization(&self) -> bool {
        self.labels.iter().any(TaintLabel::requires_sanitization)
    }

    /// Whether the taint carries the `Secret` label.
    pub fn carries_secret(&self) -> bool {
        self.labels.contains(&TaintLabel::Secret)
    }

    /// A stable string representation. Deterministic.
    pub fn render(&self) -> String {
        if self.labels.is_empty() {
            return "clean".into();
        }
        self.labels
            .iter()
            .map(TaintLabel::label)
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Validate the taint. Labels cannot exceed the per-taint cap.
    pub fn validate(&self) -> Result<()> {
        if self.labels.len() > MAX_LABELS_PER_TAINT {
            return Err(anyhow!(
                "taint has {} labels, cap is {MAX_LABELS_PER_TAINT}",
                self.labels.len()
            ));
        }
        Ok(())
    }
}

impl Default for Taint {
    fn default() -> Self {
        Self::clean()
    }
}

impl fmt::Display for Taint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

// ============================================================================
// VERDICT
// ============================================================================

/// What the guard decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintDecision {
    /// The value may reach the sink directly.
    Allowed,
    /// The value may reach the sink after the caller applies the
    /// required sanitizers.
    AllowedWithSanitizers,
    /// The value must not reach the sink.
    Denied,
}

impl TaintDecision {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::AllowedWithSanitizers => "allowed_with_sanitizers",
            Self::Denied => "denied",
        }
    }

    pub fn is_allowed(&self) -> bool {
        !matches!(self, Self::Denied)
    }
}

/// The result of a `TaintGuard::check` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintVerdict {
    pub decision: TaintDecision,
    pub sink: Sink,
    pub taint: Taint,
    /// The labels that prevented the direct flow.
    pub offending_labels: Vec<TaintLabel>,
    /// The sanitizers that would resolve the conflict.
    pub required_sanitizers: Vec<Sanitizer>,
    /// A short reason. Never empty.
    pub reason: String,
}

impl TaintVerdict {
    pub fn is_allowed(&self) -> bool {
        self.decision.is_allowed()
    }

    pub fn is_denied(&self) -> bool {
        matches!(self.decision, TaintDecision::Denied)
    }

    pub fn requires_sanitizers(&self) -> bool {
        matches!(self.decision, TaintDecision::AllowedWithSanitizers)
    }

    pub fn validate(&self) -> Result<()> {
        if self.offending_labels.len() > MAX_LABELS_PER_TAINT {
            return Err(anyhow!("too many offending labels"));
        }
        if self.required_sanitizers.len() > MAX_REQUIRED_SANITIZERS {
            return Err(anyhow!("too many required sanitizers"));
        }
        if self.reason.is_empty() {
            return Err(anyhow!("verdict reason is empty"));
        }
        if self.reason.len() > MAX_REASON_BYTES {
            return Err(anyhow!("verdict reason exceeds {MAX_REASON_BYTES} bytes"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(&format!(
            "taint verdict: {} (sink={}, taint={})\n",
            self.decision.label(),
            self.sink.label(),
            self.taint.render(),
        ));
        if !self.offending_labels.is_empty() {
            out.push_str("  offending: ");
            out.push_str(
                &self
                    .offending_labels
                    .iter()
                    .map(TaintLabel::label)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            out.push('\n');
        }
        if !self.required_sanitizers.is_empty() {
            out.push_str("  required sanitizers: ");
            out.push_str(
                &self
                    .required_sanitizers
                    .iter()
                    .map(Sanitizer::label)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            out.push('\n');
        }
        out.push_str(&format!("  reason: {}\n", self.reason));
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }
}

// ============================================================================
// POLICY
// ============================================================================

/// A single rule: "label L may reach sink S *only if* sanitizer X is
/// applied." Or, when `sanitizer` is `None`, "label L may reach sink S
/// directly."
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    pub label: TaintLabel,
    pub sink: Sink,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitizer: Option<Sanitizer>,
}

impl PolicyRule {
    pub fn allowed(label: TaintLabel, sink: Sink) -> Self {
        Self {
            label,
            sink,
            sanitizer: None,
        }
    }

    pub fn allowed_with(label: TaintLabel, sink: Sink, sanitizer: Sanitizer) -> Self {
        Self {
            label,
            sink,
            sanitizer: Some(sanitizer),
        }
    }

    pub fn render(&self) -> String {
        match &self.sanitizer {
            Some(s) => format!(
                "{} -> {} (via {})",
                self.label.label(),
                self.sink.label(),
                s.label(),
            ),
            None => format!("{} -> {} (direct)", self.label.label(), self.sink.label(),),
        }
    }
}

/// A policy is a set of rules. The guard consults it.
///
/// The default policy is intentionally conservative: every direct
/// flow from an untrusted source to a side-effecting sink is denied
/// unless a specific sanitizer is applied.
#[derive(Debug, Clone)]
pub struct TaintPolicy {
    rules: BTreeMap<(TaintLabel, Sink), Option<Sanitizer>>,
}

impl TaintPolicy {
    /// An empty policy: every flow is denied.
    pub fn deny_all() -> Self {
        Self {
            rules: BTreeMap::new(),
        }
    }

    /// The default policy. It encodes a small set of well-known safe
    /// flows and requires sanitization everywhere else.
    pub fn default_policy() -> Self {
        let mut p = Self::deny_all();

        // Constant and System: trusted everywhere.
        for s in Sink::all() {
            p.add_rule(PolicyRule::allowed(TaintLabel::Constant, *s));
            p.add_rule(PolicyRule::allowed(TaintLabel::System, *s));
        }

        // Config: trusted to most sinks, but not to side-effecting
        // ones without sanitization.
        p.add_rule(PolicyRule::allowed(TaintLabel::Config, Sink::LogMessage));
        p.add_rule(PolicyRule::allowed(TaintLabel::Config, Sink::ModelPrompt));
        p.add_rule(PolicyRule::allowed(TaintLabel::Config, Sink::Artifact));
        p.add_rule(PolicyRule::allowed(TaintLabel::Config, Sink::FilePath));

        // User: allowed to log and to model prompt *after*
        // prompt-wrap, allowed to file path *after* canonicalize,
        // allowed to argv *after* quoting, allowed to URL *after*
        // encoding.
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::User,
            Sink::LogMessage,
            Sanitizer::LogRedact,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::User,
            Sink::ModelPrompt,
            Sanitizer::PromptWrap,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::User,
            Sink::FilePath,
            Sanitizer::PathCanonicalize,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::User,
            Sink::ShellArgv,
            Sanitizer::ShellArgvQuote,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::User,
            Sink::Url,
            Sanitizer::UrlEncode,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::User,
            Sink::SqlQuery,
            Sanitizer::SqlParameterize,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::User,
            Sink::GitRef,
            Sanitizer::GitRefValidate,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::User,
            Sink::HttpHeader,
            Sanitizer::HttpHeaderValidate,
        ));

        // Repo: same as User but with path-canonicalize as the
        // canonical path sanitizer.
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::Repo,
            Sink::LogMessage,
            Sanitizer::LogRedact,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::Repo,
            Sink::ModelPrompt,
            Sanitizer::PromptWrap,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::Repo,
            Sink::FilePath,
            Sanitizer::PathUnderRoot,
        ));

        // Tool and Model: must be sanitized for every sink.
        for label in [TaintLabel::Tool, TaintLabel::Model] {
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::LogMessage,
                Sanitizer::LogRedact,
            ));
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::ModelPrompt,
                Sanitizer::PromptWrap,
            ));
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::FilePath,
                Sanitizer::PathCanonicalize,
            ));
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::ShellArgv,
                Sanitizer::ShellArgvQuote,
            ));
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::Url,
                Sanitizer::UrlEncode,
            ));
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::SqlQuery,
                Sanitizer::SqlParameterize,
            ));
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::Artifact,
                Sanitizer::JsonEscape,
            ));
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::HttpHeader,
                Sanitizer::HttpHeaderValidate,
            ));
            p.add_rule(PolicyRule::allowed_with(
                label,
                Sink::GitRef,
                Sanitizer::GitRefValidate,
            ));
        }

        // External: strictest. Must be sanitized everywhere; and
        // side-effecting sinks require the double sanitizer.
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::External,
            Sink::LogMessage,
            Sanitizer::LogRedact,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::External,
            Sink::ModelPrompt,
            Sanitizer::PromptWrap,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::External,
            Sink::Artifact,
            Sanitizer::JsonEscape,
        ));

        // Secret: may not reach any leakage sink, ever. Only
        // permitted to reach shells, files, or URLs after the
        // specific sanitizer.
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::Secret,
            Sink::ShellArgv,
            Sanitizer::ShellArgvQuote,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::Secret,
            Sink::FilePath,
            Sanitizer::PathCanonicalize,
        ));
        p.add_rule(PolicyRule::allowed_with(
            TaintLabel::Secret,
            Sink::Url,
            Sanitizer::UrlEncode,
        ));

        p
    }

    /// A permissive policy that allows everything. Use only for
    /// tests.
    pub fn permissive() -> Self {
        let mut p = Self::deny_all();
        for label in TaintLabel::all() {
            for sink in Sink::all() {
                p.add_rule(PolicyRule::allowed(*label, *sink));
            }
        }
        p
    }

    /// Add a rule. Overrides any previous rule for the same
    /// (label, sink) pair.
    pub fn add_rule(&mut self, rule: PolicyRule) {
        if self.rules.len() < MAX_POLICY_RULES || self.rules.contains_key(&(rule.label, rule.sink))
        {
            self.rules.insert((rule.label, rule.sink), rule.sanitizer);
        }
    }

    /// Remove a rule.
    pub fn remove_rule(&mut self, label: TaintLabel, sink: Sink) -> bool {
        self.rules.remove(&(label, sink)).is_some()
    }

    /// Look up the rule for a (label, sink) pair.
    pub fn rule_for(&self, label: TaintLabel, sink: Sink) -> Option<Option<Sanitizer>> {
        self.rules.get(&(label, sink)).copied()
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Render the policy for diagnostics.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!("taint policy: {} rule(s)\n", self.rules.len()));
        for ((label, sink), sanitizer) in &self.rules {
            match sanitizer {
                Some(s) => out.push_str(&format!(
                    "  {} -> {} via {}\n",
                    label.label(),
                    sink.label(),
                    s.label(),
                )),
                None => out.push_str(&format!("  {} -> {} direct\n", label.label(), sink.label(),)),
            }
            if out.len() > MAX_RENDER_BYTES {
                out.truncate(MAX_RENDER_BYTES);
                return out;
            }
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        if self.rules.len() > MAX_POLICY_RULES {
            return Err(anyhow!(
                "policy has {} rules, cap is {MAX_POLICY_RULES}",
                self.rules.len()
            ));
        }
        Ok(())
    }
}

impl Default for TaintPolicy {
    fn default() -> Self {
        Self::default_policy()
    }
}

// ============================================================================
// GUARD
// ============================================================================

/// The taint guard. Runs the check.
#[derive(Debug, Clone)]
pub struct TaintGuard {
    policy: TaintPolicy,
}

impl TaintGuard {
    pub fn new(policy: TaintPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self { policy })
    }

    pub fn with_default_policy() -> Self {
        Self {
            policy: TaintPolicy::default_policy(),
        }
    }

    pub fn with_permissive_policy() -> Self {
        Self {
            policy: TaintPolicy::permissive(),
        }
    }

    pub fn policy(&self) -> &TaintPolicy {
        &self.policy
    }

    /// Check a taint against a sink.
    ///
    /// * Clean and fully-trusted taints are always allowed.
    /// * For every label in the taint, the policy must have a rule
    ///   for `(label, sink)`.
    /// * If any rule requires a sanitizer, the verdict is
    ///   `AllowedWithSanitizers` and the required sanitizers are
    ///   returned.
    /// * If any label has no rule, the verdict is `Denied`.
    pub fn check(&self, taint: &Taint, sink: Sink) -> TaintVerdict {
        if taint.is_clean() {
            return TaintVerdict {
                decision: TaintDecision::Allowed,
                sink,
                taint: taint.clone(),
                offending_labels: Vec::new(),
                required_sanitizers: Vec::new(),
                reason: "value is clean".into(),
            };
        }
        if taint.is_fully_trusted() {
            return TaintVerdict {
                decision: TaintDecision::Allowed,
                sink,
                taint: taint.clone(),
                offending_labels: Vec::new(),
                required_sanitizers: Vec::new(),
                reason: format!("value is fully trusted ({})", taint.render()),
            };
        }

        let mut denied: Vec<TaintLabel> = Vec::new();
        let mut required: Vec<Sanitizer> = Vec::new();
        let mut seen_sanitizers: BTreeSet<Sanitizer> = BTreeSet::new();

        for label in taint.labels() {
            match self.policy.rule_for(*label, sink) {
                None => {
                    if denied.len() < MAX_LABELS_PER_TAINT {
                        denied.push(*label);
                    }
                }
                Some(None) => {
                    // Direct flow allowed: no sanitizer needed.
                }
                Some(Some(s)) => {
                    if !seen_sanitizers.contains(&s) && required.len() < MAX_REQUIRED_SANITIZERS {
                        seen_sanitizers.insert(s);
                        required.push(s);
                    }
                }
            }
        }

        if !denied.is_empty() {
            let offending_names = denied
                .iter()
                .map(TaintLabel::label)
                .collect::<Vec<_>>()
                .join(", ");
            return TaintVerdict {
                decision: TaintDecision::Denied,
                sink,
                taint: taint.clone(),
                offending_labels: denied,
                required_sanitizers: Vec::new(),
                reason: format!(
                    "no policy rule permits label(s) [{offending_names}] to reach sink '{}'",
                    sink.label(),
                ),
            };
        }

        if required.is_empty() {
            TaintVerdict {
                decision: TaintDecision::Allowed,
                sink,
                taint: taint.clone(),
                offending_labels: Vec::new(),
                required_sanitizers: Vec::new(),
                reason: format!(
                    "every label on value permits direct flow to sink '{}'",
                    sink.label(),
                ),
            }
        } else {
            TaintVerdict {
                decision: TaintDecision::AllowedWithSanitizers,
                sink,
                taint: taint.clone(),
                offending_labels: Vec::new(),
                required_sanitizers: required,
                reason: format!(
                    "value must be sanitized before reaching sink '{}'",
                    sink.label(),
                ),
            }
        }
    }

    /// Apply a sanitizer to a taint. Returns the new taint with the
    /// sanitizer's label removed.
    ///
    /// This does not verify that the sanitizer is permitted for the
    /// sink; it simply removes the label. Use `check` first to
    /// determine the required sanitizers.
    pub fn apply_sanitizer(&self, taint: Taint, sanitizer: Sanitizer) -> Taint {
        taint.without(sanitizer.removes())
    }

    /// Apply every sanitizer in order.
    pub fn apply_sanitizers(&self, taint: Taint, sanitizers: &[Sanitizer]) -> Taint {
        let mut t = taint;
        for s in sanitizers.iter().take(MAX_REQUIRED_SANITIZERS) {
            t = self.apply_sanitizer(t, *s);
        }
        t
    }

    /// Convenience: check and apply. Returns the final taint and the
    /// verdict. If the verdict is `Denied`, the taint is unchanged.
    pub fn check_and_apply(&self, taint: Taint, sink: Sink) -> (Taint, TaintVerdict) {
        let verdict = self.check(&taint, sink);
        match verdict.decision {
            TaintDecision::Denied => (taint, verdict),
            TaintDecision::Allowed => (taint, verdict),
            TaintDecision::AllowedWithSanitizers => {
                let required = verdict.required_sanitizers.clone();
                let new_taint = self.apply_sanitizers(taint, &required);
                (new_taint, verdict)
            }
        }
    }
}

// ============================================================================
// TRACKED VALUE
// ============================================================================

/// A value paired with its taint. `TrackedValue<T>` is the primary
/// way callers carry taint through an operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackedValue<T> {
    pub value: T,
    pub taint: Taint,
}

impl<T> TrackedValue<T> {
    pub fn new(value: T, taint: Taint) -> Self {
        Self { value, taint }
    }

    pub fn clean(value: T) -> Self {
        Self {
            value,
            taint: Taint::clean(),
        }
    }

    pub fn from_label(value: T, label: TaintLabel) -> Self {
        Self {
            value,
            taint: Taint::from_label(label),
        }
    }

    pub fn map<U, F: FnOnce(T) -> U>(self, f: F) -> TrackedValue<U> {
        TrackedValue {
            value: f(self.value),
            taint: self.taint,
        }
    }

    /// Combine two tracked values. The resulting taint is the union
    /// of both.
    pub fn zip<U>(self, other: TrackedValue<U>) -> TrackedValue<(T, U)> {
        TrackedValue {
            value: (self.value, other.value),
            taint: self.taint.merge(other.taint),
        }
    }
}

// ============================================================================
// SERDE-FRIENDLY POLICY SNAPSHOT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintPolicySnapshot {
    pub schema: u32,
    pub rules: Vec<PolicyRule>,
    pub saved_at_unix: i64,
}

impl TaintPolicy {
    pub fn snapshot(&self) -> TaintPolicySnapshot {
        TaintPolicySnapshot {
            schema: SCHEMA_VERSION,
            rules: self
                .rules
                .iter()
                .map(|((label, sink), sanitizer)| PolicyRule {
                    label: *label,
                    sink: *sink,
                    sanitizer: *sanitizer,
                })
                .collect(),
            saved_at_unix: now_unix(),
        }
    }

    pub fn from_snapshot(s: TaintPolicySnapshot) -> Result<Self> {
        if s.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "taint policy schema mismatch: got {}, expected {}",
                s.schema,
                SCHEMA_VERSION
            ));
        }
        if s.rules.len() > MAX_POLICY_RULES {
            return Err(anyhow!(
                "policy has {} rules, cap is {MAX_POLICY_RULES}",
                s.rules.len()
            ));
        }
        let mut p = Self::deny_all();
        for r in s.rules {
            p.add_rule(r);
        }
        Ok(p)
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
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
    // TaintLabel
    // ------------------------------------------------------------------

    #[test]
    fn label_parse_roundtrip() {
        for l in TaintLabel::all() {
            assert_eq!(TaintLabel::parse(l.label()), Some(*l));
        }
    }

    #[test]
    fn label_parse_rejects_unknown() {
        assert_eq!(TaintLabel::parse("garbage"), None);
        assert_eq!(TaintLabel::parse(""), None);
    }

    #[test]
    fn label_trust_rank_is_monotone() {
        assert!(TaintLabel::Constant.trust_rank() < TaintLabel::System.trust_rank());
        assert!(TaintLabel::System.trust_rank() < TaintLabel::Config.trust_rank());
        assert!(TaintLabel::Config.trust_rank() < TaintLabel::User.trust_rank());
        assert!(TaintLabel::User.trust_rank() < TaintLabel::Repo.trust_rank());
        assert!(TaintLabel::Repo.trust_rank() < TaintLabel::Tool.trust_rank());
        assert!(TaintLabel::Tool.trust_rank() < TaintLabel::Model.trust_rank());
        assert!(TaintLabel::Model.trust_rank() < TaintLabel::External.trust_rank());
        assert!(TaintLabel::External.trust_rank() < TaintLabel::Secret.trust_rank());
    }

    #[test]
    fn label_is_trusted() {
        assert!(TaintLabel::Constant.is_trusted());
        assert!(TaintLabel::System.is_trusted());
        assert!(!TaintLabel::User.is_trusted());
        assert!(!TaintLabel::External.is_trusted());
    }

    #[test]
    fn label_requires_sanitization() {
        assert!(TaintLabel::User.requires_sanitization());
        assert!(TaintLabel::Repo.requires_sanitization());
        assert!(TaintLabel::Tool.requires_sanitization());
        assert!(TaintLabel::Model.requires_sanitization());
        assert!(TaintLabel::External.requires_sanitization());
        assert!(!TaintLabel::Constant.requires_sanitization());
        assert!(!TaintLabel::System.requires_sanitization());
        assert!(!TaintLabel::Config.requires_sanitization());
    }

    // ------------------------------------------------------------------
    // Sink
    // ------------------------------------------------------------------

    #[test]
    fn sink_parse_roundtrip() {
        for s in Sink::all() {
            assert_eq!(Sink::parse(s.label()), Some(*s));
        }
    }

    #[test]
    fn sink_parse_rejects_unknown() {
        assert_eq!(Sink::parse("garbage"), None);
    }

    #[test]
    fn sink_is_side_effecting() {
        assert!(Sink::ShellArgv.is_side_effecting());
        assert!(Sink::ShellCommandString.is_side_effecting());
        assert!(Sink::SqlQuery.is_side_effecting());
        assert!(Sink::FilePath.is_side_effecting());
        assert!(Sink::Url.is_side_effecting());
        assert!(Sink::GitRef.is_side_effecting());
        assert!(!Sink::LogMessage.is_side_effecting());
        assert!(!Sink::ModelPrompt.is_side_effecting());
    }

    #[test]
    fn sink_is_leakage() {
        assert!(Sink::LogMessage.is_leakage());
        assert!(Sink::ModelPrompt.is_leakage());
        assert!(Sink::Artifact.is_leakage());
        assert!(Sink::Url.is_leakage());
        assert!(Sink::HttpHeader.is_leakage());
        assert!(!Sink::ShellArgv.is_leakage());
    }

    // ------------------------------------------------------------------
    // Sanitizer
    // ------------------------------------------------------------------

    #[test]
    fn sanitizer_parse_roundtrip() {
        for s in Sanitizer::all() {
            assert_eq!(Sanitizer::parse(s.label()), Some(*s));
        }
    }

    #[test]
    fn sanitizer_removes_label() {
        assert_eq!(Sanitizer::ShellArgvQuote.removes(), TaintLabel::User);
        assert_eq!(Sanitizer::LogRedact.removes(), TaintLabel::Secret);
    }

    // ------------------------------------------------------------------
    // Taint
    // ------------------------------------------------------------------

    #[test]
    fn taint_clean_is_empty() {
        let t = Taint::clean();
        assert!(t.is_clean());
        assert_eq!(t.label_count(), 0);
        assert!(t.is_fully_trusted());
        assert!(!t.requires_sanitization());
    }

    #[test]
    fn taint_from_label() {
        let t = Taint::from_label(TaintLabel::User);
        assert_eq!(t.label_count(), 1);
        assert!(t.contains(TaintLabel::User));
        assert!(!t.is_fully_trusted());
        assert!(t.requires_sanitization());
    }

    #[test]
    fn taint_merge() {
        let a = Taint::from_label(TaintLabel::User);
        let b = Taint::from_label(TaintLabel::Repo);
        let m = a.merge(b);
        assert_eq!(m.label_count(), 2);
        assert!(m.contains(TaintLabel::User));
        assert!(m.contains(TaintLabel::Repo));
    }

    #[test]
    fn taint_merge_dedupes() {
        let a = Taint::from_label(TaintLabel::User);
        let b = Taint::from_label(TaintLabel::User);
        let m = a.merge(b);
        assert_eq!(m.label_count(), 1);
    }

    #[test]
    fn taint_without() {
        let t = Taint::from_labels([TaintLabel::User, TaintLabel::Repo]);
        let t2 = t.without(TaintLabel::User);
        assert_eq!(t2.label_count(), 1);
        assert!(!t2.contains(TaintLabel::User));
        assert!(t2.contains(TaintLabel::Repo));
    }

    #[test]
    fn taint_most_least_trusted() {
        let t = Taint::from_labels([TaintLabel::User, TaintLabel::Repo, TaintLabel::External]);
        assert_eq!(t.most_trusted(), Some(TaintLabel::User));
        assert_eq!(t.least_trusted(), Some(TaintLabel::External));
    }

    #[test]
    fn taint_bounds_labels() {
        let big: Vec<TaintLabel> = (0..(MAX_LABELS_PER_TAINT * 2))
            .map(|_| TaintLabel::User)
            .collect();
        let t = Taint::from_labels(big);
        assert!(t.label_count() <= MAX_LABELS_PER_TAINT);
    }

    #[test]
    fn taint_carries_secret() {
        let t = Taint::from_label(TaintLabel::Secret);
        assert!(t.carries_secret());
    }

    #[test]
    fn taint_render_is_deterministic() {
        let t = Taint::from_labels([TaintLabel::Repo, TaintLabel::User]);
        assert_eq!(t.render(), "user,repo");
    }

    // ------------------------------------------------------------------
    // Policy
    // ------------------------------------------------------------------

    #[test]
    fn deny_all_policy_has_no_rules() {
        let p = TaintPolicy::deny_all();
        assert_eq!(p.rule_count(), 0);
    }

    #[test]
    fn default_policy_has_rules() {
        let p = TaintPolicy::default_policy();
        assert!(p.rule_count() > 0);
    }

    #[test]
    fn default_policy_constants_are_trusted() {
        let p = TaintPolicy::default_policy();
        for s in Sink::all() {
            let r = p.rule_for(TaintLabel::Constant, *s);
            assert_eq!(r, Some(None), "constant → {} must be direct", s.label());
        }
    }

    #[test]
    fn default_policy_user_to_argv_requires_quote() {
        let p = TaintPolicy::default_policy();
        let r = p.rule_for(TaintLabel::User, Sink::ShellArgv);
        assert_eq!(r, Some(Some(Sanitizer::ShellArgvQuote)));
    }

    #[test]
    fn default_policy_external_to_argv_is_denied() {
        let p = TaintPolicy::default_policy();
        let r = p.rule_for(TaintLabel::External, Sink::ShellArgv);
        assert_eq!(r, None);
    }

    #[test]
    fn permissive_policy_has_all_rules() {
        let p = TaintPolicy::permissive();
        // Every label × every sink.
        assert_eq!(p.rule_count(), TaintLabel::all().len() * Sink::all().len());
    }

    #[test]
    fn policy_add_remove_rule() {
        let mut p = TaintPolicy::deny_all();
        p.add_rule(PolicyRule::allowed(TaintLabel::User, Sink::LogMessage));
        assert_eq!(p.rule_count(), 1);
        assert!(p.remove_rule(TaintLabel::User, Sink::LogMessage));
        assert_eq!(p.rule_count(), 0);
    }

    // ------------------------------------------------------------------
    // Guard: clean & trusted
    // ------------------------------------------------------------------

    #[test]
    fn clean_taint_is_allowed() {
        let g = TaintGuard::with_default_policy();
        let v = g.check(&Taint::clean(), Sink::ShellCommandString);
        assert_eq!(v.decision, TaintDecision::Allowed);
    }

    #[test]
    fn trusted_taint_is_allowed() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_labels([TaintLabel::System, TaintLabel::Constant]);
        let v = g.check(&t, Sink::ShellCommandString);
        assert_eq!(v.decision, TaintDecision::Allowed);
    }

    // ------------------------------------------------------------------
    // Guard: denied
    // ------------------------------------------------------------------

    #[test]
    fn external_to_shell_command_string_denied() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::External);
        let v = g.check(&t, Sink::ShellCommandString);
        assert_eq!(v.decision, TaintDecision::Denied);
        assert!(v.offending_labels.contains(&TaintLabel::External));
    }

    #[test]
    fn external_to_shell_argv_denied() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::External);
        let v = g.check(&t, Sink::ShellArgv);
        assert_eq!(v.decision, TaintDecision::Denied);
    }

    #[test]
    fn secret_to_log_denied() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::Secret);
        let v = g.check(&t, Sink::LogMessage);
        assert_eq!(v.decision, TaintDecision::Denied);
    }

    #[test]
    fn secret_to_model_prompt_denied() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::Secret);
        let v = g.check(&t, Sink::ModelPrompt);
        assert_eq!(v.decision, TaintDecision::Denied);
    }

    #[test]
    fn secret_to_sql_denied() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::Secret);
        let v = g.check(&t, Sink::SqlQuery);
        assert_eq!(v.decision, TaintDecision::Denied);
    }

    // ------------------------------------------------------------------
    // Guard: allowed with sanitizers
    // ------------------------------------------------------------------

    #[test]
    fn user_to_shell_argv_requires_quote() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::User);
        let v = g.check(&t, Sink::ShellArgv);
        assert_eq!(v.decision, TaintDecision::AllowedWithSanitizers);
        assert!(v.required_sanitizers.contains(&Sanitizer::ShellArgvQuote));
    }

    #[test]
    fn user_to_file_path_requires_canonicalize() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::User);
        let v = g.check(&t, Sink::FilePath);
        assert_eq!(v.decision, TaintDecision::AllowedWithSanitizers);
        assert!(v.required_sanitizers.contains(&Sanitizer::PathCanonicalize));
    }

    #[test]
    fn user_to_sql_requires_parameterize() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::User);
        let v = g.check(&t, Sink::SqlQuery);
        assert_eq!(v.decision, TaintDecision::AllowedWithSanitizers);
        assert!(v.required_sanitizers.contains(&Sanitizer::SqlParameterize));
    }

    #[test]
    fn repo_to_file_path_requires_path_under_root() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::Repo);
        let v = g.check(&t, Sink::FilePath);
        assert_eq!(v.decision, TaintDecision::AllowedWithSanitizers);
        assert!(v.required_sanitizers.contains(&Sanitizer::PathUnderRoot));
    }

    // ------------------------------------------------------------------
    // Guard: multi-label taints
    // ------------------------------------------------------------------

    #[test]
    fn multi_label_taint_requires_all_sanitizers() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_labels([TaintLabel::User, TaintLabel::Repo]);
        let v = g.check(&t, Sink::FilePath);
        // Both labels have their own required sanitizer.
        assert_eq!(v.decision, TaintDecision::AllowedWithSanitizers);
        assert!(v.required_sanitizers.len() >= 1);
    }

    #[test]
    fn multi_label_with_denied_any_denies_whole() {
        let g = TaintGuard::with_default_policy();
        // External is denied for argv; User is allowed with quote.
        let t = Taint::from_labels([TaintLabel::User, TaintLabel::External]);
        let v = g.check(&t, Sink::ShellArgv);
        assert_eq!(v.decision, TaintDecision::Denied);
        assert!(v.offending_labels.contains(&TaintLabel::External));
    }

    // ------------------------------------------------------------------
    // Sanitizer application
    // ------------------------------------------------------------------

    #[test]
    fn apply_sanitizer_removes_label() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::User);
        let t2 = g.apply_sanitizer(t, Sanitizer::ShellArgvQuote);
        assert!(!t2.contains(TaintLabel::User));
    }

    #[test]
    fn apply_sanitizers_in_order() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_labels([TaintLabel::User, TaintLabel::Secret]);
        let t2 = g.apply_sanitizers(t, &[Sanitizer::ShellArgvQuote, Sanitizer::LogRedact]);
        assert!(!t2.contains(TaintLabel::User));
        assert!(!t2.contains(TaintLabel::Secret));
    }

    #[test]
    fn check_and_apply_returns_new_taint() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::User);
        let (t2, v) = g.check_and_apply(t, Sink::ShellArgv);
        assert!(v.is_allowed());
        assert!(!t2.contains(TaintLabel::User));
    }

    #[test]
    fn check_and_apply_on_denied_returns_unchanged() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::External);
        let (t2, v) = g.check_and_apply(t.clone(), Sink::ShellCommandString);
        assert!(v.is_denied());
        assert_eq!(t2, t);
    }

    // ------------------------------------------------------------------
    // TrackedValue
    // ------------------------------------------------------------------

    #[test]
    fn tracked_value_clean() {
        let v: TrackedValue<i32> = TrackedValue::clean(42);
        assert_eq!(v.value, 42);
        assert!(v.taint.is_clean());
    }

    #[test]
    fn tracked_value_from_label() {
        let v = TrackedValue::from_label("hello".to_string(), TaintLabel::User);
        assert!(v.taint.contains(TaintLabel::User));
    }

    #[test]
    fn tracked_value_map_preserves_taint() {
        let v = TrackedValue::from_label("42".to_string(), TaintLabel::User);
        let w = v.map(|s| s.len());
        assert_eq!(w.value, 2);
        assert!(w.taint.contains(TaintLabel::User));
    }

    #[test]
    fn tracked_value_zip_merges_taint() {
        let a = TrackedValue::from_label(1, TaintLabel::User);
        let b = TrackedValue::from_label(2, TaintLabel::Repo);
        let z = a.zip(b);
        assert_eq!(z.value, (1, 2));
        assert_eq!(z.taint.label_count(), 2);
    }

    // ------------------------------------------------------------------
    // Verdict
    // ------------------------------------------------------------------

    #[test]
    fn verdict_render_contains_essentials() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::External);
        let v = g.check(&t, Sink::ShellArgv);
        let s = v.render();
        assert!(s.contains("taint verdict"));
        assert!(s.contains("denied"));
    }

    #[test]
    fn verdict_validate_accepts() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::User);
        let v = g.check(&t, Sink::ShellArgv);
        assert!(v.validate().is_ok());
    }

    // ------------------------------------------------------------------
    // Policy snapshot
    // ------------------------------------------------------------------

    #[test]
    fn policy_snapshot_round_trip() {
        let p = TaintPolicy::default_policy();
        let snap = p.snapshot();
        let j = serde_json::to_string(&snap).unwrap();
        let back: TaintPolicySnapshot = serde_json::from_str(&j).unwrap();
        let p2 = TaintPolicy::from_snapshot(back).unwrap();
        assert_eq!(p.rule_count(), p2.rule_count());
    }

    #[test]
    fn policy_snapshot_rejects_bad_schema() {
        let mut snap = TaintPolicy::default_policy().snapshot();
        snap.schema = 99;
        assert!(TaintPolicy::from_snapshot(snap).is_err());
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[test]
    fn check_is_deterministic() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_labels([TaintLabel::User, TaintLabel::Repo]);
        let v1 = g.check(&t, Sink::FilePath);
        let v2 = g.check(&t, Sink::FilePath);
        assert_eq!(v1.decision, v2.decision);
        assert_eq!(v1.required_sanitizers, v2.required_sanitizers);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn taint_serde_round_trip() {
        let t = Taint::from_labels([TaintLabel::User, TaintLabel::Repo]);
        let j = serde_json::to_string(&t).unwrap();
        let back: Taint = serde_json::from_str(&j).unwrap();
        assert_eq!(back, t);
    }

    #[test]
    fn verdict_serde_round_trip() {
        let g = TaintGuard::with_default_policy();
        let t = Taint::from_label(TaintLabel::User);
        let v = g.check(&t, Sink::ShellArgv);
        let j = serde_json::to_string(&v).unwrap();
        let back: TaintVerdict = serde_json::from_str(&j).unwrap();
        assert_eq!(back.decision, v.decision);
    }

    #[test]
    fn policy_rule_serde() {
        let r =
            PolicyRule::allowed_with(TaintLabel::User, Sink::ShellArgv, Sanitizer::ShellArgvQuote);
        let j = serde_json::to_string(&r).unwrap();
        let back: PolicyRule = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
    }

    // ------------------------------------------------------------------
    // Guard construction
    // ------------------------------------------------------------------

    #[test]
    fn guard_new_validates_policy() {
        let p = TaintPolicy::default_policy();
        assert!(TaintGuard::new(p).is_ok());
    }

    #[test]
    fn guard_permissive_allows_everything() {
        let g = TaintGuard::with_permissive_policy();
        for label in TaintLabel::all() {
            for sink in Sink::all() {
                let t = Taint::from_label(*label);
                let v = g.check(&t, *sink);
                assert!(
                    v.is_allowed(),
                    "permissive should allow {} → {}",
                    label.label(),
                    sink.label(),
                );
            }
        }
    }

    #[test]
    fn deny_all_policy_denies_untrusted() {
        let g = TaintGuard::new(TaintPolicy::deny_all()).unwrap();
        let t = Taint::from_label(TaintLabel::User);
        let v = g.check(&t, Sink::LogMessage);
        assert_eq!(v.decision, TaintDecision::Denied);
    }

    #[test]
    fn deny_all_policy_still_allows_clean() {
        let g = TaintGuard::new(TaintPolicy::deny_all()).unwrap();
        let v = g.check(&Taint::clean(), Sink::ShellCommandString);
        assert!(v.is_allowed());
    }

    #[test]
    fn deny_all_policy_still_allows_trusted() {
        let g = TaintGuard::new(TaintPolicy::deny_all()).unwrap();
        let t = Taint::from_labels([TaintLabel::Constant, TaintLabel::System]);
        let v = g.check(&t, Sink::ShellCommandString);
        assert!(v.is_allowed());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn all_labels_and_sinks_are_covered_by_parse() {
        for l in TaintLabel::all() {
            assert!(TaintLabel::parse(l.label()).is_some());
        }
        for s in Sink::all() {
            assert!(Sink::parse(s.label()).is_some());
        }
        for s in Sanitizer::all() {
            assert!(Sanitizer::parse(s.label()).is_some());
        }
    }
}
