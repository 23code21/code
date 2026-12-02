// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Policy — Phase 1, Tier F.
//
// The policy engine is the *declarative* boundary that ties together
// every other security module:
//
//   * `capability.rs`       — what the agent may do at all
//   * `network_policy.rs`   — where the agent may reach
//   * `content_trust.rs`    — how much trust each source carries
//   * `taint.rs`            — how data may flow
//   * `secret_broker.rs`    — which credentials may be used
//   * `dependency_audit.rs` — which packages are acceptable
//
// The policy engine does not replace those modules. It gives the
// caller a single, declarative TOML file that configures all of them
// in one place, and it provides the primitives (`RuleKind`,
// `PolicyDecision`, `PolicyRule`, `EffectivePolicy`) that
// `team_policy.rs` and `agent_wiring_v2.rs` build on.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `evaluate` is a pure function of `(policy, target)`. It never
//      performs I/O, never reads a clock, never consults external
//      state.
//   6. The engine is *fail-closed*: an absent rule denies. There is
//      no implicit allow.
//   7. Resolution is *deterministic*: given the same scope and the
//      same store, the effective policy is byte-identical.
//   8. Rules are *layered*: a rule with a more specific pattern wins
//      over a rule with a more general pattern, regardless of order.
//      When two rules have equal specificity, the more restrictive
//      decision wins. When two rules are equal on both, the rule
//      with the lexicographically smallest reason wins (stable).
//   9. `RuleKind` and `PolicyDecision` are *closed*: adding a variant
//      is a breaking change that requires auditing every caller.
//  10. The policy file is TOML. Loading is bounded, versioned, and
//      never trusts the file's content beyond what it validates.
//  11. Every bound is a named constant. There are no magic numbers.
//  12. Serialization is versioned. A schema bump invalidates every
//      persisted policy.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of rules in a single policy.
pub const MAX_RULES_PER_POLICY: usize = 4_096;

/// Hard cap on rules across a store.
pub const HARD_MAX_RULES: usize = 65_536;

/// Maximum number of named policies in a store.
pub const MAX_POLICIES: usize = 256;

/// Maximum bytes of a policy name.
pub const MAX_NAME_BYTES: usize = 128;

/// Maximum bytes of a version label.
pub const MAX_VERSION_BYTES: usize = 64;

/// Maximum bytes of a description.
pub const MAX_DESCRIPTION_BYTES: usize = 2_048;

/// Maximum bytes of a pattern.
pub const MAX_PATTERN_BYTES: usize = 1_024;

/// Maximum bytes of a reason.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Maximum bytes of a rendered policy.
pub const MAX_RENDER_BYTES: usize = 128 * 1024;

/// Maximum bytes of a policy file.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum number of scope entries per policy.
pub const MAX_SCOPES: usize = 64;

/// Maximum bytes of a scope label.
pub const MAX_SCOPE_BYTES: usize = 256;

/// Maximum number of approval requirements per policy.
pub const MAX_APPROVALS: usize = 512;

/// Maximum recursion depth for glob matching.
pub const MAX_GLOB_DEPTH: u32 = 128;

/// Maximum total steps for glob matching.
pub const MAX_GLOB_STEPS: u32 = 1_000_000;

// ============================================================================
// RULE KIND
// ============================================================================

/// The category a rule belongs to. Each kind maps to a policy concern
/// that is also covered by a dedicated security module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// File and directory paths. Mirrors `capability.rs`.
    Filesystem,
    /// Commands and their arguments. Mirrors `capability.rs`.
    Commands,
    /// Git operations. Mirrors `capability.rs`.
    Git,
    /// Network destinations. Mirrors `network_policy.rs`.
    Network,
    /// Secret handles and scopes. Mirrors `secret_broker.rs`.
    Secrets,
    /// Resource budgets. Mirrors `task_state::AutonomyBudget`.
    Budget,
    /// Agent roles and capabilities. Mirrors `orchestrator::Role`.
    Agents,
    /// Evidence and attestation claims. Mirrors `completion_gate.rs`.
    Evidence,
    /// Custom rules. The caller defines the meaning.
    Custom,
}

impl RuleKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Commands => "commands",
            Self::Git => "git",
            Self::Network => "network",
            Self::Secrets => "secrets",
            Self::Budget => "budget",
            Self::Agents => "agents",
            Self::Evidence => "evidence",
            Self::Custom => "custom",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "filesystem" | "fs" | "file" => Some(Self::Filesystem),
            "commands" | "command" | "cmd" | "shell" => Some(Self::Commands),
            "git" | "vcs" => Some(Self::Git),
            "network" | "net" | "egress" => Some(Self::Network),
            "secrets" | "secret" | "credentials" => Some(Self::Secrets),
            "budget" | "budgets" | "resources" => Some(Self::Budget),
            "agents" | "agent" | "roles" => Some(Self::Agents),
            "evidence" | "attestation" | "claims" => Some(Self::Evidence),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Filesystem,
            Self::Commands,
            Self::Git,
            Self::Network,
            Self::Secrets,
            Self::Budget,
            Self::Agents,
            Self::Evidence,
            Self::Custom,
        ]
    }
}

impl fmt::Display for RuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

// ============================================================================
// POLICY DECISION
// ============================================================================

/// The decision a rule renders. `Ask` defers to a human.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    /// The action is refused.
    Deny,
    /// The action requires explicit human approval.
    Ask,
    /// The action is permitted.
    Allow,
}

impl PolicyDecision {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Ask => "ask",
            Self::Allow => "allow",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "deny" | "denied" | "no" | "block" => Some(Self::Deny),
            "ask" | "prompt" | "review" | "approve" => Some(Self::Ask),
            "allow" | "allowed" | "yes" | "permit" => Some(Self::Allow),
            _ => None,
        }
    }

    /// A stricter decision is one that restricts more. `Deny < Ask <
    /// Allow` in the sense that a deny is the most restrictive.
    pub fn restrictiveness_rank(&self) -> u8 {
        match self {
            Self::Deny => 0,
            Self::Ask => 1,
            Self::Allow => 2,
        }
    }

    /// The stricter of two decisions.
    pub fn stricter(a: Self, b: Self) -> Self {
        if a.restrictiveness_rank() <= b.restrictiveness_rank() {
            a
        } else {
            b
        }
    }

    /// The looser of two decisions.
    pub fn looser(a: Self, b: Self) -> Self {
        if a.restrictiveness_rank() >= b.restrictiveness_rank() {
            a
        } else {
            b
        }
    }
}

impl fmt::Display for PolicyDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

// ============================================================================
// PATTERN SPECIFICITY
// ============================================================================

/// A classification of how specific a pattern is. Used to layer
/// rules: more specific wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Specificity {
    /// Matches everything. e.g. `"*"` or `"**"`.
    Universal,
    /// Matches a prefix. e.g. `"src/**"`.
    Prefix,
    /// Contains a glob but no wildcards at boundaries. e.g.
    /// `"src/*.rs"`.
    Glob,
    /// Contains at least one literal segment and no wildcards.
    /// e.g. `"src/main.rs"`.
    Exact,
}

impl Specificity {
    fn rank(&self) -> u8 {
        match self {
            Self::Universal => 0,
            Self::Prefix => 1,
            Self::Glob => 2,
            Self::Exact => 3,
        }
    }

    #[expect(
        clippy::string_slice,
        reason = "the suffix is ASCII, so the index before it is a char boundary"
    )]
    fn for_pattern(pattern: &str) -> Self {
        let s = pattern.trim();
        if s.is_empty() || s == "*" || s == "**" {
            return Self::Universal;
        }
        // `prefix/**` is a prefix.
        if s.ends_with("/**") && !s[..s.len() - 3].contains('*') {
            return Self::Prefix;
        }
        // No wildcards at all → exact.
        if !s.contains('*') && !s.contains('?') {
            return Self::Exact;
        }
        Self::Glob
    }
}

// ============================================================================
// POLICY RULE
// ============================================================================

/// A single policy rule. Rules are the atoms of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// The rule's id. Must be unique within a policy.
    pub id: String,
    pub kind: RuleKind,
    /// The pattern this rule matches. Glob syntax.
    pub pattern: String,
    pub decision: PolicyDecision,
    /// A human-readable reason. Shown to the user.
    #[serde(default)]
    pub reason: String,
    /// When `true`, the best-matching rule's decision is returned as-is
    /// and the policy's approval list is not applied to it: no human
    /// approval can raise a sticky rule from `Allow` to `Ask`.
    /// Specificity still decides which rule wins (a more specific rule
    /// beats a sticky one); `sticky` only decides whether the approval
    /// list may loosen the winning decision. The default policy marks
    /// `secret-to-model-deny` sticky so a secret deny cannot be talked
    /// out of by an approval pattern.
    #[serde(default)]
    pub sticky: bool,
}

impl PolicyRule {
    pub fn new(
        id: impl Into<String>,
        kind: RuleKind,
        pattern: impl Into<String>,
        decision: PolicyDecision,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_NAME_BYTES),
            kind,
            pattern: truncate_string(pattern.into(), MAX_PATTERN_BYTES),
            decision,
            reason: String::new(),
            sticky: false,
        }
    }

    pub fn with_reason(mut self, r: impl Into<String>) -> Self {
        self.reason = truncate_string(r.into(), MAX_REASON_BYTES);
        self
    }

    pub fn with_sticky(mut self, on: bool) -> Self {
        self.sticky = on;
        self
    }

    pub fn specificity(&self) -> Specificity {
        Specificity::for_pattern(&self.pattern)
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("rule id is empty"));
        }
        if self.id.len() > MAX_NAME_BYTES {
            return Err(anyhow!("rule id exceeds {MAX_NAME_BYTES} bytes"));
        }
        if self.id.chars().any(char::is_control) {
            return Err(anyhow!("rule id contains control characters"));
        }
        if self.pattern.len() > MAX_PATTERN_BYTES {
            return Err(anyhow!(
                "rule '{}' pattern exceeds {MAX_PATTERN_BYTES} bytes",
                self.id
            ));
        }
        if self.pattern.chars().any(char::is_control) {
            return Err(anyhow!(
                "rule '{}' pattern contains control characters",
                self.id
            ));
        }
        if self.reason.len() > MAX_REASON_BYTES {
            return Err(anyhow!(
                "rule '{}' reason exceeds {MAX_REASON_BYTES} bytes",
                self.id
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let sticky = if self.sticky { " [sticky]" } else { "" };
        let reason = if self.reason.is_empty() {
            String::new()
        } else {
            format!(" — {}", self.reason)
        };
        format!(
            "[{}] {} {} → {}{}{}",
            self.id,
            self.kind.label(),
            self.pattern,
            self.decision.label(),
            sticky,
            reason,
        )
    }

    /// Whether this rule matches a target string.
    pub fn matches(&self, target: &str) -> bool {
        glob_match(&self.pattern, target)
    }
}

// ============================================================================
// POLICY
// ============================================================================

/// A named, versioned collection of rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: u32,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// The scope(s) this policy applies to. Empty means "always".
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The default decision when no rule matches.
    #[serde(default = "default_deny")]
    pub default_decision: PolicyDecision,
    /// The rules.
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
    /// Patterns that must receive explicit human approval,
    /// regardless of what the rules say.
    #[serde(default)]
    pub approvals: Vec<String>,
    /// The parent policy name, if this policy extends another. The
    /// parent's rules are merged in before this policy's rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// When this policy was loaded or last modified.
    #[serde(default)]
    pub updated_at_unix: i64,
}

fn default_deny() -> PolicyDecision {
    PolicyDecision::Deny
}

impl Policy {
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            schema: SCHEMA_VERSION,
            name: truncate_string(name.into(), MAX_NAME_BYTES),
            version: truncate_string(version.into(), MAX_VERSION_BYTES),
            description: String::new(),
            scopes: Vec::new(),
            default_decision: PolicyDecision::Deny,
            rules: Vec::new(),
            approvals: Vec::new(),
            parent: None,
            updated_at_unix: now_unix(),
        }
    }

    pub fn with_description(mut self, d: impl Into<String>) -> Self {
        self.description = truncate_string(d.into(), MAX_DESCRIPTION_BYTES);
        self
    }

    pub fn with_default(mut self, d: PolicyDecision) -> Self {
        self.default_decision = d;
        self
    }

    pub fn with_scope(mut self, s: impl Into<String>) -> Self {
        if self.scopes.len() < MAX_SCOPES {
            let s = truncate_string(s.into(), MAX_SCOPE_BYTES);
            if !s.is_empty() && !self.scopes.iter().any(|x| x == &s) {
                self.scopes.push(s);
            }
        }
        self
    }

    pub fn with_parent(mut self, p: impl Into<String>) -> Self {
        self.parent = Some(truncate_string(p.into(), MAX_NAME_BYTES));
        self
    }

    pub fn add_rule(&mut self, rule: PolicyRule) -> Result<()> {
        rule.validate()?;
        if self.rules.len() >= MAX_RULES_PER_POLICY {
            return Err(anyhow!(
                "policy '{}' would exceed {MAX_RULES_PER_POLICY} rules",
                self.name
            ));
        }
        if self.rules.iter().any(|r| r.id == rule.id) {
            return Err(anyhow!(
                "policy '{}' already has rule '{}'",
                self.name,
                rule.id
            ));
        }
        self.rules.push(rule);
        Ok(())
    }

    pub fn upsert_rule(&mut self, rule: PolicyRule) -> Result<()> {
        rule.validate()?;
        if let Some(pos) = self.rules.iter().position(|r| r.id == rule.id) {
            self.rules[pos] = rule;
            return Ok(());
        }
        self.add_rule(rule)
    }

    pub fn remove_rule(&mut self, id: &str) -> Option<PolicyRule> {
        if let Some(pos) = self.rules.iter().position(|r| r.id == id) {
            Some(self.rules.remove(pos))
        } else {
            None
        }
    }

    pub fn get_rule(&self, id: &str) -> Option<&PolicyRule> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn add_approval(&mut self, pattern: impl Into<String>) {
        if self.approvals.len() < MAX_APPROVALS {
            let p = truncate_string(pattern.into(), MAX_PATTERN_BYTES);
            if !p.is_empty() && !self.approvals.iter().any(|x| x == &p) {
                self.approvals.push(p);
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "policy schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.name.trim().is_empty() {
            return Err(anyhow!("policy name is empty"));
        }
        if self.name.len() > MAX_NAME_BYTES {
            return Err(anyhow!("policy name exceeds {MAX_NAME_BYTES} bytes"));
        }
        if self.version.trim().is_empty() {
            return Err(anyhow!("policy version is empty"));
        }
        if self.version.len() > MAX_VERSION_BYTES {
            return Err(anyhow!("policy version exceeds {MAX_VERSION_BYTES} bytes"));
        }
        if self.description.len() > MAX_DESCRIPTION_BYTES {
            return Err(anyhow!(
                "policy description exceeds {MAX_DESCRIPTION_BYTES} bytes"
            ));
        }
        if self.scopes.len() > MAX_SCOPES {
            return Err(anyhow!(
                "policy has {} scopes, cap is {MAX_SCOPES}",
                self.scopes.len()
            ));
        }
        for s in &self.scopes {
            if s.len() > MAX_SCOPE_BYTES {
                return Err(anyhow!("policy scope exceeds {MAX_SCOPE_BYTES} bytes"));
            }
            if s.chars().any(char::is_control) {
                return Err(anyhow!("policy scope contains control characters"));
            }
        }
        if self.rules.len() > MAX_RULES_PER_POLICY {
            return Err(anyhow!(
                "policy has {} rules, cap is {MAX_RULES_PER_POLICY}",
                self.rules.len()
            ));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for r in &self.rules {
            r.validate()?;
            if !seen.insert(r.id.as_str()) {
                return Err(anyhow!("policy has duplicate rule id: {}", r.id));
            }
        }
        if self.approvals.len() > MAX_APPROVALS {
            return Err(anyhow!(
                "policy has {} approvals, cap is {MAX_APPROVALS}",
                self.approvals.len()
            ));
        }
        for a in &self.approvals {
            if a.len() > MAX_PATTERN_BYTES {
                return Err(anyhow!("policy approval exceeds {MAX_PATTERN_BYTES} bytes"));
            }
        }
        if let Some(p) = &self.parent {
            if p.len() > MAX_NAME_BYTES {
                return Err(anyhow!("policy parent exceeds {MAX_NAME_BYTES} bytes"));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "policy '{}' v{} ({} rule(s), default={})\n",
            self.name,
            self.version,
            self.rules.len(),
            self.default_decision.label(),
        ));
        if !self.description.is_empty() {
            out.push_str(&format!("  description: {}\n", self.description));
        }
        if let Some(p) = &self.parent {
            out.push_str(&format!("  parent: {p}\n"));
        }
        if !self.scopes.is_empty() {
            out.push_str(&format!("  scopes: {}\n", self.scopes.join(", ")));
        }
        for r in self.rules.iter().take(64) {
            out.push_str(&format!("  {}\n", r.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.truncate(MAX_RENDER_BYTES);
                return out;
            }
        }
        if self.rules.len() > 64 {
            out.push_str(&format!("  …[{} more]\n", self.rules.len() - 64));
        }
        if !self.approvals.is_empty() {
            out.push_str(&format!("  approvals ({}):\n", self.approvals.len()));
            for a in self.approvals.iter().take(16) {
                out.push_str(&format!("    {a}\n"));
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // TOML
    // ------------------------------------------------------------------

    pub fn from_toml_str(s: &str) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wrapper {
            policy: Policy,
        }
        let wrapper: Wrapper = toml::from_str(s).map_err(|e| anyhow!("parse policy TOML: {e}"))?;
        wrapper.policy.validate()?;
        Ok(wrapper.policy)
    }

    pub fn to_toml_string(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Wrapper<'a> {
            policy: &'a Policy,
        }
        toml::to_string_pretty(&Wrapper { policy: self })
            .map_err(|e| anyhow!("serialize policy TOML: {e}"))
    }

    pub async fn load_toml(path: &Path) -> Result<Self> {
        let meta = tokio::fs::metadata(path)
            .await
            .with_context(|| format!("metadata {}", path.display()))?;
        if meta.len() > MAX_FILE_BYTES {
            return Err(anyhow!(
                "policy file {} exceeds {MAX_FILE_BYTES} bytes",
                path.display()
            ));
        }
        let s = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        Self::from_toml_str(&s)
    }

    pub async fn save_toml(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let s = self.to_toml_string()?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = path.with_extension("toml.tmp");
        tokio::fs::write(&tmp, s.as_bytes()).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::new("default", "1")
    }
}

// ============================================================================
// POLICY STORE
// ============================================================================

/// A named collection of policies. Also the entry point for loading a
/// `.milo/policy.toml`.
#[derive(Debug, Clone)]
pub struct PolicyStore {
    policies: BTreeMap<String, Policy>,
}

impl PolicyStore {
    pub fn new() -> Self {
        Self {
            policies: BTreeMap::new(),
        }
    }

    pub fn with_policy(mut self, policy: Policy) -> Result<Self> {
        self.insert(policy)?;
        Ok(self)
    }

    pub fn insert(&mut self, policy: Policy) -> Result<()> {
        policy.validate()?;
        if self.policies.len() >= MAX_POLICIES && !self.policies.contains_key(&policy.name) {
            return Err(anyhow!("policy store is at capacity ({MAX_POLICIES})"));
        }
        self.policies.insert(policy.name.clone(), policy);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&Policy> {
        self.policies.get(name)
    }

    pub fn remove(&mut self, name: &str) -> Option<Policy> {
        self.policies.remove(name)
    }

    pub fn len(&self) -> usize {
        self.policies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    pub fn names(&self) -> Vec<&str> {
        self.policies.keys().map(String::as_str).collect()
    }

    /// Return the total number of rules across all policies.
    pub fn total_rules(&self) -> usize {
        self.policies.values().map(|p| p.rules.len()).sum()
    }

    pub fn validate(&self) -> Result<()> {
        if self.policies.len() > MAX_POLICIES {
            return Err(anyhow!(
                "policy store has {} policies, cap is {MAX_POLICIES}",
                self.policies.len()
            ));
        }
        let mut total = 0usize;
        for p in self.policies.values() {
            p.validate()?;
            total = total.saturating_add(p.rules.len());
        }
        if total > HARD_MAX_RULES {
            return Err(anyhow!(
                "policy store has {total} total rules, cap is {HARD_MAX_RULES}"
            ));
        }
        Ok(())
    }

    /// Load a `.milo/policy.toml` file. The file may declare a single
    /// policy or an array of policies.
    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let meta = match tokio::fs::metadata(path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("metadata {}: {e}", path.display())),
        };
        if meta.len() > MAX_FILE_BYTES {
            return Err(anyhow!(
                "policy file {} exceeds {MAX_FILE_BYTES} bytes",
                path.display()
            ));
        }
        let s = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        Ok(Some(Self::from_toml_str(&s)?))
    }

    pub fn from_toml_str(s: &str) -> Result<Self> {
        // Accept either `[policy]` (single) or `[[policy]]` (array).
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Single {
            policy: Policy,
        }

        if let Ok(single) = toml::from_str::<Single>(s) {
            let mut store = Self::new();
            store.insert(single.policy)?;
return Ok(store);
        }
 
        #[allow(clippy::items_after_statements)]
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Multi {
            policy: Vec<Policy>,
        }
        let multi: Multi =
            toml::from_str(s).map_err(|e| anyhow!("parse policy store TOML: {e}"))?;
        let mut store = Self::new();
        for p in multi.policy {
            store.insert(p)?;
        }
        store.validate()?;
        Ok(store)
    }

    pub fn to_toml_string(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Multi<'a> {
            policy: Vec<&'a Policy>,
        }
        let v: Vec<&Policy> = self.policies.values().collect();
        toml::to_string_pretty(&Multi { policy: v })
            .map_err(|e| anyhow!("serialize policy store TOML: {e}"))
    }

    pub async fn save_toml(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let s = self.to_toml_string()?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = path.with_extension("toml.tmp");
        tokio::fs::write(&tmp, s.as_bytes()).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }

    /// A default store with one strict policy.
    pub fn default_store() -> Self {
        let mut p = Policy::new("default", "1")
            .with_description("Fail-closed default policy.")
            .with_default(PolicyDecision::Deny);
        // Read-only filesystem access.
        p.add_rule(
            PolicyRule::new(
                "read-any",
                RuleKind::Filesystem,
                "**",
                PolicyDecision::Allow,
            )
            .with_reason("read-only access"),
        )
        .unwrap_or(());
        // Writes require approval.
        p.add_rule(
            PolicyRule::new("write-ask", RuleKind::Filesystem, "**", PolicyDecision::Ask)
                .with_reason("writes require approval by default"),
        )
        .unwrap_or(());
        // Commands require approval.
        p.add_rule(
            PolicyRule::new("command-ask", RuleKind::Commands, "**", PolicyDecision::Ask)
                .with_reason("commands require approval by default"),
        )
        .unwrap_or(());
        // Git mutations require approval.
        p.add_rule(
            PolicyRule::new(
                "git-mutation-ask",
                RuleKind::Git,
                "commit",
                PolicyDecision::Ask,
            )
            .with_reason("commits require approval"),
        )
        .unwrap_or(());
        p.add_rule(
            PolicyRule::new("git-push-ask", RuleKind::Git, "push", PolicyDecision::Ask)
                .with_reason("pushes require approval"),
        )
        .unwrap_or(());
        // Network: HTTPS only.
        p.add_rule(
            PolicyRule::new(
                "https-allow",
                RuleKind::Network,
                "https://**",
                PolicyDecision::Allow,
            )
            .with_reason("HTTPS is allowed"),
        )
        .unwrap_or(());
        p.add_rule(
            PolicyRule::new(
                "http-deny",
                RuleKind::Network,
                "http://**",
                PolicyDecision::Deny,
            )
            .with_reason("HTTP is denied"),
        )
        .unwrap_or(());
        // Secrets: never allowed to reach the model.
        p.add_rule(
            PolicyRule::new(
                "secret-to-model-deny",
                RuleKind::Secrets,
                "model_prompt",
                PolicyDecision::Deny,
            )
            .with_reason("secrets must never enter a model prompt")
            .with_sticky(true),
        )
        .unwrap_or(());
        let mut store = Self::new();
        let _ = store.insert(p);
        store
    }
}

impl Default for PolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// POLICY SCOPE
// ============================================================================

/// The context in which a policy is resolved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<String>,
}

impl PolicyScope {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_org(mut self, id: impl Into<String>) -> Self {
        self.org_id = Some(truncate_string(id.into(), MAX_SCOPE_BYTES));
        self
    }

    pub fn with_team(mut self, id: impl Into<String>) -> Self {
        self.team_id = Some(truncate_string(id.into(), MAX_SCOPE_BYTES));
        self
    }

    pub fn with_user(mut self, id: impl Into<String>) -> Self {
        self.user_id = Some(truncate_string(id.into(), MAX_SCOPE_BYTES));
        self
    }

    pub fn with_workspace(mut self, id: impl Into<String>) -> Self {
        self.workspace_id = Some(truncate_string(id.into(), MAX_SCOPE_BYTES));
        self
    }

    pub fn with_mission(mut self, id: impl Into<String>) -> Self {
        self.mission_id = Some(truncate_string(id.into(), MAX_SCOPE_BYTES));
        self
    }

    /// Whether a policy's scope list matches this scope.
    fn matches(&self, policy_scopes: &[String]) -> bool {
        if policy_scopes.is_empty() {
            return true;
        }
        for s in policy_scopes {
            if self.matches_one(s) {
                return true;
            }
        }
        false
    }

    fn matches_one(&self, scope: &str) -> bool {
        let parts: Vec<&str> = scope.split(':').map(str::trim).collect();
        if parts.is_empty() {
            return true;
        }
        match parts[0] {
            "*" => true,
            "org" => parts
                .get(1)
                .map(|v| self.org_id.as_deref() == Some(*v))
                .unwrap_or(false),
            "team" => parts
                .get(1)
                .map(|v| self.team_id.as_deref() == Some(*v))
                .unwrap_or(false),
            "user" => parts
                .get(1)
                .map(|v| self.user_id.as_deref() == Some(*v))
                .unwrap_or(false),
            "workspace" => parts
                .get(1)
                .map(|v| self.workspace_id.as_deref() == Some(*v))
                .unwrap_or(false),
            "mission" => parts
                .get(1)
                .map(|v| self.mission_id.as_deref() == Some(*v))
                .unwrap_or(false),
            _ => false,
        }
    }
}

// ============================================================================
// EFFECTIVE POLICY
// ============================================================================

/// The result of resolving a scope against a store. The rules are
/// already merged: parent policies are resolved first, then the
/// child's rules, then the child's approvals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectivePolicy {
    /// The chain of policy names that produced this effective policy,
    /// from most general to most specific.
    pub chain: Vec<(String, String)>,
    /// The default decision.
    pub default_decision: PolicyDecision,
    /// The merged rules, sorted by specificity (highest first).
    pub rules: Vec<PolicyRule>,
    /// The merged approval patterns.
    pub approvals: Vec<String>,
    /// The scope this policy was resolved for.
    pub scope: PolicyScope,
    pub resolved_at_unix: i64,
}

impl EffectivePolicy {
    /// Evaluate a target string against the rules.
    pub fn evaluate(&self, kind: RuleKind, target: &str) -> PolicyDecision {
        // Find the best-matching rule.
        let mut best: Option<&PolicyRule> = None;
        let mut best_specificity: u8 = 0;
        let mut best_rank: u8 = u8::MAX;
        for r in &self.rules {
            if r.kind != kind {
                continue;
            }
            if !r.matches(target) {
                continue;
            }
            let spec = r.specificity().rank();
            let rank = r.decision.restrictiveness_rank();
            // Prefer higher specificity, then more restrictive.
            let better = match best {
                None => true,
                Some(_) => {
                    if spec > best_specificity {
                        true
                    } else if spec < best_specificity {
                        false
                    } else {
                        rank < best_rank
                    }
                }
            };
            if better {
                best = Some(r);
                best_specificity = spec;
                best_rank = rank;
            }
        }

        // Check the approval list.
        let requires_approval = self.approvals.iter().any(|a| glob_match(a, target));

        let base = match best {
            Some(r) => {
                if r.sticky {
                    return r.decision;
                }
                r.decision
            }
            None => self.default_decision,
        };

        if requires_approval {
            PolicyDecision::stricter(base, PolicyDecision::Ask)
        } else {
            base
        }
    }

    /// Whether a target requires explicit approval.
    pub fn requires_approval(&self, kind: RuleKind, target: &str) -> bool {
        self.evaluate(kind, target) == PolicyDecision::Ask
    }

    /// Whether a target is explicitly allowed.
    pub fn allows(&self, kind: RuleKind, target: &str) -> bool {
        self.evaluate(kind, target) == PolicyDecision::Allow
    }

    /// Whether a target is explicitly denied.
    pub fn denies(&self, kind: RuleKind, target: &str) -> bool {
        self.evaluate(kind, target) == PolicyDecision::Deny
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn validate(&self) -> Result<()> {
        if self.chain.len() > MAX_POLICIES {
            return Err(anyhow!("chain exceeds {MAX_POLICIES}"));
        }
        if self.rules.len() > HARD_MAX_RULES {
            return Err(anyhow!(
                "effective policy has {} rules, cap is {HARD_MAX_RULES}",
                self.rules.len()
            ));
        }
        for r in &self.rules {
            r.validate()?;
        }
        if self.approvals.len() > MAX_APPROVALS {
            return Err(anyhow!(
                "effective policy has {} approvals, cap is {MAX_APPROVALS}",
                self.approvals.len()
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "effective policy (chain: {}, {} rule(s), {} approval(s), default={})\n",
            self.chain
                .iter()
                .map(|(n, v)| format!("{n}@{v}"))
                .collect::<Vec<_>>()
                .join(" → "),
            self.rules.len(),
            self.approvals.len(),
            self.default_decision.label(),
        ));
        for r in self.rules.iter().take(64) {
            out.push_str(&format!("  {}\n", r.render()));
            if out.len() > MAX_RENDER_BYTES {
                out.truncate(MAX_RENDER_BYTES);
                return out;
            }
        }
        if self.rules.len() > 64 {
            out.push_str(&format!("  …[{} more]\n", self.rules.len() - 64));
        }
        if !self.approvals.is_empty() {
            out.push_str("  approvals:\n");
            for a in self.approvals.iter().take(16) {
                out.push_str(&format!("    {a}\n"));
            }
        }
        out
    }
}

// ============================================================================
// POLICY RESOLVER
// ============================================================================

/// Resolves a scope against a store. The resolution is deterministic:
/// given the same store and the same scope, the effective policy is
/// byte-identical.
#[derive(Debug)]
pub struct PolicyResolver<'a> {
    store: &'a PolicyStore,
}

impl<'a> PolicyResolver<'a> {
    pub fn new(store: &'a PolicyStore) -> Self {
        Self { store }
    }

    /// Resolve the effective policy for a scope.
    ///
    /// Resolution order:
    ///   1. The "default" policy (if present).
    ///   2. Every policy whose `scopes` matches.
    ///   3. Every policy that names any of the above as `parent`,
    ///      transitively.
    ///   4. Rules are merged in this order, then sorted by
    ///      specificity (highest first) and severity (most restrictive
    ///      first).
    pub fn resolve(&self, scope: &PolicyScope) -> Result<EffectivePolicy> {
        // Find the set of policy names that apply.
        let mut names: BTreeSet<String> = BTreeSet::new();
        if self.store.get("default").is_some() {
            names.insert("default".to_string());
        }
        for (name, p) in self.store.policies.iter() {
            if scope.matches(&p.scopes) {
                names.insert(name.clone());
            }
        }

        // Transitively close over `parent`.
        let mut changed = true;
        let mut guard = 0usize;
        while changed && guard < MAX_POLICIES {
            changed = false;
            guard = guard.saturating_add(1);
            let snapshot: Vec<String> = names.iter().cloned().collect();
            for name in &snapshot {
                if let Some(p) = self.store.get(name) {
                    if let Some(parent) = &p.parent {
                        if !names.contains(parent) && self.store.get(parent).is_some() {
                            names.insert(parent.clone());
                            changed = true;
                        }
                    }
                }
            }
        }

        // Build the chain in a deterministic order: `default` first,
        // then others sorted by name.
        let mut chain: Vec<(String, String)> = Vec::new();
        let mut rules: Vec<PolicyRule> = Vec::new();
        let mut approvals: Vec<String> = Vec::new();
        let mut default_decision = PolicyDecision::Deny;

        // Default first.
        if let Some(p) = self.store.get("default") {
            chain.push((p.name.clone(), p.version.clone()));
            rules.extend(p.rules.iter().cloned());
            approvals.extend(p.approvals.iter().cloned());
            default_decision = p.default_decision;
        }

        // Then the rest, sorted by name.
        let mut rest: Vec<String> = names
            .iter()
            .filter(|n| n.as_str() != "default")
            .cloned()
            .collect();
        rest.sort();
        for name in rest {
            if let Some(p) = self.store.get(&name) {
                chain.push((p.name.clone(), p.version.clone()));
                rules.extend(p.rules.iter().cloned());
                approvals.extend(p.approvals.iter().cloned());
                // A non-default policy may not loosen the default
                // decision; only tighten.
                default_decision = PolicyDecision::stricter(default_decision, p.default_decision);
            }
        }

        // Deduplicate rules by id, keeping the last (most specific)
        // occurrence.
        let mut by_id: BTreeMap<String, PolicyRule> = BTreeMap::new();
        for r in rules {
            by_id.insert(r.id.clone(), r);
        }
        let mut rules: Vec<PolicyRule> = by_id.into_values().collect();

        // Deduplicate approvals.
        let mut seen_approvals: BTreeSet<String> = BTreeSet::new();
        approvals.retain(|a| seen_approvals.insert(a.clone()));

        // Sort rules by specificity (highest first), then severity
        // (most restrictive first), then id (stable).
        rules.sort_by(|a, b| {
            b.specificity()
                .rank()
                .cmp(&a.specificity().rank())
                .then_with(|| {
                    a.decision
                        .restrictiveness_rank()
                        .cmp(&b.decision.restrictiveness_rank())
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        // Bounds: deliberately NOT truncated here. The merged lists used
        // to be cut down to HARD_MAX_RULES / MAX_APPROVALS right before
        // `effective.validate()?`, which made those checks dead code and
        // turned an over-limit configuration into a silently *smaller*
        // one - dropping approval entries removes the human gate for
        // those targets (fail-open). `validate()` now rejects the
        // over-limit case instead, and every caller sees the error.
        let effective = EffectivePolicy {
            chain,
            default_decision,
            rules,
            approvals,
            scope: scope.clone(),
            resolved_at_unix: now_unix(),
        };
        effective.validate()?;
        Ok(effective)
    }
}

// ============================================================================
// GLOB MATCHER
// ============================================================================

/// Match a glob pattern against a text. Supports `*` (matches any
/// sequence except `/`), `**` (matches any sequence including `/`),
/// and `?` (matches a single character except `/`).
///
/// Work is bounded by `MAX_GLOB_STEPS` total steps and
/// `MAX_GLOB_DEPTH` levels of **star** nesting; literal characters and
/// `?` advance the pattern and therefore never spend that budget. A
/// pattern up to `MAX_PATTERN_BYTES` (1024) bytes matches as written -
/// before this split a pattern longer than 128 bytes silently matched
/// nothing while `PolicyRule::validate` accepted it.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let mut steps: u32 = 0;
    glob_rec(pattern.as_bytes(), 0, text.as_bytes(), 0, 0, &mut steps)
}

fn glob_rec(p: &[u8], pi: usize, t: &[u8], ti: usize, depth: u32, steps: &mut u32) -> bool {
    if depth > MAX_GLOB_DEPTH {
        return false;
    }
    if *steps > MAX_GLOB_STEPS {
        return false;
    }
    *steps = steps.saturating_add(1);

    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        b'*' => {
            // Check for `**`.
            let (star_len, cross_slash) = if pi + 1 < p.len() && p[pi + 1] == b'*' {
                (2, true)
            } else {
                (1, false)
            };
            for k in ti..=t.len() {
                if !cross_slash && k > ti && t[k - 1] == b'/' {
                    // A single `*` stops at the first `/`.
                    break;
                }
                if glob_rec(p, pi + star_len, t, k, depth + 1, steps) {
                    return true;
                }
            }
            false
        }
        b'?' => {
            if ti >= t.len() || t[ti] == b'/' {
                return false;
            }
            // `?` and literal characters advance pi, so their recursion is
            // bounded by the pattern length (<= MAX_PATTERN_BYTES) and must
            // not consume the nesting budget: only star loops branch.
            glob_rec(p, pi + 1, t, ti + 1, depth, steps)
        }
        c => {
            if ti >= t.len() || t[ti] != c {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, depth, steps)
        }
    }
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
}

// Suppress unused import warning under narrow cfg.
#[allow(dead_code)]
fn _keep(_: PathBuf) {}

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
    // RuleKind
    // ------------------------------------------------------------------

    #[test]
    fn rule_kind_labels() {
        assert_eq!(RuleKind::Filesystem.label(), "filesystem");
        assert_eq!(RuleKind::Commands.label(), "commands");
        assert_eq!(RuleKind::Secrets.label(), "secrets");
    }

    #[test]
    fn rule_kind_parse_roundtrip() {
        for k in RuleKind::all() {
            assert_eq!(RuleKind::parse(k.label()), Some(*k));
        }
    }

    #[test]
    fn rule_kind_parse_aliases() {
        assert_eq!(RuleKind::parse("fs"), Some(RuleKind::Filesystem));
        assert_eq!(RuleKind::parse("cmd"), Some(RuleKind::Commands));
        assert_eq!(RuleKind::parse("vcs"), Some(RuleKind::Git));
        assert_eq!(RuleKind::parse("garbage"), None);
    }

    // ------------------------------------------------------------------
    // PolicyDecision
    // ------------------------------------------------------------------

    #[test]
    fn decision_labels() {
        assert_eq!(PolicyDecision::Allow.label(), "allow");
        assert_eq!(PolicyDecision::Deny.label(), "deny");
        assert_eq!(PolicyDecision::Ask.label(), "ask");
    }

    #[test]
    fn decision_parse() {
        assert_eq!(PolicyDecision::parse("ALLOW"), Some(PolicyDecision::Allow));
        assert_eq!(PolicyDecision::parse("denied"), Some(PolicyDecision::Deny));
        assert_eq!(PolicyDecision::parse("review"), Some(PolicyDecision::Ask));
        assert_eq!(PolicyDecision::parse("garbage"), None);
    }

    #[test]
    fn decision_stricter_looser() {
        assert_eq!(
            PolicyDecision::stricter(PolicyDecision::Allow, PolicyDecision::Ask),
            PolicyDecision::Ask
        );
        assert_eq!(
            PolicyDecision::stricter(PolicyDecision::Ask, PolicyDecision::Deny),
            PolicyDecision::Deny
        );
        assert_eq!(
            PolicyDecision::looser(PolicyDecision::Allow, PolicyDecision::Deny),
            PolicyDecision::Allow
        );
    }

    // ------------------------------------------------------------------
    // Specificity
    // ------------------------------------------------------------------

    #[test]
    fn specificity_classification() {
        assert_eq!(Specificity::for_pattern("*"), Specificity::Universal);
        assert_eq!(Specificity::for_pattern("src/**"), Specificity::Prefix);
        assert_eq!(Specificity::for_pattern("src/*.rs"), Specificity::Glob);
        assert_eq!(Specificity::for_pattern("src/main.rs"), Specificity::Exact);
    }

    // ------------------------------------------------------------------
    // Glob matching
    // ------------------------------------------------------------------

    #[test]
    fn glob_single_star() {
        assert!(glob_match("src/*.rs", "src/a.rs"));
        assert!(!glob_match("src/*.rs", "src/a/b.rs"));
        assert!(glob_match("*.rs", "a.rs"));
    }

    #[test]
    fn glob_double_star() {
        assert!(glob_match("src/**", "src/a.rs"));
        assert!(glob_match("src/**", "src/a/b/c.rs"));
        assert!(glob_match("**", "anything/at/all"));
    }

    #[test]
    fn glob_question() {
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(!glob_match("a?c", "a/c"));
    }

    #[test]
    fn glob_exact_match() {
        assert!(glob_match("src/main.rs", "src/main.rs"));
        assert!(!glob_match("src/main.rs", "src/other.rs"));
    }

    #[test]
    fn glob_bounded() {
        let _ = glob_match("**/**/**/**/**/**/**/**", "a/b/c/d/e/f/g/h/i/j/k");
    }

    #[test]
    fn glob_long_literal_pattern_matches() {
        // Regression: literal characters and `?` used to spend the
        // MAX_GLOB_DEPTH budget (128), so any pattern longer than 128
        // bytes silently matched nothing while PolicyRule::validate
        // accepts patterns up to MAX_PATTERN_BYTES (1024). For a deny
        // rule under an allow-by-default policy that was fail-open.
        let long = "a".repeat(300);
        assert!(glob_match(&long, &long));
        assert!(!glob_match(&long, &format!("{}b", long)));
        let text = "ab".repeat(200);
        assert!(glob_match(&"a?".repeat(200), &text));
        assert!(!glob_match(&"a?".repeat(200), &format!("{}c", text)));
    }

    // ------------------------------------------------------------------
    // PolicyRule
    // ------------------------------------------------------------------

    #[test]
    fn rule_new() {
        let r = PolicyRule::new("r1", RuleKind::Filesystem, "src/**", PolicyDecision::Allow);
        assert_eq!(r.id, "r1");
        assert_eq!(r.decision, PolicyDecision::Allow);
        assert!(r.validate().is_ok());
    }

    #[test]
    fn rule_with_reason() {
        let r = PolicyRule::new("r1", RuleKind::Filesystem, "src/**", PolicyDecision::Allow)
            .with_reason("test");
        assert_eq!(r.reason, "test");
    }

    #[test]
    fn rule_validate_rejects_empty_id() {
        let mut r = PolicyRule::new("", RuleKind::Filesystem, "src/**", PolicyDecision::Allow);
        assert!(r.validate().is_err());
        r.id = "x".into();
        assert!(r.validate().is_ok());
    }

    #[test]
    fn rule_validate_rejects_control_in_id() {
        let r = PolicyRule::new(
            "a\nb",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        );
        assert!(r.validate().is_err());
    }

    #[test]
    fn rule_matches() {
        let r = PolicyRule::new(
            "r1",
            RuleKind::Filesystem,
            "src/*.rs",
            PolicyDecision::Allow,
        );
        assert!(r.matches("src/a.rs"));
        assert!(!r.matches("src/a/b.rs"));
    }

    // ------------------------------------------------------------------
    // Policy
    // ------------------------------------------------------------------

    #[test]
    fn policy_new() {
        let p = Policy::new("test", "1");
        assert_eq!(p.name, "test");
        assert_eq!(p.version, "1");
        assert_eq!(p.default_decision, PolicyDecision::Deny);
        assert!(p.validate().is_ok());
    }

    #[test]
    fn policy_builder() {
        let p = Policy::new("test", "1")
            .with_description("desc")
            .with_default(PolicyDecision::Allow)
            .with_scope("team:red")
            .with_parent("base");
        assert_eq!(p.description, "desc");
        assert_eq!(p.default_decision, PolicyDecision::Allow);
        assert_eq!(p.scopes, vec!["team:red"]);
        assert_eq!(p.parent.as_deref(), Some("base"));
    }

    #[test]
    fn policy_add_rule() {
        let mut p = Policy::new("t", "1");
        p.add_rule(PolicyRule::new(
            "r1",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        assert_eq!(p.rules.len(), 1);
    }

    #[test]
    fn policy_rejects_duplicate_rule_id() {
        let mut p = Policy::new("t", "1");
        p.add_rule(PolicyRule::new(
            "r1",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        assert!(p
            .add_rule(PolicyRule::new(
                "r1",
                RuleKind::Filesystem,
                "other/**",
                PolicyDecision::Deny,
            ))
            .is_err());
    }

    #[test]
    fn policy_upsert_replaces() {
        let mut p = Policy::new("t", "1");
        p.upsert_rule(PolicyRule::new(
            "r1",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        p.upsert_rule(PolicyRule::new(
            "r1",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Deny,
        ))
        .unwrap();
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].decision, PolicyDecision::Deny);
    }

    #[test]
    fn policy_validate_rejects_bad_schema() {
        let mut p = Policy::new("t", "1");
        p.schema = 99;
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_validate_rejects_empty_name() {
        let mut p = Policy::new("t", "1");
        p.name = "".into();
        assert!(p.validate().is_err());
    }

    // ------------------------------------------------------------------
    // TOML round-trip
    // ------------------------------------------------------------------

    #[test]
    fn policy_toml_round_trip() {
        let mut p = Policy::new("test", "1").with_default(PolicyDecision::Deny);
        p.add_rule(
            PolicyRule::new("r1", RuleKind::Filesystem, "src/**", PolicyDecision::Allow)
                .with_reason("test"),
        )
        .unwrap();
        let s = p.to_toml_string().unwrap();
        let back = Policy::from_toml_str(&s).unwrap();
        assert_eq!(back.name, p.name);
        assert_eq!(back.rules.len(), 1);
        assert_eq!(back.rules[0].id, "r1");
    }

    #[test]
    fn policy_store_single_round_trip() {
        let mut p = Policy::new("single", "1");
        p.add_rule(PolicyRule::new(
            "r1",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        let s = p.to_toml_string().unwrap();
        let store = PolicyStore::from_toml_str(&s).unwrap();
        assert_eq!(store.len(), 1);
        assert!(store.get("single").is_some());
    }

    #[test]
    fn policy_store_multi_round_trip() {
        let p1 = Policy::new("a", "1");
        let p2 = Policy::new("b", "1");
        let mut store = PolicyStore::new();
        store.insert(p1).unwrap();
        store.insert(p2).unwrap();
        let s = store.to_toml_string().unwrap();
        let back = PolicyStore::from_toml_str(&s).unwrap();
        assert_eq!(back.len(), 2);
    }

    // ------------------------------------------------------------------
    // PolicyStore
    // ------------------------------------------------------------------

    #[test]
    fn store_insert_and_get() {
        let mut store = PolicyStore::new();
        store.insert(Policy::new("a", "1")).unwrap();
        assert!(store.get("a").is_some());
        assert!(store.get("b").is_none());
    }

    #[test]
    fn store_capacity_bounded() {
        let mut store = PolicyStore::new();
        for i in 0..(MAX_POLICIES + 10) {
            let _ = store.insert(Policy::new(format!("p{i}"), "1"));
        }
        assert!(store.len() <= MAX_POLICIES);
    }

    #[test]
    fn store_default_store_has_rules() {
        let store = PolicyStore::default_store();
        assert!(store.get("default").is_some());
        assert!(store.get("default").unwrap().rules.len() > 0);
    }

    // ------------------------------------------------------------------
    // PolicyScope
    // ------------------------------------------------------------------

    #[test]
    fn scope_matches_empty() {
        let s = PolicyScope::new();
        assert!(s.matches(&[]));
    }

    #[test]
    fn scope_matches_wildcard() {
        let s = PolicyScope::new();
        assert!(s.matches(&["*".into()]));
    }

    #[test]
    fn scope_matches_team() {
        let s = PolicyScope::new().with_team("red");
        assert!(s.matches(&["team:red".into()]));
        assert!(!s.matches(&["team:blue".into()]));
    }

    #[test]
    fn scope_matches_org() {
        let s = PolicyScope::new().with_org("acme");
        assert!(s.matches(&["org:acme".into()]));
        assert!(!s.matches(&["org:other".into()]));
    }

    // ------------------------------------------------------------------
    // PolicyResolver
    // ------------------------------------------------------------------

    #[test]
    fn resolver_empty_store_returns_deny_default() {
        let store = PolicyStore::new();
        let resolver = PolicyResolver::new(&store);
        let effective = resolver.resolve(&PolicyScope::new()).unwrap();
        assert_eq!(effective.default_decision, PolicyDecision::Deny);
        assert!(effective.rules.is_empty());
    }

    #[test]
    fn resolver_default_chain() {
        let store = PolicyStore::default_store();
        let resolver = PolicyResolver::new(&store);
        let effective = resolver.resolve(&PolicyScope::new()).unwrap();
        assert!(!effective.chain.is_empty());
        assert_eq!(effective.chain[0].0, "default");
    }

    #[test]
    fn resolver_merges_scoped_policies() {
        let mut store = PolicyStore::new();
        store
            .insert(
                Policy::new("team-red", "1")
                    .with_scope("team:red")
                    .with_default(PolicyDecision::Deny),
            )
            .unwrap();
        let resolver = PolicyResolver::new(&store);

        // Scope matches.
        let scope = PolicyScope::new().with_team("red");
        let e = resolver.resolve(&scope).unwrap();
        assert_eq!(e.chain.len(), 1);
        assert_eq!(e.chain[0].0, "team-red");

        // Scope does not match.
        let scope = PolicyScope::new().with_team("blue");
        let e = resolver.resolve(&scope).unwrap();
        assert!(e.chain.is_empty());
    }

    #[test]
    fn resolver_follows_parent_chain() {
        let mut store = PolicyStore::new();
        store.insert(Policy::new("base", "1")).unwrap();
        store
            .insert(Policy::new("child", "1").with_parent("base"))
            .unwrap();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        // Both should appear.
        let names: Vec<&str> = e.chain.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"base"));
        assert!(names.contains(&"child"));
    }

    #[test]
    fn resolver_is_deterministic() {
        let store = PolicyStore::default_store();
        let resolver = PolicyResolver::new(&store);
        let e1 = resolver.resolve(&PolicyScope::new()).unwrap();
        let e2 = resolver.resolve(&PolicyScope::new()).unwrap();
        assert_eq!(e1.chain, e2.chain);
        assert_eq!(e1.default_decision, e2.default_decision);
        assert_eq!(e1.rules.len(), e2.rules.len());
    }

    // ------------------------------------------------------------------
    // EffectivePolicy::evaluate
    // ------------------------------------------------------------------

    #[test]
    fn evaluate_empty_deny() {
        let store = PolicyStore::new();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert_eq!(
            e.evaluate(RuleKind::Filesystem, "src/a.rs"),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn evaluate_specific_overrides_general() {
        let mut store = PolicyStore::new();
        let mut p = Policy::new("t", "1").with_default(PolicyDecision::Deny);
        p.add_rule(PolicyRule::new(
            "all-deny",
            RuleKind::Filesystem,
            "**",
            PolicyDecision::Deny,
        ))
        .unwrap();
        p.add_rule(PolicyRule::new(
            "src-allow",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        store.insert(p).unwrap();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert_eq!(
            e.evaluate(RuleKind::Filesystem, "src/a.rs"),
            PolicyDecision::Allow
        );
        assert_eq!(
            e.evaluate(RuleKind::Filesystem, "test/a.rs"),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn evaluate_exact_overrides_glob() {
        let mut store = PolicyStore::new();
        let mut p = Policy::new("t", "1").with_default(PolicyDecision::Deny);
        p.add_rule(PolicyRule::new(
            "all-allow",
            RuleKind::Filesystem,
            "src/*.rs",
            PolicyDecision::Allow,
        ))
        .unwrap();
        p.add_rule(PolicyRule::new(
            "secret-deny",
            RuleKind::Filesystem,
            "src/secret.rs",
            PolicyDecision::Deny,
        ))
        .unwrap();
        store.insert(p).unwrap();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert_eq!(
            e.evaluate(RuleKind::Filesystem, "src/a.rs"),
            PolicyDecision::Allow
        );
        assert_eq!(
            e.evaluate(RuleKind::Filesystem, "src/secret.rs"),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn evaluate_sticky_rule_binding() {
        let mut store = PolicyStore::new();
        let mut p = Policy::new("t", "1").with_default(PolicyDecision::Deny);
        p.add_rule(
            PolicyRule::new(
                "sticky",
                RuleKind::Secrets,
                "model_prompt",
                PolicyDecision::Deny,
            )
            .with_sticky(true),
        )
        .unwrap();
        p.add_rule(PolicyRule::new(
            "specific-allow",
            RuleKind::Secrets,
            "model_prompt:api-key",
            PolicyDecision::Allow,
        ))
        .unwrap();
        store.insert(p).unwrap();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        // Sticky rule wins.
        assert_eq!(
            e.evaluate(RuleKind::Secrets, "model_prompt"),
            PolicyDecision::Deny
        );
    }

    #[test]
    fn evaluate_approvals_override() {
        let mut store = PolicyStore::new();
        let mut p = Policy::new("t", "1").with_default(PolicyDecision::Deny);
        p.add_rule(PolicyRule::new(
            "allow-all",
            RuleKind::Filesystem,
            "**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        p.add_approval("src/secret/**");
        store.insert(p).unwrap();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        // Normal file: allowed.
        assert_eq!(
            e.evaluate(RuleKind::Filesystem, "src/a.rs"),
            PolicyDecision::Allow
        );
        // Approval-pattern file: ask.
        assert_eq!(
            e.evaluate(RuleKind::Filesystem, "src/secret/key.rs"),
            PolicyDecision::Ask
        );
    }

    #[test]
    fn evaluate_kind_isolation() {
        let mut store = PolicyStore::new();
        let mut p = Policy::new("t", "1");
        p.add_rule(PolicyRule::new(
            "fs-allow",
            RuleKind::Filesystem,
            "**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        store.insert(p).unwrap();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert_eq!(e.evaluate(RuleKind::Filesystem, "x"), PolicyDecision::Allow);
        // Different kind: no rule → default (Deny).
        assert_eq!(e.evaluate(RuleKind::Commands, "x"), PolicyDecision::Deny);
    }

    // ------------------------------------------------------------------
    // EffectivePolicy helpers
    // ------------------------------------------------------------------

    #[test]
    fn effective_policy_allows_denies() {
        let mut store = PolicyStore::new();
        let mut p = Policy::new("t", "1");
        p.add_rule(PolicyRule::new(
            "a",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        p.add_rule(PolicyRule::new(
            "d",
            RuleKind::Filesystem,
            "**",
            PolicyDecision::Deny,
        ))
        .unwrap();
        store.insert(p).unwrap();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert!(e.allows(RuleKind::Filesystem, "src/a.rs"));
        assert!(e.denies(RuleKind::Filesystem, "test/a.rs"));
    }

    // ------------------------------------------------------------------
    // Default store behavior
    // ------------------------------------------------------------------

    #[test]
    fn default_store_writes_ask() {
        let store = PolicyStore::default_store();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert_eq!(
            e.evaluate(RuleKind::Filesystem, "src/a.rs"),
            PolicyDecision::Ask
        );
    }

    #[test]
    fn default_store_commands_ask() {
        let store = PolicyStore::default_store();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert_eq!(
            e.evaluate(RuleKind::Commands, "cargo test"),
            PolicyDecision::Ask
        );
    }

    #[test]
    fn default_store_http_denied() {
        let store = PolicyStore::default_store();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert!(e.denies(RuleKind::Network, "http://evil.com"));
    }

    #[test]
    fn default_store_https_allowed() {
        let store = PolicyStore::default_store();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert!(e.allows(RuleKind::Network, "https://api.example.com"));
    }

    #[test]
    fn default_store_secret_to_model_denied() {
        let store = PolicyStore::default_store();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        assert!(e.denies(RuleKind::Secrets, "model_prompt"));
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn rule_serde_round_trip() {
        let r = PolicyRule::new("r1", RuleKind::Filesystem, "src/**", PolicyDecision::Allow)
            .with_reason("test");
        let j = serde_json::to_string(&r).unwrap();
        let back: PolicyRule = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, r.id);
        assert_eq!(back.decision, r.decision);
    }

    #[test]
    fn policy_serde_round_trip() {
        let mut p = Policy::new("t", "1");
        p.add_rule(PolicyRule::new(
            "r1",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        let j = serde_json::to_string(&p).unwrap();
        let back: Policy = serde_json::from_str(&j).unwrap();
        assert_eq!(back.name, p.name);
    }

    #[test]
    fn effective_policy_serde_round_trip() {
        let store = PolicyStore::default_store();
        let resolver = PolicyResolver::new(&store);
        let e = resolver.resolve(&PolicyScope::new()).unwrap();
        let j = serde_json::to_string(&e).unwrap();
        let back: EffectivePolicy = serde_json::from_str(&j).unwrap();
        assert_eq!(back.chain, e.chain);
        assert_eq!(back.default_decision, e.default_decision);
    }

    #[test]
    fn policy_denies_unknown_fields() {
        let j = r#"{"schema":1,"name":"t","version":"1","description":"","scopes":[],"default_decision":"deny","rules":[],"approvals":[],"parent":null,"updated_at_unix":0,"surprise":true}"#;
        assert!(serde_json::from_str::<Policy>(j).is_err());
    }

    // ------------------------------------------------------------------
    // Bounds
    // ------------------------------------------------------------------

    #[test]
    fn rules_bounded() {
        let mut p = Policy::new("t", "1");
        for i in 0..(MAX_RULES_PER_POLICY + 100) {
            let r = PolicyRule::new(
                format!("r{i}"),
                RuleKind::Filesystem,
                format!("src/{i}/**"),
                PolicyDecision::Allow,
            );
            let _ = p.add_rule(r);
        }
        assert!(p.rules.len() <= MAX_RULES_PER_POLICY);
    }

    #[test]
    fn scopes_bounded() {
        let mut p = Policy::new("t", "1");
        for i in 0..(MAX_SCOPES + 100) {
            p = p.with_scope(format!("team:{i}"));
        }
        assert!(p.scopes.len() <= MAX_SCOPES);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // ------------------------------------------------------------------
    // Async: file load/save
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn policy_save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let mut p = Policy::new("test", "1");
        p.add_rule(PolicyRule::new(
            "r1",
            RuleKind::Filesystem,
            "src/**",
            PolicyDecision::Allow,
        ))
        .unwrap();
        p.save_toml(&path).await.unwrap();
        let back = Policy::load_toml(&path).await.unwrap();
        assert_eq!(back.name, p.name);
        assert_eq!(back.rules.len(), 1);
    }

    #[tokio::test]
    async fn policy_store_load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.toml");
        assert!(PolicyStore::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn policy_store_save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.toml");
        let store = PolicyStore::default_store();
        store.save_toml(&path).await.unwrap();
        let back = PolicyStore::load(&path).await.unwrap().unwrap();
        assert_eq!(back.len(), 1);
    }
}
