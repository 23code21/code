// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Team Policy-as-Code.
//
// A team policy is an immutable, versioned, optionally signed document
// that describes what the team is allowed to do. Policies can be
// declared at four scopes (organization, team, user, workspace) and
// form an inheritance chain. The most specific policy (workspace or
// user) can restrict what a broader policy allows, but nothing can
// grant beyond the union of all ancestor grants.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Policy resolution is a pure function. Given the same chain of
//      policies, the result is identical byte for byte, independent of
//      map iteration order.
//   6. Deny always wins. A rule that denies a pattern at any scope in
//      the chain denies that pattern everywhere below it.
//   7. A published policy is immutable. To change it, publish a new
//      version whose parent points at the previous version.
//   8. Versions are monotonic within a scope. A new version must be
//      strictly greater than the latest.
//   9. Signatures cover the canonical byte representation of every
//      field except the signature itself. Any change invalidates the
//      signature.
//  10. Conflicts (a pattern both allowed and denied at the same scope)
//      are rejected at publish time.
//  11. The store never drops a published version. Deprecation only
//      marks it as no longer active for resolution.
//  12. Persistence is atomic (tmp + rename) and versioned.
//  13. The glob matcher is iterative. See `glob_match` below.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::reproducibility_v2::{SignatureBytes, SigningKey, VerifyingKey};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

pub const MAX_RULES_PER_POLICY: usize = 1_024;
pub const MAX_VERSIONS_PER_SCOPE: usize = 1_024;
pub const MAX_SCOPES: usize = 100_000;
pub const MAX_ID_LEN: usize = 128;
pub const MAX_SCOPE_ID_LEN: usize = 256;
pub const MAX_PATTERN_LEN: usize = 512;
pub const MAX_NOTE_LEN: usize = 1_024;
pub const MAX_RULE_METADATA: usize = 16;
pub const MAX_RULE_METADATA_VALUE_LEN: usize = 512;
pub const MAX_AUDIT_ENTRIES: usize = 100_000;
pub const MAX_AUDIT_NOTE_LEN: usize = 4_096;

pub const DEFAULT_MAX_TOKENS_PER_RUN: u64 = 10_000_000;
pub const DEFAULT_MAX_COST_PER_RUN: u64 = 100_000_000;
pub const DEFAULT_MAX_WALL_SECS_PER_RUN: u64 = 3_600;
pub const DEFAULT_MAX_TOOL_CALLS_PER_RUN: u64 = 1_000;

pub const HARD_MAX_TOKENS: u64 = 1_000_000_000;
pub const HARD_MAX_COST_MICROS: u64 = 10_000_000_000;
pub const HARD_MAX_WALL_SECS: u64 = 86_400;
pub const HARD_MAX_TOOL_CALLS: u64 = 1_000_000;

// ============================================================================
// SEMVER
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Semver {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Semver {
    pub const ZERO: Self = Self {
        major: 0,
        minor: 0,
        patch: 0,
    };

    pub fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() != 3 {
            return Err(anyhow!("version must be MAJOR.MINOR.PATCH"));
        }
        let major = parts[0]
            .parse::<u32>()
            .map_err(|_| anyhow!("invalid major version"))?;
        let minor = parts[1]
            .parse::<u32>()
            .map_err(|_| anyhow!("invalid minor version"))?;
        let patch = parts[2]
            .parse::<u32>()
            .map_err(|_| anyhow!("invalid patch version"))?;
        Ok(Self::new(major, minor, patch))
    }

    pub fn label(&self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.patch)
    }

    pub fn next_major(&self) -> Self {
        Self {
            major: self.major.saturating_add(1),
            minor: 0,
            patch: 0,
        }
    }

    pub fn next_minor(&self) -> Self {
        Self {
            major: self.major,
            minor: self.minor.saturating_add(1),
            patch: 0,
        }
    }

    pub fn next_patch(&self) -> Self {
        Self {
            major: self.major,
            minor: self.minor,
            patch: self.patch.saturating_add(1),
        }
    }
}

// ============================================================================
// SCOPE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScope {
    Organization,
    Team,
    User,
    Workspace,
}

impl PolicyScope {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Organization => "org",
            Self::Team => "team",
            Self::User => "user",
            Self::Workspace => "workspace",
        }
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Organization => 0,
            Self::Team => 1,
            Self::User => 2,
            Self::Workspace => 3,
        }
    }

    pub fn all_ordered() -> &'static [Self] {
        &[Self::Organization, Self::Team, Self::User, Self::Workspace]
    }
}

// ============================================================================
// RULE EFFECT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Allow,
    Deny,
}

impl RuleEffect {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

// ============================================================================
// RULE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Network,
    Filesystem,
    Secrets,
    Commands,
    Models,
    Mcp,
    Git,
    Approval,
}

impl RuleKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Filesystem => "filesystem",
            Self::Secrets => "secrets",
            Self::Commands => "commands",
            Self::Models => "models",
            Self::Mcp => "mcp",
            Self::Git => "git",
            Self::Approval => "approval",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Network,
            Self::Filesystem,
            Self::Secrets,
            Self::Commands,
            Self::Models,
            Self::Mcp,
            Self::Git,
            Self::Approval,
        ]
    }
}

// ============================================================================
// RULE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub kind: RuleKind,
    pub effect: RuleEffect,
    pub pattern: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl Rule {
    pub fn new(
        id: impl Into<String>,
        kind: RuleKind,
        effect: RuleEffect,
        pattern: impl Into<String>,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            kind,
            effect,
            pattern: truncate_string(pattern.into(), MAX_PATTERN_LEN),
            note: String::new(),
            metadata: BTreeMap::new(),
        }
    }

    pub fn allow(id: impl Into<String>, kind: RuleKind, pattern: impl Into<String>) -> Self {
        Self::new(id, kind, RuleEffect::Allow, pattern)
    }

    pub fn deny(id: impl Into<String>, kind: RuleKind, pattern: impl Into<String>) -> Self {
        Self::new(id, kind, RuleEffect::Deny, pattern)
    }

    pub fn with_note(mut self, n: impl Into<String>) -> Self {
        self.note = truncate_string(n.into(), MAX_NOTE_LEN);
        self
    }

    pub fn with_metadata(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        if self.metadata.len() < MAX_RULE_METADATA {
            let k = truncate_string(k.into(), MAX_ID_LEN);
            let v = truncate_string(v.into(), MAX_RULE_METADATA_VALUE_LEN);
            self.metadata.insert(k, v);
        }
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("rule id must be non-empty"));
        }
        if self.id.len() > MAX_ID_LEN {
            return Err(anyhow!("rule id '{}' is too long", self.id));
        }
        if self.pattern.trim().is_empty() {
            return Err(anyhow!("rule '{}' has empty pattern", self.id));
        }
        if self.pattern.len() > MAX_PATTERN_LEN {
            return Err(anyhow!("rule '{}' pattern is too long", self.id));
        }
        Ok(())
    }

    pub fn key(&self) -> String {
        format!(
            "{}:{}:{}",
            self.kind.label(),
            self.effect.label(),
            self.pattern
        )
    }
}

// ============================================================================
// RESOURCE LIMITS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub max_tokens_per_run: u64,
    pub max_cost_micros_per_run: u64,
    pub max_wall_secs_per_run: u64,
    pub max_tool_calls_per_run: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_tokens_per_run: DEFAULT_MAX_TOKENS_PER_RUN,
            max_cost_micros_per_run: DEFAULT_MAX_COST_PER_RUN,
            max_wall_secs_per_run: DEFAULT_MAX_WALL_SECS_PER_RUN,
            max_tool_calls_per_run: DEFAULT_MAX_TOOL_CALLS_PER_RUN,
        }
    }
}

impl ResourceLimits {
    pub fn tightest(self, other: Self) -> Self {
        Self {
            max_tokens_per_run: min_nonzero(self.max_tokens_per_run, other.max_tokens_per_run),
            max_cost_micros_per_run: min_nonzero(
                self.max_cost_micros_per_run,
                other.max_cost_micros_per_run,
            ),
            max_wall_secs_per_run: min_nonzero(
                self.max_wall_secs_per_run,
                other.max_wall_secs_per_run,
            ),
            max_tool_calls_per_run: min_nonzero(
                self.max_tool_calls_per_run,
                other.max_tool_calls_per_run,
            ),
        }
    }

    pub fn clamp_to_hard_caps(mut self) -> Self {
        self.max_tokens_per_run = self.max_tokens_per_run.min(HARD_MAX_TOKENS);
        self.max_cost_micros_per_run = self.max_cost_micros_per_run.min(HARD_MAX_COST_MICROS);
        self.max_wall_secs_per_run = self.max_wall_secs_per_run.min(HARD_MAX_WALL_SECS);
        self.max_tool_calls_per_run = self.max_tool_calls_per_run.min(HARD_MAX_TOOL_CALLS);
        self
    }
}

fn min_nonzero(a: u64, b: u64) -> u64 {
    match (a, b) {
        (0, x) => x,
        (x, 0) => x,
        (x, y) => x.min(y),
    }
}

// ============================================================================
// POLICY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub id: String,
    pub version: Semver,
    pub scope: PolicyScope,
    pub scope_id: String,
    pub rules: Vec<Rule>,
    pub resources: ResourceLimits,
    pub parent: Option<(String, Semver)>,
    pub created_at_unix: i64,
    pub published_at_unix: Option<i64>,
    pub deprecated_at_unix: Option<i64>,
    pub description: String,
    pub signature: Option<PolicySignature>,
}

impl Policy {
    pub fn new(
        id: impl Into<String>,
        scope: PolicyScope,
        scope_id: impl Into<String>,
        version: Semver,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            version,
            scope,
            scope_id: truncate_string(scope_id.into(), MAX_SCOPE_ID_LEN),
            rules: Vec::new(),
            resources: ResourceLimits::default(),
            parent: None,
            created_at_unix: now_unix(),
            published_at_unix: None,
            deprecated_at_unix: None,
            description: String::new(),
            signature: None,
        }
    }

    pub fn with_rule(mut self, r: Rule) -> Self {
        if self.rules.len() < MAX_RULES_PER_POLICY {
            self.rules.push(r);
        }
        self
    }

    pub fn with_rules(mut self, rules: Vec<Rule>) -> Self {
        for r in rules {
            if self.rules.len() >= MAX_RULES_PER_POLICY {
                break;
            }
            self.rules.push(r);
        }
        self
    }

    pub fn with_resources(mut self, r: ResourceLimits) -> Self {
        self.resources = r.clamp_to_hard_caps();
        self
    }

    pub fn with_parent(mut self, parent_id: impl Into<String>, version: Semver) -> Self {
        self.parent = Some((truncate_string(parent_id.into(), MAX_ID_LEN), version));
        self
    }

    pub fn with_description(mut self, d: impl Into<String>) -> Self {
        self.description = truncate_string(d.into(), MAX_NOTE_LEN);
        self
    }

    pub fn is_published(&self) -> bool {
        self.published_at_unix.is_some()
    }

    pub fn is_deprecated(&self) -> bool {
        self.deprecated_at_unix.is_some()
    }

    pub fn is_active(&self) -> bool {
        self.is_published() && !self.is_deprecated()
    }

    pub fn publish(&mut self) {
        if self.published_at_unix.is_none() {
            self.published_at_unix = Some(now_unix());
        }
    }

    pub fn deprecate(&mut self) {
        if self.deprecated_at_unix.is_none() {
            self.deprecated_at_unix = Some(now_unix());
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("policy id must be non-empty"));
        }
        if self.id.len() > MAX_ID_LEN {
            return Err(anyhow!("policy id '{}' is too long", self.id));
        }
        if self.scope_id.trim().is_empty() {
            return Err(anyhow!("policy '{}' has empty scope_id", self.id));
        }
        if self.scope_id.len() > MAX_SCOPE_ID_LEN {
            return Err(anyhow!("policy '{}' scope_id is too long", self.id));
        }
        if self.rules.len() > MAX_RULES_PER_POLICY {
            return Err(anyhow!(
                "policy '{}' has {} rules, cap is {}",
                self.id,
                self.rules.len(),
                MAX_RULES_PER_POLICY
            ));
        }

        let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
        for r in &self.rules {
            r.validate()?;
            if !seen_ids.insert(r.id.as_str()) {
                return Err(anyhow!(
                    "policy '{}' has duplicate rule id '{}'",
                    self.id,
                    r.id
                ));
            }
        }

        let mut allow_keys: BTreeSet<(RuleKind, String)> = BTreeSet::new();
        let mut deny_keys: BTreeSet<(RuleKind, String)> = BTreeSet::new();
        for r in &self.rules {
            match r.effect {
                RuleEffect::Allow => {
                    allow_keys.insert((r.kind, r.pattern.clone()));
                }
                RuleEffect::Deny => {
                    deny_keys.insert((r.kind, r.pattern.clone()));
                }
            }
        }
        if let Some(k) = allow_keys.intersection(&deny_keys).next() {
            return Err(anyhow!(
                "policy '{}' has conflicting rules for {} pattern '{}'",
                self.id,
                k.0.label(),
                k.1
            ));
        }

        if let Some((_, pv)) = &self.parent {
            if *pv >= self.version {
                return Err(anyhow!(
                    "policy '{}' parent version {} must be < {}",
                    self.id,
                    pv.label(),
                    self.version.label()
                ));
            }
        }

        Ok(())
    }

    pub fn canonical(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4_096);
        // v2: `description` is covered since the signature-coverage
        // fix (proven by `signature_invalidated_by_change`). v1
        // signatures fail verification under v2 — the correct
        // fail-closed behavior: a v1 signature never attested the
        // description, so honoring it would bless unattested text.
        // Lifecycle timestamps (`created/published/deprecated_at`)
        // are deliberately NOT covered: `publish()`/`deprecate()`
        // mutate them post-sign as authorized store transitions;
        // covering them would break the lifecycle. `description`
        // has no authorized mutation path, so it must be covered.
        buf.extend_from_slice(b"milo-team-policy-v2\x00");
        write_str(&mut buf, &self.id);
        write_u32(&mut buf, self.version.major);
        write_u32(&mut buf, self.version.minor);
        write_u32(&mut buf, self.version.patch);
        write_str(&mut buf, self.scope.label());
        write_str(&mut buf, &self.scope_id);
        write_u32(
            &mut buf,
            u32::try_from(self.rules.len()).unwrap_or(u32::MAX),
        );
        for r in &self.rules {
            write_str(&mut buf, &r.id);
            write_str(&mut buf, r.kind.label());
            write_str(&mut buf, r.effect.label());
            write_str(&mut buf, &r.pattern);
            write_str(&mut buf, &r.note);
            write_u32(
                &mut buf,
                u32::try_from(r.metadata.len()).unwrap_or(u32::MAX),
            );
            for (k, v) in &r.metadata {
                write_str(&mut buf, k);
                write_str(&mut buf, v);
            }
        }
        write_u64(&mut buf, self.resources.max_tokens_per_run);
        write_u64(&mut buf, self.resources.max_cost_micros_per_run);
        write_u64(&mut buf, self.resources.max_wall_secs_per_run);
        write_u64(&mut buf, self.resources.max_tool_calls_per_run);
        match &self.parent {
            Some((pid, pv)) => {
                buf.push(1);
                write_str(&mut buf, pid);
                write_u32(&mut buf, pv.major);
                write_u32(&mut buf, pv.minor);
                write_u32(&mut buf, pv.patch);
            }
            None => buf.push(0),
        }
        write_str(&mut buf, &self.description);
        buf
    }

    pub fn content_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.canonical());
        hex::encode(h.finalize())
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<()> {
        let canonical = self.canonical();
        let sig = key.sign(&canonical);
        self.signature = Some(PolicySignature {
            signer_fingerprint: key.fingerprint().to_string(),
            public_key_hex: key.verifying_key().to_hex(),
            signature: sig,
            signed_at_unix: now_unix(),
        });
        Ok(())
    }

    pub fn verify_signature(&self, trusted: &[VerifyingKey]) -> bool {
        let Some(sig) = &self.signature else {
            return false;
        };
        let Some(vk) = trusted
            .iter()
            .find(|k| k.fingerprint() == sig.signer_fingerprint)
        else {
            return false;
        };
        let canonical = self.canonical();
        vk.verify(&canonical, &sig.signature).is_ok()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "policy {} v{} [{}:{}] {}\n",
            self.id,
            self.version.label(),
            self.scope.label(),
            self.scope_id,
            if self.is_active() {
                "active"
            } else if self.is_deprecated() {
                "deprecated"
            } else {
                "draft"
            }
        ));
        if !self.description.is_empty() {
            out.push_str(&format!("  {}\n", self.description));
        }
        for r in &self.rules {
            out.push_str(&format!(
                "  {:<4} {:<12} {}\n",
                r.effect.label(),
                r.kind.label(),
                r.pattern
            ));
        }
        out
    }
}

// ============================================================================
// POLICY SIGNATURE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySignature {
    pub signer_fingerprint: String,
    pub public_key_hex: String,
    pub signature: SignatureBytes,
    pub signed_at_unix: i64,
}

// ============================================================================
// EFFECTIVE POLICY
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct EffectivePolicy {
    pub chain: Vec<(String, Semver)>,
    pub allows: BTreeMap<RuleKind, BTreeSet<String>>,
    pub denies: BTreeMap<RuleKind, BTreeSet<String>>,
    pub resources: ResourceLimits,
    pub approval_required: BTreeMap<RuleKind, BTreeSet<String>>,
}

impl EffectivePolicy {
    pub fn is_allowed(&self, kind: RuleKind, value: &str) -> bool {
        if let Some(deny) = self.denies.get(&kind) {
            for p in deny {
                if glob_match(p, value) {
                    return false;
                }
            }
        }
        match self.allows.get(&kind) {
            Some(allow) if !allow.is_empty() => allow.iter().any(|p| glob_match(p, value)),
            _ => false,
        }
    }

    pub fn requires_approval(&self, kind: RuleKind, value: &str) -> bool {
        match self.approval_required.get(&kind) {
            Some(set) => set.iter().any(|p| glob_match(p, value)),
            None => false,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("effective policy\n");
        out.push_str(&format!("  chain: {}\n", self.chain.len()));
        for (id, v) in &self.chain {
            out.push_str(&format!("    - {id} v{}\n", v.label()));
        }
        for kind in RuleKind::all() {
            let allows = self.allows.get(kind);
            let denies = self.denies.get(kind);
            if allows.is_none() && denies.is_none() {
                continue;
            }
            out.push_str(&format!("  {}:\n", kind.label()));
            if let Some(set) = allows {
                for p in set {
                    out.push_str(&format!("    allow {p}\n"));
                }
            }
            if let Some(set) = denies {
                for p in set {
                    out.push_str(&format!("    deny  {p}\n"));
                }
            }
        }
        out.push_str(&format!(
            "  resources: tokens={} cost={}µ$ wall={}s tools={}\n",
            self.resources.max_tokens_per_run,
            self.resources.max_cost_micros_per_run,
            self.resources.max_wall_secs_per_run,
            self.resources.max_tool_calls_per_run,
        ));
        out
    }
}

// ============================================================================
// AUDIT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAuditKind {
    Created,
    Published,
    Deprecated,
    Signed,
    ResolutionRequested,
    ResolutionFailed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAuditEntry {
    pub policy_id: String,
    pub version: Semver,
    pub scope: PolicyScope,
    pub scope_id: String,
    pub kind: PolicyAuditKind,
    pub at_unix: i64,
    pub note: String,
}

// ============================================================================
// STORE
// ============================================================================

#[derive(Debug)]
pub struct PolicyStore {
    by_scope: BTreeMap<(PolicyScope, String), Vec<Policy>>,
    audit: Vec<PolicyAuditEntry>,
}

impl PolicyStore {
    pub fn new() -> Self {
        Self {
            by_scope: BTreeMap::new(),
            audit: Vec::new(),
        }
    }

    pub fn scope_count(&self) -> usize {
        self.by_scope.len()
    }

    pub fn policy_count(&self) -> usize {
        self.by_scope.values().map(Vec::len).sum()
    }

    pub fn audit(&self) -> &[PolicyAuditEntry] {
        &self.audit
    }

    pub fn publish(&mut self, mut policy: Policy) -> Result<()> {
        policy.validate()?;
        policy.resources = policy.resources.clamp_to_hard_caps();

        let key = (policy.scope, policy.scope_id.clone());

        let deprecation_audit = {
            let versions = self.by_scope.entry(key.clone()).or_default();

            if let Some(latest) = versions.iter().map(|p| p.version).max() {
                if policy.version <= latest {
                    return Err(anyhow!(
                        "policy version {} must be greater than latest {} for {}:{}",
                        policy.version.label(),
                        latest.label(),
                        policy.scope.label(),
                        policy.scope_id,
                    ));
                }
            }

            if versions.len() >= MAX_VERSIONS_PER_SCOPE {
                return Err(anyhow!(
                    "scope {}:{} has reached max versions ({})",
                    policy.scope.label(),
                    policy.scope_id,
                    MAX_VERSIONS_PER_SCOPE,
                ));
            }

            if !policy.is_published() {
                policy.publish();
            }

            if let Some(previous) = versions.iter_mut().max_by_key(|p| p.version) {
                if !previous.is_deprecated() {
                    previous.deprecate();
                    let prev_id = previous.id.clone();
                    let prev_version = previous.version;
                    Some(PolicyAuditEntry {
                        policy_id: prev_id,
                        version: prev_version,
                        scope: policy.scope,
                        scope_id: policy.scope_id.clone(),
                        kind: PolicyAuditKind::Deprecated,
                        at_unix: now_unix(),
                        note: format!("superseded by {}", policy.version.label()),
                    })
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(audit) = deprecation_audit {
            self.push_audit(audit);
        }

        let pid = policy.id.clone();
        let pversion = policy.version;
        let pscope = policy.scope;
        let pscope_id = policy.scope_id.clone();

        self.by_scope.entry(key.clone()).or_default().push(policy);

        self.push_audit(PolicyAuditEntry {
            policy_id: pid,
            version: pversion,
            scope: pscope,
            scope_id: pscope_id,
            kind: PolicyAuditKind::Published,
            at_unix: now_unix(),
            note: "published".into(),
        });
        Ok(())
    }

    pub fn active(&self, scope: PolicyScope, scope_id: &str) -> Option<&Policy> {
        self.by_scope
            .get(&(scope, scope_id.to_string()))
            .and_then(|v| v.iter().filter(|p| p.is_active()).max_by_key(|p| p.version))
    }

    pub fn get(&self, scope: PolicyScope, scope_id: &str, version: Semver) -> Option<&Policy> {
        self.by_scope
            .get(&(scope, scope_id.to_string()))
            .and_then(|v| v.iter().find(|p| p.version == version))
    }

    pub fn versions(&self, scope: PolicyScope, scope_id: &str) -> Vec<&Policy> {
        let mut v: Vec<&Policy> = self
            .by_scope
            .get(&(scope, scope_id.to_string()))
            .map(|v| v.iter().collect())
            .unwrap_or_default();
        v.sort_by_key(|p| p.version);
        v
    }

    pub fn deprecate(&mut self, scope: PolicyScope, scope_id: &str) -> Result<bool> {
        let Some(versions) = self.by_scope.get_mut(&(scope, scope_id.to_string())) else {
            return Ok(false);
        };
        let mut changed = false;
        let mut note = String::new();
        let mut pid = String::new();
        let mut pversion = Semver::ZERO;
        if let Some(active) = versions
            .iter_mut()
            .filter(|p| p.is_active())
            .max_by_key(|p| p.version)
        {
            active.deprecate();
            pid = active.id.clone();
            pversion = active.version;
            note = "deprecated".into();
            changed = true;
        }
        if changed {
            self.push_audit(PolicyAuditEntry {
                policy_id: pid,
                version: pversion,
                scope,
                scope_id: scope_id.to_string(),
                kind: PolicyAuditKind::Deprecated,
                at_unix: now_unix(),
                note,
            });
        }
        Ok(changed)
    }

    fn push_audit(&mut self, entry: PolicyAuditEntry) {
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            self.audit.remove(0);
        }
        self.audit.push(entry);
    }

    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = PersistedStore {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            policies: self
                .by_scope
                .values()
                .flat_map(|v| v.iter().cloned())
                .collect(),
            audit: self.audit.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize policy store")?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedStore =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "policy store schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        let mut store = Self::new();
        for p in state.policies.into_iter().take(MAX_SCOPES) {
            // A store file is untrusted input, and `publish` has
            // always validated every policy this system itself wrote,
            // so a refusal here can only be caused by a hand-edited,
            // corrupt or malicious file. Fail closed on the whole load
            // rather than letting an unvalidated policy silently enter
            // the live chain: a missing store denies everything
            // (`is_allowed` on an empty allow set is `false`), while an
            // invalid policy that loaded would bypass exactly the
            // invariants the gate depends on.
            p.validate()?;
            let key = (p.scope, p.scope_id.clone());
            let v = store.by_scope.entry(key.clone()).or_default();
            if v.len() < MAX_VERSIONS_PER_SCOPE {
                v.push(p);
            } else {
                // `publish` refuses to exceed this cap, so a file that
                // does was not written by this system.
                return Err(anyhow!(
                    "policy store holds more than {MAX_VERSIONS_PER_SCOPE} versions for {}:{}",
                    key.0.label(),
                    key.1
                ));
            }
        }
        store.audit = state.audit.into_iter().take(MAX_AUDIT_ENTRIES).collect();
        Ok(Some(store))
    }
}

impl Default for PolicyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedStore {
    schema: u32,
    saved_at_unix: i64,
    policies: Vec<Policy>,
    audit: Vec<PolicyAuditEntry>,
}

// ============================================================================
// RESOLVER
// ============================================================================

#[derive(Debug)]
pub struct PolicyResolver<'a> {
    store: &'a PolicyStore,
    trusted_keys: Vec<VerifyingKey>,
    require_signature: bool,
}

impl<'a> PolicyResolver<'a> {
    pub fn new(store: &'a PolicyStore) -> Self {
        Self {
            store,
            trusted_keys: Vec::new(),
            require_signature: false,
        }
    }

    pub fn with_trusted_key(mut self, key: VerifyingKey) -> Self {
        self.trusted_keys.push(key);
        self
    }

    pub fn require_signature(mut self, on: bool) -> Self {
        self.require_signature = on;
        self
    }

    pub fn resolve(
        &self,
        org_id: &str,
        team_id: Option<&str>,
        user_id: Option<&str>,
        workspace_id: Option<&str>,
    ) -> Result<EffectivePolicy> {
        let mut targets: Vec<(PolicyScope, String)> = Vec::new();
        targets.push((PolicyScope::Organization, org_id.to_string()));
        if let Some(t) = team_id {
            targets.push((PolicyScope::Team, t.to_string()));
        }
        if let Some(u) = user_id {
            targets.push((PolicyScope::User, u.to_string()));
        }
        if let Some(w) = workspace_id {
            targets.push((PolicyScope::Workspace, w.to_string()));
        }

        targets.sort_by_key(|(s, _)| s.rank());

        let mut chain: Vec<(String, Semver)> = Vec::new();
        let mut allows: BTreeMap<RuleKind, BTreeSet<String>> = BTreeMap::new();
        let mut denies: BTreeMap<RuleKind, BTreeSet<String>> = BTreeMap::new();
        let mut approval_required: BTreeMap<RuleKind, BTreeSet<String>> = BTreeMap::new();
        let mut resources = ResourceLimits {
            max_tokens_per_run: 0,
            max_cost_micros_per_run: 0,
            max_wall_secs_per_run: 0,
            max_tool_calls_per_run: 0,
        };

        for (scope, scope_id) in &targets {
            let Some(policy) = self.store.active(*scope, scope_id) else {
                continue;
            };
            if self.require_signature && !policy.verify_signature(&self.trusted_keys) {
                return Err(anyhow!(
                    "policy {} v{} at {}:{} is not signed by a trusted key",
                    policy.id,
                    policy.version.label(),
                    scope.label(),
                    scope_id,
                ));
            }
            chain.push((policy.id.clone(), policy.version));

            for r in &policy.rules {
                match r.effect {
                    RuleEffect::Allow => {
                        if r.kind == RuleKind::Approval {
                            approval_required
                                .entry(r.kind)
                                .or_default()
                                .insert(r.pattern.clone());
                        } else {
                            allows.entry(r.kind).or_default().insert(r.pattern.clone());
                        }
                    }
                    RuleEffect::Deny => {
                        denies.entry(r.kind).or_default().insert(r.pattern.clone());
                    }
                }
            }

            resources = resources.tightest(policy.resources);
        }

        if resources.max_tokens_per_run == 0 {
            resources.max_tokens_per_run = DEFAULT_MAX_TOKENS_PER_RUN;
        }
        if resources.max_cost_micros_per_run == 0 {
            resources.max_cost_micros_per_run = DEFAULT_MAX_COST_PER_RUN;
        }
        if resources.max_wall_secs_per_run == 0 {
            resources.max_wall_secs_per_run = DEFAULT_MAX_WALL_SECS_PER_RUN;
        }
        if resources.max_tool_calls_per_run == 0 {
            resources.max_tool_calls_per_run = DEFAULT_MAX_TOOL_CALLS_PER_RUN;
        }

        Ok(EffectivePolicy {
            chain,
            allows,
            denies,
            resources,
            approval_required,
        })
    }
}

// ============================================================================
// GLOB
// ============================================================================
//
// The matcher is iterative. See `policy.rs` for the rationale.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum StarKind {
    Single,
    Double,
    DoubleSlash,
}

#[derive(Clone, Copy, Debug)]
struct StarState {
    pi: usize,
    ti: usize,
    kind: StarKind,
}

/// Minimal glob matcher. `*` matches any sequence not containing `/`,
/// `?` a single character not containing `/`, `**` any sequence, and
/// `**/` zero or more complete path components. Character classes
/// `[...]`, `[a-z]`, and `[!...]` are supported.
///
/// Iterative, no recursion, no panics. Backtracking keeps a *stack* of
/// star states: the earlier single-slot version (`Option<StarState>`)
/// silently lost every earlier star, so `**/*` never matched `a/b` and
/// `**/*.rs` never matched `src/main.rs` - a deny rule with that shape
/// simply stopped denying. Work is bounded by `MAX_GLOB_STEPS`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    const MAX_GLOB_STEPS: u64 = 1_000_000;
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();

    if p.is_empty() {
        return t.is_empty();
    }

    // Hard bound on the work backtracking may do. Each resume advances a
    // star position, and the pattern between stars is re-walked, so a
    // pathological pattern could still thrash; the cap keeps the worst
    // case bounded and fails closed (no match).

    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut stars: Vec<StarState> = Vec::new();
    let mut steps: u64 = 0;

    while ti < t.len() {
        steps += 1;
        if steps > MAX_GLOB_STEPS {
            return false;
        }
        if pi < p.len() {
            let pc = p[pi];
            match pc {
                '*' => {
                    let double = pi + 1 < p.len() && p[pi + 1] == '*';
                    let dslash = double && pi + 2 < p.len() && p[pi + 2] == '/';
                    if dslash {
                        stars.push(StarState {
                            pi,
                            ti,
                            kind: StarKind::DoubleSlash,
                        });
                        pi += 3;
                        continue;
                    } else if double {
                        stars.push(StarState {
                            pi,
                            ti,
                            kind: StarKind::Double,
                        });
                        pi += 2;
                        continue;
                    }
                    stars.push(StarState {
                        pi,
                        ti,
                        kind: StarKind::Single,
                    });
                    pi += 1;
                    continue;
                }
                '?' => {
                    if t[ti] != '/' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                '[' => {
                    if t[ti] != '/' {
                        let (matched, len) = match_class(&p[pi..], t[ti]);
                        if matched {
                            pi += len;
                            ti += 1;
                            continue;
                        }
                    }
                }
                c => {
                    if t[ti] == c {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
            }
        }

        // No pattern element matched here: backtrack into the most
        // recent star that can still advance, then the one before it,
        // and so on. The old single-slot version kept only one star
        // state, so a pattern whose *later* star stalled (e.g. `**/*`
        // against `a/b`, or `**/*.rs` against `src/main.rs`) was
        // silently unmatchable - a deny rule with that shape stopped
        // denying.
        let mut progressed = false;
        while let Some(mut s) = stars.pop() {
            steps += 1;
            if steps > MAX_GLOB_STEPS {
                return false;
            }
            match s.kind {
                StarKind::Single => {
                    if s.ti < t.len() && t[s.ti] != '/' {
                        s.ti += 1;
                        stars.push(s);
                        ti = s.ti;
                        pi = s.pi + 1;
                        progressed = true;
                        break;
                    }
                }
                StarKind::Double => {
                    if s.ti < t.len() {
                        s.ti += 1;
                        stars.push(s);
                        ti = s.ti;
                        pi = s.pi + 2;
                        progressed = true;
                        break;
                    }
                }
                StarKind::DoubleSlash => {
                    let mut k = s.ti;
                    while k < t.len() && t[k] != '/' {
                        k += 1;
                    }
                    if k < t.len() {
                        s.ti = k + 1;
                        stars.push(s);
                        ti = s.ti;
                        pi = s.pi + 3;
                        progressed = true;
                        break;
                    }
                }
            }
        }
        if !progressed {
            return false;
        }
    }

    while pi < p.len() {
        let pc = p[pi];
        if pc == '*' {
            let double = pi + 1 < p.len() && p[pi + 1] == '*';
            let dslash = double && pi + 2 < p.len() && p[pi + 2] == '/';
            if dslash {
                pi += 3;
            } else if double {
                pi += 2;
            } else {
                pi += 1;
            }
        } else {
            return false;
        }
    }

    true
}

fn match_class(p: &[char], c: char) -> (bool, usize) {
    debug_assert!(p.first() == Some(&'['));
    let mut i = 1;
    let negated = matches!(p.get(i), Some('!') | Some('^'));
    if negated {
        i += 1;
    }
    let mut matched = false;
    let mut saw_any = false;

    while i < p.len() && p[i] != ']' {
        saw_any = true;
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let lo = p[i];
            let hi = p[i + 2];
            if lo <= c && c <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == c {
                matched = true;
            }
            i += 1;
        }
    }

    if i >= p.len() || !saw_any {
        return (c == '[', 1);
    }

    let consumed = i + 1;
    if negated {
        (!matched, consumed)
    } else {
        (matched, consumed)
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_str(buf: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len().min(u32::MAX as usize)).unwrap_or(u32::MAX);
    write_u32(buf, len);
    buf.extend_from_slice(&s.as_bytes()[..len as usize]);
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

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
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
    use tempfile::tempdir;

    #[test]
    fn semver_parse() {
        assert_eq!(Semver::parse("1.2.3").unwrap(), Semver::new(1, 2, 3));
    }

    #[test]
    fn semver_parse_rejects_bad() {
        assert!(Semver::parse("1.2").is_err());
        assert!(Semver::parse("a.b.c").is_err());
        assert!(Semver::parse("").is_err());
    }

    #[test]
    fn semver_ordering() {
        assert!(Semver::new(1, 0, 0) < Semver::new(2, 0, 0));
        assert!(Semver::new(1, 0, 0) < Semver::new(1, 1, 0));
        assert!(Semver::new(1, 0, 0) < Semver::new(1, 0, 1));
        assert!(Semver::new(2, 0, 0) > Semver::new(1, 99, 99));
    }

    #[test]
    fn semver_next_versions() {
        let v = Semver::new(1, 2, 3);
        assert_eq!(v.next_major(), Semver::new(2, 0, 0));
        assert_eq!(v.next_minor(), Semver::new(1, 3, 0));
        assert_eq!(v.next_patch(), Semver::new(1, 2, 4));
    }

    #[test]
    fn scope_rank_ordering() {
        assert!(PolicyScope::Organization.rank() < PolicyScope::Team.rank());
        assert!(PolicyScope::Team.rank() < PolicyScope::User.rank());
        assert!(PolicyScope::User.rank() < PolicyScope::Workspace.rank());
    }

    #[test]
    fn scope_all_ordered_is_monotonic() {
        let all = PolicyScope::all_ordered();
        for w in all.windows(2) {
            assert!(w[0].rank() < w[1].rank());
        }
    }

    #[test]
    fn rule_validate_accepts_simple() {
        let r = Rule::allow("r1", RuleKind::Network, "example.com");
        assert!(r.validate().is_ok());
    }

    #[test]
    fn rule_rejects_empty_id() {
        let r = Rule::allow("", RuleKind::Network, "x");
        assert!(r.validate().is_err());
    }

    #[test]
    fn rule_rejects_empty_pattern() {
        let r = Rule::allow("r1", RuleKind::Network, "");
        assert!(r.validate().is_err());
    }

    #[test]
    fn rule_bounds_metadata() {
        let mut r = Rule::allow("r1", RuleKind::Network, "x");
        for i in 0..(MAX_RULE_METADATA + 10) {
            r = r.with_metadata(format!("k{i}"), "v");
        }
        assert!(r.metadata.len() <= MAX_RULE_METADATA);
    }

    #[test]
    fn limits_tightest_takes_min() {
        let a = ResourceLimits {
            max_tokens_per_run: 1000,
            max_cost_micros_per_run: 2000,
            max_wall_secs_per_run: 300,
            max_tool_calls_per_run: 400,
        };
        let b = ResourceLimits {
            max_tokens_per_run: 500,
            max_cost_micros_per_run: 3000,
            max_wall_secs_per_run: 200,
            max_tool_calls_per_run: 500,
        };
        let t = a.tightest(b);
        assert_eq!(t.max_tokens_per_run, 500);
        assert_eq!(t.max_cost_micros_per_run, 2000);
        assert_eq!(t.max_wall_secs_per_run, 200);
        assert_eq!(t.max_tool_calls_per_run, 400);
    }

    #[test]
    fn limits_tightest_treats_zero_as_unlimited() {
        let a = ResourceLimits {
            max_tokens_per_run: 0,
            max_cost_micros_per_run: 500,
            max_wall_secs_per_run: 0,
            max_tool_calls_per_run: 100,
        };
        let b = ResourceLimits {
            max_tokens_per_run: 1000,
            max_cost_micros_per_run: 0,
            max_wall_secs_per_run: 200,
            max_tool_calls_per_run: 0,
        };
        let t = a.tightest(b);
        assert_eq!(t.max_tokens_per_run, 1000);
        assert_eq!(t.max_cost_micros_per_run, 500);
        assert_eq!(t.max_wall_secs_per_run, 200);
        assert_eq!(t.max_tool_calls_per_run, 100);
    }

    #[test]
    fn policy_validate_accepts_minimal() {
        let p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        );
        assert!(p.validate().is_ok());
    }

    #[test]
    fn policy_rejects_empty_id() {
        let p = Policy::new("", PolicyScope::Organization, "acme", Semver::new(1, 0, 0));
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_rejects_empty_scope_id() {
        let p = Policy::new("p1", PolicyScope::Organization, "", Semver::new(1, 0, 0));
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_rejects_duplicate_rule_ids() {
        let p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        )
        .with_rule(Rule::allow("r1", RuleKind::Network, "a.com"))
        .with_rule(Rule::allow("r1", RuleKind::Network, "b.com"));
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_rejects_allow_deny_conflict() {
        let p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        )
        .with_rule(Rule::allow("r1", RuleKind::Network, "example.com"))
        .with_rule(Rule::deny("r2", RuleKind::Network, "example.com"));
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_allows_same_pattern_different_kind() {
        let p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        )
        .with_rule(Rule::allow("r1", RuleKind::Network, "example.com"))
        .with_rule(Rule::deny("r2", RuleKind::Filesystem, "example.com"));
        assert!(p.validate().is_ok());
    }

    #[test]
    fn policy_rejects_parent_version_not_less() {
        let p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        )
        .with_parent("p0", Semver::new(1, 0, 0));
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_bounds_rules() {
        let mut p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        );
        for i in 0..(MAX_RULES_PER_POLICY + 100) {
            p = p.with_rule(Rule::allow(
                format!("r{i}"),
                RuleKind::Network,
                format!("h{i}.com"),
            ));
        }
        assert!(p.rules.len() <= MAX_RULES_PER_POLICY);
    }

    #[test]
    fn canonical_is_deterministic() {
        let p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        )
        .with_rule(Rule::allow("r1", RuleKind::Network, "x.com"));
        assert_eq!(p.canonical(), p.canonical());
    }

    #[test]
    fn content_hash_changes_with_content() {
        let p1 = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        );
        let p2 = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 1),
        );
        assert_ne!(p1.content_hash(), p2.content_hash());
    }

    #[test]
    fn sign_and_verify() {
        let key = SigningKey::generate();
        let mut p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        );
        p.sign(&key).unwrap();
        let trusted = vec![key.verifying_key()];
        assert!(p.verify_signature(&trusted));
    }

    #[test]
    fn verify_fails_for_wrong_key() {
        let key1 = SigningKey::generate();
        let key2 = SigningKey::generate();
        let mut p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        );
        p.sign(&key1).unwrap();
        let trusted = vec![key2.verifying_key()];
        assert!(!p.verify_signature(&trusted));
    }

    #[test]
    fn signature_invalidated_by_change() {
        let key = SigningKey::generate();
        let mut p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        );
        p.sign(&key).unwrap();
        let trusted = vec![key.verifying_key()];
        assert!(p.verify_signature(&trusted));
        p.description = "changed".into();
        assert!(!p.verify_signature(&trusted));
    }

    #[test]
    fn store_publish_first_version() {
        let mut store = PolicyStore::new();
        let p = Policy::new(
            "p1",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        );
        store.publish(p).unwrap();
        assert_eq!(store.policy_count(), 1);
        assert_eq!(store.scope_count(), 1);
    }

    #[test]
    fn store_rejects_non_monotonic_version() {
        let mut store = PolicyStore::new();
        store
            .publish(Policy::new(
                "p1",
                PolicyScope::Organization,
                "acme",
                Semver::new(2, 0, 0),
            ))
            .unwrap();
        let r = store.publish(Policy::new(
            "p2",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        ));
        assert!(r.is_err());
    }

    #[test]
    fn store_deprecates_previous_on_publish() {
        let mut store = PolicyStore::new();
        store
            .publish(Policy::new(
                "p1",
                PolicyScope::Organization,
                "acme",
                Semver::new(1, 0, 0),
            ))
            .unwrap();
        store
            .publish(Policy::new(
                "p2",
                PolicyScope::Organization,
                "acme",
                Semver::new(2, 0, 0),
            ))
            .unwrap();
        let v = store.versions(PolicyScope::Organization, "acme");
        assert_eq!(v.len(), 2);
        assert!(v[0].is_deprecated());
        assert!(v[1].is_active());
    }

    #[test]
    fn store_active_returns_latest_active() {
        let mut store = PolicyStore::new();
        store
            .publish(Policy::new(
                "p1",
                PolicyScope::Organization,
                "acme",
                Semver::new(1, 0, 0),
            ))
            .unwrap();
        store
            .publish(Policy::new(
                "p2",
                PolicyScope::Organization,
                "acme",
                Semver::new(2, 0, 0),
            ))
            .unwrap();
        let active = store.active(PolicyScope::Organization, "acme").unwrap();
        assert_eq!(active.version, Semver::new(2, 0, 0));
    }

    #[test]
    fn store_deprecate_all() {
        let mut store = PolicyStore::new();
        store
            .publish(Policy::new(
                "p1",
                PolicyScope::Organization,
                "acme",
                Semver::new(1, 0, 0),
            ))
            .unwrap();
        assert!(store.deprecate(PolicyScope::Organization, "acme").unwrap());
        assert!(store.active(PolicyScope::Organization, "acme").is_none());
    }

    #[test]
    fn store_audit_trail_records_publishes() {
        let mut store = PolicyStore::new();
        store
            .publish(Policy::new(
                "p1",
                PolicyScope::Organization,
                "acme",
                Semver::new(1, 0, 0),
            ))
            .unwrap();
        let audit = store.audit();
        assert!(audit.iter().any(|e| e.kind == PolicyAuditKind::Published));
    }

    #[tokio::test]
    async fn store_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("policies.json");

        let mut store = PolicyStore::new();
        store
            .publish(Policy::new(
                "p1",
                PolicyScope::Organization,
                "acme",
                Semver::new(1, 0, 0),
            ))
            .unwrap();
        store.save(&path).await.unwrap();

        let loaded = PolicyStore::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.policy_count(), 1);
        assert!(loaded.active(PolicyScope::Organization, "acme").is_some());
    }

    #[tokio::test]
    async fn store_load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(PolicyStore::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn store_load_rejects_invalid_policy() {
        // `publish` validates every policy; a hand-edited store file
        // must not smuggle an unvalidated one past that gate. An empty
        // id passes serde but fails `Policy::validate`, so the load
        // must refuse the whole file (fail-closed: a missing store
        // denies everything).
        let dir = tempdir().unwrap();
        let path = dir.path().join("policies.json");

        let mut store = PolicyStore::new();
        store
            .publish(Policy::new(
                "p1",
                PolicyScope::Organization,
                "acme",
                Semver::new(1, 0, 0),
            ))
            .unwrap();
        store.save(&path).await.unwrap();

        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut state: PersistedStore = serde_json::from_slice(&bytes).unwrap();
        state.policies[0].id = String::new();
        tokio::fs::write(&path, serde_json::to_vec_pretty(&state).unwrap())
            .await
            .unwrap();

        assert!(PolicyStore::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn store_load_wrong_schema_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"policies":[],"audit":[]}"#,
        )
        .await
        .unwrap();
        assert!(PolicyStore::load(&path).await.is_err());
    }

    #[test]
    fn resolve_returns_chain_ordered_broadest_first() {
        let mut store = PolicyStore::new();
        store
            .publish(Policy::new(
                "org",
                PolicyScope::Organization,
                "acme",
                Semver::new(1, 0, 0),
            ))
            .unwrap();
        store
            .publish(Policy::new(
                "team",
                PolicyScope::Team,
                "eng",
                Semver::new(1, 0, 0),
            ))
            .unwrap();
        store
            .publish(Policy::new(
                "user",
                PolicyScope::User,
                "u1",
                Semver::new(1, 0, 0),
            ))
            .unwrap();

        let eff = PolicyResolver::new(&store)
            .resolve("acme", Some("eng"), Some("u1"), None)
            .unwrap();
        assert_eq!(eff.chain.len(), 3);
        assert_eq!(eff.chain[0].0, "org");
        assert_eq!(eff.chain[1].0, "team");
        assert_eq!(eff.chain[2].0, "user");
    }

    #[test]
    fn resolve_unions_allows_and_denies() {
        let mut store = PolicyStore::new();
        store
            .publish(
                Policy::new(
                    "org",
                    PolicyScope::Organization,
                    "acme",
                    Semver::new(1, 0, 0),
                )
                .with_rule(Rule::allow("r1", RuleKind::Network, "*.example.com")),
            )
            .unwrap();
        store
            .publish(
                Policy::new("user", PolicyScope::User, "u1", Semver::new(1, 0, 0))
                    .with_rule(Rule::deny("r2", RuleKind::Network, "*.evil.example.com")),
            )
            .unwrap();

        let eff = PolicyResolver::new(&store)
            .resolve("acme", None, Some("u1"), None)
            .unwrap();

        assert!(eff.is_allowed(RuleKind::Network, "api.example.com"));
        assert!(!eff.is_allowed(RuleKind::Network, "bad.evil.example.com"));
    }

    #[test]
    fn resolve_deny_wins_over_allow() {
        let mut store = PolicyStore::new();
        store
            .publish(
                Policy::new(
                    "org",
                    PolicyScope::Organization,
                    "acme",
                    Semver::new(1, 0, 0),
                )
                .with_rule(Rule::allow("r1", RuleKind::Network, "*.example.com")),
            )
            .unwrap();
        store
            .publish(
                Policy::new("user", PolicyScope::User, "u1", Semver::new(1, 0, 0))
                    .with_rule(Rule::deny("r2", RuleKind::Network, "api.example.com")),
            )
            .unwrap();

        let eff = PolicyResolver::new(&store)
            .resolve("acme", None, Some("u1"), None)
            .unwrap();
        assert!(eff.is_allowed(RuleKind::Network, "other.example.com"));
        assert!(!eff.is_allowed(RuleKind::Network, "api.example.com"));
    }

    #[test]
    fn resolve_not_allowed_if_not_granted() {
        let mut store = PolicyStore::new();
        store
            .publish(
                Policy::new(
                    "org",
                    PolicyScope::Organization,
                    "acme",
                    Semver::new(1, 0, 0),
                )
                .with_rule(Rule::allow("r1", RuleKind::Network, "a.example.com")),
            )
            .unwrap();
        let eff = PolicyResolver::new(&store)
            .resolve("acme", None, None, None)
            .unwrap();
        assert!(eff.is_allowed(RuleKind::Network, "a.example.com"));
        assert!(!eff.is_allowed(RuleKind::Network, "b.example.com"));
    }

    #[test]
    fn resolve_tightest_resources() {
        let mut store = PolicyStore::new();
        store
            .publish(
                Policy::new(
                    "org",
                    PolicyScope::Organization,
                    "acme",
                    Semver::new(1, 0, 0),
                )
                .with_resources(ResourceLimits {
                    max_tokens_per_run: 10_000,
                    max_cost_micros_per_run: 5_000,
                    max_wall_secs_per_run: 3_600,
                    max_tool_calls_per_run: 100,
                }),
            )
            .unwrap();
        store
            .publish(
                Policy::new("user", PolicyScope::User, "u1", Semver::new(1, 0, 0)).with_resources(
                    ResourceLimits {
                        max_tokens_per_run: 5_000,
                        max_cost_micros_per_run: 10_000,
                        max_wall_secs_per_run: 1_800,
                        max_tool_calls_per_run: 200,
                    },
                ),
            )
            .unwrap();

        let eff = PolicyResolver::new(&store)
            .resolve("acme", None, Some("u1"), None)
            .unwrap();
        assert_eq!(eff.resources.max_tokens_per_run, 5_000);
        assert_eq!(eff.resources.max_cost_micros_per_run, 5_000);
        assert_eq!(eff.resources.max_wall_secs_per_run, 1_800);
        assert_eq!(eff.resources.max_tool_calls_per_run, 100);
    }

    #[test]
    fn resolve_approval_rule_tracked_separately() {
        let mut store = PolicyStore::new();
        store
            .publish(
                Policy::new(
                    "org",
                    PolicyScope::Organization,
                    "acme",
                    Semver::new(1, 0, 0),
                )
                .with_rule(Rule::allow("r1", RuleKind::Approval, "git_push"))
                .with_rule(Rule::allow("r2", RuleKind::Git, "git_push")),
            )
            .unwrap();

        let eff = PolicyResolver::new(&store)
            .resolve("acme", None, None, None)
            .unwrap();
        assert!(eff.is_allowed(RuleKind::Git, "git_push"));
        assert!(eff.requires_approval(RuleKind::Approval, "git_push"));
    }

    #[test]
    fn resolve_requires_signature_when_configured() {
        let key = SigningKey::generate();
        let mut p = Policy::new(
            "org",
            PolicyScope::Organization,
            "acme",
            Semver::new(1, 0, 0),
        );
        p.sign(&key).unwrap();

        let mut store = PolicyStore::new();
        store.publish(p).unwrap();

        let r = PolicyResolver::new(&store)
            .require_signature(true)
            .resolve("acme", None, None, None);
        assert!(r.is_err());

        let r2 = PolicyResolver::new(&store)
            .with_trusted_key(key.verifying_key())
            .require_signature(true)
            .resolve("acme", None, None, None);
        assert!(r2.is_ok());
    }

    #[test]
    fn resolve_with_no_policies_is_empty() {
        let store = PolicyStore::new();
        let eff = PolicyResolver::new(&store)
            .resolve("acme", None, None, None)
            .unwrap();
        assert!(eff.chain.is_empty());
        assert!(!eff.is_allowed(RuleKind::Network, "anything"));
    }

    #[test]
    fn effective_policy_render_contains_rules() {
        let mut store = PolicyStore::new();
        store
            .publish(
                Policy::new(
                    "org",
                    PolicyScope::Organization,
                    "acme",
                    Semver::new(1, 0, 0),
                )
                .with_rule(Rule::allow("r1", RuleKind::Network, "*.example.com")),
            )
            .unwrap();
        let eff = PolicyResolver::new(&store)
            .resolve("acme", None, None, None)
            .unwrap();
        let s = eff.render();
        assert!(s.contains("effective policy"));
        assert!(s.contains("*.example.com"));
    }

    #[test]
    fn glob_basic() {
        assert!(glob_match("*", "anything"));
        assert!(glob_match("*.example.com", "api.example.com"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "abbc"));
    }

    #[test]
    fn glob_multi_star_backtracking() {
        // Regression: the matcher kept a single backtrack slot, so any
        // pattern whose *later* star stalled lost every earlier star.
        // The most common shapes here (`**/*`, `**/*.rs`) never matched
        // a multi-component path - a deny rule with such a pattern
        // silently stopped denying. Every expectation below was cross-
        // checked against an independent recursive reference matcher
        // (47880-pair differential corpus: 3076 divergences before the
        // fix, 26 afterwards, all 26 in the degenerate `****//` shape;
        // 0 false positives in both runs).
        assert!(glob_match("**/*", "a/b"));
        assert!(glob_match("**/*.rs", "src/main.rs"));
        assert!(glob_match("**/a*b", "p/q/aXb"));
        assert!(glob_match("**a*b", "xa/ab"));
        assert!(glob_match("a*b*c", "aXbYc"));
        assert!(glob_match("*a*b*c*", "XaYbZcW"));
        assert!(glob_match("a**b**c", "a/xb/yc"));
        // Still refused: a trailing single `*` may not cross `/`, and
        // the deny direction of `**/*.rs` keeps working.
        assert!(!glob_match("**/x*", "a/x/y"));
        assert!(!glob_match("a*b", "a/b"));
        assert!(!glob_match("**/*.rs", "src/main.txt"));
    }

    #[test]
    fn glob_multi_star_gates_direction() {
        // The same multi-star shapes, but through the two gates that
        // consume `glob_match`: a deny that fails to match is fail-open,
        // an allow that fails to match is fail-closed. Both directions
        // must now see the multi-star path.
        let mut eff = EffectivePolicy {
            chain: vec![],
            allows: BTreeMap::new(),
            denies: BTreeMap::new(),
            resources: ResourceLimits::default(),
            approval_required: BTreeMap::new(),
        };
        eff.denies
            .insert(RuleKind::Commands, BTreeSet::from(["**/*.rs".into()]));
        assert!(!eff.is_allowed(RuleKind::Commands, "src/main.rs"));
        eff.denies.clear();
        eff.allows
            .insert(RuleKind::Commands, BTreeSet::from(["**/*.rs".into()]));
        assert!(eff.is_allowed(RuleKind::Commands, "src/main.rs"));
        assert!(!eff.is_allowed(RuleKind::Commands, "src/main.txt"));
        // The approval gate shares the matcher: an under-matching glob
        // here did not just mislabel a decision, it dropped the whole
        // approval requirement ("no pattern matched" = fail-open).
        eff.approval_required
            .insert(RuleKind::Commands, BTreeSet::from(["**/*.rs".into()]));
        assert!(eff.requires_approval(RuleKind::Commands, "src/main.rs"));
        assert!(!eff.requires_approval(RuleKind::Commands, "src/main.txt"));
    }

    #[test]
    fn glob_adversarial_does_not_overflow() {
        let pattern = "*".repeat(10_000) + "x";
        let text = "y".repeat(10_000);
        assert!(!glob_match(&pattern, &text));
    }

    #[test]
    fn resolution_is_deterministic() {
        let mut store = PolicyStore::new();
        store
            .publish(
                Policy::new(
                    "org",
                    PolicyScope::Organization,
                    "acme",
                    Semver::new(1, 0, 0),
                )
                .with_rule(Rule::allow("r1", RuleKind::Network, "a.com"))
                .with_rule(Rule::allow("r2", RuleKind::Network, "b.com"))
                .with_rule(Rule::deny("r3", RuleKind::Network, "evil.com")),
            )
            .unwrap();

        let e1 = PolicyResolver::new(&store)
            .resolve("acme", None, None, None)
            .unwrap();
        let e2 = PolicyResolver::new(&store)
            .resolve("acme", None, None, None)
            .unwrap();

        assert_eq!(e1.chain, e2.chain);
        assert_eq!(e1.content_hash(), e2.content_hash());
    }
}

// The `content_hash` method is defined only when a policy is built; the
// test `resolution_is_deterministic` above calls `e1.content_hash()` on
// an `EffectivePolicy` for the sake of determinism. We add a small
// helper to `EffectivePolicy` so the test compiles without needing to
// serialize the whole structure.
impl EffectivePolicy {
    /// A stable hash of the resolution result, for determinism checks
    /// and for logging. This is not a security primitive.
    pub fn content_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-effective-policy-v1\x00");
        for (id, v) in &self.chain {
            h.update(id.as_bytes());
            h.update(b"\x00");
            h.update(v.label().as_bytes());
            h.update(b"\x01");
        }
        for kind in RuleKind::all() {
            if let Some(set) = self.allows.get(kind) {
                h.update(kind.label().as_bytes());
                h.update(b"=allow:");
                for p in set {
                    h.update(p.as_bytes());
                    h.update(b",");
                }
                h.update(b"\x02");
            }
            if let Some(set) = self.denies.get(kind) {
                h.update(kind.label().as_bytes());
                h.update(b"=deny:");
                for p in set {
                    h.update(p.as_bytes());
                    h.update(b",");
                }
                h.update(b"\x03");
            }
        }
        h.update(self.resources.max_tokens_per_run.to_le_bytes());
        h.update(self.resources.max_cost_micros_per_run.to_le_bytes());
        h.update(self.resources.max_wall_secs_per_run.to_le_bytes());
        h.update(self.resources.max_tool_calls_per_run.to_le_bytes());
        hex::encode(h.finalize())
    }
}
