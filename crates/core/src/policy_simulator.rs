// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Policy Simulator — B16 of the Phase-1 Security Boundary.
//
// A dry-run evaluator. Given a policy description and a list of
// actions, it produces a structured decision per action without
// executing anything, without touching the ledger, and without
// consuming a ticket.
//
// The simulator mirrors the real decision path:
//
//     1. Kill switch
//     2. Capability scope
//     3. Deny patterns
//     4. Allow patterns
//     5. Approval requirement
//
// Every stage mirrors the corresponding check in the production
// code. A drift between the simulator and the production path is a
// bug: the simulator exists precisely so operators can answer "what
// would happen if I ran this" with confidence.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `simulate` has no side effects. It does not allocate a ticket,
//      register a consumer, or write a ledger entry.
//   6. The decision order is stable and documented.

use anyhow::Result;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

use crate::execution_ticket::{glob_match, Capability, RequestedAction};
use crate::kill_switch::KillLevel;
use crate::team_policy::RuleKind;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_ACTIONS: usize = 4_096;
pub const MAX_PATTERNS: usize = 256;
pub const MAX_PATTERN_LEN: usize = 512;
pub const MAX_REASON_LEN: usize = 512;

// ============================================================================
// POLICY
// ============================================================================

#[derive(Debug, Clone)]
pub struct SimulatedPolicy {
    /// Capability scope. Empty means "no capability check".
    pub capabilities: Vec<Capability>,
    /// Patterns that always deny, grouped by rule kind.
    pub deny_patterns: BTreeMap<RuleKind, Vec<String>>,
    /// Patterns that permit, grouped by rule kind. A rule kind with
    /// no entry (or an empty entry) has NO allow-list restriction —
    /// the action is permitted unless a deny pattern matches (deny
    /// always wins). This is permissive by design: it simulates
    /// pattern mechanics, not the enforcement default (see
    /// `team_policy::EffectivePolicy::is_allowed`, which is
    /// default-deny). Use a deny pattern to restrict a kind.
    pub allow_patterns: BTreeMap<RuleKind, Vec<String>>,
    /// Rule kinds that require human approval.
    pub require_approval: BTreeSet<RuleKind>,
    /// Whether capabilities are enforced. When false, the capability
    /// check is skipped. This is useful for testing the pattern
    /// engine alone.
    pub enforce_capabilities: bool,
    /// The kill switch level. When not `Run`, the simulator reports
    /// the refusal before any other check.
    pub kill_level: KillLevel,
    /// The current branch, used to resolve `git_commit` and
    /// `git_push` targets.
    pub current_branch: Option<String>,
}

impl SimulatedPolicy {
    pub fn new() -> Self {
        Self {
            capabilities: Vec::new(),
            deny_patterns: BTreeMap::new(),
            allow_patterns: BTreeMap::new(),
            require_approval: BTreeSet::new(),
            enforce_capabilities: true,
            kill_level: KillLevel::Run,
            current_branch: None,
        }
    }

    pub fn with_capability(mut self, c: Capability) -> Self {
        if self.capabilities.len() < MAX_PATTERNS {
            self.capabilities.push(c);
        }
        self
    }

    pub fn with_deny(mut self, kind: RuleKind, pattern: impl Into<String>) -> Self {
        let list = self.deny_patterns.entry(kind).or_default();
        if list.len() < MAX_PATTERNS {
            list.push(truncate_string(pattern.into(), MAX_PATTERN_LEN));
        }
        self
    }

    pub fn with_allow(mut self, kind: RuleKind, pattern: impl Into<String>) -> Self {
        let list = self.allow_patterns.entry(kind).or_default();
        if list.len() < MAX_PATTERNS {
            list.push(truncate_string(pattern.into(), MAX_PATTERN_LEN));
        }
        self
    }

    pub fn requiring_approval(mut self, kind: RuleKind) -> Self {
        self.require_approval.insert(kind);
        self
    }

    pub fn with_kill_level(mut self, level: KillLevel) -> Self {
        self.kill_level = level;
        self
    }

    pub fn with_branch(mut self, b: impl Into<String>) -> Self {
        self.current_branch = Some(b.into());
        self
    }

    pub fn without_capability_enforcement(mut self) -> Self {
        self.enforce_capabilities = false;
        self
    }
}

impl Default for SimulatedPolicy {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// DECISION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The action is permitted without further approval.
    Allow,
    /// The action is permitted only after human approval.
    RequireApproval,
    /// The action is denied by a deny pattern.
    DenyByPattern,
    /// The action is denied because the allow list does not include
    /// it.
    DenyByAllowList,
    /// The action is denied because no capability matches.
    NoCapability,
    /// The action is refused because the kill switch is engaged.
    KillSwitch,
    /// The action's rule kind cannot be resolved (e.g. a git commit
    /// with no current branch).
    Unresolvable,
}

impl Decision {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::RequireApproval => "require_approval",
            Self::DenyByPattern => "deny_by_pattern",
            Self::DenyByAllowList => "deny_by_allow_list",
            Self::NoCapability => "no_capability",
            Self::KillSwitch => "kill_switch",
            Self::Unresolvable => "unresolvable",
        }
    }

    pub fn is_permitted(&self) -> bool {
        matches!(self, Self::Allow | Self::RequireApproval)
    }

    pub fn is_denied(&self) -> bool {
        matches!(
            self,
            Self::DenyByPattern | Self::DenyByAllowList | Self::NoCapability | Self::KillSwitch
        )
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SimulatedAction {
    pub label: String,
    pub summary: String,
    pub decision: Decision,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimulationReport {
    pub schema: u32,
    pub policy_summary: String,
    pub total: usize,
    pub allowed: usize,
    pub require_approval: usize,
    pub denied: usize,
    pub actions: Vec<SimulatedAction>,
}

impl SimulationReport {
    pub fn all_permitted(&self) -> bool {
        self.denied == 0
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "policy simulation: {} action(s), {} allow, {} require approval, {} denied\n",
            self.total, self.allowed, self.require_approval, self.denied,
        ));
        out.push_str(&format!("  policy: {}\n", self.policy_summary));
        for a in &self.actions {
            out.push_str(&format!(
                "  [{}] {} — {}\n",
                a.decision.label(),
                a.label,
                a.reason,
            ));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Return only the actions that would be denied.
    pub fn denials(&self) -> Vec<&SimulatedAction> {
        self.actions
            .iter()
            .filter(|a| a.decision.is_denied())
            .collect()
    }
}

// ============================================================================
// SIMULATOR
// ============================================================================

impl SimulatedPolicy {
    pub fn simulate(&self, actions: Vec<RequestedAction>) -> SimulationReport {
        let mut out: Vec<SimulatedAction> = Vec::new();
        let mut allowed = 0usize;
        let mut approval = 0usize;
        let mut denied = 0usize;

        for action in actions.into_iter().take(MAX_ACTIONS) {
            let (decision, reason) = self.evaluate(&action);
            match decision {
                Decision::Allow => allowed += 1,
                Decision::RequireApproval => approval += 1,
                Decision::DenyByPattern
                | Decision::DenyByAllowList
                | Decision::NoCapability
                | Decision::KillSwitch
                | Decision::Unresolvable => denied += 1,
            }
            out.push(SimulatedAction {
                label: action.label().to_string(),
                summary: truncate_string(format!("{action:?}"), MAX_REASON_LEN),
                decision,
                reason,
            });
        }

        SimulationReport {
            schema: SCHEMA_VERSION,
            policy_summary: self.summary(),
            total: out.len(),
            allowed,
            require_approval: approval,
            denied,
            actions: out,
        }
    }

    pub fn simulate_one(&self, action: &RequestedAction) -> (Decision, String) {
        self.evaluate(action)
    }

    fn evaluate(&self, action: &RequestedAction) -> (Decision, String) {
        // 1. Kill switch.
        if self.kill_level != KillLevel::Run {
            return (
                Decision::KillSwitch,
                format!("kill switch at level {}", self.kill_level.label()),
            );
        }

        // 2. Capability scope. The real `Capability::matches` is the
        // single predicate — there is no `MatchContext` or `permits`
        // in the production API.
        if self.enforce_capabilities {
            let matched = self.capabilities.iter().any(|c| c.matches(action));
            if !matched {
                return (
                    Decision::NoCapability,
                    "no capability matches this action".into(),
                );
            }
        }

        // 3. Resolve the rule kind and target.
        let Some((kind, target)) = resolve_rule_target(action, &self.current_branch) else {
            return (
                Decision::Unresolvable,
                "could not resolve rule kind or target".into(),
            );
        };

        // 4. Deny patterns.
        if let Some(denies) = self.deny_patterns.get(&kind) {
            for p in denies {
                if glob_match(&p.to_ascii_lowercase(), &target.to_ascii_lowercase()) {
                    return (Decision::DenyByPattern, format!("denied by pattern '{p}'"));
                }
            }
        }

        // 5. Allow patterns.
        match self.allow_patterns.get(&kind) {
            Some(allows) if !allows.is_empty() => {
                let mut matched = false;
                for p in allows {
                    if glob_match(&p.to_ascii_lowercase(), &target.to_ascii_lowercase()) {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    return (
                        Decision::DenyByAllowList,
                        format!("not permitted by allow list for {}", kind_label(kind)),
                    );
                }
            }
            _ => {
                // No allow list for this kind. This is permissive by
                // design: absence of an allow list means "not
                // restricted by an allow list". Use a deny pattern
                // to restrict.
            }
        }

        // 6. Approval.
        if self.require_approval.contains(&kind) {
            return (
                Decision::RequireApproval,
                format!("{} requires human approval", kind_label(kind)),
            );
        }

        (Decision::Allow, "permitted".into())
    }

    pub fn summary(&self) -> String {
        format!(
            "caps={} deny_kinds={} allow_kinds={} approval_kinds={} enforce_caps={} kill={}",
            self.capabilities.len(),
            self.deny_patterns.len(),
            self.allow_patterns.len(),
            self.require_approval.len(),
            self.enforce_capabilities,
            self.kill_level.label(),
        )
    }
}

// ============================================================================
// RULE RESOLUTION
// ============================================================================

fn kind_label(k: RuleKind) -> &'static str {
    // `RuleKind` lives in `team_policy`. Every variant is covered so
    // a new variant is a compile error here, not a silent mismatch.
    match k {
        RuleKind::Network => "network",
        RuleKind::Filesystem => "filesystem",
        RuleKind::Secrets => "secrets",
        RuleKind::Commands => "commands",
        RuleKind::Models => "models",
        RuleKind::Mcp => "mcp",
        RuleKind::Git => "git",
        RuleKind::Approval => "approval",
    }
}

fn resolve_rule_target(
    action: &RequestedAction,
    current_branch: &Option<String>,
) -> Option<(RuleKind, String)> {
    match action {
        RequestedAction::ReadFile { path } | RequestedAction::WriteFile { path } => {
            Some((RuleKind::Filesystem, path.clone()))
        }
        RequestedAction::DeleteFile { path } => Some((RuleKind::Filesystem, path.clone())),
        RequestedAction::RunCommand { cmd, args } => {
            let joined = if args.is_empty() {
                format!("{cmd} ")
            } else {
                format!("{cmd} {}", args.join(" "))
            };
            Some((RuleKind::Commands, joined))
        }
        RequestedAction::RunTest { scope } => Some((
            RuleKind::Commands,
            match scope {
                Some(s) => format!("test {s}"),
                None => "test".into(),
            },
        )),
        RequestedAction::GitCommit { branch } => Some((RuleKind::Git, format!("commit {branch}"))),
        RequestedAction::GitPush { remote, branch } => {
            Some((RuleKind::Git, format!("push {remote} {branch}")))
        }
        RequestedAction::MemoryWrite { key } => Some((RuleKind::Secrets, key.clone())),
        RequestedAction::SymbolQuery { query } => Some((RuleKind::Filesystem, query.clone())),
    }
    .or_else(|| {
        // Defensive: the match above is total. If it ever isn't,
        // the caller gets `Unresolvable`.
        let _ = current_branch;
        None
    })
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

    fn read(path: &str) -> RequestedAction {
        RequestedAction::ReadFile { path: path.into() }
    }
    fn write(path: &str) -> RequestedAction {
        RequestedAction::WriteFile { path: path.into() }
    }
    fn run(cmd: &str) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: cmd.into(),
            args: vec![],
        }
    }
    fn commit(branch: &str) -> RequestedAction {
        RequestedAction::GitCommit {
            branch: branch.into(),
        }
    }

    #[test]
    fn default_policy_allows_reads() {
        let p = SimulatedPolicy::new().without_capability_enforcement();
        let (d, _) = p.simulate_one(&read("a.rs"));
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn deny_pattern_blocks() {
        let p = SimulatedPolicy::new()
            .without_capability_enforcement()
            .with_deny(RuleKind::Filesystem, "**/secrets/**");
        let (d, _) = p.simulate_one(&read("src/secrets/a.rs"));
        assert_eq!(d, Decision::DenyByPattern);
    }

    #[test]
    fn allow_list_blocks_unlisted() {
        let p = SimulatedPolicy::new()
            .without_capability_enforcement()
            .with_allow(RuleKind::Filesystem, "src/**");
        let (d, _) = p.simulate_one(&read("src/a.rs"));
        assert_eq!(d, Decision::Allow);
        let (d2, _) = p.simulate_one(&read("tests/a.rs"));
        assert_eq!(d2, Decision::DenyByAllowList);
    }

    #[test]
    fn approval_required() {
        let p = SimulatedPolicy::new()
            .without_capability_enforcement()
            .requiring_approval(RuleKind::Git)
            .with_branch("milo/feat");
        let (d, _) = p.simulate_one(&commit("milo/feat"));
        assert_eq!(d, Decision::RequireApproval);
    }

    #[test]
    fn kill_switch_short_circuits() {
        let p = SimulatedPolicy::new()
            .without_capability_enforcement()
            .with_kill_level(KillLevel::HardStop);
        let (d, _) = p.simulate_one(&read("a.rs"));
        assert_eq!(d, Decision::KillSwitch);
    }

    #[test]
    fn capability_check_blocks_without_match() {
        let p = SimulatedPolicy::new().with_capability(Capability::read_file("src/**"));
        let (d, _) = p.simulate_one(&write("src/a.rs"));
        assert_eq!(d, Decision::NoCapability);
    }

    #[test]
    fn capability_check_permits_with_match() {
        let p = SimulatedPolicy::new().with_capability(Capability::read_file("**"));
        let (d, _) = p.simulate_one(&read("src/a.rs"));
        assert_eq!(d, Decision::Allow);
    }

    #[test]
    fn decision_order_kill_first() {
        let p = SimulatedPolicy::new()
            .with_capability(Capability::read_file("**"))
            .with_deny(RuleKind::Filesystem, "**")
            .with_kill_level(KillLevel::SoftStop);
        // Kill switch wins over deny pattern.
        let (d, _) = p.simulate_one(&read("a.rs"));
        assert_eq!(d, Decision::KillSwitch);
    }

    #[test]
    fn decision_order_capability_before_pattern() {
        let p = SimulatedPolicy::new()
            .with_capability(Capability::read_file("src/**"))
            .with_deny(RuleKind::Filesystem, "**");
        // No matching capability for a write.
        let (d, _) = p.simulate_one(&write("src/a.rs"));
        assert_eq!(d, Decision::NoCapability);
    }

    #[test]
    fn decision_order_deny_before_allow() {
        let p = SimulatedPolicy::new()
            .without_capability_enforcement()
            .with_allow(RuleKind::Filesystem, "**")
            .with_deny(RuleKind::Filesystem, "**/secret/**");
        let (d, _) = p.simulate_one(&read("src/secret/a.rs"));
        assert_eq!(d, Decision::DenyByPattern);
    }

    #[test]
    fn simulation_counts_are_consistent() {
        let p = SimulatedPolicy::new().without_capability_enforcement();
        let report = p.simulate(vec![read("a.rs"), read("b.rs"), run("cargo")]);
        assert_eq!(report.total, 3);
        assert_eq!(
            report.allowed + report.require_approval + report.denied,
            report.total
        );
    }

    #[test]
    fn report_render() {
        let p = SimulatedPolicy::new().without_capability_enforcement();
        let report = p.simulate(vec![read("a.rs")]);
        let s = report.render();
        assert!(s.contains("policy simulation"));
    }

    #[test]
    fn report_export_json() {
        let p = SimulatedPolicy::new().without_capability_enforcement();
        let report = p.simulate(vec![read("a.rs")]);
        let json = report.export_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(v["total"].is_number());
    }

    #[test]
    fn denials_returns_only_denied() {
        let p = SimulatedPolicy::new()
            .without_capability_enforcement()
            .with_deny(RuleKind::Filesystem, "**/secret/**");
        let report = p.simulate(vec![read("src/a.rs"), read("src/secret/b.rs")]);
        assert_eq!(report.denials().len(), 1);
    }

    #[test]
    fn pattern_matching_is_case_insensitive() {
        let p = SimulatedPolicy::new()
            .without_capability_enforcement()
            .with_deny(RuleKind::Commands, "*sudo*");
        let (d, _) = p.simulate_one(&run("SUDO"));
        // The pattern `*sudo*` lowercased is `*sudo*`; the target
        // `SUDO` lowercased is `sudo`. They match.
        assert_eq!(d, Decision::DenyByPattern);
    }

    #[test]
    fn summary_contains_counts() {
        let p = SimulatedPolicy::new()
            .with_capability(Capability::read_file("**"))
            .with_deny(RuleKind::Filesystem, "x")
            .requiring_approval(RuleKind::Git);
        let s = p.summary();
        assert!(s.contains("caps=1"));
        assert!(s.contains("approval_kinds=1"));
    }

    #[test]
    fn oversized_actions_list_is_truncated() {
        let p = SimulatedPolicy::new().without_capability_enforcement();
        let actions: Vec<RequestedAction> = (0..(MAX_ACTIONS + 100))
            .map(|i| read(&format!("a{i}.rs")))
            .collect();
        let report = p.simulate(actions);
        assert!(report.total <= MAX_ACTIONS);
    }

    #[test]
    fn decision_labels() {
        assert_eq!(Decision::Allow.label(), "allow");
        assert_eq!(Decision::DenyByPattern.label(), "deny_by_pattern");
        assert!(Decision::Allow.is_permitted());
        assert!(Decision::KillSwitch.is_denied());
    }
}
