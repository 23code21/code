// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Model Profiles.
//
// The canonical catalogue of role profiles. A role is a named bundle
// of task characteristics (kind, stage, complexity floor, risk floor,
// required capabilities, latency requirement, cost budget, and a
// preference for which provider kind to use). The router consumes
// role profiles; the council consumes them to pick peers; the
// benchmark runner consumes them to reproduce a scenario.
//
// This module is pure data plus a small resolver. It does not touch
// the fabric. It does not perform I/O.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. Profiles are immutable values. A caller that wants a variant
//      builds a new one with `RoleProfile::with_*`.
//   4. Roles are a closed enum. New roles are added here, never
//      assembled ad-hoc by callers.
//   5. Every role resolves to a `TaskProfile` deterministically. The
//      same role plus the same caller overrides produces the same
//      `TaskProfile`, byte for byte.
//   6. **Overrides can only raise the bar.** A role that requires
//      `Complexity::Moderate` will not be lowered to
//      `Complexity::Trivial` by a caller, but it can be raised to
//      `Complexity::Expert`. A caller cannot accidentally route a
//      security review to a cheap model.
//   7. **Overrides cannot remove a required capability.** They can
//      only add.
//   8. The module has no provider-specific logic.
//   9. The `target_model` field is a hint, not a hard requirement.
//      `to_task_profile` and `resolve` do NOT propagate it because
//      `TaskProfile` has no such field; consumers read it directly
//      from the `RoleProfile`.
//  10. `Role::all()` is exhaustive. `RoleProfile::new` matches every
//      variant with no catch-all, so adding a new role is a
//      compile-time error in both places.
//  11. Mission binding: a profile carries an optional mission hash.
//      When set, `resolve` refuses a mission guard mismatch.
//  12. Ticket-aware: when a `TicketConsumer` is attached, register
//      and resolve operations are authorized.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::model_capabilities::{Capability, ProviderKind};
use crate::model_router::{
    Complexity, CostBudget, LatencyRequirement, ModelCapability, PipelineStage, ProviderPreference,
    Risk, TaskKind, TaskProfile,
};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const PROFILES_VERSION: &str = "milo-model-profiles-v1";

/// Maximum number of additional capabilities an override may request.
pub const MAX_EXTRA_CAPABILITIES: usize = 8;

/// Maximum length of a role note.
pub const MAX_NOTE_LEN: usize = 1_024;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a target model id.
pub const MAX_TARGET_MODEL_BYTES: usize = 128;

/// Maximum bytes of a rendered profile.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum number of profiles in a `RoleProfileRegistry`.
pub const DEFAULT_MAX_PROFILES: usize = 128;

/// Hard cap on profiles.
pub const HARD_MAX_PROFILES: usize = 4_096;

// ============================================================================
// ROLE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    // Planning family
    Planner,
    Architect,
    // Implementation family
    Developer,
    Refactorer,
    Migrator,
    // Verification family
    Verifier,
    Critic,
    Adversary,
    Security,
    // Testing family
    TestAuthor,
    FuzzAuthor,
    // Performance family
    PerfEngineer,
    // Documentation family
    Documenter,
    // Frontend / browser family
    BrowserQa,
    // Release / ops family
    DevOps,
    Release,
    // Research family
    Researcher,
    Explorer,
    // Fallback
    Generalist,
}

impl Role {
    /// The stable, lowercase label used in logs.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Planner => "planner",
            Self::Architect => "architect",
            Self::Developer => "developer",
            Self::Refactorer => "refactorer",
            Self::Migrator => "migrator",
            Self::Verifier => "verifier",
            Self::Critic => "critic",
            Self::Adversary => "adversary",
            Self::Security => "security",
            Self::TestAuthor => "test_author",
            Self::FuzzAuthor => "fuzz_author",
            Self::PerfEngineer => "perf_engineer",
            Self::Documenter => "documenter",
            Self::BrowserQa => "browser_qa",
            Self::DevOps => "devops",
            Self::Release => "release",
            Self::Researcher => "researcher",
            Self::Explorer => "explorer",
            Self::Generalist => "generalist",
        }
    }

    /// Every role, in a stable order.
    pub fn all() -> &'static [Self] {
        &[
            Self::Planner,
            Self::Architect,
            Self::Developer,
            Self::Refactorer,
            Self::Migrator,
            Self::Verifier,
            Self::Critic,
            Self::Adversary,
            Self::Security,
            Self::TestAuthor,
            Self::FuzzAuthor,
            Self::PerfEngineer,
            Self::Documenter,
            Self::BrowserQa,
            Self::DevOps,
            Self::Release,
            Self::Researcher,
            Self::Explorer,
            Self::Generalist,
        ]
    }

    /// Whether a role is allowed to mutate the workspace.
    pub fn can_write(&self) -> bool {
        match self {
            Self::Developer
            | Self::Refactorer
            | Self::Migrator
            | Self::TestAuthor
            | Self::FuzzAuthor
            | Self::PerfEngineer
            | Self::Documenter
            | Self::DevOps
            | Self::Release => true,
            Self::Planner
            | Self::Architect
            | Self::Verifier
            | Self::Critic
            | Self::Adversary
            | Self::Security
            | Self::BrowserQa
            | Self::Researcher
            | Self::Explorer
            | Self::Generalist => false,
        }
    }

    /// Whether a role may veto the run.
    pub fn can_veto(&self) -> bool {
        match self {
            Self::Critic | Self::Adversary | Self::Security | Self::Verifier => true,
            Self::Planner
            | Self::Architect
            | Self::Developer
            | Self::Refactorer
            | Self::Migrator
            | Self::TestAuthor
            | Self::FuzzAuthor
            | Self::PerfEngineer
            | Self::Documenter
            | Self::BrowserQa
            | Self::DevOps
            | Self::Release
            | Self::Researcher
            | Self::Explorer
            | Self::Generalist => false,
        }
    }

    /// Whether a role's output feeds directly into a human decision.
    pub fn is_reviewer(&self) -> bool {
        match self {
            Self::Critic | Self::Adversary | Self::Security | Self::Verifier => true,
            Self::Planner
            | Self::Architect
            | Self::Developer
            | Self::Refactorer
            | Self::Migrator
            | Self::TestAuthor
            | Self::FuzzAuthor
            | Self::PerfEngineer
            | Self::Documenter
            | Self::BrowserQa
            | Self::DevOps
            | Self::Release
            | Self::Researcher
            | Self::Explorer
            | Self::Generalist => false,
        }
    }

    /// The family label. Used for grouping in the UI.
    pub fn family(&self) -> RoleFamily {
        match self {
            Self::Planner | Self::Architect => RoleFamily::Planning,
            Self::Developer
            | Self::Refactorer
            | Self::Migrator
            | Self::PerfEngineer
            | Self::DevOps => RoleFamily::Implementation,
            Self::Verifier | Self::Critic | Self::Adversary | Self::Security => {
                RoleFamily::Verification
            }
            Self::TestAuthor | Self::FuzzAuthor => RoleFamily::Testing,
            Self::Documenter | Self::Researcher | Self::Explorer => RoleFamily::Documentation,
            Self::BrowserQa => RoleFamily::Browser,
            Self::Release => RoleFamily::Release,
            Self::Generalist => RoleFamily::Fallback,
        }
    }
}

// ============================================================================
// ROLE FAMILY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleFamily {
    Planning,
    Implementation,
    Verification,
    Testing,
    Documentation,
    Browser,
    Release,
    Fallback,
}

impl RoleFamily {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Planning => "planning",
            Self::Implementation => "implementation",
            Self::Verification => "verification",
            Self::Testing => "testing",
            Self::Documentation => "documentation",
            Self::Browser => "browser",
            Self::Release => "release",
            Self::Fallback => "fallback",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Planning,
            Self::Implementation,
            Self::Verification,
            Self::Testing,
            Self::Documentation,
            Self::Browser,
            Self::Release,
            Self::Fallback,
        ]
    }
}

// ============================================================================
// ROLE PROFILE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleProfile {
    pub role: Role,
    pub kind: TaskKind,
    pub stage: PipelineStage,
    /// The minimum complexity the role declares. Overrides can only
    /// raise this.
    pub min_complexity: Complexity,
    /// The minimum risk tier the role declares. Overrides can only
    /// raise this.
    pub min_risk: Risk,
    /// Capabilities the role always requires, on top of the kind's and
    /// the stage's implicit capabilities.
    pub required_capabilities: BTreeSet<Capability>,
    /// Per-capability minimum scores. Missing entries fall back to the
    /// complexity's default.
    pub min_capability_scores: BTreeMap<Capability, f32>,
    pub latency_requirement: LatencyRequirement,
    pub cost_budget: CostBudget,
    pub provider_preference: ProviderPreference,
    /// Optional hint naming a specific model id. Consumers read this
    /// directly; it is not propagated through `TaskProfile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_model: Option<(ProviderKind, String)>,
    /// Free-form note for humans.
    pub note: String,
    /// The mission this profile is bound to, if any. When set, a
    /// mission guard's hash must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
}

impl RoleProfile {
    /// Construct the canonical profile for a role. This is the single
    /// source of truth for the table.
    pub fn new(role: Role) -> Self {
        // Every `Role` variant is handled explicitly. Adding a variant
        // forces an update here at compile time.
        match role {
            Role::Planner => Self {
                role,
                kind: TaskKind::Feature,
                stage: PipelineStage::Planning,
                min_complexity: Complexity::Moderate,
                min_risk: Risk::Medium,
                required_capabilities: BTreeSet::from([
                    Capability::Planning,
                    Capability::Reasoning,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Responsive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "produces a concrete plan".into(),
                mission_hash: None,
            },
            Role::Architect => Self {
                role,
                kind: TaskKind::Feature,
                stage: PipelineStage::Architecture,
                min_complexity: Complexity::Complex,
                min_risk: Risk::High,
                required_capabilities: BTreeSet::from([
                    Capability::Reasoning,
                    Capability::Planning,
                    Capability::CodeReview,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "reasons about system structure".into(),
                mission_hash: None,
            },
            Role::Developer => Self {
                role,
                kind: TaskKind::Feature,
                stage: PipelineStage::Implementation,
                min_complexity: Complexity::Moderate,
                min_risk: Risk::Medium,
                required_capabilities: BTreeSet::from([
                    Capability::Coding,
                    Capability::ToolCalling,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Responsive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "implements changes".into(),
                mission_hash: None,
            },
            Role::Refactorer => Self {
                role,
                kind: TaskKind::Refactor,
                stage: PipelineStage::Implementation,
                min_complexity: Complexity::Moderate,
                min_risk: Risk::Medium,
                required_capabilities: BTreeSet::from([
                    Capability::Coding,
                    Capability::CodeReview,
                    Capability::ToolCalling,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Responsive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "restructures code without changing behavior".into(),
                mission_hash: None,
            },
            Role::Migrator => Self {
                role,
                kind: TaskKind::Migration,
                stage: PipelineStage::Implementation,
                min_complexity: Complexity::Complex,
                min_risk: Risk::High,
                required_capabilities: BTreeSet::from([
                    Capability::Coding,
                    Capability::Planning,
                    Capability::ToolCalling,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "performs schema or API migrations".into(),
                mission_hash: None,
            },
            Role::Verifier => Self {
                role,
                kind: TaskKind::Review,
                stage: PipelineStage::Verification,
                min_complexity: Complexity::Complex,
                min_risk: Risk::High,
                required_capabilities: BTreeSet::from([
                    Capability::Reasoning,
                    Capability::CodeReview,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "checks the work against the plan".into(),
                mission_hash: None,
            },
            Role::Critic => Self {
                role,
                kind: TaskKind::Review,
                stage: PipelineStage::FinalReview,
                min_complexity: Complexity::Complex,
                min_risk: Risk::High,
                required_capabilities: BTreeSet::from([
                    Capability::Reasoning,
                    Capability::CodeReview,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "finds design flaws".into(),
                mission_hash: None,
            },
            Role::Adversary => Self {
                role,
                kind: TaskKind::Security,
                stage: PipelineStage::FinalReview,
                min_complexity: Complexity::Expert,
                min_risk: Risk::Critical,
                required_capabilities: BTreeSet::from([
                    Capability::SecurityAnalysis,
                    Capability::Reasoning,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "tries to break the change".into(),
                mission_hash: None,
            },
            Role::Security => Self {
                role,
                kind: TaskKind::Security,
                stage: PipelineStage::SecurityReview,
                min_complexity: Complexity::Expert,
                min_risk: Risk::Critical,
                required_capabilities: BTreeSet::from([
                    Capability::SecurityAnalysis,
                    Capability::CodeReview,
                    Capability::Reasoning,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "audits the change for security issues".into(),
                mission_hash: None,
            },
            Role::TestAuthor => Self {
                role,
                kind: TaskKind::Test,
                stage: PipelineStage::Testing,
                min_complexity: Complexity::Simple,
                min_risk: Risk::Low,
                required_capabilities: BTreeSet::from([
                    Capability::Coding,
                    Capability::ToolCalling,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Responsive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::PreferLocal,
                target_model: None,
                note: "writes unit tests".into(),
                mission_hash: None,
            },
            Role::FuzzAuthor => Self {
                role,
                kind: TaskKind::Test,
                stage: PipelineStage::Testing,
                min_complexity: Complexity::Moderate,
                min_risk: Risk::Medium,
                required_capabilities: BTreeSet::from([Capability::Coding, Capability::Reasoning]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::PreferLocal,
                target_model: None,
                note: "writes fuzz and property tests".into(),
                mission_hash: None,
            },
            Role::PerfEngineer => Self {
                role,
                kind: TaskKind::Performance,
                stage: PipelineStage::Implementation,
                min_complexity: Complexity::Complex,
                min_risk: Risk::High,
                required_capabilities: BTreeSet::from([
                    Capability::Coding,
                    Capability::Reasoning,
                    Capability::ToolCalling,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "optimizes hot paths".into(),
                mission_hash: None,
            },
            Role::Documenter => Self {
                role,
                kind: TaskKind::Documentation,
                stage: PipelineStage::Documentation,
                min_complexity: Complexity::Simple,
                min_risk: Risk::Low,
                required_capabilities: BTreeSet::from([Capability::InstructionFollowing]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Responsive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::PreferLocal,
                target_model: None,
                note: "writes and updates docs".into(),
                mission_hash: None,
            },
            Role::BrowserQa => Self {
                role,
                kind: TaskKind::Browser,
                stage: PipelineStage::Browser,
                min_complexity: Complexity::Moderate,
                min_risk: Risk::Medium,
                required_capabilities: BTreeSet::from([
                    Capability::ComputerUse,
                    Capability::Vision,
                    Capability::ToolCalling,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Responsive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "drives a browser session".into(),
                mission_hash: None,
            },
            Role::DevOps => Self {
                role,
                kind: TaskKind::Infrastructure,
                stage: PipelineStage::Implementation,
                min_complexity: Complexity::Complex,
                min_risk: Risk::High,
                required_capabilities: BTreeSet::from([
                    Capability::Planning,
                    Capability::Reasoning,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "changes infrastructure".into(),
                mission_hash: None,
            },
            Role::Release => Self {
                role,
                kind: TaskKind::Infrastructure,
                stage: PipelineStage::FinalReview,
                min_complexity: Complexity::Complex,
                min_risk: Risk::Critical,
                required_capabilities: BTreeSet::from([
                    Capability::CodeReview,
                    Capability::Reasoning,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Batch,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "gates a release".into(),
                mission_hash: None,
            },
            Role::Researcher => Self {
                role,
                kind: TaskKind::Documentation,
                stage: PipelineStage::Discovery,
                min_complexity: Complexity::Moderate,
                min_risk: Risk::Low,
                required_capabilities: BTreeSet::from([
                    Capability::InstructionFollowing,
                    Capability::Reasoning,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Responsive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "reads docs and external sources".into(),
                mission_hash: None,
            },
            Role::Explorer => Self {
                role,
                kind: TaskKind::Documentation,
                stage: PipelineStage::Discovery,
                min_complexity: Complexity::Simple,
                min_risk: Risk::Low,
                required_capabilities: BTreeSet::from([
                    Capability::InstructionFollowing,
                    Capability::LongContext,
                ]),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Interactive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::PreferLocal,
                target_model: None,
                note: "fast repository exploration; prefers cheap fast models".into(),
                mission_hash: None,
            },
            Role::Generalist => Self {
                role,
                kind: TaskKind::Unknown,
                stage: PipelineStage::Implementation,
                min_complexity: Complexity::Moderate,
                min_risk: Risk::Medium,
                required_capabilities: BTreeSet::new(),
                min_capability_scores: BTreeMap::new(),
                latency_requirement: LatencyRequirement::Responsive,
                cost_budget: CostBudget::unlimited(),
                provider_preference: ProviderPreference::Any,
                target_model: None,
                note: "default role".into(),
                mission_hash: None,
            },
        }
    }

    /// Resolve to a `TaskProfile` with no overrides.
    pub fn to_task_profile(&self) -> TaskProfile {
        let mut t = TaskProfile::new(self.kind, self.stage);
        t.complexity = self.min_complexity;
        t.risk = self.min_risk;
        for c in &self.required_capabilities {
            let model_capability = match c {
                Capability::Coding => ModelCapability::Coding,
                Capability::Reasoning => ModelCapability::Reasoning,
                Capability::Planning => ModelCapability::Planning,
                Capability::CodeReview => ModelCapability::CodeReview,
                Capability::SecurityAnalysis => ModelCapability::SecurityAnalysis,
                Capability::ToolCalling => ModelCapability::ToolCalling,
                Capability::Vision => ModelCapability::Vision,
                Capability::StructuredOutput => ModelCapability::StructuredOutput,
                Capability::InstructionFollowing => ModelCapability::InstructionFollowing,
                Capability::LongContext => ModelCapability::LongContext,
                Capability::ComputerUse => ModelCapability::ComputerUse,
                Capability::Math
                | Capability::Translation
                | Capability::Summarization
                | Capability::Retrieval
                | Capability::Embedding => continue,
            };
            t.required_capabilities.insert(model_capability);
        }
        for (c, v) in &self.min_capability_scores {
            let model_capability = match c {
                Capability::Coding => ModelCapability::Coding,
                Capability::Reasoning => ModelCapability::Reasoning,
                Capability::Planning => ModelCapability::Planning,
                Capability::CodeReview => ModelCapability::CodeReview,
                Capability::SecurityAnalysis => ModelCapability::SecurityAnalysis,
                Capability::ToolCalling => ModelCapability::ToolCalling,
                Capability::Vision => ModelCapability::Vision,
                Capability::StructuredOutput => ModelCapability::StructuredOutput,
                Capability::InstructionFollowing => ModelCapability::InstructionFollowing,
                Capability::LongContext => ModelCapability::LongContext,
                Capability::ComputerUse => ModelCapability::ComputerUse,
                Capability::Math
                | Capability::Translation
                | Capability::Summarization
                | Capability::Retrieval
                | Capability::Embedding => continue,
            };
            t.min_capability_scores.insert(model_capability, *v);
        }
        t.latency_requirement = self.latency_requirement;
        t.cost_budget = self.cost_budget;
        t.provider_preference = self.provider_preference;
        t
    }

    /// Resolve to a `TaskProfile` with overrides applied.
    ///
    /// Overrides can only raise the bar:
    ///   * `complexity`: the caller's value wins if it is greater than
    ///     or equal to the role's minimum.
    ///   * `risk`: same rule.
    ///   * `extra_capabilities`: added to the required set. The set is
    ///     never removed from.
    ///   * `input_tokens` / `output_reserve_tokens`: the caller's
    ///     values are used directly.
    ///   * `requires_tools` / `requires_vision` /
    ///     `requires_structured_output`: OR-ed with the role's
    ///     declarations (encoded as capabilities).
    ///   * `latency`: the caller's value wins if it is *stricter*.
    ///   * `cost_budget`: the caller's value wins if it is tighter.
    ///   * `provider_preference`: the caller's value wins unless it is
    ///     `Any`, in which case the role's preference is preserved.
    pub fn resolve(&self, overrides: &RoleOverrides) -> Result<TaskProfile> {
        // Mission binding check.
        if let Some(bound) = &self.mission_hash {
            if let Some(g) = &overrides.mission_guard {
                if g != bound {
                    return Err(anyhow!(
                        "override mission '{}' does not match profile binding '{}'",
                        g.get(..16.min(g.len())).unwrap_or_default(),
                        bound.get(..16.min(bound.len())).unwrap_or_default()
                    ));
                }
            }
        }

        let mut t = self.to_task_profile();

        if let Some(c) = overrides.complexity {
            if c > self.min_complexity {
                t.complexity = c;
            }
        }
        if let Some(r) = overrides.risk {
            if r > self.min_risk {
                t.risk = r;
            }
        }

        // Add extra capabilities, bounded.
        let mut extra_count = 0usize;
        for c in &overrides.extra_capabilities {
            if extra_count >= MAX_EXTRA_CAPABILITIES {
                break;
            }

            let model_capability = match c {
                Capability::Coding => ModelCapability::Coding,
                Capability::Reasoning => ModelCapability::Reasoning,
                Capability::Planning => ModelCapability::Planning,
                Capability::CodeReview => ModelCapability::CodeReview,
                Capability::SecurityAnalysis => ModelCapability::SecurityAnalysis,
                Capability::ToolCalling => ModelCapability::ToolCalling,
                Capability::Vision => ModelCapability::Vision,
                Capability::StructuredOutput => ModelCapability::StructuredOutput,
                Capability::InstructionFollowing => ModelCapability::InstructionFollowing,
                Capability::LongContext => ModelCapability::LongContext,
                Capability::ComputerUse => ModelCapability::ComputerUse,
                Capability::Math
                | Capability::Translation
                | Capability::Summarization
                | Capability::Retrieval
                | Capability::Embedding => continue,
            };

            if t.required_capabilities.insert(model_capability) {
                extra_count = extra_count.saturating_add(1);
            }
        }

        if let Some((input, output)) = overrides.context {
            t.input_tokens = input;
            t.output_reserve_tokens = output;
        }
        if overrides.requires_tools {
            t.requires_tools = true;
        }
        if overrides.requires_vision {
            t.requires_vision = true;
        }
        if overrides.requires_structured_output {
            t.requires_structured_output = true;
        }
        if let Some(l) = overrides.latency {
            if latency_stricter(l, self.latency_requirement) {
                t.latency_requirement = l;
            }
        }
        if let Some(b) = overrides.cost_budget {
            if budget_tighter(b, self.cost_budget) {
                t.cost_budget = b;
            }
        }
        if let Some(p) = &overrides.provider_preference {
            // Only override if the caller passed a *hard* preference
            // or a soft one. `Any` leaves the role's preference intact.
            if !matches!(p, ProviderPreference::Any) {
                t.provider_preference = *p;
            }
        }
        // Propagate target model hint.
        if let Some(hint) = &overrides.target_model {
            t.target_model = Some(hint.clone());
        }
        Ok(t)
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!("role {}\n", self.role.label()));
        out.push_str(&format!(
            "  kind={} stage={}\n",
            self.kind.label(),
            self.stage.label()
        ));
        out.push_str(&format!(
            "  complexity>={} risk>={}\n",
            self.min_complexity.label(),
            self.min_risk.label()
        ));
        if !self.required_capabilities.is_empty() {
            let caps: Vec<&str> = self
                .required_capabilities
                .iter()
                .map(Capability::label)
                .collect();
            out.push_str(&format!("  requires: {}\n", caps.join(", ")));
        }
        out.push_str(&format!(
            "  latency={} provider={}\n",
            self.latency_requirement.label(),
            self.provider_preference.label()
        ));
        if let Some((p, m)) = &self.target_model {
            out.push_str(&format!("  hint: {}:{}\n", p.label(), m));
        }
        if !self.note.is_empty() {
            out.push_str(&format!("  note: {}\n", self.note));
        }
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }

    /// Apply a target-model hint. Returns a new profile.
    pub fn with_target_model(
        mut self,
        provider: ProviderKind,
        model_id: impl Into<String>,
    ) -> Self {
        let id = truncate_string(model_id.into(), MAX_TARGET_MODEL_BYTES);
        self.target_model = Some((provider, id));
        self
    }

    /// Apply a per-capability minimum override. The value is clamped
    /// to `[0, 1]`. The capability is added to the required set if it
    /// is not already present.
    pub fn with_min(mut self, cap: Capability, min: f32) -> Self {
        let clamped = if min.is_nan() {
            0.0
        } else {
            min.clamp(0.0, 1.0)
        };
        self.required_capabilities.insert(cap);
        self.min_capability_scores.insert(cap, clamped);
        self
    }

    /// Apply a note. Bounded.
    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = truncate_string(note.into(), MAX_NOTE_LEN);
        self
    }

    /// Bind the profile to a mission.
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    /// Whether this profile is mission-bound.
    pub fn is_mission_bound(&self) -> bool {
        self.mission_hash.is_some()
    }

    /// Verify the mission guard against the profile's binding.
    pub fn verify_mission(&self, guard: Option<&str>) -> Result<()> {
        if let Some(bound) = &self.mission_hash {
            let Some(g) = guard else {
                return Err(anyhow!(
                    "profile is mission-bound to '{}' but no guard supplied",
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                ));
            };
            if g != bound {
                return Err(anyhow!(
                    "guard '{}' does not match profile binding '{}'",
                    g.get(..16.min(g.len())).unwrap_or_default(),
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                ));
            }
        }
        Ok(())
    }

    /// Deterministic fingerprint.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-role-profile-v1\x00");
        h.update(self.role.label().as_bytes());
        h.update(b"\x00");
        h.update(self.kind.label().as_bytes());
        h.update(b"\x00");
        h.update(self.stage.label().as_bytes());
        h.update(b"\x00");
        h.update(self.min_complexity.label().as_bytes());
        h.update(b"\x00");
        h.update(self.min_risk.label().as_bytes());
        h.update(b"\x00");
        for c in &self.required_capabilities {
            h.update(c.label().as_bytes());
            h.update(b"\x01");
        }
        h.update(b"\x00");
        for (c, v) in &self.min_capability_scores {
            h.update(c.label().as_bytes());
            h.update(b"\x00");
            h.update(v.to_le_bytes());
            h.update(b"\x02");
        }
        h.update(b"\x00");
        h.update(self.latency_requirement.label().as_bytes());
        h.update(b"\x00");
        h.update(self.provider_preference.label().as_bytes());
        h.update(b"\x00");
        if let Some((p, m)) = &self.target_model {
            h.update(p.label().as_bytes());
            h.update(b"\x00");
            h.update(m.as_bytes());
        }
        h.update(b"\x00");
        if let Some(m) = &self.mission_hash {
            h.update(m.as_bytes());
        }
        hex::encode(h.finalize())
    }
}

// ============================================================================
// ROLE OVERRIDES
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct RoleOverrides {
    pub complexity: Option<Complexity>,
    pub risk: Option<Risk>,
    pub extra_capabilities: Vec<Capability>,
    pub context: Option<(usize, usize)>,
    pub requires_tools: bool,
    pub requires_vision: bool,
    pub requires_structured_output: bool,
    pub latency: Option<LatencyRequirement>,
    pub cost_budget: Option<CostBudget>,
    pub provider_preference: Option<ProviderPreference>,
    pub target_model: Option<String>,
    /// Optional mission guard. When the profile is mission-bound, this
    /// must match.
    pub mission_guard: Option<String>,
}

impl RoleOverrides {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_complexity(mut self, c: Complexity) -> Self {
        self.complexity = Some(c);
        self
    }

    pub fn with_risk(mut self, r: Risk) -> Self {
        self.risk = Some(r);
        self
    }

    pub fn with_capability(mut self, c: Capability) -> Self {
        if self.extra_capabilities.len() < MAX_EXTRA_CAPABILITIES
            && !self.extra_capabilities.contains(&c)
        {
            self.extra_capabilities.push(c);
        }
        self
    }

    pub fn with_context(mut self, input: usize, output_reserve: usize) -> Self {
        self.context = Some((input, output_reserve));
        self
    }

    pub fn with_tools(mut self, on: bool) -> Self {
        self.requires_tools = on;
        self
    }

    pub fn with_vision(mut self, on: bool) -> Self {
        self.requires_vision = on;
        self
    }

    pub fn with_structured_output(mut self, on: bool) -> Self {
        self.requires_structured_output = on;
        self
    }

    pub fn with_latency(mut self, l: LatencyRequirement) -> Self {
        self.latency = Some(l);
        self
    }

    pub fn with_cost_budget(mut self, b: CostBudget) -> Self {
        self.cost_budget = Some(b);
        self
    }

    pub fn with_provider_preference(mut self, p: ProviderPreference) -> Self {
        self.provider_preference = Some(p);
        self
    }

    pub fn with_target_model(mut self, id: impl Into<String>) -> Self {
        self.target_model = Some(truncate_string(id.into(), MAX_TARGET_MODEL_BYTES));
        self
    }

    pub fn with_mission_guard(mut self, hash: impl Into<String>) -> Self {
        self.mission_guard = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.extra_capabilities.len() > MAX_EXTRA_CAPABILITIES {
            return Err(anyhow!("too many extra capabilities"));
        }
        if let Some((input, output)) = self.context {
            if input == 0 || output == 0 {
                return Err(anyhow!("context tokens must be > 0"));
            }
            if input.saturating_add(output) > 100_000_000 {
                return Err(anyhow!("total context exceeds 100M"));
            }
        }
        if let Some(b) = &self.cost_budget {
            b.validate()?;
        }
        if let Some(t) = &self.target_model {
            if t.len() > MAX_TARGET_MODEL_BYTES {
                return Err(anyhow!("target_model id too long"));
            }
            if t.chars().any(char::is_control) {
                return Err(anyhow!("target_model contains control chars"));
            }
        }
        if let Some(g) = &self.mission_guard {
            if g.trim().is_empty() {
                return Err(anyhow!("mission_guard must be non-empty if set"));
            }
            if g.len() > MAX_MISSION_HASH_BYTES {
                return Err(anyhow!("mission_guard too long"));
            }
            if g.chars().any(char::is_control) {
                return Err(anyhow!("mission_guard contains control chars"));
            }
        }
        Ok(())
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Whether `a` is a *stricter* latency requirement than `b`.
///
/// Order of strictness:
///     `Any` < `Background` < `Batch` < `Responsive` < `Interactive`
///
/// A stricter requirement imposes a *shorter* maximum p95.
fn latency_stricter(a: LatencyRequirement, b: LatencyRequirement) -> bool {
    latency_rank(a) > latency_rank(b)
}

fn latency_rank(l: LatencyRequirement) -> u8 {
    match l {
        LatencyRequirement::Any => 0,
        LatencyRequirement::Background => 1,
        LatencyRequirement::Batch => 2,
        LatencyRequirement::Responsive => 3,
        LatencyRequirement::Interactive => 4,
    }
}

/// Whether `a` is a *tighter* budget than `b`.
fn budget_tighter(a: CostBudget, b: CostBudget) -> bool {
    let input_tighter = limit_tighter(
        a.max_input_micros_per_million,
        b.max_input_micros_per_million,
    );
    let output_tighter = limit_tighter(
        a.max_output_micros_per_million,
        b.max_output_micros_per_million,
    );
    input_tighter || output_tighter
}

/// Whether `a` is a stricter limit than `b`. `0` = unlimited.
fn limit_tighter(a: u64, b: u64) -> bool {
    match (a, b) {
        (0, _) => false,
        (_, 0) => true,
        (a, b) => a < b,
    }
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
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

// ============================================================================
// CANONICAL PROFILE TABLE
// ============================================================================

/// Every role, in canonical order.
pub fn all_role_profiles() -> Vec<RoleProfile> {
    Role::all().iter().map(|r| RoleProfile::new(*r)).collect()
}

/// Look up a single role profile.
pub fn role_profile(role: Role) -> RoleProfile {
    RoleProfile::new(role)
}

// ============================================================================
// REGISTRY
// ============================================================================

/// A bounded, mission-bound registry of role profiles.
pub struct RoleProfileRegistry {
    inner: Mutex<BTreeMap<Role, RoleProfile>>,
    max_profiles: usize,
    consumer: Option<Arc<TicketConsumer>>,
    bound_mission: Option<String>,
    write_lock: Mutex<()>,
}

impl std::fmt::Debug for RoleProfileRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoleProfileRegistry")
    }
}

impl RoleProfileRegistry {
    pub fn new() -> Self {
        let mut inner: BTreeMap<Role, RoleProfile> = BTreeMap::new();
        for r in Role::all() {
            inner.insert(*r, RoleProfile::new(*r));
        }
        Self {
            inner: Mutex::new(inner),
            max_profiles: DEFAULT_MAX_PROFILES,
            consumer: None,
            bound_mission: None,
            write_lock: Mutex::new(()),
        }
    }

    pub fn with_max_profiles(mut self, n: usize) -> Self {
        self.max_profiles = n.clamp(1, HARD_MAX_PROFILES);
        self
    }

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn with_bound_mission(mut self, mission_hash: impl Into<String>) -> Result<Self> {
        let m = truncate_string(mission_hash.into(), MAX_MISSION_HASH_BYTES);
        if m.trim().is_empty() {
            return Err(anyhow!("bound mission hash is empty"));
        }
        if m.chars().any(char::is_control) {
            return Err(anyhow!("bound mission hash contains control chars"));
        }
        self.bound_mission = Some(m.clone());
        // Re-bind every canonical profile.
        {
            let mut g = futures::executor::block_on(self.inner.lock());
            for p in g.values_mut() {
                p.mission_hash = Some(m.clone());
            }
        }
        Ok(self)
    }

    pub fn is_mission_bound(&self) -> bool {
        self.bound_mission.is_some()
    }

    pub fn bound_mission(&self) -> Option<&str> {
        self.bound_mission.as_deref()
    }

    pub fn is_enforcing_tickets(&self) -> bool {
        self.consumer.is_some()
    }

    async fn authorize(&self, op: &str, detail: &str) -> Result<()> {
        let Some(c) = &self.consumer else {
            return Ok(());
        };
        let action = RequestedAction::RunCommand {
            cmd: "role".into(),
            args: vec![op.into(), detail.into()],
        };
        c.authorize(&action)
            .await
            .map_err(|e| anyhow!("authorize role {op}: {e:#}"))?;
        Ok(())
    }

    fn check_mission(&self, profile: &RoleProfile) -> Result<()> {
        if let Some(bound) = &self.bound_mission {
            match &profile.mission_hash {
                Some(m) if m == bound => Ok(()),
                Some(m) => Err(anyhow!(
                    "profile mission '{}' does not match registry binding '{}'",
                    m.get(..16.min(m.len())).unwrap_or_default(),
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                )),
                None => Err(anyhow!(
                    "registry is bound to mission '{}' but profile has no binding",
                    bound.get(..16.min(bound.len())).unwrap_or_default()
                )),
            }
        } else {
            Ok(())
        }
    }

    /// Replace a profile for a role. Idempotent.
    pub async fn register(&self, profile: RoleProfile) -> Result<()> {
        self.check_mission(&profile)?;
        self.authorize("register", profile.role.label()).await?;

        let _guard = self.write_lock.lock().await;
        let mut g = self.inner.lock().await;
        if g.len() >= self.max_profiles && !g.contains_key(&profile.role) {
            return Err(anyhow!(
                "role profile registry at capacity ({} entries)",
                g.len()
            ));
        }
        g.insert(profile.role, profile);
        Ok(())
    }

    pub async fn get(&self, role: Role) -> Option<RoleProfile> {
        self.inner.lock().await.get(&role).cloned()
    }

    pub async fn len(&self) -> usize {
        self.inner.lock().await.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.is_empty()
    }

    pub async fn list(&self) -> Vec<RoleProfile> {
        let g = self.inner.lock().await;
        g.values().cloned().collect()
    }

    pub async fn resolve(&self, role: Role, overrides: &RoleOverrides) -> Result<TaskProfile> {
        overrides.validate()?;
        self.authorize("resolve", role.label()).await?;
        let p = self
            .get(role)
            .await
            .ok_or_else(|| anyhow!("unknown role: {}", role.label()))?;
        p.resolve(overrides)
    }

    pub async fn content_hash(&self) -> String {
        let profiles = self.list().await;
        compute_registry_hash(self.bound_mission.as_deref(), &profiles)
    }

    pub async fn verify(&self, expected: &str) -> Result<()> {
        let actual = self.content_hash().await;
        if actual != expected {
            return Err(anyhow!(
                "role registry content hash mismatch: expected {} != actual {}",
                expected.get(..16.min(expected.len())).unwrap_or_default(),
                actual.get(..16.min(actual.len())).unwrap_or_default()
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save_to(&self, path: &Path) -> Result<()> {
        let profiles = self.list().await;
        let state = PersistedProfiles {
            schema: SCHEMA_VERSION,
            version: PROFILES_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_registry_hash(self.bound_mission.as_deref(), &profiles),
            saved_at_unix: now_unix(),
            profiles,
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize role profiles")?;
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
        let state: PersistedProfiles =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "role profiles schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.version != PROFILES_VERSION {
            return Err(anyhow!(
                "role profiles version mismatch: file={} expected={}",
                state.version,
                PROFILES_VERSION
            ));
        }
        let reg = Self::new();
        if let Some(m) = state.bound_mission.clone() {
            let mut g = reg.inner.lock().await;
            for p in g.values_mut() {
                p.mission_hash = Some(m.clone());
            }
            drop(g);
        }
        let expected = compute_registry_hash(reg.bound_mission.as_deref(), &state.profiles);
        if expected != state.content_hash {
            return Err(anyhow!("role registry content hash mismatch"));
        }
        {
            let mut g = reg.inner.lock().await;
            for p in state.profiles {
                g.insert(p.role, p);
            }
        }
        Ok(Some(reg))
    }

    pub async fn export_json(&self) -> Result<String> {
        let profiles = self.list().await;
        let state = PersistedProfiles {
            schema: SCHEMA_VERSION,
            version: PROFILES_VERSION.to_string(),
            bound_mission: self.bound_mission.clone(),
            content_hash: compute_registry_hash(self.bound_mission.as_deref(), &profiles),
            saved_at_unix: now_unix(),
            profiles,
        };
        Ok(serde_json::to_string_pretty(&state)?)
    }
}

impl Default for RoleProfileRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedProfiles {
    schema: u32,
    version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_mission: Option<String>,
    content_hash: String,
    saved_at_unix: i64,
    profiles: Vec<RoleProfile>,
}

// ============================================================================
// HASHING
// ============================================================================

fn compute_registry_hash(bound_mission: Option<&str>, profiles: &[RoleProfile]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-role-profiles-content-v1\x00");
    match bound_mission {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    let mut fps: Vec<String> = profiles.iter().map(RoleProfile::fingerprint).collect();
    fps.sort();
    for fp in fps {
        h.update(fp.as_bytes());
        h.update(b"\x01");
    }
    hex::encode(h.finalize())
}

use anyhow::Context;

// Suppress unused-import warnings under narrow cfg.
#[allow(dead_code)]
fn _keep() {}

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
    use crate::execution_ticket::{
        Capability as TicketCapability, ExecutionLedger, TicketConsumerConfig, TicketIssuer,
        TicketIssuerConfig,
    };
    use tempfile::tempdir;

    async fn mk_consumer_with_caps(
        mission_hash: &str,
        caps: Vec<TicketCapability>,
    ) -> Arc<TicketConsumer> {
        // `TicketIssuer` requires 64-hex hashes. Tests pass short
        // labels (`"m"`); expand them deterministically so the
        // fixture stays readable while the issuer stays strict.
        let mission_full = short_to_hash(mission_hash);
        let planning_full = short_to_hash("planning");
        let ledger = Arc::new(Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_full.clone(),
            planning_full,
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = Arc::new(
            TicketConsumer::new(
                TicketConsumerConfig::for_mission(&mission_full),
                ledger,
                "profiles-test",
            )
            .unwrap(),
        );
        let ticket = issuer
            .issue("profiles-step", "profiles", caps, 10_000, 3_600)
            .await
            .unwrap();
        consumer.register(ticket).await.unwrap();
        consumer
    }

    /// Expand a short test label into a deterministic 64-hex hash.
    fn short_to_hash(label: &str) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"milo-profiles-test-mission-v1\x00");
        h.update(label.as_bytes());
        hex::encode(h.finalize())
    }

    // ---------------------------------------------------------------
    // Role
    // ---------------------------------------------------------------

    #[test]
    fn role_labels_are_stable() {
        assert_eq!(Role::Planner.label(), "planner");
        assert_eq!(Role::Developer.label(), "developer");
        assert_eq!(Role::Adversary.label(), "adversary");
        assert_eq!(Role::TestAuthor.label(), "test_author");
        assert_eq!(Role::BrowserQa.label(), "browser_qa");
        assert_eq!(Role::Explorer.label(), "explorer");
        assert_eq!(Role::Generalist.label(), "generalist");
    }

    #[test]
    fn role_all_covers_every_variant() {
        let all = Role::all();
        let expected = [
            Role::Planner,
            Role::Architect,
            Role::Developer,
            Role::Refactorer,
            Role::Migrator,
            Role::Verifier,
            Role::Critic,
            Role::Adversary,
            Role::Security,
            Role::TestAuthor,
            Role::FuzzAuthor,
            Role::PerfEngineer,
            Role::Documenter,
            Role::BrowserQa,
            Role::DevOps,
            Role::Release,
            Role::Researcher,
            Role::Explorer,
            Role::Generalist,
        ];
        assert_eq!(all.len(), expected.len());
        for r in expected {
            assert!(all.contains(&r), "missing {r:?}");
        }
    }

    #[test]
    fn role_can_write() {
        assert!(Role::Developer.can_write());
        assert!(Role::Refactorer.can_write());
        assert!(Role::Migrator.can_write());
        assert!(Role::TestAuthor.can_write());
        assert!(Role::FuzzAuthor.can_write());
        assert!(Role::PerfEngineer.can_write());
        assert!(Role::Documenter.can_write());
        assert!(Role::DevOps.can_write());
        assert!(Role::Release.can_write());

        assert!(!Role::Planner.can_write());
        assert!(!Role::Architect.can_write());
        assert!(!Role::Critic.can_write());
        assert!(!Role::Adversary.can_write());
        assert!(!Role::Security.can_write());
        assert!(!Role::Verifier.can_write());
        assert!(!Role::BrowserQa.can_write());
        assert!(!Role::Researcher.can_write());
        assert!(!Role::Explorer.can_write());
        assert!(!Role::Generalist.can_write());
    }

    #[test]
    fn role_can_veto() {
        assert!(Role::Critic.can_veto());
        assert!(Role::Adversary.can_veto());
        assert!(Role::Security.can_veto());
        assert!(Role::Verifier.can_veto());

        assert!(!Role::Developer.can_veto());
        assert!(!Role::Planner.can_veto());
        assert!(!Role::Architect.can_veto());
        assert!(!Role::TestAuthor.can_veto());
        assert!(!Role::Release.can_veto());
        assert!(!Role::Generalist.can_veto());
    }

    #[test]
    fn role_is_reviewer() {
        assert!(Role::Critic.is_reviewer());
        assert!(Role::Verifier.is_reviewer());
        assert!(Role::Adversary.is_reviewer());
        assert!(Role::Security.is_reviewer());

        assert!(!Role::Developer.is_reviewer());
        assert!(!Role::Planner.is_reviewer());
        assert!(!Role::Release.is_reviewer());
    }

    #[test]
    fn can_veto_implies_is_reviewer() {
        for r in Role::all() {
            if r.can_veto() {
                assert!(r.is_reviewer(), "{r:?}");
            }
        }
    }

    #[test]
    fn role_family_is_exhaustive() {
        for r in Role::all() {
            let _ = r.family();
        }
    }

    #[test]
    fn role_family_all_is_exhaustive() {
        assert_eq!(RoleFamily::all().len(), 8);
    }

    // ---------------------------------------------------------------
    // Profile construction
    // ---------------------------------------------------------------

    #[test]
    fn all_profiles_construct() {
        for p in all_role_profiles() {
            assert!(!p.role.label().is_empty());
        }
    }

    #[test]
    fn developer_profile_requires_coding() {
        let p = RoleProfile::new(Role::Developer);
        assert!(p.required_capabilities.contains(&Capability::Coding));
        assert!(p.required_capabilities.contains(&Capability::ToolCalling));
    }

    #[test]
    fn security_profile_requires_security_analysis() {
        let p = RoleProfile::new(Role::Security);
        assert!(p
            .required_capabilities
            .contains(&Capability::SecurityAnalysis));
        assert!(p.required_capabilities.contains(&Capability::CodeReview));
        assert_eq!(p.min_risk, Risk::Critical);
        assert_eq!(p.min_complexity, Complexity::Expert);
    }

    #[test]
    fn adversary_profile_requires_security() {
        let p = RoleProfile::new(Role::Adversary);
        assert!(p
            .required_capabilities
            .contains(&Capability::SecurityAnalysis));
        assert_eq!(p.min_risk, Risk::Critical);
    }

    #[test]
    fn browser_qa_requires_computer_use() {
        let p = RoleProfile::new(Role::BrowserQa);
        assert!(p.required_capabilities.contains(&Capability::ComputerUse));
        assert!(p.required_capabilities.contains(&Capability::Vision));
    }

    #[test]
    fn planner_requires_planning() {
        let p = RoleProfile::new(Role::Planner);
        assert!(p.required_capabilities.contains(&Capability::Planning));
    }

    #[test]
    fn generalist_has_no_required_caps() {
        let p = RoleProfile::new(Role::Generalist);
        assert!(p.required_capabilities.is_empty());
    }

    #[test]
    fn table_covers_every_role() {
        let profiles = all_role_profiles();
        assert_eq!(profiles.len(), Role::all().len());
        let mut seen = BTreeSet::new();
        for p in profiles {
            assert!(seen.insert(p.role), "duplicate role {}", p.role.label());
        }
    }

    #[test]
    fn role_profile_matches_new() {
        let a = role_profile(Role::Developer);
        let b = RoleProfile::new(Role::Developer);
        assert_eq!(a.role, b.role);
        assert_eq!(a.min_complexity, b.min_complexity);
        assert_eq!(a.required_capabilities, b.required_capabilities);
    }

    // ---------------------------------------------------------------
    // to_task_profile
    // ---------------------------------------------------------------

    #[test]
    fn to_task_profile_copies_minimums() {
        let p = RoleProfile::new(Role::Security);
        let t = p.to_task_profile();
        assert_eq!(t.complexity, Complexity::Expert);
        assert_eq!(t.risk, Risk::Critical);
        assert_eq!(t.kind, TaskKind::Security);
        assert_eq!(t.stage, PipelineStage::SecurityReview);
        assert!(t
            .required_capabilities
            .contains(&ModelCapability::SecurityAnalysis));
    }

    #[test]
    fn to_task_profile_is_deterministic() {
        let p = RoleProfile::new(Role::Security);
        let a = p.to_task_profile();
        let b = p.to_task_profile();
        assert_eq!(a.complexity, b.complexity);
        assert_eq!(a.risk, b.risk);
        assert_eq!(a.required_capabilities, b.required_capabilities);
    }

    // ---------------------------------------------------------------
    // Overrides: cannot lower the bar
    // ---------------------------------------------------------------

    #[test]
    fn override_cannot_lower_complexity() {
        let p = RoleProfile::new(Role::Security);
        let o = RoleOverrides::new().with_complexity(Complexity::Trivial);
        let t = p.resolve(&o).unwrap();
        assert_eq!(t.complexity, Complexity::Expert);
    }

    #[test]
    fn override_cannot_lower_risk() {
        let p = RoleProfile::new(Role::Adversary);
        let o = RoleOverrides::new().with_risk(Risk::Low);
        let t = p.resolve(&o).unwrap();
        assert_eq!(t.risk, Risk::Critical);
    }

    #[test]
    fn override_cannot_remove_capabilities() {
        let p = RoleProfile::new(Role::Security);
        let o = RoleOverrides::new();
        let t = p.resolve(&o).unwrap();
        assert!(t
            .required_capabilities
            .contains(&ModelCapability::SecurityAnalysis));
    }

    // ---------------------------------------------------------------
    // Overrides: can raise the bar
    // ---------------------------------------------------------------

    #[test]
    fn override_can_raise_complexity() {
        let p = RoleProfile::new(Role::Developer);
        let o = RoleOverrides::new().with_complexity(Complexity::Expert);
        let t = p.resolve(&o).unwrap();
        assert_eq!(t.complexity, Complexity::Expert);
    }

    #[test]
    fn override_can_raise_risk() {
        let p = RoleProfile::new(Role::Developer);
        let o = RoleOverrides::new().with_risk(Risk::Critical);
        let t = p.resolve(&o).unwrap();
        assert_eq!(t.risk, Risk::Critical);
    }

    #[test]
    fn override_can_add_capabilities() {
        let p = RoleProfile::new(Role::Developer);
        let o = RoleOverrides::new().with_capability(Capability::Vision);
        let t = p.resolve(&o).unwrap();
        assert!(t.required_capabilities.contains(&ModelCapability::Vision));
    }

    #[test]
    fn override_bounds_extra_capabilities() {
        let mut o = RoleOverrides::new();
        for c in Capability::all() {
            o = o.with_capability(*c);
        }
        assert!(o.extra_capabilities.len() <= MAX_EXTRA_CAPABILITIES);
    }

    #[test]
    fn override_context_overrides_defaults() {
        let p = RoleProfile::new(Role::Developer);
        let o = RoleOverrides::new().with_context(50_000, 4_000);
        let t = p.resolve(&o).unwrap();
        assert_eq!(t.input_tokens, 50_000);
        assert_eq!(t.output_reserve_tokens, 4_000);
    }

    #[test]
    fn override_requires_tools_flag() {
        let p = RoleProfile::new(Role::Documenter);
        let o = RoleOverrides::new().with_tools(true);
        let t = p.resolve(&o).unwrap();
        assert!(t.requires_tools);
    }

    #[test]
    fn override_requires_vision_flag() {
        let p = RoleProfile::new(Role::Developer);
        let o = RoleOverrides::new().with_vision(true);
        let t = p.resolve(&o).unwrap();
        assert!(t.requires_vision);
    }

    #[test]
    fn override_requires_structured_output_flag() {
        let p = RoleProfile::new(Role::Developer);
        let o = RoleOverrides::new().with_structured_output(true);
        let t = p.resolve(&o).unwrap();
        assert!(t.requires_structured_output);
    }

    // ---------------------------------------------------------------
    // Overrides: latency
    // ---------------------------------------------------------------

    #[test]
    fn override_latency_takes_stricter() {
        let p = RoleProfile::new(Role::Developer); // Responsive
        let o = RoleOverrides::new().with_latency(LatencyRequirement::Interactive);
        let t = p.resolve(&o).unwrap();
        assert_eq!(t.latency_requirement, LatencyRequirement::Interactive);
    }

    #[test]
    fn override_latency_ignores_looser() {
        let p = RoleProfile::new(Role::Developer); // Responsive
        let o = RoleOverrides::new().with_latency(LatencyRequirement::Background);
        let t = p.resolve(&o).unwrap();
        assert_eq!(t.latency_requirement, LatencyRequirement::Responsive);
    }

    #[test]
    fn latency_rank_is_monotone() {
        assert!(
            latency_rank(LatencyRequirement::Any) < latency_rank(LatencyRequirement::Background)
        );
        assert!(
            latency_rank(LatencyRequirement::Background) < latency_rank(LatencyRequirement::Batch)
        );
        assert!(
            latency_rank(LatencyRequirement::Batch) < latency_rank(LatencyRequirement::Responsive)
        );
        assert!(
            latency_rank(LatencyRequirement::Responsive)
                < latency_rank(LatencyRequirement::Interactive)
        );
    }

    // ---------------------------------------------------------------
    // Overrides: cost budget
    // ---------------------------------------------------------------

    #[test]
    fn override_cost_budget_takes_tighter() {
        let p = RoleProfile::new(Role::Developer); // unlimited
        let o = RoleOverrides::new().with_cost_budget(CostBudget {
            max_input_micros_per_million: 1_000_000,
            max_output_micros_per_million: 2_000_000,
        });
        let t = p.resolve(&o).unwrap();
        assert!(t.cost_budget.any_limit());
    }

    #[test]
    fn override_cost_budget_unlimited_does_not_loosen() {
        let mut p = RoleProfile::new(Role::Developer);
        p.cost_budget = CostBudget {
            max_input_micros_per_million: 1_000_000,
            max_output_micros_per_million: 2_000_000,
        };
        let o = RoleOverrides::new().with_cost_budget(CostBudget::unlimited());
        let t = p.resolve(&o).unwrap();
        assert!(t.cost_budget.any_limit());
    }

    #[test]
    fn limit_tighter_semantics() {
        assert!(!limit_tighter(0, 100));
        assert!(!limit_tighter(0, 0));
        assert!(limit_tighter(100, 0));
        assert!(limit_tighter(100, 200));
        assert!(!limit_tighter(200, 100));
        assert!(!limit_tighter(100, 100));
    }

    #[test]
    fn budget_tighter_uses_either_dimension() {
        let a = CostBudget {
            max_input_micros_per_million: 100,
            max_output_micros_per_million: 0,
        };
        let b = CostBudget {
            max_input_micros_per_million: 200,
            max_output_micros_per_million: 0,
        };
        assert!(budget_tighter(a, b));
        assert!(!budget_tighter(b, a));
    }

    // ---------------------------------------------------------------
    // Overrides: provider preference
    // ---------------------------------------------------------------

    #[test]
    fn override_provider_hard_wins() {
        let mut p = RoleProfile::new(Role::Developer);
        p.provider_preference = ProviderPreference::PreferLocal;
        let o = RoleOverrides::new().with_provider_preference(ProviderPreference::CloudOnly);
        let t = p.resolve(&o).unwrap();
        assert!(matches!(
            t.provider_preference,
            ProviderPreference::CloudOnly
        ));
    }

    #[test]
    fn override_provider_any_leaves_role_preference() {
        let mut p = RoleProfile::new(Role::Developer);
        p.provider_preference = ProviderPreference::PreferLocal;
        let o = RoleOverrides::new().with_provider_preference(ProviderPreference::Any);
        let t = p.resolve(&o).unwrap();
        assert!(matches!(
            t.provider_preference,
            ProviderPreference::PreferLocal
        ));
    }

    // ---------------------------------------------------------------
    // Overrides: target model
    // ---------------------------------------------------------------

    #[test]
    fn override_target_model_propagates() {
        let p = RoleProfile::new(Role::Developer);
        let o = RoleOverrides::new().with_target_model("claude-opus");
        let t = p.resolve(&o).unwrap();
        assert_eq!(t.target_model.as_deref(), Some("claude-opus"));
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[test]
    fn resolve_is_deterministic() {
        let p = RoleProfile::new(Role::Security);
        let o = RoleOverrides::new()
            .with_complexity(Complexity::Expert)
            .with_context(100_000, 8_000);
        let a = p.resolve(&o).unwrap();
        let b = p.resolve(&o).unwrap();
        assert_eq!(a.complexity, b.complexity);
        assert_eq!(a.risk, b.risk);
        assert_eq!(a.required_capabilities, b.required_capabilities);
    }

    #[test]
    fn empty_overrides_preserve_role() {
        let p = RoleProfile::new(Role::Security);
        let t = p.resolve(&RoleOverrides::new()).unwrap();
        assert_eq!(t.complexity, Complexity::Expert);
        assert_eq!(t.risk, Risk::Critical);
    }

    // ---------------------------------------------------------------
    // Builder
    // ---------------------------------------------------------------

    #[test]
    fn with_target_model() {
        let p = RoleProfile::new(Role::Developer)
            .with_target_model(ProviderKind::Cloud, "deepseek-chat");
        assert!(p.target_model.is_some());
        let (prov, id) = p.target_model.as_ref().unwrap();
        assert_eq!(*prov, ProviderKind::Cloud);
        assert_eq!(id, "deepseek-chat");
    }

    #[test]
    fn with_target_model_truncates() {
        let big = "x".repeat(MAX_TARGET_MODEL_BYTES * 2);
        let p = RoleProfile::new(Role::Developer).with_target_model(ProviderKind::Mock, big);
        assert!(p.target_model.as_ref().unwrap().1.len() <= MAX_TARGET_MODEL_BYTES);
    }

    #[test]
    fn with_min_adds_capability() {
        let p = RoleProfile::new(Role::Generalist).with_min(Capability::Coding, 0.9);
        assert!(p.required_capabilities.contains(&Capability::Coding));
        assert_eq!(
            *p.min_capability_scores.get(&Capability::Coding).unwrap(),
            0.9
        );
    }

    #[test]
    fn with_min_clamps() {
        let p = RoleProfile::new(Role::Generalist).with_min(Capability::Coding, 5.0);
        assert_eq!(
            *p.min_capability_scores.get(&Capability::Coding).unwrap(),
            1.0
        );

        let p = RoleProfile::new(Role::Generalist).with_min(Capability::Coding, -1.0);
        assert_eq!(
            *p.min_capability_scores.get(&Capability::Coding).unwrap(),
            0.0
        );
    }

    #[test]
    fn with_min_maps_nan_to_zero() {
        let p = RoleProfile::new(Role::Generalist).with_min(Capability::Coding, f32::NAN);
        assert_eq!(
            *p.min_capability_scores.get(&Capability::Coding).unwrap(),
            0.0
        );
    }

    #[test]
    fn with_note_truncates() {
        let big = "x".repeat(MAX_NOTE_LEN * 2);
        let p = RoleProfile::new(Role::Generalist).with_note(big);
        assert!(p.note.len() <= MAX_NOTE_LEN);
    }

    #[test]
    fn with_note_truncates_at_utf8_boundary() {
        let big = "𝕏".repeat(MAX_NOTE_LEN * 2);
        let p = RoleProfile::new(Role::Generalist).with_note(big);
        assert!(p.note.len() <= MAX_NOTE_LEN);
        assert!(p.note.is_char_boundary(p.note.len()));
    }

    // ---------------------------------------------------------------
    // Mission binding
    // ---------------------------------------------------------------

    #[test]
    fn with_mission_sets_binding() {
        let p = RoleProfile::new(Role::Developer).with_mission("m1");
        assert!(p.is_mission_bound());
        assert_eq!(p.mission_hash.as_deref(), Some("m1"));
    }

    #[test]
    fn verify_mission_succeeds() {
        let p = RoleProfile::new(Role::Developer).with_mission("m1");
        assert!(p.verify_mission(Some("m1")).is_ok());
    }

    #[test]
    fn verify_mission_fails_when_missing() {
        let p = RoleProfile::new(Role::Developer).with_mission("m1");
        assert!(p.verify_mission(None).is_err());
    }

    #[test]
    fn verify_mission_fails_when_mismatched() {
        let p = RoleProfile::new(Role::Developer).with_mission("m1");
        assert!(p.verify_mission(Some("m2")).is_err());
    }

    #[test]
    fn resolve_rejects_mismatched_mission_guard() {
        let p = RoleProfile::new(Role::Developer).with_mission("m1");
        let o = RoleOverrides::new().with_mission_guard("m2");
        assert!(p.resolve(&o).is_err());
    }

    #[test]
    fn resolve_accepts_matching_mission_guard() {
        let p = RoleProfile::new(Role::Developer).with_mission("m1");
        let o = RoleOverrides::new().with_mission_guard("m1");
        assert!(p.resolve(&o).is_ok());
    }

    // ---------------------------------------------------------------
    // Fingerprint
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_deterministic() {
        let p1 = RoleProfile::new(Role::Security);
        let p2 = RoleProfile::new(Role::Security);
        assert_eq!(p1.fingerprint(), p2.fingerprint());
    }

    #[test]
    fn fingerprint_changes_with_mission() {
        let p1 = RoleProfile::new(Role::Security);
        let p2 = RoleProfile::new(Role::Security).with_mission("m");
        assert_ne!(p1.fingerprint(), p2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Overrides validation
    // ---------------------------------------------------------------

    #[test]
    fn overrides_validate_defaults() {
        assert!(RoleOverrides::new().validate().is_ok());
    }

    #[test]
    fn overrides_reject_empty_context() {
        let mut o = RoleOverrides::new();
        o.context = Some((0, 100));
        assert!(o.validate().is_err());
    }

    #[test]
    fn overrides_reject_empty_mission_guard() {
        let mut o = RoleOverrides::new();
        o.mission_guard = Some("".into());
        assert!(o.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_essentials() {
        let p = RoleProfile::new(Role::Security);
        let s = p.render();
        assert!(s.contains("role security"));
        assert!(s.contains("security_analysis"));
        assert!(s.contains("critical"));
    }

    #[test]
    fn render_contains_target_hint() {
        let p = RoleProfile::new(Role::Developer)
            .with_target_model(ProviderKind::Cloud, "deepseek-chat");
        let s = p.render();
        assert!(s.contains("hint"));
        assert!(s.contains("cloud:deepseek-chat"));
    }

    #[test]
    fn render_is_bounded() {
        let mut p = RoleProfile::new(Role::Generalist);
        p.note = "x".repeat(MAX_NOTE_LEN);
        p.required_capabilities = Capability::all().iter().copied().collect();
        let s = p.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 64);
    }

    // ---------------------------------------------------------------
    // Registry
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn registry_starts_with_canonical() {
        let r = RoleProfileRegistry::new();
        assert_eq!(r.len().await, Role::all().len());
        assert!(!r.is_empty().await);
    }

    #[tokio::test]
    async fn registry_register_replaces() {
        let r = RoleProfileRegistry::new();
        let custom = RoleProfile::new(Role::Developer).with_note("custom note");
        r.register(custom.clone()).await.unwrap();
        let got = r.get(Role::Developer).await.unwrap();
        assert_eq!(got.note, "custom note");
    }

    #[tokio::test]
    async fn registry_resolve_works() {
        let r = RoleProfileRegistry::new();
        let t = r
            .resolve(Role::Security, &RoleOverrides::new())
            .await
            .unwrap();
        assert_eq!(t.complexity, Complexity::Expert);
    }

    #[tokio::test]
    async fn registry_with_bound_mission_rebinds_canonical() {
        let r = RoleProfileRegistry::new().with_bound_mission("m1").unwrap();
        let p = r.get(Role::Developer).await.unwrap();
        assert_eq!(p.mission_hash.as_deref(), Some("m1"));
    }

    #[tokio::test]
    async fn registry_with_bound_mission_accepts_matching() {
        let r = RoleProfileRegistry::new().with_bound_mission("m1").unwrap();
        let p = RoleProfile::new(Role::Developer).with_mission("m1");
        r.register(p).await.unwrap();
    }

    #[tokio::test]
    async fn registry_with_bound_mission_rejects_mismatched() {
        let r = RoleProfileRegistry::new().with_bound_mission("m1").unwrap();
        let p = RoleProfile::new(Role::Developer).with_mission("m2");
        assert!(r.register(p).await.is_err());
    }

    #[tokio::test]
    async fn registry_with_bound_mission_rejects_unbound() {
        let r = RoleProfileRegistry::new().with_bound_mission("m1").unwrap();
        let p = RoleProfile::new(Role::Developer);
        assert!(r.register(p).await.is_err());
    }

    // ---------------------------------------------------------------
    // Ticket integration
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn register_refused_without_capability() {
        let consumer = mk_consumer_with_caps("m", vec![TicketCapability::read_file("**")]).await;
        let r = RoleProfileRegistry::new().with_consumer(consumer);
        let p = RoleProfile::new(Role::Developer);
        assert!(r.register(p).await.is_err());
    }

    #[tokio::test]
    async fn register_allowed_with_capability() {
        let consumer =
            mk_consumer_with_caps("m", vec![TicketCapability::run_command("role register *")])
                .await;
        let r = RoleProfileRegistry::new().with_consumer(consumer);
        let p = RoleProfile::new(Role::Developer);
        r.register(p).await.unwrap();
    }

    #[tokio::test]
    async fn resolve_refused_without_capability() {
        let consumer =
            mk_consumer_with_caps("m", vec![TicketCapability::run_command("role register *")])
                .await;
        let r = RoleProfileRegistry::new().with_consumer(consumer);
        assert!(r
            .resolve(Role::Developer, &RoleOverrides::new())
            .await
            .is_err());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let r = RoleProfileRegistry::new();
        r.save_to(&path).await.unwrap();
        let loaded = RoleProfileRegistry::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len().await, r.len().await);
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(RoleProfileRegistry::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_tampered_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("profiles.json");
        let r = RoleProfileRegistry::new();
        r.save_to(&path).await.unwrap();
        let bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["content_hash"] = serde_json::Value::String("0".repeat(64));
        tokio::fs::write(&path, serde_json::to_vec(&v).unwrap())
            .await
            .unwrap();
        assert!(RoleProfileRegistry::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Truncation
    // ---------------------------------------------------------------

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }
}
