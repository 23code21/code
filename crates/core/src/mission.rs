// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Mission Compiler — Phase 1, Front Door of the Autonomous Loop.
//
// Converts a natural-language objective into a machine-verifiable
// engineering mission. Every requirement, risk, unknown, assumption,
// constraint, dependency, and acceptance criterion carries an explicit
// epistemic status, so the rest of the system can distinguish:
//
//   * what the user actually said          (Known)
//   * what the model inferred              (Inferred)
//   * what the model assumed               (Assumed)
//   * what nobody knows                    (Unknown)
//   * what a human must decide             (RequiresHumanDecision)
//
// The compiler never silently invents critical requirements. A
// requirement that cannot be classified as `Known` is emitted with the
// smallest defensible epistemic status, and the mission trace records
// why. `RequiresHumanDecision` items block the mission gate; nothing
// downstream will proceed until a human resolves them.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The content hash is deterministic and domain-separated.
//   6. The compiler never fabricates a `Known` requirement.
//   7. `to_planning_input` is bounded and XML-safe.
//   8. A mission with any `RequiresHumanDecision` item is not "ready";
//      the gate (`mission_gate.rs`) is the only authority that can
//      transition it.
//   9. Serialization is versioned. `schema` is bumped on any
//      incompatible change to the canonical shape.
//  10. The compiler's prompt is bounded and every field it embeds is
//      XML-escaped. The compiler itself never trusts the model's
//      JSON: it re-validates every field and re-caps every string.
//  11. When the model fails to produce parseable output, the compiler
//      falls back to a minimal-but-honest mission with a single
//      `RequiresHumanDecision` requirement. It never fabricates a
//      `Known` requirement just to unblock the pipeline.
//  12. Compilation is bounded in wall time. A hung model cannot pin
//      the compiler.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tracing::warn;

use crate::llm::{stream_chat_json_opts, ChatChunk, Message, Provider, StreamOptions};

// ============================================================================
// SCHEMA VERSION
// ============================================================================

/// Bump on any incompatible change to the canonical mission shape.
pub const SCHEMA_VERSION: u32 = 1;

/// P0 — canonical mission/execution path (one-pass V5, UNVERIFIED).
/// Chat, CLI, UI commands and automation MUST dispatch through the
/// kernel (`kernel::MiloKernel`) into `mission` → `mission_gate` →
/// `plan`/`plan_search` → `task_dag` → `execution_ticket` →
/// `authorized_executor`. No second mini-orchestrator may be
/// introduced alongside this path; thin shims (CLI parsers, review
/// IPC) only parse and forward. Known documented exception (not a
/// second path): Tier-2 direct-agent `Exec`/`Orchestrate` (no gate),
/// openly tracked as R-item — consolidation, not denial.
pub fn canonical_mission_path() -> &'static str {
    "kernel::MiloKernel -> mission::Mission -> mission_gate -> plan/plan_search -> task_dag -> execution_ticket -> authorized_executor::AuthorizedExecutor"
}

/// Bump on any change to the canonical bytes that feed the content
/// hash. A bump invalidates every existing mission hash.
const CANONICAL_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

pub const MAX_TITLE_BYTES: usize = 512;
pub const MAX_SUMMARY_BYTES: usize = 4 * 1024;
pub const MAX_INTENT_BYTES: usize = 16 * 1024;
pub const MAX_ID_BYTES: usize = 64;
pub const MAX_STATEMENT_BYTES: usize = 4 * 1024;
pub const MAX_RATIONALE_BYTES: usize = 2 * 1024;
pub const MAX_SECTION_BYTES: usize = 4 * 1024;
pub const MAX_MODEL_LABEL_BYTES: usize = 256;

pub const MAX_REQUIREMENTS: usize = 256;
pub const MAX_ACCEPTANCE_CRITERIA: usize = 256;
pub const MAX_RISKS: usize = 64;
pub const MAX_UNKNOWNS: usize = 64;
pub const MAX_ASSUMPTIONS: usize = 64;
pub const MAX_CONSTRAINTS: usize = 64;
pub const MAX_DEPENDENCIES: usize = 64;
pub const MAX_SUCCESS_CONDITIONS: usize = 64;
pub const MAX_FAILURE_CONDITIONS: usize = 64;
// Storage cap, NOT the policy cap. Must exceed the mission gate's
// `MAX_RESOLVABLE_PENDING` (512): the gate refuses over-capacity
// missions with its own specific error, and that refusal must fire
// before storage validation. If this cap is ever lowered below the
// gate's, the gate's capacity tests fail with the wrong error.
pub const MAX_HUMAN_DECISIONS: usize = 1024;

pub const MAX_WARNINGS: usize = 64;
pub const MAX_TRUNCATIONS: usize = 64;
pub const MAX_DROPPED: usize = 64;

pub const MAX_COMPILER_INPUT_BYTES: usize = 128 * 1024;
pub const MAX_COMPILER_OUTPUT_BYTES: usize = 256 * 1024;
pub const MAX_COMPILER_MODEL_OUTPUT_BYTES: usize = 256 * 1024;
pub const MAX_PLANNING_INPUT_BYTES: usize = 128 * 1024;

pub const MAX_PRIORITY: u8 = 5;

pub const COMPILER_VERSION: &str = "milo-mission-compiler-v1";

/// Default model timeout for a single compilation call.
pub const DEFAULT_COMPILE_TIMEOUT_SECS: u64 = 120;

/// Hard cap on the model timeout.
pub const HARD_COMPILE_TIMEOUT_SECS: u64 = 900;

// ============================================================================
// EPISTEMIC
// ============================================================================

/// The epistemic status of any item in the mission. The distinction
/// matters: a `Known` requirement is a commitment; an `Assumed`
/// requirement is a bet the compiler is flagging; a
/// `RequiresHumanDecision` is a blocker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Epistemic {
    /// Directly stated by the user.
    Known,
    /// Derived by the compiler from user input plus workspace context.
    Inferred,
    /// Filled in by the compiler when the user was silent. Must be
    /// reviewed before it becomes a commitment.
    Assumed,
    /// Explicitly unknown. The mission can proceed with the unknown
    /// noted, but downstream consumers must not silently resolve it.
    Unknown,
    /// A human must decide before the mission can proceed. This is
    /// the only epistemic status that the mission gate blocks on.
    RequiresHumanDecision,
}

impl Epistemic {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Inferred => "inferred",
            Self::Assumed => "assumed",
            Self::Unknown => "unknown",
            Self::RequiresHumanDecision => "requires_human_decision",
        }
    }

    /// Whether this status blocks the mission gate.
    pub fn is_blocking(&self) -> bool {
        matches!(self, Self::RequiresHumanDecision)
    }

    /// Whether this status is a commitment the mission will act on.
    pub fn is_committed(&self) -> bool {
        matches!(self, Self::Known | Self::Inferred)
    }
}

// ============================================================================
// MISSION DOMAIN
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissionDomain {
    Backend,
    Frontend,
    FullStack,
    Mobile,
    Data,
    MachineLearning,
    Infrastructure,
    Library,
    Cli,
    Embedded,
    Game,
    Documentation,
    Unknown,
}

impl MissionDomain {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Backend => "backend",
            Self::Frontend => "frontend",
            Self::FullStack => "full_stack",
            Self::Mobile => "mobile",
            Self::Data => "data",
            Self::MachineLearning => "machine_learning",
            Self::Infrastructure => "infrastructure",
            Self::Library => "library",
            Self::Cli => "cli",
            Self::Embedded => "embedded",
            Self::Game => "game",
            Self::Documentation => "documentation",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        let lower = s.trim().to_ascii_lowercase();
        // Exact match first (fast path for canonical labels).
        let exact = match lower.as_str() {
            "backend" | "server" | "api" => Some(Self::Backend),
            "frontend" | "ui" | "web" => Some(Self::Frontend),
            "full_stack" | "fullstack" | "full-stack" => Some(Self::FullStack),
            "mobile" | "ios" | "android" => Some(Self::Mobile),
            "data" | "etl" | "pipeline" => Some(Self::Data),
            "machine_learning" | "ml" | "ai" => Some(Self::MachineLearning),
            "infrastructure" | "infra" | "devops" | "sre" => Some(Self::Infrastructure),
            "library" | "lib" | "crate" | "package" => Some(Self::Library),
            "cli" | "command" | "shell" => Some(Self::Cli),
            "embedded" | "firmware" => Some(Self::Embedded),
            "game" | "gamedev" => Some(Self::Game),
            "documentation" | "docs" => Some(Self::Documentation),
            _ => None,
        };
        if let Some(d) = exact {
            return d;
        }
        // Word match for phrases ("REST API" → Backend): any single
        // token matching a canonical single-word label classifies.
        // Multi-word labels with separators (full-stack, machine
        // learning) stay exact-only to avoid false positives.
        for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
            match token {
                "backend" | "server" | "api" => return Self::Backend,
                "frontend" | "ui" | "web" | "website" => return Self::Frontend,
                "mobile" | "ios" | "android" => return Self::Mobile,
                "data" => return Self::Data,
                "ml" | "ai" => return Self::MachineLearning,
                "infra" | "devops" | "sre" => return Self::Infrastructure,
                "library" | "lib" | "crate" | "package" => return Self::Library,
                "cli" => return Self::Cli,
                "embedded" | "firmware" => return Self::Embedded,
                "game" => return Self::Game,
                _ => {}
            }
        }
        Self::Unknown
    }
}

// ============================================================================
// REQUIREMENT CATEGORY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequirementCategory {
    Functional,
    NonFunctional,
    Architecture,
    Security,
    Performance,
    Scalability,
    Infrastructure,
    Testing,
    Deployment,
    Observability,
    Compliance,
    Documentation,
    Accessibility,
    Localization,
    DataIntegrity,
    Privacy,
}

impl RequirementCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Functional => "functional",
            Self::NonFunctional => "non_functional",
            Self::Architecture => "architecture",
            Self::Security => "security",
            Self::Performance => "performance",
            Self::Scalability => "scalability",
            Self::Infrastructure => "infrastructure",
            Self::Testing => "testing",
            Self::Deployment => "deployment",
            Self::Observability => "observability",
            Self::Compliance => "compliance",
            Self::Documentation => "documentation",
            Self::Accessibility => "accessibility",
            Self::Localization => "localization",
            Self::DataIntegrity => "data_integrity",
            Self::Privacy => "privacy",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "functional" | "func" => Self::Functional,
            "non_functional" | "nonfunctional" | "nfr" => Self::NonFunctional,
            "architecture" | "arch" => Self::Architecture,
            "security" | "sec" => Self::Security,
            "performance" | "perf" => Self::Performance,
            "scalability" | "scale" => Self::Scalability,
            "infrastructure" | "infra" => Self::Infrastructure,
            "testing" | "test" => Self::Testing,
            "deployment" | "deploy" => Self::Deployment,
            "observability" | "obs" => Self::Observability,
            "compliance" => Self::Compliance,
            "documentation" | "docs" => Self::Documentation,
            "accessibility" | "a11y" => Self::Accessibility,
            "localization" | "i18n" | "l10n" => Self::Localization,
            "data_integrity" | "integrity" => Self::DataIntegrity,
            "privacy" => Self::Privacy,
            _ => Self::Functional,
        }
    }
}

// ============================================================================
// SOURCE SPAN
// ============================================================================

/// A byte range in the original intent string. Optional: a
/// requirement that was inferred has no span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    pub start: u32,
    pub end: u32,
}

impl SourceSpan {
    pub fn new(start: usize, end: usize) -> Self {
        Self {
            start: u32::try_from(start.min(u32::MAX as usize)).unwrap_or(u32::MAX),
            end: u32::try_from(end.min(u32::MAX as usize)).unwrap_or(u32::MAX),
        }
    }

    pub fn len(&self) -> u32 {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(&self) -> bool {
        self.end <= self.start
    }
}

// ============================================================================
// MISSION REQUIREMENT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionRequirement {
    pub id: String,
    pub category: RequirementCategory,
    pub statement: String,
    pub epistemic: Epistemic,
    #[serde(default)]
    pub rationale: String,
    /// 1 (most critical) ..= `MAX_PRIORITY` (least critical).
    #[serde(default = "default_priority")]
    pub priority: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<SourceSpan>,
}

fn default_priority() -> u8 {
    3
}

impl MissionRequirement {
    pub fn new(
        id: impl Into<String>,
        category: RequirementCategory,
        statement: impl Into<String>,
        epistemic: Epistemic,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            category,
            statement: truncate_string(statement.into(), MAX_STATEMENT_BYTES),
            epistemic,
            rationale: String::new(),
            priority: default_priority(),
            span: None,
        }
    }

    pub fn with_rationale(mut self, r: impl Into<String>) -> Self {
        self.rationale = truncate_string(r.into(), MAX_RATIONALE_BYTES);
        self
    }

    pub fn with_priority(mut self, p: u8) -> Self {
        self.priority = p.clamp(1, MAX_PRIORITY);
        self
    }

    pub fn with_span(mut self, s: SourceSpan) -> Self {
        self.span = Some(s);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("requirement id is empty"));
        }
        if self.id.len() > MAX_ID_BYTES {
            return Err(anyhow!("requirement id exceeds {MAX_ID_BYTES} bytes"));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!("requirement '{}' has an empty statement", self.id));
        }
        if self.statement.len() > MAX_STATEMENT_BYTES {
            return Err(anyhow!(
                "requirement '{}' statement exceeds {MAX_STATEMENT_BYTES} bytes",
                self.id
            ));
        }
        if self.rationale.len() > MAX_RATIONALE_BYTES {
            return Err(anyhow!(
                "requirement '{}' rationale exceeds {MAX_RATIONALE_BYTES} bytes",
                self.id
            ));
        }
        if self.priority == 0 || self.priority > MAX_PRIORITY {
            return Err(anyhow!(
                "requirement '{}' has priority {} outside [1, {MAX_PRIORITY}]",
                self.id,
                self.priority
            ));
        }
        Ok(())
    }
}

// ============================================================================
// ACCEPTANCE CRITERION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceCriterion {
    pub id: String,
    pub statement: String,
    pub requirement_id: String,
    pub epistemic: Epistemic,
}

impl AcceptanceCriterion {
    pub fn new(
        id: impl Into<String>,
        requirement_id: impl Into<String>,
        statement: impl Into<String>,
        epistemic: Epistemic,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            statement: truncate_string(statement.into(), MAX_STATEMENT_BYTES),
            requirement_id: truncate_string(requirement_id.into(), MAX_ID_BYTES),
            epistemic,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("acceptance criterion id is empty"));
        }
        if self.id.len() > MAX_ID_BYTES {
            return Err(anyhow!(
                "acceptance criterion id exceeds {MAX_ID_BYTES} bytes"
            ));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!(
                "acceptance criterion '{}' has an empty statement",
                self.id
            ));
        }
        if self.statement.len() > MAX_STATEMENT_BYTES {
            return Err(anyhow!(
                "acceptance criterion '{}' statement exceeds {MAX_STATEMENT_BYTES} bytes",
                self.id
            ));
        }
        if self.requirement_id.trim().is_empty() {
            return Err(anyhow!(
                "acceptance criterion '{}' has an empty requirement_id",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// MISSION RISK
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionRisk {
    pub id: String,
    pub statement: String,
    pub epistemic: Epistemic,
    #[serde(default)]
    pub likelihood: RiskLikelihood,
    #[serde(default)]
    pub impact: RiskImpact,
    #[serde(default)]
    pub mitigation: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLikelihood {
    Rare,
    Unlikely,
    #[default]
    Possible,
    Likely,
    AlmostCertain,
}

impl RiskLikelihood {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Rare => "rare",
            Self::Unlikely => "unlikely",
            Self::Possible => "possible",
            Self::Likely => "likely",
            Self::AlmostCertain => "almost_certain",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "rare" => Self::Rare,
            "unlikely" => Self::Unlikely,
            "likely" => Self::Likely,
            "almost_certain" | "almostcertain" | "certain" => Self::AlmostCertain,
            _ => Self::Possible,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskImpact {
    Negligible,
    Minor,
    #[default]
    Moderate,
    Major,
    Severe,
}

impl RiskImpact {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Negligible => "negligible",
            Self::Minor => "minor",
            Self::Moderate => "moderate",
            Self::Major => "major",
            Self::Severe => "severe",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "negligible" => Self::Negligible,
            "minor" => Self::Minor,
            "major" => Self::Major,
            "severe" | "critical" => Self::Severe,
            _ => Self::Moderate,
        }
    }
}

impl MissionRisk {
    pub fn new(id: impl Into<String>, statement: impl Into<String>, epistemic: Epistemic) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            statement: truncate_string(statement.into(), MAX_STATEMENT_BYTES),
            epistemic,
            likelihood: RiskLikelihood::default(),
            impact: RiskImpact::default(),
            mitigation: String::new(),
        }
    }

    pub fn with_likelihood(mut self, l: RiskLikelihood) -> Self {
        self.likelihood = l;
        self
    }

    pub fn with_impact(mut self, i: RiskImpact) -> Self {
        self.impact = i;
        self
    }

    pub fn with_mitigation(mut self, m: impl Into<String>) -> Self {
        self.mitigation = truncate_string(m.into(), MAX_RATIONALE_BYTES);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("risk id is empty"));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!("risk '{}' has an empty statement", self.id));
        }
        if self.statement.len() > MAX_STATEMENT_BYTES {
            return Err(anyhow!(
                "risk '{}' statement exceeds {MAX_STATEMENT_BYTES} bytes",
                self.id
            ));
        }
        if self.mitigation.len() > MAX_RATIONALE_BYTES {
            return Err(anyhow!(
                "risk '{}' mitigation exceeds {MAX_RATIONALE_BYTES} bytes",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// MISSION UNKNOWN
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionUnknown {
    pub id: String,
    pub question: String,
    pub impact: String,
    pub epistemic: Epistemic,
}

impl MissionUnknown {
    pub fn new(
        id: impl Into<String>,
        question: impl Into<String>,
        impact: impl Into<String>,
        epistemic: Epistemic,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            question: truncate_string(question.into(), MAX_STATEMENT_BYTES),
            impact: truncate_string(impact.into(), MAX_SECTION_BYTES),
            epistemic,
        }
    }

    /// Convenience constructor for the common case of a question that
    /// requires a human decision.
    pub fn requires_human(
        id: impl Into<String>,
        question: impl Into<String>,
        impact: impl Into<String>,
    ) -> Self {
        Self::new(id, question, impact, Epistemic::RequiresHumanDecision)
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("unknown id is empty"));
        }
        if self.question.trim().is_empty() {
            return Err(anyhow!("unknown '{}' has an empty question", self.id));
        }
        if self.question.len() > MAX_STATEMENT_BYTES {
            return Err(anyhow!(
                "unknown '{}' question exceeds {MAX_STATEMENT_BYTES} bytes",
                self.id
            ));
        }
        if self.impact.len() > MAX_SECTION_BYTES {
            return Err(anyhow!(
                "unknown '{}' impact exceeds {MAX_SECTION_BYTES} bytes",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// MISSION ASSUMPTION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionAssumption {
    pub id: String,
    pub statement: String,
    pub epistemic: Epistemic,
    #[serde(default)]
    pub impact_if_wrong: String,
}

impl MissionAssumption {
    pub fn new(id: impl Into<String>, statement: impl Into<String>, epistemic: Epistemic) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            statement: truncate_string(statement.into(), MAX_STATEMENT_BYTES),
            epistemic,
            impact_if_wrong: String::new(),
        }
    }

    pub fn with_impact_if_wrong(mut self, s: impl Into<String>) -> Self {
        self.impact_if_wrong = truncate_string(s.into(), MAX_SECTION_BYTES);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("assumption id is empty"));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!("assumption '{}' has an empty statement", self.id));
        }
        if self.statement.len() > MAX_STATEMENT_BYTES {
            return Err(anyhow!(
                "assumption '{}' statement exceeds {MAX_STATEMENT_BYTES} bytes",
                self.id
            ));
        }
        if self.impact_if_wrong.len() > MAX_SECTION_BYTES {
            return Err(anyhow!(
                "assumption '{}' impact_if_wrong exceeds {MAX_SECTION_BYTES} bytes",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// MISSION CONSTRAINT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionConstraint {
    pub id: String,
    pub statement: String,
    pub epistemic: Epistemic,
    #[serde(default)]
    pub source: String,
}

impl MissionConstraint {
    pub fn new(id: impl Into<String>, statement: impl Into<String>, epistemic: Epistemic) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            statement: truncate_string(statement.into(), MAX_STATEMENT_BYTES),
            epistemic,
            source: String::new(),
        }
    }

    pub fn with_source(mut self, s: impl Into<String>) -> Self {
        self.source = truncate_string(s.into(), MAX_SECTION_BYTES);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("constraint id is empty"));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!("constraint '{}' has an empty statement", self.id));
        }
        if self.statement.len() > MAX_STATEMENT_BYTES {
            return Err(anyhow!(
                "constraint '{}' statement exceeds {MAX_STATEMENT_BYTES} bytes",
                self.id
            ));
        }
        if self.source.len() > MAX_SECTION_BYTES {
            return Err(anyhow!(
                "constraint '{}' source exceeds {MAX_SECTION_BYTES} bytes",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// MISSION DEPENDENCY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    #[default]
    Internal,
    External,
    Service,
    Library,
    Data,
    Team,
    Provider,
}

impl DependencyKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::External => "external",
            Self::Service => "service",
            Self::Library => "library",
            Self::Data => "data",
            Self::Team => "team",
            Self::Provider => "provider",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "external" => Self::External,
            "service" => Self::Service,
            "library" | "lib" => Self::Library,
            "data" | "dataset" => Self::Data,
            "team" | "human" => Self::Team,
            "provider" | "vendor" => Self::Provider,
            _ => Self::Internal,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionDependency {
    pub id: String,
    pub statement: String,
    pub epistemic: Epistemic,
    #[serde(default)]
    pub kind: DependencyKind,
}

impl MissionDependency {
    pub fn new(id: impl Into<String>, statement: impl Into<String>, epistemic: Epistemic) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_BYTES),
            statement: truncate_string(statement.into(), MAX_STATEMENT_BYTES),
            epistemic,
            kind: DependencyKind::default(),
        }
    }

    pub fn with_kind(mut self, k: DependencyKind) -> Self {
        self.kind = k;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("dependency id is empty"));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!("dependency '{}' has an empty statement", self.id));
        }
        if self.statement.len() > MAX_STATEMENT_BYTES {
            return Err(anyhow!(
                "dependency '{}' statement exceeds {MAX_STATEMENT_BYTES} bytes",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// MISSION TRACE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonParsing {
    /// The model returned strict JSON on the first try.
    Strict,
    /// The model returned JSON that needed repair (fences, prose, or
    /// trailing content).
    Lenient,
    /// The model's output could not be parsed. The mission was
    /// produced by the fallback path.
    Failed,
}

impl JsonParsing {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Lenient => "lenient",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissionTrace {
    pub compiler_version: String,
    pub intent_bytes: usize,
    pub workspace_context_bytes: usize,
    pub raw_model_bytes: usize,
    pub elapsed_ms: u64,
    pub json_parsing: JsonParsing,
    #[serde(default)]
    pub truncations: Vec<String>,
    #[serde(default)]
    pub dropped: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_label: Option<String>,
}

impl Default for MissionTrace {
    fn default() -> Self {
        Self {
            compiler_version: COMPILER_VERSION.to_string(),
            intent_bytes: 0,
            workspace_context_bytes: 0,
            raw_model_bytes: 0,
            elapsed_ms: 0,
            json_parsing: JsonParsing::Failed,
            truncations: Vec::new(),
            dropped: Vec::new(),
            warnings: Vec::new(),
            model_label: None,
        }
    }
}

impl MissionTrace {
    pub fn push_warning(&mut self, s: impl Into<String>) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings
                .push(truncate_string(s.into(), MAX_SECTION_BYTES));
        }
    }

    pub fn push_truncation(&mut self, s: impl Into<String>) {
        if self.truncations.len() < MAX_TRUNCATIONS {
            self.truncations
                .push(truncate_string(s.into(), MAX_SECTION_BYTES));
        }
    }

    pub fn push_dropped(&mut self, s: impl Into<String>) {
        if self.dropped.len() < MAX_DROPPED {
            self.dropped
                .push(truncate_string(s.into(), MAX_SECTION_BYTES));
        }
    }

    /// Whether any item in the trace indicates a degraded compile.
    pub fn is_degraded(&self) -> bool {
        self.json_parsing == JsonParsing::Failed
            || !self.truncations.is_empty()
            || !self.dropped.is_empty()
    }
}

// ============================================================================
// MISSION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mission {
    pub schema: u32,
    /// Recomputed by `recompute_hash`. Callers that mutate a mission
    /// must call `recompute_hash` before using the mission in a
    /// mission-gated pipeline.
    pub content_hash: String,
    pub title: String,
    pub summary: String,
    pub domain: MissionDomain,
    pub intent: String,
    pub requirements: Vec<MissionRequirement>,
    pub acceptance_criteria: Vec<AcceptanceCriterion>,
    pub risks: Vec<MissionRisk>,
    pub unknowns: Vec<MissionUnknown>,
    pub assumptions: Vec<MissionAssumption>,
    pub constraints: Vec<MissionConstraint>,
    pub dependencies: Vec<MissionDependency>,
    pub success_conditions: Vec<String>,
    pub failure_conditions: Vec<String>,
    pub human_decisions: Vec<String>,
    pub trace: MissionTrace,
}

impl Mission {
    /// Construct a minimal, honest mission for the fallback path.
    /// The mission contains exactly one `RequiresHumanDecision`
    /// requirement and exactly one human decision. It is not
/// ready — the gate will block it — but it is a valid mission.
    #[allow(clippy::field_reassign_with_default)]
    pub fn fallback(intent: impl Into<String>, reason: impl Into<String>) -> Self {
        let intent = truncate_string(intent.into(), MAX_INTENT_BYTES);
        let reason = truncate_string(reason.into(), MAX_SECTION_BYTES);
 
        let mut trace = MissionTrace::default();
        trace.json_parsing = JsonParsing::Failed;
        trace.push_warning(reason);

        let mut m = Self {
            schema: SCHEMA_VERSION,
            content_hash: String::new(),
            title: "Uncompiled intent".to_string(),
            summary: "The compiler could not produce a structured mission. \
                      A human must decide how to proceed."
                .to_string(),
            domain: MissionDomain::Unknown,
            intent,
            requirements: vec![MissionRequirement::new(
                "R1",
                RequirementCategory::Functional,
                "The compiler could not derive a requirement from the intent.",
                Epistemic::RequiresHumanDecision,
            )
            .with_rationale("Compilation failed; a human must restate the intent.")],
            acceptance_criteria: Vec::new(),
            risks: Vec::new(),
            unknowns: vec![MissionUnknown::requires_human(
                "U1",
                "What is the objective?",
                "Without an objective, no work can proceed.",
            )],
            assumptions: Vec::new(),
            constraints: Vec::new(),
            dependencies: Vec::new(),
            success_conditions: Vec::new(),
            failure_conditions: Vec::new(),
            human_decisions: vec![
                "Restate the objective in concrete, verifiable terms.".to_string()
            ],
            trace,
        };
        m.content_hash = m.recompute_hash();
        m
    }

    /// Construct an empty mission skeleton bound to `intent`. Used by
    /// tests and by callers that build a mission incrementally.
    pub fn skeleton(intent: impl Into<String>) -> Self {
        let intent = truncate_string(intent.into(), MAX_INTENT_BYTES);
        let mut m = Self {
            schema: SCHEMA_VERSION,
            content_hash: String::new(),
            title: "Untitled mission".to_string(),
            summary: String::new(),
            domain: MissionDomain::Unknown,
            intent,
            requirements: Vec::new(),
            acceptance_criteria: Vec::new(),
            risks: Vec::new(),
            unknowns: Vec::new(),
            assumptions: Vec::new(),
            constraints: Vec::new(),
            dependencies: Vec::new(),
            success_conditions: Vec::new(),
            failure_conditions: Vec::new(),
            human_decisions: Vec::new(),
            trace: MissionTrace::default(),
        };
        m.content_hash = m.recompute_hash();
        m
    }

    // ------------------------------------------------------------------
    // BUILDERS
    // ------------------------------------------------------------------

    /// P1 — review surface (pure, bounded). Collects the ids of every
    /// requirement, assumption and unknown that is NOT a commitment
    /// (`Assumed`, `Unknown`, `RequiresHumanDecision`). Non-critical
    /// unclarities proceed with a recorded conservative assumption;
    /// safety-critical items block at the gate. Capped at 64 ids.
    pub fn needs_review_summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.requirements {
            if !r.epistemic.is_committed() && out.len() < 64 {
                out.push(format!("requirement:{}", r.id));
            }
        }
        for a in &self.assumptions {
            if !a.epistemic.is_committed() && out.len() < 64 {
                out.push(format!("assumption:{}", a.id));
            }
        }
        for u in &self.unknowns {
            if out.len() < 64 {
                out.push(format!("unknown:{}", u.id));
            }
        }
        out
    }

    pub fn with_title(mut self, t: impl Into<String>) -> Self {
        self.title = truncate_string(t.into(), MAX_TITLE_BYTES);
        self
    }

    pub fn with_summary(mut self, s: impl Into<String>) -> Self {
        self.summary = truncate_string(s.into(), MAX_SUMMARY_BYTES);
        self
    }

    pub fn with_domain(mut self, d: MissionDomain) -> Self {
        self.domain = d;
        self
    }

    pub fn with_requirement(mut self, r: MissionRequirement) -> Self {
        if self.requirements.len() < MAX_REQUIREMENTS {
            self.requirements.push(r);
        }
        self
    }

    pub fn with_acceptance(mut self, a: AcceptanceCriterion) -> Self {
        if self.acceptance_criteria.len() < MAX_ACCEPTANCE_CRITERIA {
            self.acceptance_criteria.push(a);
        }
        self
    }

    pub fn with_risk(mut self, r: MissionRisk) -> Self {
        if self.risks.len() < MAX_RISKS {
            self.risks.push(r);
        }
        self
    }

    pub fn with_unknown(mut self, u: MissionUnknown) -> Self {
        if self.unknowns.len() < MAX_UNKNOWNS {
            self.unknowns.push(u);
        }
        self
    }

    pub fn with_assumption(mut self, a: MissionAssumption) -> Self {
        if self.assumptions.len() < MAX_ASSUMPTIONS {
            self.assumptions.push(a);
        }
        self
    }

    pub fn with_constraint(mut self, c: MissionConstraint) -> Self {
        if self.constraints.len() < MAX_CONSTRAINTS {
            self.constraints.push(c);
        }
        self
    }

    pub fn with_dependency(mut self, d: MissionDependency) -> Self {
        if self.dependencies.len() < MAX_DEPENDENCIES {
            self.dependencies.push(d);
        }
        self
    }

    pub fn with_success_condition(mut self, s: impl Into<String>) -> Self {
        if self.success_conditions.len() < MAX_SUCCESS_CONDITIONS {
            let s = truncate_string(s.into(), MAX_STATEMENT_BYTES);
            if !s.is_empty() && !self.success_conditions.iter().any(|x| x == &s) {
                self.success_conditions.push(s);
            }
        }
        self
    }

    pub fn with_failure_condition(mut self, s: impl Into<String>) -> Self {
        if self.failure_conditions.len() < MAX_FAILURE_CONDITIONS {
            let s = truncate_string(s.into(), MAX_STATEMENT_BYTES);
            if !s.is_empty() && !self.failure_conditions.iter().any(|x| x == &s) {
                self.failure_conditions.push(s);
            }
        }
        self
    }

    pub fn with_human_decision(mut self, s: impl Into<String>) -> Self {
        if self.human_decisions.len() < MAX_HUMAN_DECISIONS {
            let s = truncate_string(s.into(), MAX_STATEMENT_BYTES);
            if !s.is_empty() && !self.human_decisions.iter().any(|x| x == &s) {
                self.human_decisions.push(s);
            }
        }
        self
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    /// Whether any item in the mission carries `RequiresHumanDecision`.
    /// The gate blocks on this.
    pub fn requires_human_decision(&self) -> bool {
        self.requirements.iter().any(|r| r.epistemic.is_blocking())
            || self.unknowns.iter().any(|u| u.epistemic.is_blocking())
            || self
                .acceptance_criteria
                .iter()
                .any(|a| a.epistemic.is_blocking())
            || !self.human_decisions.is_empty()
    }

    /// Every requirement ID that is referenced by an acceptance
    /// criterion, in sorted order.
    pub fn referenced_requirement_ids(&self) -> BTreeSet<&str> {
        self.acceptance_criteria
            .iter()
            .map(|a| a.requirement_id.as_str())
            .collect()
    }

    pub fn requirement_ids(&self) -> BTreeSet<&str> {
        self.requirements.iter().map(|r| r.id.as_str()).collect()
    }

    /// Owned requirement ids for the evidence coverage matrix
    /// ([`crate::evidence::EvidenceStore::requirement_coverage`]).
    /// Bounded by `MAX_REQUIREMENTS`; ids are already truncated at
    /// construction. A requirement with no matching evidence claim
    /// surfaces as `Unsupported` (UNVERIFIED), never as green.
    pub fn coverage_subjects(&self) -> Vec<String> {
        self.requirements
            .iter()
            .take(MAX_REQUIREMENTS)
            .map(|r| r.id.clone())
            .collect()
    }

    /// Whether every acceptance criterion references an existing
    /// requirement.
    pub fn acceptance_criteria_are_consistent(&self) -> bool {
        let ids = self.requirement_ids();
        self.acceptance_criteria
            .iter()
            .all(|a| ids.contains(a.requirement_id.as_str()))
    }

    /// Whether every committed requirement (`Known` or `Inferred`)
    /// has at least one acceptance criterion. A committed requirement
    /// without a criterion cannot be verified.
    pub fn committed_requirements_are_verifiable(&self) -> bool {
        let referenced = self.referenced_requirement_ids();
        self.requirements
            .iter()
            .filter(|r| r.epistemic.is_committed())
            .all(|r| referenced.contains(r.id.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.requirements.is_empty() && self.intent.trim().is_empty()
    }

    // ------------------------------------------------------------------
    // VALIDATION
    // ------------------------------------------------------------------

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "mission schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.title.trim().is_empty() {
            return Err(anyhow!("mission title is empty"));
        }
        if self.title.len() > MAX_TITLE_BYTES {
            return Err(anyhow!("mission title exceeds {MAX_TITLE_BYTES} bytes"));
        }
        if self.summary.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!("mission summary exceeds {MAX_SUMMARY_BYTES} bytes"));
        }
        if self.intent.trim().is_empty() {
            return Err(anyhow!("mission intent is empty"));
        }
        if self.intent.len() > MAX_INTENT_BYTES {
            return Err(anyhow!("mission intent exceeds {MAX_INTENT_BYTES} bytes"));
        }

        if self.requirements.len() > MAX_REQUIREMENTS {
            return Err(anyhow!(
                "mission has {} requirements, cap is {MAX_REQUIREMENTS}",
                self.requirements.len()
            ));
        }
        if self.acceptance_criteria.len() > MAX_ACCEPTANCE_CRITERIA {
            return Err(anyhow!(
                "mission has {} acceptance criteria, cap is {MAX_ACCEPTANCE_CRITERIA}",
                self.acceptance_criteria.len()
            ));
        }
        if self.risks.len() > MAX_RISKS {
            return Err(anyhow!(
                "mission has {} risks, cap is {MAX_RISKS}",
                self.risks.len()
            ));
        }
        if self.unknowns.len() > MAX_UNKNOWNS {
            return Err(anyhow!(
                "mission has {} unknowns, cap is {MAX_UNKNOWNS}",
                self.unknowns.len()
            ));
        }
        if self.assumptions.len() > MAX_ASSUMPTIONS {
            return Err(anyhow!(
                "mission has {} assumptions, cap is {MAX_ASSUMPTIONS}",
                self.assumptions.len()
            ));
        }
        if self.constraints.len() > MAX_CONSTRAINTS {
            return Err(anyhow!(
                "mission has {} constraints, cap is {MAX_CONSTRAINTS}",
                self.constraints.len()
            ));
        }
        if self.dependencies.len() > MAX_DEPENDENCIES {
            return Err(anyhow!(
                "mission has {} dependencies, cap is {MAX_DEPENDENCIES}",
                self.dependencies.len()
            ));
        }
        if self.success_conditions.len() > MAX_SUCCESS_CONDITIONS {
            return Err(anyhow!("too many success conditions"));
        }
        if self.failure_conditions.len() > MAX_FAILURE_CONDITIONS {
            return Err(anyhow!("too many failure conditions"));
        }
        if self.human_decisions.len() > MAX_HUMAN_DECISIONS {
            return Err(anyhow!("too many human decisions"));
        }

        // Item-level validation.
        let mut req_ids: BTreeSet<&str> = BTreeSet::new();
        for r in &self.requirements {
            r.validate()?;
            if !req_ids.insert(r.id.as_str()) {
                return Err(anyhow!("duplicate requirement id: {}", r.id));
            }
        }
        let mut ac_ids: BTreeSet<&str> = BTreeSet::new();
        for a in &self.acceptance_criteria {
            a.validate()?;
            if !ac_ids.insert(a.id.as_str()) {
                return Err(anyhow!("duplicate acceptance criterion id: {}", a.id));
            }
            if !req_ids.contains(a.requirement_id.as_str()) {
                return Err(anyhow!(
                    "acceptance criterion '{}' references unknown requirement '{}'",
                    a.id,
                    a.requirement_id
                ));
            }
        }
        let mut risk_ids: BTreeSet<&str> = BTreeSet::new();
        for r in &self.risks {
            r.validate()?;
            if !risk_ids.insert(r.id.as_str()) {
                return Err(anyhow!("duplicate risk id: {}", r.id));
            }
        }
        let mut unknown_ids: BTreeSet<&str> = BTreeSet::new();
        for u in &self.unknowns {
            u.validate()?;
            if !unknown_ids.insert(u.id.as_str()) {
                return Err(anyhow!("duplicate unknown id: {}", u.id));
            }
        }
        let mut assumption_ids: BTreeSet<&str> = BTreeSet::new();
        for a in &self.assumptions {
            a.validate()?;
            if !assumption_ids.insert(a.id.as_str()) {
                return Err(anyhow!("duplicate assumption id: {}", a.id));
            }
        }
        let mut constraint_ids: BTreeSet<&str> = BTreeSet::new();
        for c in &self.constraints {
            c.validate()?;
            if !constraint_ids.insert(c.id.as_str()) {
                return Err(anyhow!("duplicate constraint id: {}", c.id));
            }
        }
        let mut dep_ids: BTreeSet<&str> = BTreeSet::new();
        for d in &self.dependencies {
            d.validate()?;
            if !dep_ids.insert(d.id.as_str()) {
                return Err(anyhow!("duplicate dependency id: {}", d.id));
            }
        }

        for s in &self.success_conditions {
            if s.len() > MAX_STATEMENT_BYTES {
                return Err(anyhow!("success condition exceeds {MAX_STATEMENT_BYTES}"));
            }
        }
        for s in &self.failure_conditions {
            if s.len() > MAX_STATEMENT_BYTES {
                return Err(anyhow!("failure condition exceeds {MAX_STATEMENT_BYTES}"));
            }
        }
        for s in &self.human_decisions {
            if s.len() > MAX_STATEMENT_BYTES {
                return Err(anyhow!("human decision exceeds {MAX_STATEMENT_BYTES}"));
            }
        }

        // Trace bounds.
        if self.trace.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!("mission trace has too many warnings"));
        }
        if self.trace.truncations.len() > MAX_TRUNCATIONS {
            return Err(anyhow!("mission trace has too many truncations"));
        }
        if self.trace.dropped.len() > MAX_DROPPED {
            return Err(anyhow!("mission trace has too many dropped items"));
        }

        Ok(())
    }

    // ------------------------------------------------------------------
    // HASH
    // ------------------------------------------------------------------

    /// Recompute the content hash. Deterministic, domain-separated.
    /// Callers that mutate a mission must call this before using the
    /// mission in a mission-gated pipeline.
    ///
    /// P0 — canonical entry rule: chat, CLI, UI commands and automation
    /// MUST arrive at a `Mission` through `MissionCompiler::compile`
    /// (or `Mission::fallback` / `Mission::skeleton` + `recompute_hash`
    /// for offline paths) and then pass `MissionGate` before any
    /// planning or execution. No caller may mint its own mini-mission
    /// shape that bypasses the gate.
    pub fn recompute_hash(&self) -> String {
        let bytes = self.canonical_bytes();
        let mut h = Sha256::new();
        h.update(&bytes);
        hex::encode(h.finalize())
    }

    /// Canonical byte representation. Every dynamic field is length-
    /// prefixed, so a concatenation cannot be forged by moving bytes
    /// between fields.
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(2_048);
        buf.extend_from_slice(b"milo-mission-v1\x00");
        write_u32_le(&mut buf, CANONICAL_VERSION);
        write_u32_le(&mut buf, self.schema);
        write_len_str(&mut buf, &self.title);
        write_len_str(&mut buf, &self.summary);
        write_len_str(&mut buf, self.domain.label());
        write_len_str(&mut buf, &self.intent);

        write_u32_le(
            &mut buf,
            u32::try_from(self.requirements.len()).unwrap_or(u32::MAX),
        );
        for r in &self.requirements {
            write_len_str(&mut buf, &r.id);
            write_len_str(&mut buf, r.category.label());
            write_len_str(&mut buf, &r.statement);
            write_len_str(&mut buf, r.epistemic.label());
            write_len_str(&mut buf, &r.rationale);
            buf.push(r.priority);
            match &r.span {
                Some(s) => {
                    buf.push(1);
                    write_u32_le(&mut buf, s.start);
                    write_u32_le(&mut buf, s.end);
                }
                None => buf.push(0),
            }
        }

        write_u32_le(
            &mut buf,
            u32::try_from(self.acceptance_criteria.len()).unwrap_or(u32::MAX),
        );
        for a in &self.acceptance_criteria {
            write_len_str(&mut buf, &a.id);
            write_len_str(&mut buf, &a.statement);
            write_len_str(&mut buf, &a.requirement_id);
            write_len_str(&mut buf, a.epistemic.label());
        }

        write_u32_le(
            &mut buf,
            u32::try_from(self.risks.len()).unwrap_or(u32::MAX),
        );
        for r in &self.risks {
            write_len_str(&mut buf, &r.id);
            write_len_str(&mut buf, &r.statement);
            write_len_str(&mut buf, r.epistemic.label());
            write_len_str(&mut buf, r.likelihood.label());
            write_len_str(&mut buf, r.impact.label());
            write_len_str(&mut buf, &r.mitigation);
        }

        write_u32_le(
            &mut buf,
            u32::try_from(self.unknowns.len()).unwrap_or(u32::MAX),
        );
        for u in &self.unknowns {
            write_len_str(&mut buf, &u.id);
            write_len_str(&mut buf, &u.question);
            write_len_str(&mut buf, &u.impact);
            write_len_str(&mut buf, u.epistemic.label());
        }

        write_u32_le(
            &mut buf,
            u32::try_from(self.assumptions.len()).unwrap_or(u32::MAX),
        );
        for a in &self.assumptions {
            write_len_str(&mut buf, &a.id);
            write_len_str(&mut buf, &a.statement);
            write_len_str(&mut buf, a.epistemic.label());
            write_len_str(&mut buf, &a.impact_if_wrong);
        }

        write_u32_le(
            &mut buf,
            u32::try_from(self.constraints.len()).unwrap_or(u32::MAX),
        );
        for c in &self.constraints {
            write_len_str(&mut buf, &c.id);
            write_len_str(&mut buf, &c.statement);
            write_len_str(&mut buf, c.epistemic.label());
            write_len_str(&mut buf, &c.source);
        }

        write_u32_le(
            &mut buf,
            u32::try_from(self.dependencies.len()).unwrap_or(u32::MAX),
        );
        for d in &self.dependencies {
            write_len_str(&mut buf, &d.id);
            write_len_str(&mut buf, &d.statement);
            write_len_str(&mut buf, d.epistemic.label());
            write_len_str(&mut buf, d.kind.label());
        }

        write_u32_le(
            &mut buf,
            u32::try_from(self.success_conditions.len()).unwrap_or(u32::MAX),
        );
        for s in &self.success_conditions {
            write_len_str(&mut buf, s);
        }
        write_u32_le(
            &mut buf,
            u32::try_from(self.failure_conditions.len()).unwrap_or(u32::MAX),
        );
        for s in &self.failure_conditions {
            write_len_str(&mut buf, s);
        }
        write_u32_le(
            &mut buf,
            u32::try_from(self.human_decisions.len()).unwrap_or(u32::MAX),
        );
        for s in &self.human_decisions {
            write_len_str(&mut buf, s);
        }

        // Trace is intentionally excluded from the content hash: the
        // trace describes the *production* of the mission, not the
        // mission itself. Two missions with the same content and
        // different traces must hash identically.
        buf
    }

    /// A short display prefix of the content hash.
    pub fn short_hash(&self) -> String {
        let h = &self.content_hash;
        h.get(..16.min(h.len())).unwrap_or("").to_string()
    }

    // ------------------------------------------------------------------
    // RENDER
    // ------------------------------------------------------------------

    /// Render for human display. Bounded.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(2_048);
        out.push_str(&format!("mission: {}\n", self.title));
        out.push_str(&format!("domain: {}\n", self.domain.label()));
        out.push_str(&format!("hash: {}\n", self.short_hash()));
        if !self.summary.is_empty() {
            out.push_str(&format!("summary: {}\n", self.summary));
        }
        out.push_str(&format!("\nintent:\n{}\n", self.intent));

        if !self.requirements.is_empty() {
            out.push_str(&format!("\nrequirements ({}):\n", self.requirements.len()));
            for r in &self.requirements {
                out.push_str(&format!(
                    "  [{}] {} ({}, priority {})\n    {}\n",
                    r.id,
                    r.category.label(),
                    r.epistemic.label(),
                    r.priority,
                    r.statement,
                ));
            }
        }
        if !self.acceptance_criteria.is_empty() {
            out.push_str(&format!(
                "\nacceptance criteria ({}):\n",
                self.acceptance_criteria.len()
            ));
            for a in &self.acceptance_criteria {
                out.push_str(&format!(
                    "  [{}] (req {}) {}\n",
                    a.id, a.requirement_id, a.statement,
                ));
            }
        }
        if !self.risks.is_empty() {
            out.push_str(&format!("\nrisks ({}):\n", self.risks.len()));
            for r in &self.risks {
                out.push_str(&format!(
                    "  [{}] ({}/{}) {}\n",
                    r.id,
                    r.likelihood.label(),
                    r.impact.label(),
                    r.statement,
                ));
            }
        }
        if !self.unknowns.is_empty() {
            out.push_str(&format!("\nunknowns ({}):\n", self.unknowns.len()));
            for u in &self.unknowns {
                out.push_str(&format!(
                    "  [{}] ({}) {}\n",
                    u.id,
                    u.epistemic.label(),
                    u.question,
                ));
            }
        }
        if !self.assumptions.is_empty() {
            out.push_str(&format!("\nassumptions ({}):\n", self.assumptions.len()));
            for a in &self.assumptions {
                out.push_str(&format!(
                    "  [{}] ({}) {}\n",
                    a.id,
                    a.epistemic.label(),
                    a.statement,
                ));
            }
        }
        if !self.constraints.is_empty() {
            out.push_str(&format!("\nconstraints ({}):\n", self.constraints.len()));
            for c in &self.constraints {
                out.push_str(&format!(
                    "  [{}] ({}) {}\n",
                    c.id,
                    c.epistemic.label(),
                    c.statement,
                ));
            }
        }
        if !self.dependencies.is_empty() {
            out.push_str(&format!("\ndependencies ({}):\n", self.dependencies.len()));
            for d in &self.dependencies {
                out.push_str(&format!(
                    "  [{}] ({}, {}) {}\n",
                    d.id,
                    d.kind.label(),
                    d.epistemic.label(),
                    d.statement,
                ));
            }
        }
        if !self.success_conditions.is_empty() {
            out.push_str("\nsuccess conditions:\n");
            for s in &self.success_conditions {
                out.push_str(&format!("  - {s}\n"));
            }
        }
        if !self.failure_conditions.is_empty() {
            out.push_str("\nfailure conditions:\n");
            for s in &self.failure_conditions {
                out.push_str(&format!("  - {s}\n"));
            }
        }
        if !self.human_decisions.is_empty() {
            out.push_str("\nhuman decisions required:\n");
            for s in &self.human_decisions {
                out.push_str(&format!("  - {s}\n"));
            }
        }
        out
    }

    /// Render the mission for a planning prompt. Bounded and
    /// XML-safe. Every dynamic field is escaped.
    pub fn to_planning_input(&self) -> String {
        let mut out = String::with_capacity(4_096);

        let mut push = |s: &str| -> bool {
            if out.len() + s.len() > MAX_PLANNING_INPUT_BYTES {
                return false;
            }
            out.push_str(s);
            true
        };

        if !push("<mission>\n") {
            return out;
        }
        let _ = push(&format!(
            "title: {}\n",
            escape_xml(truncate_str(&self.title, 256))
        ));
        let _ = push(&format!("domain: {}\n", self.domain.label()));
        let _ = push(&format!("hash: {}\n", self.short_hash()));
        if !self.summary.is_empty() {
            let _ = push(&format!(
                "summary: {}\n",
                escape_xml(truncate_str(&self.summary, 1_024))
            ));
        }

        let _ = push("\nintent:\n");
        let _ = push(&escape_xml(truncate_str(&self.intent, 4_096)));
        let _ = push("\n\n");

        if !self.requirements.is_empty() {
            let _ = push(&format!("requirements ({}):\n", self.requirements.len()));
            for r in &self.requirements {
                let line = format!(
                    "- [{}] {} ({}, P{}) {}\n",
                    escape_xml(&r.id),
                    r.category.label(),
                    r.epistemic.label(),
                    r.priority,
                    escape_xml(truncate_str(&r.statement, 1_024)),
                );
                if !push(&line) {
                    let _ = push("…[requirements truncated]\n");
                    break;
                }
            }
            let _ = push("\n");
        }

        if !self.acceptance_criteria.is_empty() {
            let _ = push(&format!(
                "acceptance criteria ({}):\n",
                self.acceptance_criteria.len()
            ));
            for a in &self.acceptance_criteria {
                let line = format!(
                    "- [{}] (req {}) {}\n",
                    escape_xml(&a.id),
                    escape_xml(&a.requirement_id),
                    escape_xml(truncate_str(&a.statement, 1_024)),
                );
                if !push(&line) {
                    let _ = push("…[acceptance truncated]\n");
                    break;
                }
            }
            let _ = push("\n");
        }

        if !self.constraints.is_empty() {
            let _ = push(&format!("constraints ({}):\n", self.constraints.len()));
            for c in &self.constraints {
                let line = format!(
                    "- [{}] ({}) {}\n",
                    escape_xml(&c.id),
                    c.epistemic.label(),
                    escape_xml(truncate_str(&c.statement, 1_024)),
                );
                if !push(&line) {
                    break;
                }
            }
            let _ = push("\n");
        }

        if !self.risks.is_empty() {
            let _ = push(&format!("risks ({}):\n", self.risks.len()));
            for r in &self.risks {
                let line = format!(
                    "- [{}] ({}/{}) {}\n",
                    escape_xml(&r.id),
                    r.likelihood.label(),
                    r.impact.label(),
                    escape_xml(truncate_str(&r.statement, 1_024)),
                );
                if !push(&line) {
                    break;
                }
            }
            let _ = push("\n");
        }

        if !self.unknowns.is_empty() {
            let _ = push(&format!("unknowns ({}):\n", self.unknowns.len()));
            for u in &self.unknowns {
                let line = format!(
                    "- [{}] ({}) {}\n",
                    escape_xml(&u.id),
                    u.epistemic.label(),
                    escape_xml(truncate_str(&u.question, 1_024)),
                );
                if !push(&line) {
                    break;
                }
            }
            let _ = push("\n");
        }

        if !self.human_decisions.is_empty() {
            let _ = push("human decisions required:\n");
            for s in &self.human_decisions {
                let line = format!("- {}\n", escape_xml(truncate_str(s, 1_024)));
                if !push(&line) {
                    break;
                }
            }
            let _ = push("\n");
        }

        if !self.success_conditions.is_empty() {
            let _ = push("success conditions:\n");
            for s in &self.success_conditions {
                let line = format!("- {}\n", escape_xml(truncate_str(s, 1_024)));
                if !push(&line) {
                    break;
                }
            }
            let _ = push("\n");
        }

        let _ = push("</mission>");
        out
    }
}

// ============================================================================
// CANONICAL BYTE HELPERS
// ============================================================================

fn write_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_len_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    write_u32_le(buf, len);
    buf.extend_from_slice(bytes);
}

// ============================================================================
// COMPILER CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct CompilerConfig {
    /// Wall-clock timeout for a single model call.
    pub timeout_secs: u64,
    /// Whether the compiler will use workspace context if provided.
    pub use_workspace_context: bool,
    /// Whether the compiler will attempt to repair a non-strict JSON
    /// response. When false, only strict JSON is accepted and any
    /// deviation triggers the fallback.
    pub lenient_json: bool,
    /// Minimum number of requirements the compiler expects. If the
    /// model returns fewer, the compiler appends a
    /// `RequiresHumanDecision` requirement noting the shortfall.
    pub min_requirements: usize,
    /// Whether the compiler will fall back to a
    /// `RequiresHumanDecision` mission on unrecoverable failure.
    /// When false, a failure is returned as an `Err`.
    pub allow_fallback: bool,
}

impl Default for CompilerConfig {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_COMPILE_TIMEOUT_SECS,
            use_workspace_context: true,
            lenient_json: true,
            min_requirements: 1,
            allow_fallback: true,
        }
    }
}

impl CompilerConfig {
    pub fn strict() -> Self {
        Self {
            timeout_secs: DEFAULT_COMPILE_TIMEOUT_SECS,
            use_workspace_context: true,
            lenient_json: false,
            min_requirements: 1,
            allow_fallback: false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.timeout_secs == 0 || self.timeout_secs > HARD_COMPILE_TIMEOUT_SECS {
            return Err(anyhow!("timeout_secs out of range: {}", self.timeout_secs));
        }
        if self.min_requirements > MAX_REQUIREMENTS {
            return Err(anyhow!(
                "min_requirements {} exceeds cap {}",
                self.min_requirements,
                MAX_REQUIREMENTS
            ));
        }
        Ok(())
    }
}

// ============================================================================
// COMPILER
// ============================================================================

/// The Mission Compiler.
///
/// Wraps a `Provider` and converts a natural-language intent into a
/// structured `Mission`. Every call is bounded by the configured
/// timeout. Every produced string is re-truncated by the compiler:
/// the model is never trusted to respect the bounds.
#[derive(Debug)]
pub struct MissionCompiler {
    provider: Provider,
    config: CompilerConfig,
}

impl MissionCompiler {
    pub fn new(provider: Provider, config: CompilerConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { provider, config })
    }

    pub fn provider(&self) -> &Provider {
        &self.provider
    }

    pub fn config(&self) -> &CompilerConfig {
        &self.config
    }

    /// Compile an intent into a mission.
    ///
    /// The compiler never panics. On unrecoverable failure:
    ///   * if `config.allow_fallback` is true, returns a
    ///     `RequiresHumanDecision` mission and logs the reason;
    ///   * otherwise, returns `Err`.
    pub async fn compile(&self, intent: &str, workspace_context: Option<&str>) -> Result<Mission> {
        let started = Instant::now();

        if intent.trim().is_empty() {
            return Err(anyhow!("intent is empty"));
        }
        if intent.len() > MAX_INTENT_BYTES {
            return Err(anyhow!(
                "intent exceeds {MAX_INTENT_BYTES} bytes ({} given)",
                intent.len()
            ));
        }

        let context = if self.config.use_workspace_context {
            workspace_context.unwrap_or("")
        } else {
            ""
        };

        let prompt = build_compiler_prompt(intent, context, &self.config);
        let messages = vec![
            Message::system(COMPILER_SYSTEM_PROMPT.to_string()),
            Message::user(prompt.clone()),
        ];

        let timeout = Duration::from_secs(self.config.timeout_secs);
        let raw = match tokio::time::timeout(
            timeout,
            collect_model_output(self.provider.clone(), messages),
        )
        .await
        {
            Ok(Ok(raw)) => raw,
            Ok(Err(e)) => {
                let reason = format!("model call failed: {e:#}");
                return self.on_failure(intent, &reason, started);
            }
            Err(_) => {
                let reason = format!("model call timed out after {}s", self.config.timeout_secs);
                return self.on_failure(intent, &reason, started);
            }
        };

        // Bound the raw output before we do anything with it.
        let (raw, raw_was_truncated) = cap_string(raw, MAX_COMPILER_MODEL_OUTPUT_BYTES);

        // Parse.
        let parsed = parse_compiler_json(&raw, self.config.lenient_json);

        let (raw_mission, json_parsing) = match parsed {
            Some(m) => (m, JsonParsing::Strict),
            None => {
                let reason = "model returned unparseable JSON";
                if self.config.allow_fallback {
                    let mission = Mission::fallback(intent, reason);
                    let mut mission = mission;
                    mission.trace.elapsed_ms =
                        u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                            .unwrap_or(u64::MAX);
                    mission.trace.model_label = Some(truncate_string(
                        self.provider.model_label(),
                        MAX_MODEL_LABEL_BYTES,
                    ));
                    mission.trace.raw_model_bytes = raw.len();
                    mission.trace.intent_bytes = intent.len();
                    mission.trace.workspace_context_bytes = context.len();
                    mission.content_hash = mission.recompute_hash();
                    return Ok(mission);
                }
                return Err(anyhow!("{reason}"));
            }
        };

        // Convert the raw shape into a Mission, honoring bounds and
        // sanitization.
        let mut mission = self.into_mission(intent, context, raw_mission);

        mission.trace.compiler_version = COMPILER_VERSION.to_string();
        mission.trace.intent_bytes = intent.len();
        mission.trace.workspace_context_bytes = context.len();
        mission.trace.raw_model_bytes = raw.len();
        mission.trace.elapsed_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        mission.trace.json_parsing = json_parsing;
        mission.trace.model_label = Some(truncate_string(
            self.provider.model_label(),
            MAX_MODEL_LABEL_BYTES,
        ));
        if raw_was_truncated {
            mission.trace.push_truncation("raw model output");
        }

        // Validate the produced mission. If validation fails, fall
        // back.
        if let Err(e) = mission.validate() {
            let reason = format!("compiled mission failed validation: {e:#}");
            if self.config.allow_fallback {
                let mut fallback = Mission::fallback(intent, &reason);
                fallback.trace.elapsed_ms = mission.trace.elapsed_ms;
                fallback.trace.raw_model_bytes = raw.len();
                fallback.trace.intent_bytes = intent.len();
                fallback.trace.workspace_context_bytes = context.len();
                fallback.trace.model_label = mission.trace.model_label.clone();
                fallback.content_hash = fallback.recompute_hash();
                return Ok(fallback);
            }
            return Err(anyhow!("{reason}"));
        }

        // If the model returned fewer requirements than the minimum,
        // append a `RequiresHumanDecision` requirement noting the
        // shortfall. The mission is still valid.
        if mission.requirements.len() < self.config.min_requirements {
            mission.trace.push_warning(format!(
                "model returned {} requirement(s); minimum is {}",
                mission.requirements.len(),
                self.config.min_requirements
            ));
            let id = next_requirement_id(&mission);
            mission.requirements.push(
                MissionRequirement::new(
                    id,
                    RequirementCategory::Functional,
                    "The compiler could not produce enough requirements. \
                     A human must restate the objective.",
                    Epistemic::RequiresHumanDecision,
                )
                .with_rationale("Model returned fewer requirements than the minimum."),
            );
            let decision = "Restate the objective with more specificity.".to_string();
            if !mission.human_decisions.iter().any(|x| x == &decision)
                && mission.human_decisions.len() < MAX_HUMAN_DECISIONS
            {
                mission.human_decisions.push(decision);
            }
        }

        mission.content_hash = mission.recompute_hash();
        Ok(mission)
    }

    fn on_failure(&self, intent: &str, reason: &str, started: Instant) -> Result<Mission> {
        warn!("mission compiler: {reason}");
        if self.config.allow_fallback {
            let mut m = Mission::fallback(intent, reason);
            m.trace.elapsed_ms = u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX);
            m.trace.model_label = Some(truncate_string(
                self.provider.model_label(),
                MAX_MODEL_LABEL_BYTES,
            ));
            m.trace.intent_bytes = intent.len();
            m.content_hash = m.recompute_hash();
            Ok(m)
        } else {
            Err(anyhow!("{reason}"))
        }
}
 
    #[allow(clippy::wrong_self_convention)]
    fn into_mission(&self, intent: &str, _context: &str, raw: RawMission) -> Mission {
        let title = if raw.title.trim().is_empty() {
            "Compiled mission".to_string()
        } else {
            truncate_string(raw.title, MAX_TITLE_BYTES)
        };
        let summary = truncate_string(raw.summary, MAX_SUMMARY_BYTES);
        let domain = if raw.domain.trim().is_empty() {
            MissionDomain::Unknown
        } else {
            MissionDomain::parse(&raw.domain)
        };

        let mut mission = Mission {
            schema: SCHEMA_VERSION,
            content_hash: String::new(),
            title,
            summary,
            domain,
            intent: truncate_string(intent.to_string(), MAX_INTENT_BYTES),
            requirements: Vec::new(),
            acceptance_criteria: Vec::new(),
            risks: Vec::new(),
            unknowns: Vec::new(),
            assumptions: Vec::new(),
            constraints: Vec::new(),
            dependencies: Vec::new(),
            success_conditions: Vec::new(),
            failure_conditions: Vec::new(),
            human_decisions: Vec::new(),
            trace: MissionTrace::default(),
        };

        // Requirements. The model's declared epitesmic status is
        // clamped: an empty or unrecognized status becomes
        // `RequiresHumanDecision` (never `Known`).
        for (i, r) in raw
            .requirements
            .into_iter()
            .take(MAX_REQUIREMENTS)
            .enumerate()
        {
            let id = if r.id.trim().is_empty() {
                format!("R{}", i + 1)
            } else {
                truncate_string(r.id, MAX_ID_BYTES)
            };
            let category = if r.category.trim().is_empty() {
                RequirementCategory::Functional
            } else {
                RequirementCategory::parse(&r.category)
            };
            let epistemic = parse_epistemic_strict(&r.epistemic);
            let statement = if r.statement.trim().is_empty() {
                "The model did not provide a statement.".to_string()
            } else {
                truncate_string(r.statement, MAX_STATEMENT_BYTES)
            };
            let priority = if r.priority == 0 {
                default_priority()
            } else {
                r.priority.min(MAX_PRIORITY)
            };
            mission.requirements.push(MissionRequirement {
                id,
                category,
                statement,
                epistemic,
                rationale: truncate_string(r.rationale, MAX_RATIONALE_BYTES),
                priority,
                span: r.span,
            });
        }

        // Acceptance criteria. Drop ones that reference unknown
        // requirements.
        let known_ids: BTreeSet<&str> =
            mission.requirements.iter().map(|r| r.id.as_str()).collect();
        for (i, a) in raw
            .acceptance_criteria
            .into_iter()
            .take(MAX_ACCEPTANCE_CRITERIA)
            .enumerate()
        {
            let id = if a.id.trim().is_empty() {
                format!("AC{}", i + 1)
            } else {
                truncate_string(a.id, MAX_ID_BYTES)
            };
            let requirement_id = if a.requirement_id.trim().is_empty() {
                match mission.requirements.first() {
                    Some(r) => r.id.clone(),
                    None => {
                        mission.trace.push_dropped(format!(
                            "acceptance criterion {id}: no requirement to bind to"
                        ));
                        continue;
                    }
                }
            } else {
                truncate_string(a.requirement_id, MAX_ID_BYTES)
            };
            if !known_ids.contains(requirement_id.as_str()) {
                mission.trace.push_dropped(format!(
                    "acceptance criterion {id}: unknown requirement '{requirement_id}'"
                ));
                continue;
            }
            let statement = if a.statement.trim().is_empty() {
                "The model did not provide a statement.".to_string()
            } else {
                truncate_string(a.statement, MAX_STATEMENT_BYTES)
            };
            mission.acceptance_criteria.push(AcceptanceCriterion {
                id,
                statement,
                requirement_id,
                epistemic: parse_epistemic_strict(&a.epistemic),
            });
        }

        // Risks.
        for (i, r) in raw.risks.into_iter().take(MAX_RISKS).enumerate() {
            let id = if r.id.trim().is_empty() {
                format!("RK{}", i + 1)
            } else {
                truncate_string(r.id, MAX_ID_BYTES)
            };
            let statement = if r.statement.trim().is_empty() {
                continue;
            } else {
                truncate_string(r.statement, MAX_STATEMENT_BYTES)
            };
            mission.risks.push(MissionRisk {
                id,
                statement,
                epistemic: parse_epistemic_strict(&r.epistemic),
                likelihood: RiskLikelihood::parse(&r.likelihood),
                impact: RiskImpact::parse(&r.impact),
                mitigation: truncate_string(r.mitigation, MAX_RATIONALE_BYTES),
            });
        }

        // Unknowns.
        for (i, u) in raw.unknowns.into_iter().take(MAX_UNKNOWNS).enumerate() {
            let id = if u.id.trim().is_empty() {
                format!("U{}", i + 1)
            } else {
                truncate_string(u.id, MAX_ID_BYTES)
            };
            let question = if u.question.trim().is_empty() {
                continue;
            } else {
                truncate_string(u.question, MAX_STATEMENT_BYTES)
            };
            mission.unknowns.push(MissionUnknown {
                id,
                question,
                impact: truncate_string(u.impact, MAX_SECTION_BYTES),
                epistemic: parse_epistemic_strict(&u.epistemic),
            });
        }

        // Assumptions.
        for (i, a) in raw
            .assumptions
            .into_iter()
            .take(MAX_ASSUMPTIONS)
            .enumerate()
        {
            let id = if a.id.trim().is_empty() {
                format!("A{}", i + 1)
            } else {
                truncate_string(a.id, MAX_ID_BYTES)
            };
            let statement = if a.statement.trim().is_empty() {
                continue;
            } else {
                truncate_string(a.statement, MAX_STATEMENT_BYTES)
            };
            mission.assumptions.push(MissionAssumption {
                id,
                statement,
                epistemic: parse_epistemic_strict(&a.epistemic),
                impact_if_wrong: truncate_string(a.impact_if_wrong, MAX_SECTION_BYTES),
            });
        }

        // Constraints.
        for (i, c) in raw
            .constraints
            .into_iter()
            .take(MAX_CONSTRAINTS)
            .enumerate()
        {
            let id = if c.id.trim().is_empty() {
                format!("C{}", i + 1)
            } else {
                truncate_string(c.id, MAX_ID_BYTES)
            };
            let statement = if c.statement.trim().is_empty() {
                continue;
            } else {
                truncate_string(c.statement, MAX_STATEMENT_BYTES)
            };
            mission.constraints.push(MissionConstraint {
                id,
                statement,
                epistemic: parse_epistemic_strict(&c.epistemic),
                source: truncate_string(c.source, MAX_SECTION_BYTES),
            });
        }

        // Dependencies.
        for (i, d) in raw
            .dependencies
            .into_iter()
            .take(MAX_DEPENDENCIES)
            .enumerate()
        {
            let id = if d.id.trim().is_empty() {
                format!("D{}", i + 1)
            } else {
                truncate_string(d.id, MAX_ID_BYTES)
            };
            let statement = if d.statement.trim().is_empty() {
                continue;
            } else {
                truncate_string(d.statement, MAX_STATEMENT_BYTES)
            };
            mission.dependencies.push(MissionDependency {
                id,
                statement,
                epistemic: parse_epistemic_strict(&d.epistemic),
                kind: DependencyKind::parse(&d.kind),
            });
        }

        for s in raw
            .success_conditions
            .into_iter()
            .take(MAX_SUCCESS_CONDITIONS)
        {
            let s = truncate_string(s, MAX_STATEMENT_BYTES);
            if !s.is_empty() && !mission.success_conditions.iter().any(|x| x == &s) {
                mission.success_conditions.push(s);
            }
        }
        for s in raw
            .failure_conditions
            .into_iter()
            .take(MAX_FAILURE_CONDITIONS)
        {
            let s = truncate_string(s, MAX_STATEMENT_BYTES);
            if !s.is_empty() && !mission.failure_conditions.iter().any(|x| x == &s) {
                mission.failure_conditions.push(s);
            }
        }
        for s in raw.human_decisions.into_iter().take(MAX_HUMAN_DECISIONS) {
            let s = truncate_string(s, MAX_STATEMENT_BYTES);
            if !s.is_empty() && !mission.human_decisions.iter().any(|x| x == &s) {
                mission.human_decisions.push(s);
            }
        }

        mission
    }
}

// ============================================================================
// EPISTEMIC PARSING
// ============================================================================

/// Parse the model's declared epitemic status. Empty, unknown, or
/// `Known` from a model that did not have user text to point at all
/// resolve conservatively. We never accept a bare `Known` from the
/// model unless the model also supplied a source span. Absent a span,
/// the strongest status we allow is `Inferred`.
fn parse_epistemic_strict(s: &str) -> Epistemic {
    match s.trim().to_ascii_lowercase().as_str() {
        "known" => Epistemic::Inferred,
        "inferred" => Epistemic::Inferred,
        "assumed" => Epistemic::Assumed,
        "unknown" => Epistemic::Unknown,
        "requires_human_decision" | "requires_human" | "human" => Epistemic::RequiresHumanDecision,
        _ => Epistemic::RequiresHumanDecision,
    }
}

fn next_requirement_id(mission: &Mission) -> String {
    let mut n = mission.requirements.len() + 1;
    loop {
        let candidate = format!("R{n}");
        if !mission.requirements.iter().any(|r| r.id == candidate) {
            return candidate;
        }
        n = n.saturating_add(1);
        if n > 100_000 {
            return format!("R{}", now_unix());
        }
    }
}

// ============================================================================
// PROMPT
// ============================================================================

const COMPILER_SYSTEM_PROMPT: &str = r#"You are the Milo Mission Compiler.

You convert a natural-language objective into a machine-verifiable
engineering mission. You do NOT write code. You do NOT plan. You
produce a single JSON object that describes the mission.

Your output must be exactly one JSON object with this shape:

{
  "title": "short human-readable title",
  "summary": "one paragraph describing the objective",
  "domain": "backend" | "frontend" | "full_stack" | "mobile" | "data" |
            "machine_learning" | "infrastructure" | "library" | "cli" |
            "embedded" | "game" | "documentation" | "unknown",
  "requirements": [
    {
      "id": "R1",
      "category": "functional" | "non_functional" | "architecture" |
                  "security" | "performance" | "scalability" |
                  "infrastructure" | "testing" | "deployment" |
                  "observability" | "compliance" | "documentation" |
                  "accessibility" | "localization" | "data_integrity" |
                  "privacy",
      "statement": "The system shall ...",
      "epistemic": "known" | "inferred" | "assumed" | "unknown" |
                   "requires_human_decision",
      "rationale": "why this requirement exists",
      "priority": 1
    }
  ],
  "acceptance_criteria": [
    {
      "id": "AC1",
      "requirement_id": "R1",
      "statement": "A specific, testable condition.",
      "epistemic": "known" | "inferred" | "assumed" | "unknown" |
                   "requires_human_decision"
    }
  ],
  "risks": [
    {
      "id": "RK1",
      "statement": "...",
      "epistemic": "...",
      "likelihood": "rare" | "unlikely" | "possible" | "likely" | "almost_certain",
      "impact": "negligible" | "minor" | "moderate" | "major" | "severe",
      "mitigation": "..."
    }
  ],
  "unknowns": [
    {
      "id": "U1",
      "question": "...",
      "impact": "...",
      "epistemic": "..."
    }
  ],
  "assumptions": [
    {
      "id": "A1",
      "statement": "...",
      "epistemic": "...",
      "impact_if_wrong": "..."
    }
  ],
  "constraints": [
    {
      "id": "C1",
      "statement": "...",
      "epistemic": "...",
      "source": "..."
    }
  ],
  "dependencies": [
    {
      "id": "D1",
      "statement": "...",
      "epistemic": "...",
      "kind": "internal" | "external" | "service" | "library" |
              "data" | "team" | "provider"
    }
  ],
  "success_conditions": ["..."],
  "failure_conditions": ["..."],
  "human_decisions": ["..."]
}

Rules — these are absolute:

1. Every field is mandatory unless marked optional above. Use [] for
   empty arrays.

2. Every requirement MUST have at least one acceptance criterion.
   An acceptance criterion MUST be a specific, testable condition.
   "It works" is not an acceptance criterion. "`cargo test` exits 0"
   is.

3. Epistemic honesty is the single most important rule. If the user
   did not explicitly say something, do NOT mark it "known". Use:

   * "known"                    — the user stated it verbatim
   * "inferred"                 — you derived it from the user's text
   * "assumed"                  — you filled a gap and you are flagging it
   * "unknown"                  — nobody knows; the mission can proceed
   * "requires_human_decision"  — a human MUST decide before work starts

4. If you would have to guess at a critical requirement (a choice of
   database, authentication model, payment provider, cloud,
   compliance regime, or anything that would require rewriting the
   system if the guess is wrong), you MUST use
   "requires_human_decision" and add an entry to "human_decisions".

5. Do NOT invent requirements. A mission with three honest
   requirements and five flagged unknowns is better than a mission
   with twenty invented requirements and zero unknowns.

6. Priorities are 1 (most critical) through 5 (least critical).

7. Keep the total size under 64 KiB. If you would exceed that, drop
   the least important risks first, then dependencies, then
   assumptions. Never drop a requirement or an acceptance criterion.

8. Output JSON only. No prose, no markdown fences, no commentary.

If you cannot produce a valid mission, output:

{"title":"Uncompilable intent","summary":"","domain":"unknown",
 "requirements":[],"acceptance_criteria":[],"risks":[],"unknowns":[],
 "assumptions":[],"constraints":[],"dependencies":[],
 "success_conditions":[],"failure_conditions":[],
 "human_decisions":["Restate the objective."]}

The system will handle the fallback."#;

fn build_compiler_prompt(intent: &str, context: &str, config: &CompilerConfig) -> String {
    let mut out = String::with_capacity(2_048);
    out.push_str("<objective>\n");
    out.push_str(&escape_xml(intent));
    out.push_str("\n</objective>\n");

    if config.use_workspace_context && !context.trim().is_empty() {
        out.push_str("\n<workspace_context>\n");
        let ctx = truncate_str(context, 32 * 1024);
        out.push_str(&escape_xml(ctx));
        out.push_str("\n</workspace_context>\n");
    }

    out.push_str(
        "\nCompile this objective into a mission. Obey every rule in \
         the system prompt. Output JSON only.",
    );
    out
}

// ============================================================================
// MODEL OUTPUT COLLECTION
// ============================================================================

async fn collect_model_output(provider: Provider, messages: Vec<Message>) -> Result<String> {
    let (tx, mut rx) = mpsc::channel::<ChatChunk>(128);
    let task = tokio::spawn(async move {
        stream_chat_json_opts(provider, messages, vec![], tx, StreamOptions::default()).await
    });

    let mut raw = String::with_capacity(4_096);
    let mut finished = false;

    while let Some(chunk) = rx.recv().await {
        if raw.len() < MAX_COMPILER_MODEL_OUTPUT_BYTES {
            let remaining = MAX_COMPILER_MODEL_OUTPUT_BYTES.saturating_sub(raw.len());
            let delta = if chunk.delta.len() > remaining {
                let cut = floor_boundary(&chunk.delta, remaining);
                chunk.delta.get(..cut).unwrap_or_default()
            } else {
                chunk.delta.as_str()
            };
            raw.push_str(delta);
        }
        if chunk.done {
            finished = true;
            break;
        }
    }

    let join_result = task.await;

    match join_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(anyhow!("provider error: {e:#}")),
        Err(e) => {
            if !finished {
                return Err(anyhow!("provider task join error: {e}"));
            }
        }
    }

    if raw.trim().is_empty() {
        return Err(anyhow!("model returned empty output"));
    }
    Ok(raw)
}

// ============================================================================
// JSON PARSING
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMission {
    #[serde(default)]
    title: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    requirements: Vec<RawRequirement>,
    #[serde(default)]
    acceptance_criteria: Vec<RawAcceptance>,
    #[serde(default)]
    risks: Vec<RawRisk>,
    #[serde(default)]
    unknowns: Vec<RawUnknown>,
    #[serde(default)]
    assumptions: Vec<RawAssumption>,
    #[serde(default)]
    constraints: Vec<RawConstraint>,
    #[serde(default)]
    dependencies: Vec<RawDependency>,
    #[serde(default)]
    success_conditions: Vec<String>,
    #[serde(default)]
    failure_conditions: Vec<String>,
    #[serde(default)]
    human_decisions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequirement {
    #[serde(default)]
    id: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    statement: String,
    #[serde(default)]
    epistemic: String,
    #[serde(default)]
    rationale: String,
    #[serde(default)]
    priority: u8,
    #[serde(default)]
    span: Option<SourceSpan>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAcceptance {
    #[serde(default)]
    id: String,
    #[serde(default)]
    requirement_id: String,
    #[serde(default)]
    statement: String,
    #[serde(default)]
    epistemic: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRisk {
    #[serde(default)]
    id: String,
    #[serde(default)]
    statement: String,
    #[serde(default)]
    epistemic: String,
    #[serde(default)]
    likelihood: String,
    #[serde(default)]
    impact: String,
    #[serde(default)]
    mitigation: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUnknown {
    #[serde(default)]
    id: String,
    #[serde(default)]
    question: String,
    #[serde(default)]
    impact: String,
    #[serde(default)]
    epistemic: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAssumption {
    #[serde(default)]
    id: String,
    #[serde(default)]
    statement: String,
    #[serde(default)]
    epistemic: String,
    #[serde(default)]
    impact_if_wrong: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConstraint {
    #[serde(default)]
    id: String,
    #[serde(default)]
    statement: String,
    #[serde(default)]
    epistemic: String,
    #[serde(default)]
    source: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDependency {
    #[serde(default)]
    id: String,
    #[serde(default)]
    statement: String,
    #[serde(default)]
    epistemic: String,
    #[serde(default)]
    kind: String,
}

/// Parse the model's output. When `lenient` is true, we attempt a
/// series of repairs before giving up:
///   1. strict parse
///   2. fenced ```json block
///   3. first balanced `{...}` object
fn parse_compiler_json(raw: &str, lenient: bool) -> Option<RawMission> {
    let trimmed = raw.trim();

    // 1. Strict parse.
    if let Ok(m) = serde_json::from_str::<RawMission>(trimmed) {
        return Some(m);
    }

    if !lenient {
        return None;
    }

    // 2. Fenced ```json ... ``` block.
    if let Some(body) = find_fenced_json(trimmed) {
        if let Ok(m) = serde_json::from_str::<RawMission>(body.trim()) {
            return Some(m);
        }
    }

    // 3. First balanced {...} object.
    if let Some(body) = find_balanced_object(trimmed) {
        if let Ok(m) = serde_json::from_str::<RawMission>(body) {
            return Some(m);
        }
    }

    None
}

fn find_fenced_json(text: &str) -> Option<&str> {
    let mut search_start = 0usize;
    while search_start + 3 <= text.len() {
        let rel = text.get(search_start..).unwrap_or_default().find("```")?;
        let fence = search_start + rel;
        let after = text.get(fence + 3..).unwrap_or_default();
        let word_end = after
            .find(|c: char| c.is_whitespace())
            .unwrap_or(after.len());
        let word = after.get(..word_end).unwrap_or_default();
        if word.eq_ignore_ascii_case("json") {
            let body_start = fence + 3 + word_end;
            let body = text.get(body_start..).unwrap_or_default();
            let body_trimmed = body.trim_start();
            let leading = body.len() - body_trimmed.len();
            let body_start_abs = body_start + leading;
            let rest = text.get(body_start_abs..).unwrap_or_default();
            if let Some(end) = rest.find("```") {
                return Some(rest.get(..end).unwrap_or_default());
            }
            return Some(rest);
        }
        search_start = fence + 3;
    }
    None
}

fn find_balanced_object(text: &str) -> Option<&str> {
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
            b'{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth = depth.saturating_add(1);
            }
            b'}' => {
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
// STRING HELPERS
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

fn truncate_str(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default()
}

fn cap_string(s: String, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = s;
    out.truncate(cut);
    (out, true)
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

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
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

    fn mk_ready_mission() -> Mission {
        let mut m = Mission {
            schema: SCHEMA_VERSION,
            content_hash: String::new(),
            title: "Test Mission".into(),
            summary: "A mission for tests.".into(),
            domain: MissionDomain::Backend,
            intent: "write a file".into(),
            requirements: vec![MissionRequirement {
                id: "R1".into(),
                category: RequirementCategory::Functional,
                statement: "Write hello.txt".into(),
                epistemic: Epistemic::Known,
                rationale: "core".into(),
                priority: 1,
                span: None,
            }],
            acceptance_criteria: vec![AcceptanceCriterion {
                id: "AC1".into(),
                statement: "hello.txt exists".into(),
                requirement_id: "R1".into(),
                epistemic: Epistemic::Known,
            }],
            risks: vec![],
            unknowns: vec![],
            assumptions: vec![],
            constraints: vec![],
            dependencies: vec![],
            success_conditions: vec![],
            failure_conditions: vec![],
            human_decisions: vec![],
            trace: MissionTrace {
                compiler_version: "test".into(),
                intent_bytes: 0,
                workspace_context_bytes: 0,
                raw_model_bytes: 0,
                elapsed_ms: 0,
                json_parsing: JsonParsing::Strict,
                truncations: vec![],
                dropped: vec![],
                warnings: vec![],
                model_label: None,
            },
        };
        m.content_hash = m.recompute_hash();
        m
    }

    // ---------------------------------------------------------------
    // Epistemic
    // ---------------------------------------------------------------

    #[test]
    fn epistemic_labels() {
        assert_eq!(Epistemic::Known.label(), "known");
        assert_eq!(
            Epistemic::RequiresHumanDecision.label(),
            "requires_human_decision"
        );
    }

    #[test]
    fn epistemic_blocking_only_requires_human() {
        assert!(Epistemic::RequiresHumanDecision.is_blocking());
        assert!(!Epistemic::Known.is_blocking());
        assert!(!Epistemic::Inferred.is_blocking());
        assert!(!Epistemic::Assumed.is_blocking());
        assert!(!Epistemic::Unknown.is_blocking());
    }

    #[test]
    fn epistemic_committed_only_known_and_inferred() {
        assert!(Epistemic::Known.is_committed());
        assert!(Epistemic::Inferred.is_committed());
        assert!(!Epistemic::Assumed.is_committed());
        assert!(!Epistemic::Unknown.is_committed());
        assert!(!Epistemic::RequiresHumanDecision.is_committed());
    }

    #[test]
    fn parse_epistemic_strict_never_returns_bare_known() {
        // Even if the model says "known", without a source span we
        // demote to Inferred. A bare "known" from the model is never
        // accepted as a commitment.
        assert_eq!(parse_epistemic_strict("known"), Epistemic::Inferred);
        assert_eq!(
            parse_epistemic_strict("K N O W N"),
            Epistemic::RequiresHumanDecision
        );
        assert_eq!(parse_epistemic_strict(""), Epistemic::RequiresHumanDecision);
        assert_eq!(
            parse_epistemic_strict("garbage"),
            Epistemic::RequiresHumanDecision
        );
    }

    // ---------------------------------------------------------------
    // Mission basic
    // ---------------------------------------------------------------

    #[test]
    fn mission_validate_minimal() {
        let m = mk_ready_mission();
        assert!(m.validate().is_ok());
    }

    #[test]
    fn mission_rejects_empty_intent() {
        let mut m = mk_ready_mission();
        m.intent = "".into();
        assert!(m.validate().is_err());
    }

    #[test]
    fn mission_rejects_empty_title() {
        let mut m = mk_ready_mission();
        m.title = "".into();
        assert!(m.validate().is_err());
    }

    #[test]
    fn mission_rejects_duplicate_requirement_ids() {
        let mut m = mk_ready_mission();
        m.requirements.push(MissionRequirement {
            id: "R1".into(),
            category: RequirementCategory::Functional,
            statement: "dup".into(),
            epistemic: Epistemic::Known,
            rationale: String::new(),
            priority: 1,
            span: None,
        });
        m.content_hash = m.recompute_hash();
        assert!(m.validate().is_err());
    }

    #[test]
    fn mission_rejects_dangling_acceptance() {
        let mut m = mk_ready_mission();
        m.acceptance_criteria.push(AcceptanceCriterion {
            id: "AC2".into(),
            statement: "x".into(),
            requirement_id: "R999".into(),
            epistemic: Epistemic::Known,
        });
        m.content_hash = m.recompute_hash();
        assert!(m.validate().is_err());
    }

    #[test]
    fn mission_rejects_schema_mismatch() {
        let mut m = mk_ready_mission();
        m.schema = 99;
        assert!(m.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Content hash
    // ---------------------------------------------------------------

    #[test]
    fn hash_is_deterministic() {
        let m1 = mk_ready_mission();
        let m2 = mk_ready_mission();
        assert_eq!(m1.content_hash, m2.content_hash);
        assert_eq!(m1.content_hash.len(), 64);
    }

    #[test]
    fn hash_changes_with_requirements() {
        let m1 = mk_ready_mission();
        let mut m2 = mk_ready_mission();
        m2.requirements[0].statement = "Different".into();
        assert_ne!(m1.recompute_hash(), m2.recompute_hash());
    }

    #[test]
    fn hash_changes_with_epistemic() {
        let m1 = mk_ready_mission();
        let mut m2 = mk_ready_mission();
        m2.requirements[0].epistemic = Epistemic::RequiresHumanDecision;
        assert_ne!(m1.recompute_hash(), m2.recompute_hash());
    }

    #[test]
    fn hash_ignores_trace() {
        // The trace describes the *production*, not the mission.
        let m1 = mk_ready_mission();
        let mut m2 = mk_ready_mission();
        m2.trace.warnings.push("noise".into());
        m2.trace.elapsed_ms = 9_999;
        assert_eq!(m1.recompute_hash(), m2.recompute_hash());
    }

    // ---------------------------------------------------------------
    // Fallback
    // ---------------------------------------------------------------

    #[test]
    fn fallback_is_valid_and_blocking() {
        let m = Mission::fallback("do the thing", "test failure");
        assert!(m.validate().is_ok());
        assert!(m.requires_human_decision());
        assert_eq!(m.requirements.len(), 1);
        assert_eq!(
            m.requirements[0].epistemic,
            Epistemic::RequiresHumanDecision
        );
    }

    #[test]
    fn fallback_records_reason() {
        let m = Mission::fallback("do the thing", "bad json");
        assert!(m.trace.warnings.iter().any(|w| w.contains("bad json")));
        assert_eq!(m.trace.json_parsing, JsonParsing::Failed);
    }

    #[test]
    fn fallback_intent_is_truncated() {
        let big = "x".repeat(MAX_INTENT_BYTES * 2);
        let m = Mission::fallback(big, "reason");
        assert!(m.intent.len() <= MAX_INTENT_BYTES);
    }

    // ---------------------------------------------------------------
    // Skeleton
    // ---------------------------------------------------------------

    #[test]
    fn skeleton_is_minimal_and_valid() {
        let m = Mission::skeleton("do it");
        // A skeleton has no requirements, but its intent is non-empty,
        // so it validates.
        assert!(m.validate().is_ok());
        assert!(m.requirements.is_empty());
        assert!(!m.requires_human_decision());
    }

    // ---------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------

    #[test]
    fn coverage_subjects_mirrors_requirement_ids() {
        let m = mk_ready_mission();
        assert_eq!(m.coverage_subjects(), vec!["R1".to_string()]);
        let empty = Mission::skeleton("do it");
        assert!(empty.coverage_subjects().is_empty());
    }

    #[test]
    fn requires_human_decision_sees_requirements() {
        let mut m = mk_ready_mission();
        assert!(!m.requires_human_decision());
        m.requirements[0].epistemic = Epistemic::RequiresHumanDecision;
        assert!(m.requires_human_decision());
    }

    #[test]
    fn requires_human_decision_sees_unknowns() {
        let mut m = mk_ready_mission();
        m.unknowns.push(MissionUnknown::requires_human(
            "U1",
            "What database?",
            "Affects persistence layer.",
        ));
        assert!(m.requires_human_decision());
    }

    #[test]
    fn requires_human_decision_sees_human_decisions() {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Pick a cloud.".into());
        assert!(m.requires_human_decision());
    }

    #[test]
    fn committed_requirements_are_verifiable() {
        let m = mk_ready_mission();
        assert!(m.committed_requirements_are_verifiable());
        let mut m2 = m.clone();
        m2.requirements.push(MissionRequirement::new(
            "R2",
            RequirementCategory::Performance,
            "Must respond in <100ms.",
            Epistemic::Known,
        ));
        assert!(!m2.committed_requirements_are_verifiable());
    }

    #[test]
    fn acceptance_criteria_consistency() {
        let m = mk_ready_mission();
        assert!(m.acceptance_criteria_are_consistent());
    }

    // ---------------------------------------------------------------
    // to_planning_input
    // ---------------------------------------------------------------

    #[test]
    fn planning_input_contains_essentials() {
        let m = mk_ready_mission();
        let s = m.to_planning_input();
        assert!(s.contains("<mission>"));
        assert!(s.contains("</mission>"));
        assert!(s.contains("Test Mission"));
        assert!(s.contains("R1"));
        assert!(s.contains("AC1"));
    }

    #[test]
    fn planning_input_escapes_xml() {
        let mut m = mk_ready_mission();
        m.requirements[0].statement = "Fix <script>alert(1)</script>".into();
        m.content_hash = m.recompute_hash();
        let s = m.to_planning_input();
        assert!(!s.contains("<script>"));
        assert!(s.contains("&lt;script&gt;"));
    }

    #[test]
    fn planning_input_includes_human_decisions() {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Pick a DB.".into());
        let s = m.to_planning_input();
        assert!(s.contains("Pick a DB."));
    }

    #[test]
    fn planning_input_is_bounded() {
        let mut m = mk_ready_mission();
        for i in 0..500 {
            m.requirements.push(MissionRequirement::new(
                format!("R{i}"),
                RequirementCategory::Functional,
                "x".repeat(4_000),
                Epistemic::Known,
            ));
        }
        // The mission itself is invalid (too many requirements), but
        // to_planning_input must still be bounded.
        let s = m.to_planning_input();
        assert!(s.len() <= MAX_PLANNING_INPUT_BYTES + 64);
    }

    // ---------------------------------------------------------------
    // Domain / category parsing
    // ---------------------------------------------------------------

    #[test]
    fn domain_parse_common() {
        assert_eq!(MissionDomain::parse("Backend"), MissionDomain::Backend);
        assert_eq!(MissionDomain::parse("REST API"), MissionDomain::Backend);
        assert_eq!(MissionDomain::parse("UI"), MissionDomain::Frontend);
        assert_eq!(MissionDomain::parse("garbage"), MissionDomain::Unknown);
    }

    #[test]
    fn category_parse_common() {
        assert_eq!(
            RequirementCategory::parse("functional"),
            RequirementCategory::Functional
        );
        assert_eq!(
            RequirementCategory::parse("SECURITY"),
            RequirementCategory::Security
        );
        assert_eq!(
            RequirementCategory::parse("garbage"),
            RequirementCategory::Functional
        );
    }

    // ---------------------------------------------------------------
    // JSON parsing (pure, no model)
    // ---------------------------------------------------------------

    #[test]
    fn parse_strict_json() {
        let json = r#"{"title":"T","summary":"","domain":"backend","requirements":[],"acceptance_criteria":[],"risks":[],"unknowns":[],"assumptions":[],"constraints":[],"dependencies":[],"success_conditions":[],"failure_conditions":[],"human_decisions":[]}"#;
        let m = parse_compiler_json(json, false);
        assert!(m.is_some());
    }

    #[test]
    fn parse_rejects_garbage_when_strict() {
        assert!(parse_compiler_json("not json", false).is_none());
    }

    #[test]
    fn parse_lenient_fenced() {
        let raw = "Here is the mission:\n```json\n{\"title\":\"T\"}\n```\n";
        let m = parse_compiler_json(raw, true);
        assert!(m.is_some());
    }

    #[test]
    fn parse_lenient_balanced_object() {
        let raw = "Sure! Here: {\"title\":\"T\"} and more text.";
        let m = parse_compiler_json(raw, true);
        assert!(m.is_some());
    }

    #[test]
    fn parse_find_balanced_object_handles_strings() {
        // Regression: a brace inside a string literal must not
        // affect the balance.
        let raw = r#"{"title":"contains { brace } inside"}"#;
        let m = parse_compiler_json(raw, true);
        assert!(m.is_some());
    }

    #[test]
    fn parse_find_balanced_object_handles_escaped_quotes() {
        let raw = r#"{"title":"a \" quote and { brace"}"#;
        let m = parse_compiler_json(raw, true);
        assert!(m.is_some());
    }

    // ---------------------------------------------------------------
    // Compiler with mock
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn compiler_falls_back_on_empty_output() {
        use crate::llm::{MockProvider, MockTurn};
        let mock = std::sync::Arc::new(MockProvider::new(vec![MockTurn::Text("".into())]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        // With allow_fallback = true, this returns a fallback mission,
        // not an error.
        let m = c.compile("do a thing", None).await.unwrap();
        assert!(m.requires_human_decision());
        assert_eq!(m.trace.json_parsing, JsonParsing::Failed);
    }

    #[tokio::test]
    async fn compiler_falls_back_on_garbage_output() {
        use crate::llm::{MockProvider, MockTurn};
        let mock = std::sync::Arc::new(MockProvider::new(vec![MockTurn::Text(
            "I'm sorry, I cannot help with that.".into(),
        )]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        let m = c.compile("do a thing", None).await.unwrap();
        assert!(m.requires_human_decision());
    }

    #[tokio::test]
    async fn compiler_errors_on_garbage_when_strict() {
        use crate::llm::{MockProvider, MockTurn};
        let mock =
            std::sync::Arc::new(MockProvider::new(vec![MockTurn::Text("I'm sorry.".into())]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::strict()).unwrap();
        let r = c.compile("do a thing", None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn compiler_rejects_empty_intent() {
        use crate::llm::MockProvider;
        let mock = std::sync::Arc::new(MockProvider::new(vec![]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        assert!(c.compile("", None).await.is_err());
    }

    #[tokio::test]
    async fn compiler_rejects_oversized_intent() {
        use crate::llm::MockProvider;
        let mock = std::sync::Arc::new(MockProvider::new(vec![]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        let big = "x".repeat(MAX_INTENT_BYTES + 10);
        assert!(c.compile(&big, None).await.is_err());
    }

    #[tokio::test]
    async fn compiler_produces_structured_mission() {
        use crate::llm::{MockProvider, MockTurn};
        let payload = r#"{
            "title":"Write a hello world",
            "summary":"Produce a file.",
            "domain":"backend",
            "requirements":[
                {"id":"R1","category":"functional","statement":"Create hello.txt with the text 'hi'.","epistemic":"known","rationale":"core","priority":1}
            ],
            "acceptance_criteria":[
                {"id":"AC1","requirement_id":"R1","statement":"hello.txt exists and contains 'hi'.","epistemic":"known"}
            ],
            "risks":[],
            "unknowns":[],
            "assumptions":[],
            "constraints":[],
            "dependencies":[],
            "success_conditions":[],
            "failure_conditions":[],
            "human_decisions":[]
        }"#;
        let mock = std::sync::Arc::new(MockProvider::new(vec![MockTurn::Text(payload.into())]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        let m = c.compile("create hello.txt", None).await.unwrap();
        assert_eq!(m.title, "Write a hello world");
        assert_eq!(m.domain, MissionDomain::Backend);
        assert_eq!(m.requirements.len(), 1);
        assert_eq!(m.acceptance_criteria.len(), 1);
        assert_eq!(m.trace.json_parsing, JsonParsing::Strict);
        assert!(m.validate().is_ok());
        assert!(m.recompute_hash().len() == 64);
    }

    #[tokio::test]
    async fn compiler_demotes_model_known_to_inferred() {
        // A model that says "known" without a source span is not
        // trusted. The compiler demotes to Inferred.
        use crate::llm::{MockProvider, MockTurn};
        let payload = r#"{
            "title":"T",
            "summary":"",
            "domain":"unknown",
            "requirements":[
                {"id":"R1","category":"functional","statement":"x","epistemic":"known","rationale":"","priority":1}
            ],
            "acceptance_criteria":[
                {"id":"AC1","requirement_id":"R1","statement":"x","epistemic":"known"}
            ],
            "risks":[],"unknowns":[],"assumptions":[],"constraints":[],
            "dependencies":[],"success_conditions":[],"failure_conditions":[],
            "human_decisions":[]
        }"#;
        let mock = std::sync::Arc::new(MockProvider::new(vec![MockTurn::Text(payload.into())]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        let m = c.compile("x", None).await.unwrap();
        assert_eq!(m.requirements[0].epistemic, Epistemic::Inferred);
    }

    #[tokio::test]
    async fn compiler_drops_dangling_acceptance() {
        use crate::llm::{MockProvider, MockTurn};
        let payload = r#"{
            "title":"T","summary":"","domain":"unknown",
            "requirements":[
                {"id":"R1","category":"functional","statement":"x","epistemic":"known","rationale":"","priority":1}
            ],
            "acceptance_criteria":[
                {"id":"AC1","requirement_id":"R1","statement":"y","epistemic":"known"},
                {"id":"AC2","requirement_id":"R999","statement":"z","epistemic":"known"}
            ],
            "risks":[],"unknowns":[],"assumptions":[],"constraints":[],
            "dependencies":[],"success_conditions":[],"failure_conditions":[],
            "human_decisions":[]
        }"#;
        let mock = std::sync::Arc::new(MockProvider::new(vec![MockTurn::Text(payload.into())]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        let m = c.compile("x", None).await.unwrap();
        assert_eq!(m.acceptance_criteria.len(), 1);
        assert_eq!(m.acceptance_criteria[0].id, "AC1");
        assert!(!m.trace.dropped.is_empty());
    }

    #[tokio::test]
    async fn compiler_records_trace_metadata() {
        use crate::llm::{MockProvider, MockTurn};
        let payload = r#"{"title":"T","summary":"","domain":"unknown","requirements":[
            {"id":"R1","category":"functional","statement":"x","epistemic":"known","rationale":"","priority":1}
        ],"acceptance_criteria":[
            {"id":"AC1","requirement_id":"R1","statement":"y","epistemic":"known"}
        ],"risks":[],"unknowns":[],"assumptions":[],"constraints":[],
        "dependencies":[],"success_conditions":[],"failure_conditions":[],
        "human_decisions":[]}"#;
        let mock = std::sync::Arc::new(MockProvider::new(vec![MockTurn::Text(payload.into())]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        let m = c
            .compile("intent text", Some("workspace ctx"))
            .await
            .unwrap();
        assert!(m.trace.intent_bytes > 0);
        assert!(m.trace.workspace_context_bytes > 0);
        assert!(m.trace.raw_model_bytes > 0);
        assert!(m.trace.model_label.is_some());
        assert_eq!(m.trace.compiler_version, COMPILER_VERSION);
    }

    #[tokio::test]
    async fn compiler_lenient_handles_fenced_output() {
        use crate::llm::{MockProvider, MockTurn};
        let payload = "Sure!\n```json\n{\"title\":\"T\"}\n```\n";
        let mock = std::sync::Arc::new(MockProvider::new(vec![MockTurn::Text(payload.into())]));
        let c = MissionCompiler::new(Provider::Mock(mock), CompilerConfig::default()).unwrap();
        let m = c.compile("x", None).await.unwrap();
        // The lenient parser accepted the fenced block, but the
        // content did not include a requirement, so the compiler
        // appended a RequiresHumanDecision requirement.
        assert!(m.requires_human_decision());
    }

    // ---------------------------------------------------------------
    // Serde round-trip
    // ---------------------------------------------------------------

    #[test]
    fn mission_serde_round_trip() {
        let m = mk_ready_mission();
        let json = serde_json::to_string(&m).unwrap();
        let back: Mission = serde_json::from_str(&json).unwrap();
        assert_eq!(back, m);
        assert_eq!(back.recompute_hash(), m.recompute_hash());
    }

    #[test]
    fn mission_denies_unknown_fields() {
        let json = r#"{"schema":1,"content_hash":"","title":"T","summary":"",
            "domain":"backend","intent":"i","requirements":[],
            "acceptance_criteria":[],"risks":[],"unknowns":[],
            "assumptions":[],"constraints":[],"dependencies":[],
            "success_conditions":[],"failure_conditions":[],
            "human_decisions":[],"trace":{"compiler_version":"v","intent_bytes":0,
            "workspace_context_bytes":0,"raw_model_bytes":0,"elapsed_ms":0,
            "json_parsing":"strict","truncations":[],"dropped":[],
            "warnings":[],"model_label":null},
            "unknown_field":123}"#;
        assert!(serde_json::from_str::<Mission>(json).is_err());
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[test]
    fn builders_bound_collections() {
        let mut m = Mission::skeleton("i");
        for i in 0..500 {
            m = m.with_human_decision(format!("decision {i}"));
        }
        assert!(m.human_decisions.len() <= MAX_HUMAN_DECISIONS);
    }

    #[test]
    fn builders_truncate_strings() {
        let big = "x".repeat(MAX_TITLE_BYTES * 2);
        let m = Mission::skeleton("i").with_title(big);
        assert!(m.title.len() <= MAX_TITLE_BYTES);
    }

    #[test]
    fn builders_dedupe() {
        let m = Mission::skeleton("i")
            .with_success_condition("same")
            .with_success_condition("same")
            .with_human_decision("d")
            .with_human_decision("d");
        assert_eq!(m.success_conditions.len(), 1);
        assert_eq!(m.human_decisions.len(), 1);
    }

    // ---------------------------------------------------------------
    // SourceSpan
    // ---------------------------------------------------------------

    #[test]
    fn source_span_saturates() {
        let s = SourceSpan::new(usize::MAX, usize::MAX);
        assert_eq!(s.start, u32::MAX);
        assert_eq!(s.end, u32::MAX);
        assert_eq!(s.len(), 0);
        assert!(s.is_empty());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_essentials() {
        let m = mk_ready_mission();
        let s = m.render();
        assert!(s.contains("Test Mission"));
        assert!(s.contains("R1"));
        assert!(s.contains("AC1"));
    }

    #[test]
    fn render_shows_human_decisions() {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which DB?".into());
        let s = m.render();
        assert!(s.contains("Which DB?"));
    }

    // ---------------------------------------------------------------
    // String helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn escape_xml_handles_all_metacharacters() {
        assert_eq!(escape_xml("<>&\"'"), "&lt;&gt;&amp;&quot;&apos;");
    }

    #[test]
    fn floor_boundary_is_utf8_safe() {
        let s = "grüß";
        for i in 0..=s.len() {
            let j = floor_boundary(s, i);
            assert!(s.is_char_boundary(j));
            assert!(j <= i);
        }
    }

    // ---------------------------------------------------------------
    // CompilerConfig
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(CompilerConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_timeout() {
        let mut c = CompilerConfig::default();
        c.timeout_secs = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_absurd_timeout() {
        let mut c = CompilerConfig::default();
        c.timeout_secs = u64::MAX;
        assert!(c.validate().is_err());
    }

    // ---------------------------------------------------------------
    // JsonParsing labels
    // ---------------------------------------------------------------

    #[test]
    fn json_parsing_labels() {
        assert_eq!(JsonParsing::Strict.label(), "strict");
        assert_eq!(JsonParsing::Lenient.label(), "lenient");
        assert_eq!(JsonParsing::Failed.label(), "failed");
    }

    // ---------------------------------------------------------------
    // Trace
    // ---------------------------------------------------------------

    #[test]
    fn trace_bounds_warnings() {
        let mut t = MissionTrace::default();
        for i in 0..500 {
            t.push_warning(format!("w{i}"));
        }
        assert!(t.warnings.len() <= MAX_WARNINGS);
    }

    #[test]
    fn trace_is_degraded_when_failed() {
        let mut t = MissionTrace::default();
        assert!(t.is_degraded());
        t.json_parsing = JsonParsing::Strict;
        assert!(!t.is_degraded());
    }

    #[test]
    fn trace_is_degraded_when_truncated() {
        let mut t = MissionTrace::default();
        t.json_parsing = JsonParsing::Strict;
        t.push_truncation("x");
        assert!(t.is_degraded());
    }

    // ---------------------------------------------------------------
    // Risk / likelihood / impact parsing
    // ---------------------------------------------------------------

    #[test]
    fn risk_likelihood_parse() {
        assert_eq!(RiskLikelihood::parse("rare"), RiskLikelihood::Rare);
        assert_eq!(
            RiskLikelihood::parse("ALMOST_CERTAIN"),
            RiskLikelihood::AlmostCertain
        );
        assert_eq!(RiskLikelihood::parse("garbage"), RiskLikelihood::Possible);
    }

    #[test]
    fn risk_impact_parse() {
        assert_eq!(RiskImpact::parse("severe"), RiskImpact::Severe);
        assert_eq!(RiskImpact::parse("critical"), RiskImpact::Severe);
        assert_eq!(RiskImpact::parse("garbage"), RiskImpact::Moderate);
    }

    #[test]
    fn dependency_kind_parse() {
        assert_eq!(DependencyKind::parse("external"), DependencyKind::External);
        assert_eq!(DependencyKind::parse("garbage"), DependencyKind::Internal);
    }

    // ---------------------------------------------------------------
    // Item validation
    // ---------------------------------------------------------------

    #[test]
    fn requirement_rejects_empty_statement() {
        let r =
            MissionRequirement::new("R1", RequirementCategory::Functional, "", Epistemic::Known);
        assert!(r.validate().is_err());
    }

    #[test]
    fn requirement_rejects_priority_zero() {
        let mut r =
            MissionRequirement::new("R1", RequirementCategory::Functional, "x", Epistemic::Known);
        r.priority = 0;
        assert!(r.validate().is_err());
    }

    #[test]
    fn requirement_clamps_priority() {
        let r =
            MissionRequirement::new("R1", RequirementCategory::Functional, "x", Epistemic::Known)
                .with_priority(99);
        assert_eq!(r.priority, MAX_PRIORITY);
    }

    #[test]
    fn acceptance_criterion_rejects_empty_statement() {
        let a = AcceptanceCriterion::new("AC1", "R1", "", Epistemic::Known);
        assert!(a.validate().is_err());
    }

    #[test]
    fn unknown_requires_non_empty_question() {
        let u = MissionUnknown::requires_human("U1", "", "impact");
        assert!(u.validate().is_err());
    }

    #[test]
    fn assumption_rejects_empty_statement() {
        let a = MissionAssumption::new("A1", "", Epistemic::Inferred);
        assert!(a.validate().is_err());
    }

    #[test]
    fn constraint_rejects_empty_statement() {
        let c = MissionConstraint::new("C1", "", Epistemic::Inferred);
        assert!(c.validate().is_err());
    }

    #[test]
    fn dependency_rejects_empty_statement() {
        let d = MissionDependency::new("D1", "", Epistemic::Inferred);
        assert!(d.validate().is_err());
    }

    #[test]
    fn risk_rejects_empty_statement() {
        let r = MissionRisk::new("RK1", "", Epistemic::Inferred);
        assert!(r.validate().is_err());
    }

    #[test]
    fn canonical_path_names_every_stage() {
        // P0 — pins the single-mission-path vocabulary to the
        // enforcement chain: kernel → mission → gate → plan/DAG →
        // ticket → executor. A second orchestrator must update this
        // string deliberately. UNVERIFIED here (no test run);
        // asserts mirror the literal in `canonical_mission_path()`.
        let p = canonical_mission_path();
        assert!(p.contains("MiloKernel"));
        assert!(p.contains("mission_gate"));
        assert!(p.contains("task_dag"));
        assert!(p.contains("execution_ticket"));
        assert!(p.contains("AuthorizedExecutor"));
    }
}
