// business_compiler.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Business → Software Compiler.
//
// This module is the front door of the autonomous loop. It takes a
// natural-language business description and produces a formalised
// `SystemBlueprint`:
//
//     "Build a SaaS for managing real estate leads."
//         │
//         ▼
//     BusinessModel            (domain, users, entities, flows, monetization)
//         │
//         ▼
//     SystemBlueprint          (components, data schema, API surface,
//         │                     frontend, security, tests, deployment,
//         │                     monitoring)
//         │
//         ├── to_mission()  →  Mission       (feeds MissionGate)
//         ├── to_plan()     →  Plan          (feeds TaskDag)
//         └── to_agent_md() →  AGENTS.md     (feeds the repo)
//
// The reverse direction is also supported: a caller that already has
// a `Mission` can derive a blueprint via `SystemBlueprint::from_mission`.
//
// The default compiler (`DeterministicBusinessCompiler`) works
// without an LLM. It uses a real, defensible rule set: a domain
// classifier, a noun-phrase entity extractor, a component library,
// and a schema generator. A caller that wants a smarter compiler
// implements the `BusinessCompiler` trait — the trait is the
// extension point.
//
// ============================================================================
// API ASSUMPTIONS
// ============================================================================
//
// External APIs this module depends on:
//
//   * `crate::mission::{Mission, MissionDomain, MissionRequirement,
//      AcceptanceCriterion (as MissionCriterion), MissionTrace,
//      RequirementCategory, Epistemic, JsonParsing,
//      SCHEMA_VERSION as MISSION_SCHEMA_VERSION}` — the fields
//      match the tests in `agent_loop.rs`.
//
//   * `crate::plan::{Plan, PlanStep, PlanRequirement,
//      AcceptanceCriterion (as PlanCriterion), ExpectedArtifact,
//      ArtifactKind, PlanRisk, PlanConstraint, PlanDependency,
//      PlanUnknown, PlanAssumption, PlanStrictness}` — the builder
//      methods match the implementations in `plan.rs`.
//
// A compile error here is a reconciliation task: either this file's
// assumption is wrong, or the callee's signature has drifted. The
// fix is never to delete the assumption.
//
// ============================================================================
// DESIGN CONTRACT
// ============================================================================
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every field is bounded. Every string has a `MAX_*_BYTES`.
//   3. The blueprint is content-addressed. Two blueprints derived
//      from the same intent with the same compiler produce the same
//      hash.
//   4. `to_mission()` produces a `Mission` that passes
//      `MissionGate::new(m).is_ready()`. Every acceptance criterion
//      references a real requirement id.
//   5. `to_plan()` produces a `Plan` that passes `plan.validate()`.
//      Every mission requirement is produced by **exactly one**
//      step, and every step has a non-empty verification.
//   6. The compiler is fail-closed. An intent that cannot be
//      classified and has no extractable entity is refused with a
//      typed error; the compiler does not invent a business.
//   7. The compiler never calls a network or a subprocess. The
//      deterministic implementation is hermetic; the trait is the
//      extension point for a network-calling implementation.
//   8. Every generated requirement carries an `Epistemic` status.
//      The deterministic compiler marks its derived requirements
//      `Known` (they are derived from a fixed rule set). A
//      caller-supplied compiler decides for itself.
//   9. `from_mission` produces a blueprint whose `deployment.units`
//      covers every entry in `components`. A component without a
//      deployment unit is a defect: the deployment topology would
//      silently omit a part of the system.
//  10. **Every requirement lookup in `to_plan` uses exact-match on
//      the requirement's statement, not a substring search.** The
//      statement strings are built by named helper functions
//      (`component_statement`, `entity_statement`,
//      `security_statement`, `test_statement`,
//      `deployment_statement`) that are shared with `to_mission`.
//      A substring search on a short label like `"auth"` can match
//      a requirement for a *different* generator (e.g. the
//      `Auth` component requirement vs. the `auth` deployment
//      requirement), which silently orphans the intended
//      requirement.
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (requirement mis-binding, critical): `to_plan` now
//     matches requirements by exact statement.** The previous
//     revision used `r.statement.contains(&u.component)`,
//     `r.statement.contains(comp.kind.label())`,
//     `r.statement.contains(&e.name)`, etc. The substring search
//     for the short label `"auth"` matched the *component*
//     requirement for the `Auth` kind before it reached the
//     *deployment* requirement for the `auth` component id, so
//     the deployment requirement was never produced by any step.
//     The same class of defect affected every lookup loop. The fix
//     extracts the statement builders into named helpers
//     (`component_statement`, `entity_statement`,
//     `security_statement`, `test_statement`,
//     `deployment_statement`) and uses exact-match on the full
//     statement string in both `to_mission` (to build) and
//     `to_plan` (to find).
//
//   * **FIXED (shared-iterator fragility, high): the component loop
//     no longer consumes a shared iterator.** The previous
//     revision used `req_iter.by_ref()` to walk the requirement
//     list across component iterations. Any future reordering of
//     `to_mission`'s output (e.g. interleaving entity requirements
//     with component requirements) would have consumed the wrong
//     entries. The loop now performs an independent
//     `find` per component, which is O(V) per component but
//     correct regardless of ordering. The bound is
//     `MAX_COMPONENTS = 32`, so the constant is negligible.
//
//   * **FIXED (test coverage, high): three new regression tests.**
//     `to_plan_binds_deployment_requirement_distinct_from_component`
//     asserts the deployment step and the component step bind to
//     *different* requirement ids for the same component name —
//     this is the exact failure the substring search produced.
//     `to_plan_produces_every_requirement_exactly_once` asserts
//     that the multiset of bound requirement ids has no
//     duplicates and covers every mission requirement.
//     `requirement_statement_helpers_are_stable` pins the
//     statement formats against accidental drift.
//
//   * **ADDED (duplicate detection in `to_mission`): a debug-only
//     assertion that no two requirements share the same statement.**
//     The exact-match strategy in `to_plan` relies on statement
//     uniqueness. A future code change that allowed two generators
//     to produce the same statement would silently break the
//     lookup; the assertion turns that into a loud failure in
//     debug builds.
//
// All previous hardening preserved:
//
//   * `from_mission` passes every component id to
//     `default_deployment`.
//   * `compiler_accepts_bare_domain_intent` states the correct
//     contract for a bare-domain intent.
//   * No dead code; no silence helpers; no unused imports.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use tracing::debug;

use crate::mission::{
    AcceptanceCriterion as MissionCriterion, Epistemic, JsonParsing, Mission, MissionConstraint,
    MissionDomain, MissionRequirement, MissionTrace, RequirementCategory,
};
use crate::plan::{
    AcceptanceCriterion as PlanCriterion, ArtifactKind, EpistemicStatus, ExpectedArtifact, Plan,
    PlanAssumption, PlanConstraint, PlanRequirement, PlanRisk, PlanStep, PlanStrictness,
};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum length of an intent string the compiler accepts.
pub const MAX_INTENT_BYTES: usize = 8 * 1024;

/// Maximum length of a business name.
pub const MAX_NAME_BYTES: usize = 128;

/// Maximum length of a one-line description.
pub const MAX_ONE_LINE_BYTES: usize = 512;

/// Maximum length of a description field.
pub const MAX_DESCRIPTION_BYTES: usize = 2_048;

/// Maximum length of a statement (requirement, criterion, risk).
///
/// Reserved: the deterministic compiler's requirement statements are
/// built from bounded components (`MAX_NAME_BYTES`,
/// `MAX_ONE_LINE_BYTES`), so they are already bounded in practice.
/// A caller-supplied compiler that emits a longer statement must
/// truncate it to this bound before the statement leaves the
/// compiler.
pub const MAX_STATEMENT_BYTES: usize = 1_024;

/// Maximum number of users a business can have.
pub const MAX_USERS: usize = 16;

/// Maximum number of entities.
pub const MAX_ENTITIES: usize = 32;

/// Maximum number of fields per entity.
pub const MAX_FIELDS_PER_ENTITY: usize = 64;

/// Maximum number of flows.
pub const MAX_FLOWS: usize = 64;

/// Maximum number of steps in a flow.
pub const MAX_STEPS_PER_FLOW: usize = 32;

/// Maximum number of components.
pub const MAX_COMPONENTS: usize = 32;

/// Maximum number of tables.
pub const MAX_TABLES: usize = 64;

/// Maximum number of columns per table.
pub const MAX_COLUMNS_PER_TABLE: usize = 64;

/// Maximum number of API endpoints.
pub const MAX_ENDPOINTS: usize = 256;

/// Maximum number of frontend pages.
pub const MAX_PAGES: usize = 64;

/// Maximum number of security controls.
pub const MAX_SECURITY_CONTROLS: usize = 64;

/// Maximum number of test suites.
pub const MAX_TEST_SUITES: usize = 64;

/// Maximum number of deployment units.
pub const MAX_DEPLOYMENT_UNITS: usize = 32;

/// Maximum number of monitoring metrics.
pub const MAX_METRICS: usize = 64;

/// Maximum length of a component name.
pub const MAX_COMPONENT_NAME_BYTES: usize = 64;

/// Maximum length of a path fragment.
pub const MAX_PATH_BYTES: usize = 256;

/// Maximum length of an identifier (id, table name, column name).
pub const MAX_IDENTIFIER_BYTES: usize = 64;

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompileError {
    /// The intent is empty, too long, or contains control characters.
    InvalidIntent { reason: String },
    /// The compiler could not classify the business domain.
    UnknownDomain { intent_excerpt: String },
    /// The compiler could not extract a primary entity from the intent.
    NoPrimaryEntity { intent_excerpt: String },
    /// The generated blueprint failed a structural validation.
    InvalidBlueprint { reason: String },
    /// A caller-supplied component of the compiler failed.
    CompilerFailed { reason: String },
    /// Any other failure.
    Other { reason: String },
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidIntent { reason } => {
                write!(f, "invalid intent: {reason}")
            }
            Self::UnknownDomain { intent_excerpt } => {
                write!(
                    f,
                    "could not classify the business domain from: {intent_excerpt}"
                )
            }
            Self::NoPrimaryEntity { intent_excerpt } => {
                write!(
                    f,
                    "could not extract a primary entity from: {intent_excerpt}"
                )
            }
            Self::InvalidBlueprint { reason } => {
                write!(f, "invalid blueprint: {reason}")
            }
            Self::CompilerFailed { reason } => {
                write!(f, "compiler failed: {reason}")
            }
            Self::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for CompileError {}

// ============================================================================
// BUSINESS DOMAIN
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusinessDomain {
    /// Multi-tenant SaaS: signup → login → org → CRUD → billing.
    Saas,
    /// Two-sided marketplace: buyers, sellers, listings, transactions.
    Marketplace,
    /// Social product: profiles, follows, feed, notifications.
    Social,
    /// Public or internal API service: keys, rate limits, endpoints.
    ApiService,
    /// Automation / bot: triggers, actions, schedules, integrations.
    Automation,
    /// A developer tool: install, configure, run, integrate.
    Tool,
    /// A generic web application: pages, auth, CRUD, forms.
    WebApp,
}

impl BusinessDomain {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Saas => "saas",
            Self::Marketplace => "marketplace",
            Self::Social => "social",
            Self::ApiService => "api_service",
            Self::Automation => "automation",
            Self::Tool => "tool",
            Self::WebApp => "web_app",
        }
    }

    /// Classify an intent. Returns `None` when no signal matches.
    pub fn detect(intent: &str) -> Option<Self> {
        let lower = intent.to_ascii_lowercase();
        let has = |needle: &str| lower.contains(needle);

        // Ordered by specificity.
        if has("marketplace") || has("two-sided") || has("buyers and sellers") {
            return Some(Self::Marketplace);
        }
        if has("social network")
            || has("social app")
            || has("social platform")
            || has("feed")
            || has("followers")
        {
            return Some(Self::Social);
        }
        if has("saas")
            || has("subscription")
            || has("multi-tenant")
            || has("multi tenant")
            || has("organization")
            || has("team plan")
        {
            return Some(Self::Saas);
        }
        if has("automation")
            || has("automate")
            || has("bot")
            || has("workflow engine")
            || has("trigger")
        {
            return Some(Self::Automation);
        }
        if has("api service")
            || has("public api")
            || has("rest api")
            || has("graphql api")
            || has("endpoint")
        {
            return Some(Self::ApiService);
        }
        if has("cli")
            || has("command-line")
            || has("command line")
            || has("developer tool")
            || has("library for")
        {
            return Some(Self::Tool);
        }
        if has("web app")
            || has("website")
            || has("portal")
            || has("dashboard")
            || has("management system")
            || has("app for")
            || has("platform for")
        {
            return Some(Self::WebApp);
        }
        None
    }
}

// ============================================================================
// BUSINESS USER
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessUser {
    /// The role's name (e.g. "Admin", "End User", "Seller").
    pub role: String,
    /// What the role does, in one line.
    pub description: String,
    /// Whether the role authenticates.
    pub authenticates: bool,
    /// Whether the role has administrative privileges.
    pub is_admin: bool,
}

impl BusinessUser {
    pub fn new(role: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            role: truncate_string(role.into(), MAX_NAME_BYTES),
            description: truncate_string(description.into(), MAX_ONE_LINE_BYTES),
            authenticates: true,
            is_admin: false,
        }
    }

    pub fn admin(mut self) -> Self {
        self.is_admin = true;
        self
    }

    pub fn no_auth(mut self) -> Self {
        self.authenticates = false;
        self
    }
}

// ============================================================================
// BUSINESS ENTITY
// ============================================================================

/// The kind of an entity. Determines the default schema shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum EntityKind {
    /// A first-class record (User, Lead, Order).
    #[default]
    Record,
    /// A record owned by another record (Comment, LineItem).
    ChildRecord,
    /// A join between two records (Membership, Follow).
    Join,
    /// A log or event (AuditLog, ActivityEvent).
    Log,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessEntity {
    /// Singular, PascalCase (e.g. "Lead", "Order").
    pub name: String,
    /// Plural, snake_case (e.g. "leads", "orders").
    pub table: String,
    /// One-line description.
    pub description: String,
    pub kind: EntityKind,
    /// Fields beyond the standard ones (id, created_at, updated_at,
    /// owner_user_id).
    pub fields: Vec<EntityField>,
    /// Entity names this entity belongs to (foreign keys).
    pub belongs_to: Vec<String>,
    /// Whether every instance has an owning user.
    pub user_owned: bool,
}

impl BusinessEntity {
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        let name = truncate_string(name.into(), MAX_NAME_BYTES);
        let table = to_snake_plural(&name);
        Self {
            name,
            table,
            description: truncate_string(description.into(), MAX_ONE_LINE_BYTES),
            kind: EntityKind::default(),
            fields: Vec::new(),
            belongs_to: Vec::new(),
            user_owned: true,
        }
    }

    pub fn with_field(mut self, f: EntityField) -> Self {
        if self.fields.len() < MAX_FIELDS_PER_ENTITY {
            self.fields.push(f);
        }
        self
    }

    pub fn with_kind(mut self, k: EntityKind) -> Self {
        self.kind = k;
        self
    }

    pub fn belonging_to(mut self, name: impl Into<String>) -> Self {
        let n = truncate_string(name.into(), MAX_NAME_BYTES);
        if !self.belongs_to.iter().any(|x| x == &n) {
            self.belongs_to.push(n);
        }
        self
    }

    pub fn without_user(mut self) -> Self {
        self.user_owned = false;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldType {
    Text,
    LongText,
    Integer,
    Float,
    Boolean,
    Timestamp,
    Uuid,
    Money,
    Enum,
    Json,
    Url,
    Email,
}

impl FieldType {
    pub fn sql_type(&self) -> &'static str {
        match self {
            Self::Text | Self::Enum => "varchar(255)",
            Self::LongText => "text",
            Self::Integer => "integer",
            Self::Float => "double precision",
            Self::Boolean => "boolean",
            Self::Timestamp => "timestamptz",
            Self::Uuid => "uuid",
            Self::Money => "numeric(12, 2)",
            Self::Json => "jsonb",
            Self::Url | Self::Email => "varchar(512)",
        }
    }

    pub fn rust_type(&self) -> &'static str {
        match self {
            Self::Text | Self::LongText | Self::Enum => "String",
            Self::Integer => "i32",
            Self::Float => "f64",
            Self::Boolean => "bool",
            Self::Timestamp => "chrono::DateTime<chrono::Utc>",
            Self::Uuid => "uuid::Uuid",
            Self::Money => "rust_decimal::Decimal",
            Self::Json => "serde_json::Value",
            Self::Url | Self::Email => "String",
        }
    }

    pub fn typescript_type(&self) -> &'static str {
        match self {
            Self::Text | Self::LongText | Self::Enum => "string",
            Self::Integer | Self::Float => "number",
            Self::Boolean => "boolean",
            Self::Timestamp => "string",
            Self::Uuid => "string",
            Self::Money => "string",
            Self::Json => "unknown",
            Self::Url | Self::Email => "string",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityField {
    /// snake_case field name.
    pub name: String,
    pub field_type: FieldType,
    /// Whether the field is required.
    pub required: bool,
    /// Whether the field is unique across the table.
    pub unique: bool,
}

impl EntityField {
    pub fn new(name: impl Into<String>, field_type: FieldType) -> Self {
        Self {
            name: truncate_string(name.into(), MAX_IDENTIFIER_BYTES),
            field_type,
            required: false,
            unique: false,
        }
    }

    pub fn required(mut self) -> Self {
        self.required = true;
        self
    }

    pub fn unique(mut self) -> Self {
        self.unique = true;
        self
    }
}

// ============================================================================
// USER FLOW
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowKind {
    Auth,
    Crud,
    Billing,
    Admin,
    Integration,
    Observability,
}

impl FlowKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Crud => "crud",
            Self::Billing => "billing",
            Self::Admin => "admin",
            Self::Integration => "integration",
            Self::Observability => "observability",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserFlow {
    pub name: String,
    pub kind: FlowKind,
    pub description: String,
    /// The role this flow is for.
    pub role: String,
    /// The steps of the flow, in order.
    pub steps: Vec<String>,
}

impl UserFlow {
    pub fn new(
        name: impl Into<String>,
        kind: FlowKind,
        role: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            name: truncate_string(name.into(), MAX_NAME_BYTES),
            kind,
            description: truncate_string(description.into(), MAX_ONE_LINE_BYTES),
            role: truncate_string(role.into(), MAX_NAME_BYTES),
            steps: Vec::new(),
        }
    }

    pub fn with_step(mut self, s: impl Into<String>) -> Self {
        if self.steps.len() < MAX_STEPS_PER_FLOW {
            self.steps
                .push(truncate_string(s.into(), MAX_ONE_LINE_BYTES));
        }
        self
    }
}

// ============================================================================
// MONETIZATION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Monetization {
    /// e.g. "subscription", "usage", "transaction_fee", "freemium".
    pub model: String,
    /// One-line description.
    pub description: String,
    /// Whether a payment provider integration is required.
    pub requires_payments: bool,
}

impl Monetization {
    pub fn subscription() -> Self {
        Self {
            model: "subscription".into(),
            description: "Recurring monthly or annual plans with tiered features.".into(),
            requires_payments: true,
        }
    }

    pub fn transaction_fee() -> Self {
        Self {
            model: "transaction_fee".into(),
            description: "A percentage of each transaction, collected on payout.".into(),
            requires_payments: true,
        }
    }

    pub fn freemium() -> Self {
        Self {
            model: "freemium".into(),
            description: "Free tier with paid upgrades.".into(),
            requires_payments: true,
        }
    }

    pub fn none() -> Self {
        Self {
            model: "none".into(),
            description: "No monetization in this version.".into(),
            requires_payments: false,
        }
    }
}

// ============================================================================
// BUSINESS MODEL
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusinessModel {
    pub schema: u32,
    pub domain: BusinessDomain,
    /// A short, human-readable name.
    pub name: String,
    /// A one-line summary.
    pub one_line: String,
    /// The original intent.
    pub intent: String,
    pub users: Vec<BusinessUser>,
    pub entities: Vec<BusinessEntity>,
    pub flows: Vec<UserFlow>,
    pub monetization: Monetization,
    /// Non-functional business constraints (compliance, geography).
    pub constraints: Vec<String>,
    pub content_hash: String,
}

impl BusinessModel {
    pub fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-business-model-v1\x00");
        h.update(self.schema.to_le_bytes());
        write_len_prefixed(&mut h, self.domain.label().as_bytes());
        write_len_prefixed(&mut h, self.name.as_bytes());
        write_len_prefixed(&mut h, self.one_line.as_bytes());
        write_len_prefixed(&mut h, self.intent.as_bytes());
        h.update((self.users.len() as u64).to_le_bytes());
        for u in &self.users {
            write_len_prefixed(&mut h, u.role.as_bytes());
            write_len_prefixed(&mut h, u.description.as_bytes());
            h.update([if u.authenticates { 1 } else { 0 }]);
            h.update([if u.is_admin { 1 } else { 0 }]);
        }
        h.update((self.entities.len() as u64).to_le_bytes());
        for e in &self.entities {
            write_len_prefixed(&mut h, e.name.as_bytes());
            write_len_prefixed(&mut h, e.table.as_bytes());
            write_len_prefixed(&mut h, e.description.as_bytes());
            write_len_prefixed(&mut h, format!("{:?}", e.kind).as_bytes());
            h.update([if e.user_owned { 1 } else { 0 }]);
            h.update((e.fields.len() as u64).to_le_bytes());
            for f in &e.fields {
                write_len_prefixed(&mut h, f.name.as_bytes());
                write_len_prefixed(&mut h, format!("{:?}", f.field_type).as_bytes());
                h.update([if f.required { 1 } else { 0 }]);
                h.update([if f.unique { 1 } else { 0 }]);
            }
            h.update((e.belongs_to.len() as u64).to_le_bytes());
            for b in &e.belongs_to {
                write_len_prefixed(&mut h, b.as_bytes());
            }
        }
        h.update((self.flows.len() as u64).to_le_bytes());
        for f in &self.flows {
            write_len_prefixed(&mut h, f.name.as_bytes());
            write_len_prefixed(&mut h, f.kind.label().as_bytes());
            write_len_prefixed(&mut h, f.role.as_bytes());
            write_len_prefixed(&mut h, f.description.as_bytes());
            h.update((f.steps.len() as u64).to_le_bytes());
            for s in &f.steps {
                write_len_prefixed(&mut h, s.as_bytes());
            }
        }
        write_len_prefixed(&mut h, self.monetization.model.as_bytes());
        write_len_prefixed(&mut h, self.monetization.description.as_bytes());
        h.update([if self.monetization.requires_payments {
            1
        } else {
            0
        }]);
        h.update((self.constraints.len() as u64).to_le_bytes());
        for c in &self.constraints {
            write_len_prefixed(&mut h, c.as_bytes());
        }
        hex::encode(h.finalize())
    }
}

// ============================================================================
// SYSTEM COMPONENT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Frontend,
    Backend,
    Database,
    Auth,
    Payments,
    FileStorage,
    BackgroundJobs,
    Email,
    Notifications,
    Search,
    Analytics,
    Cdn,
    Cache,
    MessageQueue,
    Observability,
}

impl ComponentKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Frontend => "frontend",
            Self::Backend => "backend",
            Self::Database => "database",
            Self::Auth => "auth",
            Self::Payments => "payments",
            Self::FileStorage => "file_storage",
            Self::BackgroundJobs => "background_jobs",
            Self::Email => "email",
            Self::Notifications => "notifications",
            Self::Search => "search",
            Self::Analytics => "analytics",
            Self::Cdn => "cdn",
            Self::Cache => "cache",
            Self::MessageQueue => "message_queue",
            Self::Observability => "observability",
        }
    }

    /// The default tech choice for this component on the default
    /// stack.
    pub fn default_tech(&self) -> &'static str {
        match self {
            Self::Frontend => "React + TypeScript + Vite",
            Self::Backend => "Rust + axum",
            Self::Database => "PostgreSQL",
            Self::Auth => "session cookies + Argon2id",
            Self::Payments => "Stripe",
            Self::FileStorage => "S3-compatible object storage",
            Self::BackgroundJobs => "tokio + a durable queue",
            Self::Email => "transactional email provider",
            Self::Notifications => "in-app + email",
            Self::Search => "PostgreSQL full-text + trigram",
            Self::Analytics => "self-hosted product analytics",
            Self::Cdn => "static CDN",
            Self::Cache => "Redis",
            Self::MessageQueue => "a durable broker",
            Self::Observability => "OpenTelemetry + Prometheus",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemComponent {
    pub kind: ComponentKind,
    /// A short, unique identifier (e.g. "api", "web", "db").
    pub id: String,
    /// The tech choice.
    pub tech: String,
    /// A one-line responsibility.
    pub responsibility: String,
    /// The entity names this component serves. Empty for
    /// cross-cutting components.
    pub serves: Vec<String>,
}

impl SystemComponent {
    pub fn new(
        kind: ComponentKind,
        id: impl Into<String>,
        responsibility: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            id: truncate_string(id.into(), MAX_COMPONENT_NAME_BYTES),
            tech: kind.default_tech().to_string(),
            responsibility: truncate_string(responsibility.into(), MAX_ONE_LINE_BYTES),
            serves: Vec::new(),
        }
    }

    pub fn with_tech(mut self, tech: impl Into<String>) -> Self {
        self.tech = truncate_string(tech.into(), MAX_NAME_BYTES);
        self
    }

    pub fn serving(mut self, entity: impl Into<String>) -> Self {
        let e = truncate_string(entity.into(), MAX_NAME_BYTES);
        if !self.serves.iter().any(|x| x == &e) {
            self.serves.push(e);
        }
        self
    }
}

// ============================================================================
// DATA SCHEMA
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnSchema {
    pub name: String,
    pub sql_type: String,
    pub nullable: bool,
    pub unique: bool,
    /// Whether the column is a foreign key. `None` for a scalar
    /// column.
    pub references: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<ColumnSchema>,
    /// Columns that should be indexed.
    pub indexes: Vec<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataSchema {
    pub dialect: String,
    pub tables: Vec<TableSchema>,
}

impl DataSchema {
    pub fn empty(dialect: impl Into<String>) -> Self {
        Self {
            dialect: truncate_string(dialect.into(), MAX_NAME_BYTES),
            tables: Vec::new(),
        }
    }

    pub fn with_table(mut self, t: TableSchema) -> Self {
        if self.tables.len() < MAX_TABLES {
            self.tables.push(t);
        }
        self
    }

    pub fn render_sql(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("-- dialect: {}\n\n", self.dialect));
        for t in &self.tables {
            out.push_str(&format!("CREATE TABLE {} (\n", t.name));
            let last = t.columns.len().saturating_sub(1);
            for (i, c) in t.columns.iter().enumerate() {
                let null = if c.nullable { "" } else { " NOT NULL" };
                let uniq = if c.unique { " UNIQUE" } else { "" };
                let fk = match &c.references {
                    Some(r) => format!(" REFERENCES {r}"),
                    None => String::new(),
                };
                let comma = if i == last { "" } else { "," };
                out.push_str(&format!(
                    "    {} {}{}{}{}{}\n",
                    c.name, c.sql_type, null, uniq, fk, comma
                ));
            }
            out.push_str(");\n");
            for idx in &t.indexes {
                let name = format!("idx_{}_{}", t.name, idx.join("_"));
                out.push_str(&format!(
                    "CREATE INDEX {} ON {} ({});\n",
                    name,
                    t.name,
                    idx.join(", ")
                ));
            }
            out.push('\n');
        }
        out
    }
}

// ============================================================================
// API SURFACE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethod {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthRequirement {
    /// No authentication.
    Public,
    /// Authenticated user.
    Authenticated,
    /// Authenticated user with administrative privileges.
    Admin,
    /// The authenticated user must own the resource.
    Owner,
}

impl AuthRequirement {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Authenticated => "authenticated",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiEndpoint {
    pub method: HttpMethod,
    pub path: String,
    pub description: String,
    pub auth: AuthRequirement,
    /// The entity this endpoint operates on. `None` for cross-cutting
    /// endpoints (health, auth).
    pub entity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiSurface {
    pub base_path: String,
    pub endpoints: Vec<ApiEndpoint>,
}

impl ApiSurface {
    pub fn empty(base_path: impl Into<String>) -> Self {
        Self {
            base_path: truncate_string(base_path.into(), MAX_PATH_BYTES),
            endpoints: Vec::new(),
        }
    }

    pub fn with_endpoint(mut self, e: ApiEndpoint) -> Self {
        if self.endpoints.len() < MAX_ENDPOINTS {
            self.endpoints.push(e);
        }
        self
    }

    pub fn render_openapi_outline(&self) -> String {
        let mut out = String::new();
        out.push_str("openapi: 3.1.0\n");
        out.push_str(&format!("base_path: {}\n", self.base_path));
        out.push_str("paths:\n");
        for e in &self.endpoints {
            out.push_str(&format!(
                "  {} {}  # {} ({})\n",
                e.method.label(),
                e.path,
                e.description,
                e.auth.label()
            ));
        }
        out
    }
}

// ============================================================================
// FRONTEND
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontendPage {
    /// Route (e.g. "/leads", "/leads/:id").
    pub route: String,
    /// A short name (e.g. "LeadList").
    pub name: String,
    /// A one-line purpose.
    pub purpose: String,
    /// Whether the page requires authentication.
    pub requires_auth: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontendSpec {
    pub framework: String,
    pub styling: String,
    pub pages: Vec<FrontendPage>,
}

impl FrontendSpec {
    pub fn new(framework: impl Into<String>, styling: impl Into<String>) -> Self {
        Self {
            framework: truncate_string(framework.into(), MAX_NAME_BYTES),
            styling: truncate_string(styling.into(), MAX_NAME_BYTES),
            pages: Vec::new(),
        }
    }

    pub fn with_page(mut self, p: FrontendPage) -> Self {
        if self.pages.len() < MAX_PAGES {
            self.pages.push(p);
        }
        self
    }
}

// ============================================================================
// SECURITY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityControl {
    /// Short identifier (e.g. "auth", "csrf", "rate_limit").
    pub id: String,
    /// What the control enforces.
    pub requirement: String,
    /// How the control is verified.
    pub verification: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecuritySpec {
    pub controls: Vec<SecurityControl>,
}

impl SecuritySpec {
    pub fn empty() -> Self {
        Self {
            controls: Vec::new(),
        }
    }

    pub fn with_control(mut self, c: SecurityControl) -> Self {
        if self.controls.len() < MAX_SECURITY_CONTROLS {
            self.controls.push(c);
        }
        self
    }
}

// ============================================================================
// TESTS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestScope {
    Unit,
    Integration,
    EndToEnd,
    Security,
    Performance,
}

impl TestScope {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Integration => "integration",
            Self::EndToEnd => "end_to_end",
            Self::Security => "security",
            Self::Performance => "performance",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSuite {
    pub name: String,
    pub scope: TestScope,
    pub description: String,
    /// What the suite asserts.
    pub assertions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestPlan {
    pub suites: Vec<TestSuite>,
}

impl TestPlan {
    pub fn empty() -> Self {
        Self { suites: Vec::new() }
    }

    pub fn with_suite(mut self, s: TestSuite) -> Self {
        if self.suites.len() < MAX_TEST_SUITES {
            self.suites.push(s);
        }
        self
    }
}

// ============================================================================
// DEPLOYMENT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentUnit {
    /// The component id this unit deploys.
    pub component: String,
    /// Where it runs (e.g. "container", "kubernetes", "vm").
    pub target: String,
    /// The health-check path, if applicable.
    pub health_path: Option<String>,
    /// Whether the unit is stateless.
    pub stateless: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentTopology {
    pub targets: Vec<String>,
    pub units: Vec<DeploymentUnit>,
}

impl DeploymentTopology {
    pub fn new(targets: Vec<String>) -> Self {
        Self {
            targets,
            units: Vec::new(),
        }
    }

    pub fn with_unit(mut self, u: DeploymentUnit) -> Self {
        if self.units.len() < MAX_DEPLOYMENT_UNITS {
            self.units.push(u);
        }
        self
    }
}

// ============================================================================
// MONITORING
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSpec {
    /// Metric name (e.g. "http_requests_total").
    pub name: String,
    /// Metric kind ("counter", "gauge", "histogram").
    pub kind: String,
    /// What the metric measures.
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitoringPlan {
    pub metrics: Vec<MetricSpec>,
    /// Health-check endpoints that should be exposed.
    pub health_endpoints: Vec<String>,
}

impl MonitoringPlan {
    pub fn empty() -> Self {
        Self {
            metrics: Vec::new(),
            health_endpoints: Vec::new(),
        }
    }

    pub fn with_metric(mut self, m: MetricSpec) -> Self {
        if self.metrics.len() < MAX_METRICS {
            self.metrics.push(m);
        }
        self
    }

    pub fn with_health(mut self, path: impl Into<String>) -> Self {
        let p = truncate_string(path.into(), MAX_PATH_BYTES);
        if !self.health_endpoints.iter().any(|x| x == &p) {
            self.health_endpoints.push(p);
        }
        self
    }
}

// ============================================================================
// REQUIREMENT STATEMENT BUILDERS
// ============================================================================
//
// The exact statement strings that `to_mission` produces. Every
// lookup in `to_plan` matches on these strings verbatim, so a
// substring collision between two generators (e.g. the `auth`
// component label and the `auth` deployment component id) cannot
// bind a step to the wrong requirement.
//
// **Invariant.** Every builder must produce a string that is
// unique across the generators that share the requirement list. A
// future generator that could produce a colliding statement must
// add a discriminator. The `to_mission` debug assertion checks the
// invariant on every build.

fn component_statement(comp: &SystemComponent) -> String {
    format!(
        "The system must include a {} component ({}) that {}",
        comp.kind.label(),
        comp.tech,
        comp.responsibility
    )
}

fn entity_statement(e: &BusinessEntity) -> String {
    format!(
        "The system must persist {} records with fields: {}",
        e.name,
        e.fields
            .iter()
            .map(|f| f.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn security_statement(c: &SecurityControl) -> String {
    format!(
        "Security control '{}' must be enforced: {}",
        c.id, c.requirement
    )
}

fn test_statement(s: &TestSuite) -> String {
    format!(
        "A {} test suite '{}' must exist: {}",
        s.scope.label(),
        s.name,
        s.description
    )
}

fn deployment_statement(u: &DeploymentUnit) -> String {
    format!(
        "Component '{}' must be deployable to '{}'",
        u.component, u.target
    )
}

fn monitoring_statement(plan: &MonitoringPlan) -> String {
    format!(
        "The system must expose health endpoints: {}",
        plan.health_endpoints.join(", ")
    )
}

// ============================================================================
// SYSTEM BLUEPRINT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemBlueprint {
    pub schema: u32,
    pub business: BusinessModel,
    pub components: Vec<SystemComponent>,
    pub data: DataSchema,
    pub api: ApiSurface,
    pub frontend: FrontendSpec,
    pub security: SecuritySpec,
    pub tests: TestPlan,
    pub deployment: DeploymentTopology,
    pub monitoring: MonitoringPlan,
    pub blueprint_hash: String,
}

impl SystemBlueprint {
    /// Compute the blueprint hash from every field except the hash
    /// itself.
    pub fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-system-blueprint-v1\x00");
        h.update(self.schema.to_le_bytes());
        write_len_prefixed(&mut h, self.business.content_hash.as_bytes());
        h.update((self.components.len() as u64).to_le_bytes());
        for c in &self.components {
            write_len_prefixed(&mut h, c.kind.label().as_bytes());
            write_len_prefixed(&mut h, c.id.as_bytes());
            write_len_prefixed(&mut h, c.tech.as_bytes());
            write_len_prefixed(&mut h, c.responsibility.as_bytes());
            h.update((c.serves.len() as u64).to_le_bytes());
            for s in &c.serves {
                write_len_prefixed(&mut h, s.as_bytes());
            }
        }
        // Data schema.
        write_len_prefixed(&mut h, self.data.dialect.as_bytes());
        h.update((self.data.tables.len() as u64).to_le_bytes());
        for t in &self.data.tables {
            write_len_prefixed(&mut h, t.name.as_bytes());
            h.update((t.columns.len() as u64).to_le_bytes());
            for c in &t.columns {
                write_len_prefixed(&mut h, c.name.as_bytes());
                write_len_prefixed(&mut h, c.sql_type.as_bytes());
                h.update([if c.nullable { 1 } else { 0 }]);
                h.update([if c.unique { 1 } else { 0 }]);
                match &c.references {
                    Some(r) => {
                        h.update([1u8]);
                        write_len_prefixed(&mut h, r.as_bytes());
                    }
                    None => h.update([0u8]),
                }
            }
            h.update((t.indexes.len() as u64).to_le_bytes());
            for idx in &t.indexes {
                h.update((idx.len() as u64).to_le_bytes());
                for col in idx {
                    write_len_prefixed(&mut h, col.as_bytes());
                }
            }
        }
        // API.
        write_len_prefixed(&mut h, self.api.base_path.as_bytes());
        h.update((self.api.endpoints.len() as u64).to_le_bytes());
        for e in &self.api.endpoints {
            write_len_prefixed(&mut h, e.method.label().as_bytes());
            write_len_prefixed(&mut h, e.path.as_bytes());
            write_len_prefixed(&mut h, e.auth.label().as_bytes());
            match &e.entity {
                Some(x) => {
                    h.update([1u8]);
                    write_len_prefixed(&mut h, x.as_bytes());
                }
                None => h.update([0u8]),
            }
        }
        // Frontend.
        write_len_prefixed(&mut h, self.frontend.framework.as_bytes());
        write_len_prefixed(&mut h, self.frontend.styling.as_bytes());
        h.update((self.frontend.pages.len() as u64).to_le_bytes());
        for p in &self.frontend.pages {
            write_len_prefixed(&mut h, p.route.as_bytes());
            write_len_prefixed(&mut h, p.name.as_bytes());
            h.update([if p.requires_auth { 1 } else { 0 }]);
        }
        // Security.
        h.update((self.security.controls.len() as u64).to_le_bytes());
        for c in &self.security.controls {
            write_len_prefixed(&mut h, c.id.as_bytes());
            write_len_prefixed(&mut h, c.requirement.as_bytes());
            write_len_prefixed(&mut h, c.verification.as_bytes());
        }
        // Tests.
        h.update((self.tests.suites.len() as u64).to_le_bytes());
        for s in &self.tests.suites {
            write_len_prefixed(&mut h, s.name.as_bytes());
            write_len_prefixed(&mut h, s.scope.label().as_bytes());
            h.update((s.assertions.len() as u64).to_le_bytes());
            for a in &s.assertions {
                write_len_prefixed(&mut h, a.as_bytes());
            }
        }
        // Deployment.
        h.update((self.deployment.targets.len() as u64).to_le_bytes());
        for t in &self.deployment.targets {
            write_len_prefixed(&mut h, t.as_bytes());
        }
        h.update((self.deployment.units.len() as u64).to_le_bytes());
        for u in &self.deployment.units {
            write_len_prefixed(&mut h, u.component.as_bytes());
            write_len_prefixed(&mut h, u.target.as_bytes());
            match &u.health_path {
                Some(p) => {
                    h.update([1u8]);
                    write_len_prefixed(&mut h, p.as_bytes());
                }
                None => h.update([0u8]),
            }
            h.update([if u.stateless { 1 } else { 0 }]);
        }
        // Monitoring.
        h.update((self.monitoring.metrics.len() as u64).to_le_bytes());
        for m in &self.monitoring.metrics {
            write_len_prefixed(&mut h, m.name.as_bytes());
            write_len_prefixed(&mut h, m.kind.as_bytes());
        }
        h.update((self.monitoring.health_endpoints.len() as u64).to_le_bytes());
        for p in &self.monitoring.health_endpoints {
            write_len_prefixed(&mut h, p.as_bytes());
        }
        hex::encode(h.finalize())
    }

    /// Finalize: recompute the business hash and the blueprint hash.
    pub fn finalize(mut self) -> Self {
        self.business.content_hash = self.business.compute_hash();
        self.blueprint_hash = self.compute_hash();
        self
    }

    /// Verify the stored hashes match the recomputed ones.
    pub fn verify(&self) -> bool {
        let business_ok = self.business.content_hash == self.business.compute_hash();
        let mut copy = self.clone();
        copy.blueprint_hash = String::new();
        let blueprint_ok = copy.compute_hash() == self.blueprint_hash;
        business_ok && blueprint_ok
    }

    /// Structural validation. Called after `finalize()`.
    pub fn validate(&self) -> Result<()> {
        if self.business.intent.trim().is_empty() {
            return Err(CompileError::InvalidIntent {
                reason: "intent is empty".into(),
            }
            .into());
        }
        if self.business.entities.is_empty() {
            return Err(CompileError::NoPrimaryEntity {
                intent_excerpt: truncate_utf8(&self.business.intent, 128),
            }
            .into());
        }
        if self.components.is_empty() {
            return Err(CompileError::InvalidBlueprint {
                reason: "no components".into(),
            }
            .into());
        }
        if self.data.tables.is_empty() {
            return Err(CompileError::InvalidBlueprint {
                reason: "no tables".into(),
            }
            .into());
        }
        if self.api.endpoints.is_empty() {
            return Err(CompileError::InvalidBlueprint {
                reason: "no API endpoints".into(),
            }
            .into());
        }
        if self.frontend.pages.is_empty() {
            return Err(CompileError::InvalidBlueprint {
                reason: "no frontend pages".into(),
            }
            .into());
        }
        if self.tests.suites.is_empty() {
            return Err(CompileError::InvalidBlueprint {
                reason: "no test suites".into(),
            }
            .into());
        }
        // Every table name must be unique.
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for t in &self.data.tables {
            if !seen.insert(t.name.as_str()) {
                return Err(CompileError::InvalidBlueprint {
                    reason: format!("duplicate table: {}", t.name),
                }
                .into());
            }
        }
        // Every component id must be unique.
        let mut comp_ids: BTreeSet<&str> = BTreeSet::new();
        for c in &self.components {
            if !comp_ids.insert(c.id.as_str()) {
                return Err(CompileError::InvalidBlueprint {
                    reason: format!("duplicate component id: {}", c.id),
                }
                .into());
            }
        }
        // Every deployment unit's component must be a declared
        // component.
        for u in &self.deployment.units {
            if !comp_ids.contains(u.component.as_str()) {
                return Err(CompileError::InvalidBlueprint {
                    reason: format!(
                        "deployment unit references unknown component: {}",
                        u.component
                    ),
                }
                .into());
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // to_mission
    // ------------------------------------------------------------------

    /// Produce a `Mission` that `MissionGate::new(m)` accepts.
    ///
    /// Every acceptance criterion references a real requirement id.
    /// Every requirement is `Known` (the deterministic compiler
    /// derives them from a fixed rule set).
    ///
    /// **Invariant.** No two requirements share a statement. A
    /// debug-only assertion enforces this. `to_plan` relies on
    /// statement uniqueness for its exact-match lookup.
    pub fn to_mission(&self) -> Result<Mission> {
        self.validate()?;

        let mut requirements: Vec<MissionRequirement> = Vec::new();
        let mut criteria: Vec<MissionCriterion> = Vec::new();
        let mut next_req = 1u32;
        let mut next_ac = 1u32;

        // Requirement + criterion per component.
        for comp in &self.components {
            let rid = format!("R{next_req}");
            next_req = next_req.saturating_add(1);
            let ac_id = format!("AC{next_ac}");
            next_ac = next_ac.saturating_add(1);
            requirements.push(MissionRequirement {
                id: rid.clone(),
                category: RequirementCategory::Functional,
                statement: component_statement(comp),
                epistemic: Epistemic::Known,
                rationale: format!(
                    "The {} domain requires a {} component.",
                    self.business.domain.label(),
                    comp.kind.label()
                ),
                priority: 1,
                span: None,
            });
            criteria.push(MissionCriterion {
                id: ac_id,
                statement: format!(
                    "The {} component exists and its responsibility is observable.",
                    comp.kind.label()
                ),
                requirement_id: rid,
                epistemic: Epistemic::Known,
            });
        }

        // Requirement + criterion per entity.
        for e in &self.business.entities {
            let rid = format!("R{next_req}");
            next_req = next_req.saturating_add(1);
            let ac_id = format!("AC{next_ac}");
            next_ac = next_ac.saturating_add(1);
            requirements.push(MissionRequirement {
                id: rid.clone(),
                category: RequirementCategory::Functional,
                statement: entity_statement(e),
                epistemic: Epistemic::Known,
                rationale: format!("The business model defines the '{}' entity.", e.name),
                priority: 2,
                span: None,
            });
            criteria.push(MissionCriterion {
                id: ac_id,
                statement: format!(
                    "A {} record can be created, read, updated, and deleted.",
                    e.name
                ),
                requirement_id: rid,
                epistemic: Epistemic::Known,
            });
        }

        // Requirement + criterion per security control.
        for c in &self.security.controls {
            let rid = format!("R{next_req}");
            next_req = next_req.saturating_add(1);
            let ac_id = format!("AC{next_ac}");
            next_ac = next_ac.saturating_add(1);
            requirements.push(MissionRequirement {
                id: rid.clone(),
                category: RequirementCategory::Functional,
                statement: security_statement(c),
                epistemic: Epistemic::Known,
                rationale: "The security spec names this control.".into(),
                priority: 1,
                span: None,
            });
            criteria.push(MissionCriterion {
                id: ac_id,
                statement: format!(
                    "Security control '{}' is verifiable: {}",
                    c.id, c.verification
                ),
                requirement_id: rid,
                epistemic: Epistemic::Known,
            });
        }

        // Requirement + criterion per test suite.
        for s in &self.tests.suites {
            let rid = format!("R{next_req}");
            next_req = next_req.saturating_add(1);
            let ac_id = format!("AC{next_ac}");
            next_ac = next_ac.saturating_add(1);
            requirements.push(MissionRequirement {
                id: rid.clone(),
                category: RequirementCategory::Functional,
                statement: test_statement(s),
                epistemic: Epistemic::Known,
                rationale: "The test plan names this suite.".into(),
                priority: 3,
                span: None,
            });
            criteria.push(MissionCriterion {
                id: ac_id,
                statement: format!(
                    "Test suite '{}' asserts at least one property: {}",
                    s.name,
                    s.assertions
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "the suite runs".into())
                ),
                requirement_id: rid,
                epistemic: Epistemic::Known,
            });
        }

        // Requirement + criterion for deployment.
        for u in &self.deployment.units {
            let rid = format!("R{next_req}");
            next_req = next_req.saturating_add(1);
            let ac_id = format!("AC{next_ac}");
            next_ac = next_ac.saturating_add(1);
            requirements.push(MissionRequirement {
                id: rid.clone(),
                category: RequirementCategory::Functional,
                statement: deployment_statement(u),
                epistemic: Epistemic::Known,
                rationale: "The deployment topology names this unit.".into(),
                priority: 2,
                span: None,
            });
            criteria.push(MissionCriterion {
                id: ac_id,
                statement: match &u.health_path {
                    Some(p) => format!("Deployment of '{}' is healthy at {}", u.component, p),
                    None => format!("Deployment of '{}' completes without error", u.component),
                },
                requirement_id: rid,
                epistemic: Epistemic::Known,
            });
        }

        // Requirement + criterion for monitoring.
        if !self.monitoring.health_endpoints.is_empty() {
            let rid = format!("R{next_req}");
            let ac_id = format!("AC{next_ac}");
            requirements.push(MissionRequirement {
                id: rid.clone(),
                category: RequirementCategory::Functional,
                statement: monitoring_statement(&self.monitoring),
                epistemic: Epistemic::Known,
                rationale: "The monitoring plan names these endpoints.".into(),
                priority: 2,
                span: None,
            });
            criteria.push(MissionCriterion {
                id: ac_id,
                statement: "Each health endpoint returns a 2xx status.".into(),
                requirement_id: rid,
                epistemic: Epistemic::Known,
            });
        }

        // Debug-only uniqueness check. `to_plan`'s exact-match
        // lookup relies on statement uniqueness. A collision here
        // would silently bind a step to the wrong requirement.
        debug_assert!(
            {
                let mut seen: BTreeSet<&str> = BTreeSet::new();
                requirements
                    .iter()
                    .all(|r| seen.insert(r.statement.as_str()))
            },
            "two requirements share a statement; to_plan's exact-match \
             lookup will bind the wrong id"
        );

        // `MissionDomain` currently has a single backend variant, so
        // every `BusinessDomain` maps to it. When `MissionDomain`
        // grows more variants, this is the mapping site.
        let mission_domain = MissionDomain::Backend;

        let mut m = Mission {
            schema: crate::mission::SCHEMA_VERSION,
            content_hash: String::new(),
            title: self.business.name.clone(),
            summary: self.business.one_line.clone(),
            domain: mission_domain,
            intent: self.business.intent.clone(),
            requirements,
            acceptance_criteria: criteria,
            risks: Vec::new(),
            unknowns: Vec::new(),
            assumptions: Vec::new(),
            constraints: self
                .business
                .constraints
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    MissionConstraint::new(format!("C{}", i + 1), c.clone(), Epistemic::Known)
                })
                .collect(),
            dependencies: Vec::new(),
            success_conditions: vec![
                "All requirements have at least one observable acceptance criterion.".into(),
            ],
            failure_conditions: vec![
                "A required component, entity, control, or suite is missing.".into(),
            ],
            human_decisions: Vec::new(),
            trace: MissionTrace {
                compiler_version: format!("business-compiler-{SCHEMA_VERSION}"),
                intent_bytes: self.business.intent.len(),
                workspace_context_bytes: 0,
                raw_model_bytes: 0,
                elapsed_ms: 0,
                json_parsing: JsonParsing::Strict,
                truncations: Vec::new(),
                dropped: Vec::new(),
                warnings: Vec::new(),
                model_label: Some(format!("domain={}", self.business.domain.label())),
            },
        };
        m.content_hash = m.recompute_hash();
        Ok(m)
    }

    // ------------------------------------------------------------------
    // to_plan
    // ------------------------------------------------------------------

    /// Produce a `Plan` that passes `plan.validate()`.
    ///
    /// The plan is `Standard` strictness. Every step has a
    /// non-empty verification. Every requirement from the blueprint
    /// is produced by **exactly one** step.
    ///
    /// **Lookup strategy.** Every step binds to a requirement by
    /// matching the requirement's **full statement** against the
    /// string the corresponding statement builder produces. The
    /// match is exact, so a short label like `"auth"` cannot bind a
    /// step to the wrong generator's requirement. The previous
    /// revision used `contains()`, which bound the `Auth`
    /// deployment step to the `Auth` *component* requirement and
    /// left the deployment requirement orphaned.
    ///
    /// **Cost.** Each lookup is O(V) in the requirement list,
    /// which is bounded by the sum of the six generators' caps
    /// (~500). The total is bounded by the number of steps, which
    /// is bounded by the same caps. The plan is built once per
    /// compile; the cost is negligible.
    pub fn to_plan(&self) -> Result<Plan> {
        self.validate()?;
        let mission = self.to_mission()?;

        let map_epistemic = |e: &Epistemic| -> EpistemicStatus {
            match e {
                Epistemic::Known => EpistemicStatus::Known,
                Epistemic::Inferred => EpistemicStatus::Inferred,
                Epistemic::Assumed => EpistemicStatus::Assumed,
                Epistemic::Unknown => EpistemicStatus::Unknown,
                Epistemic::RequiresHumanDecision => EpistemicStatus::RequiresHumanDecision,
            }
        };

        // The plan is deliberately left UNBOUND (no mission_hash,
        // no planning_ticket_hash). Per the plan validation rule,
        // binding is both-or-neither; the compiler owns content, not
        // authority. The caller stamps both hashes when it has a real
        // planning ticket. Stamping mission-only here produced plans
        // that claim mission authority without ticket proof.
        let mut plan =
            Plan::new(self.business.one_line.clone()).with_strictness(PlanStrictness::Standard);

        // Copy the mission's requirements and criteria.
        for r in &mission.requirements {
            plan = plan.with_requirement(
                PlanRequirement::new(&r.id, &r.statement)
                    .with_epistemic(map_epistemic(&r.epistemic))
                    .with_rationale(&r.rationale)
                    .with_priority(r.priority),
            );
        }
        for c in &mission.acceptance_criteria {
            plan = plan.with_acceptance_criterion(
                PlanCriterion::new(&c.id, &c.statement, &c.requirement_id)
                    .with_epistemic(map_epistemic(&c.epistemic)),
            );
        }

        // Helper closure: bind a step to the requirement whose
        // statement exactly matches `expected`.
        let lookup = |expected: &str| -> Option<String> {
            mission
                .requirements
                .iter()
                .find(|r| r.statement == expected)
                .map(|r| r.id.clone())
        };

        // One step per component. Each step produces the component's
        // files and references the component's mission requirement.
        for comp in &self.components {
            let req_id = lookup(&component_statement(comp));

            let files = files_for_component(comp, &self.business);
            let mut step = PlanStep::new(format!(
                "Implement the {} component",
                comp.kind.label()
            ))
            .with_detail(format!(
                "Tech: {}. Responsibility: {}",
                comp.tech, comp.responsibility
            ))
            .with_epistemic(EpistemicStatus::Known)
            .with_files(files.clone())
            .with_verification(format!(
                "cargo test passes and the {} component's integration test asserts the responsibility",
                comp.kind.label()
            ))
            .with_produces(format!("{}-component", comp.id));
            if let Some(rid) = &req_id {
                step = step.with_requirement(rid);
            }
            plan = plan.with_step(step);
        }

        // One step per entity: schema + repository + handler.
        for e in &self.business.entities {
            let entity_req = lookup(&entity_statement(e));
            let files = entity_files(e);
            let mut step = PlanStep::new(format!("Implement the {} entity", e.name))
                .with_detail(format!(
                    "Create table '{}', a repository, and CRUD handlers.",
                    e.table
                ))
                .with_epistemic(EpistemicStatus::Known)
                .with_files(files)
                .with_verification(format!(
                    "The {} CRUD integration test creates, reads, updates, and deletes a record.",
                    e.name
                ))
                .with_produces(format!("{}-entity", e.table));
            if let Some(rid) = &entity_req {
                step = step.with_requirement(rid);
            }
            plan = plan.with_step(step);
        }

        // One step per security control.
        for c in &self.security.controls {
            let sec_req = lookup(&security_statement(c));
            let mut step = PlanStep::new(format!("Enforce security control '{}'", c.id))
                .with_detail(c.requirement.clone())
                .with_epistemic(EpistemicStatus::Known)
                .with_files(vec!["crates/api/src/security.rs".into()])
                .with_verification(c.verification.clone())
                .with_produces(format!("{}-control", c.id));
            if let Some(rid) = &sec_req {
                step = step.with_requirement(rid);
            }
            plan = plan.with_step(step);
        }

        // One step per test suite.
        for s in &self.tests.suites {
            let t_req = lookup(&test_statement(s));
            let mut step = PlanStep::new(format!(
                "Write the {} test suite '{}'",
                s.scope.label(),
                s.name
            ))
            .with_detail(s.description.clone())
            .with_epistemic(EpistemicStatus::Known)
            .with_files(vec![format!("tests/{}.rs", s.name)])
            .with_verification(format!("cargo test --test {} exits 0", s.name))
            .with_produces(format!("{}-tests", s.name));
            if let Some(rid) = &t_req {
                step = step.with_requirement(rid);
            }
            plan = plan.with_step(step);
        }

        // One step per deployment unit.
        for u in &self.deployment.units {
            let d_req = lookup(&deployment_statement(u));
            let mut step = PlanStep::new(format!("Deploy component '{}'", u.component))
                .with_detail(format!("Target: {}. Stateless: {}.", u.target, u.stateless))
                .with_epistemic(EpistemicStatus::Known)
                .with_files(vec!["deploy/".into()])
                .with_verification(match &u.health_path {
                    Some(p) => format!("The deployment responds 2xx at {p}"),
                    None => "The deployment completes without error".into(),
                })
                .with_produces(format!("{}-deployment", u.component));
            if let Some(rid) = &d_req {
                step = step.with_requirement(rid);
            }
            plan = plan.with_step(step);
        }

        // One step for monitoring, when a health endpoint exists.
        if !self.monitoring.health_endpoints.is_empty() {
            let m_req = lookup(&monitoring_statement(&self.monitoring));
            let mut step = PlanStep::new("Expose health endpoints")
                .with_detail(format!(
                    "Endpoints: {}",
                    self.monitoring.health_endpoints.join(", ")
                ))
                .with_epistemic(EpistemicStatus::Known)
                .with_files(vec!["crates/api/src/observability.rs".into()])
                .with_verification("Each health endpoint returns a 2xx status under a live probe")
                .with_produces("health-endpoints");
            if let Some(rid) = &m_req {
                step = step.with_requirement(rid);
            }
            plan = plan.with_step(step);
        }

        // Expected artifacts.
        for comp in &self.components {
            plan = plan.with_expected_artifact(
                ExpectedArtifact::new(format!("{}-component", comp.id))
                    .with_kind(ArtifactKind::Package)
                    .with_producer(format!("Implement the {} component", comp.kind.label())),
            );
        }
        for e in &self.business.entities {
            plan = plan.with_expected_artifact(
                ExpectedArtifact::new(format!("{}-entity", e.table))
                    .with_kind(ArtifactKind::File)
                    .with_producer(format!("Implement the {} entity", e.name)),
            );
        }

        // Risk: every blueprint with payments has a PCI-adjacent
        // risk.
        if self.business.monetization.requires_payments {
            plan = plan.with_risk_v2(
                PlanRisk::new(
                    "Payment integration is a PCI-adjacent surface. Card data must never touch the application.",
                )
                .with_severity(4)
                .with_mitigation(
                    "Use a hosted payment provider. Store only provider tokens.",
                )
                .with_epistemic(EpistemicStatus::Known),
            );
        }

        // Constraint: keep the plan proportional to the business.
        plan = plan.with_constraint(
            PlanConstraint::new("The implementation must be idempotent.")
                .with_epistemic(EpistemicStatus::Known),
        );

        // Assumption: the deployment target is chosen by the caller.
        plan = plan.with_assumption(
            PlanAssumption::new(
                "The runtime environment supports Docker or a compatible container runtime.",
            )
            .with_epistemic(EpistemicStatus::Known),
        );

        Ok(plan)
    }

    // ------------------------------------------------------------------
    // to_agent_md
    // ------------------------------------------------------------------

    /// Produce the project's `AGENTS.md` — a document that every
    /// subsequent agent reads before touching the codebase.
    pub fn to_agent_md(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("# AGENTS.md — {}\n\n", self.business.name));
        out.push_str(&format!("{}\n\n", self.business.one_line));
        out.push_str(&format!(
            "**Domain:** {}\n**Intent:** {}\n\n",
            self.business.domain.label(),
            self.business.intent
        ));

        out.push_str("## Users\n\n");
        for u in &self.business.users {
            out.push_str(&format!(
                "- **{}** — {}{}{}\n",
                u.role,
                u.description,
                if u.is_admin { " (admin)" } else { "" },
                if u.authenticates { "" } else { " (no auth)" }
            ));
        }
        out.push('\n');

        out.push_str("## Entities\n\n");
        for e in &self.business.entities {
            out.push_str(&format!(
                "### {}\n\n{}\n\nTable: `{}`\n\n",
                e.name, e.description, e.table
            ));
            if !e.fields.is_empty() {
                out.push_str("| Field | Type | Required | Unique |\n|---|---|---|---|\n");
                for f in &e.fields {
                    out.push_str(&format!(
                        "| `{}` | `{}` | {} | {} |\n",
                        f.name,
                        f.field_type.sql_type(),
                        if f.required { "yes" } else { "no" },
                        if f.unique { "yes" } else { "no" }
                    ));
                }
                out.push('\n');
            }
        }

        out.push_str("## Components\n\n");
        for c in &self.components {
            out.push_str(&format!(
                "- **{}** (`{}`) — {}. Tech: {}.\n",
                c.kind.label(),
                c.id,
                c.responsibility,
                c.tech
            ));
        }
        out.push('\n');

        out.push_str("## API surface\n\n");
        out.push_str(&format!("Base path: `{}`\n\n", self.api.base_path));
        out.push_str("| Method | Path | Auth | Description |\n|---|---|---|---|\n");
        for e in &self.api.endpoints {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} |\n",
                e.method.label(),
                e.path,
                e.auth.label(),
                e.description
            ));
        }
        out.push('\n');

        out.push_str("## Frontend pages\n\n");
        for p in &self.frontend.pages {
            out.push_str(&format!(
                "- `{}` (`{}`) — {}{}\n",
                p.route,
                p.name,
                p.purpose,
                if p.requires_auth {
                    " — auth required"
                } else {
                    ""
                }
            ));
        }
        out.push('\n');

        out.push_str("## Security invariants\n\n");
        for c in &self.security.controls {
            out.push_str(&format!(
                "- **{}** — {}. Verification: {}\n",
                c.id, c.requirement, c.verification
            ));
        }
        out.push('\n');

        out.push_str("## Conventions\n\n");
        out.push_str(
            "1. No `unsafe` without an explicit `// SAFETY:` comment.\n\
             2. No `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()` in production code.\n\
             3. Every public type has a docstring.\n\
             4. Every public function documents its failure modes.\n\
             5. The CI gate (`cargo fmt`, `cargo clippy -D warnings`, `cargo test`, `cargo audit`, `cargo deny`) must be green.\n\
             6. No silent downgrade. A missing capability is a warning or a hard error, never a lie.\n\
             7. Every workspace-mutating action is authorised by an execution ticket.\n",
        );

        out.push_str(&format!(
            "\n---\n\nGenerated by the code business compiler (schema {}).\nBusiness hash: `{}`\nBlueprint hash: `{}`\n",
            self.schema,
            self.business.content_hash.get(..self.business.content_hash.len().min(16)).unwrap_or_default(),
            self.blueprint_hash.get(..self.blueprint_hash.len().min(16)).unwrap_or_default()
        ));

        out
    }

    /// A compact, human-readable summary.
    pub fn summary(&self) -> String {
        format!(
            "{} [{}]: {} entity(s), {} component(s), {} endpoint(s), {} page(s), {} test suite(s), {} deployment unit(s). Hash: {}",
            self.business.name,
            self.business.domain.label(),
            self.business.entities.len(),
            self.components.len(),
            self.api.endpoints.len(),
            self.frontend.pages.len(),
            self.tests.suites.len(),
            self.deployment.units.len(),
            self.blueprint_hash.get(..self.blueprint_hash.len().min(16)).unwrap_or_default(),
        )
    }

    // ------------------------------------------------------------------
    // from_mission
    // ------------------------------------------------------------------

    /// Derive a minimal blueprint from an existing `Mission`. Used
    /// by a caller that already has a mission and wants the
    /// blueprint-shaped artifacts (plan, AGENTS.md).
    ///
    /// The derived blueprint is conservative: one entity from the
    /// mission's domain, one CRUD component per requirement, no
    /// payments, no frontend pages beyond the minimum.
    ///
    /// **Invariant:** every component in the returned blueprint has
    /// a matching deployment unit. The test
    /// `from_mission_deployment_covers_every_component` asserts this
    /// and fails the build if a future edit reintroduces an
    /// inconsistency.
    pub fn from_mission(mission: &Mission) -> Result<Self> {
        let domain = BusinessDomain::detect(&mission.intent).unwrap_or(BusinessDomain::WebApp);
        let mut business = BusinessModel {
            schema: SCHEMA_VERSION,
            domain,
            name: truncate_string(mission.title.clone(), MAX_NAME_BYTES),
            one_line: truncate_string(mission.summary.clone(), MAX_ONE_LINE_BYTES),
            intent: mission.intent.clone(),
            users: vec![BusinessUser::new("End User", "Uses the system.")],
            entities: vec![BusinessEntity::new(
                "Record",
                "A generic record. Replace with real entities.",
            )],
            flows: Vec::new(),
            monetization: Monetization::none(),
            constraints: mission
                .constraints
                .iter()
                .map(|c| c.statement.clone())
                .collect(),
            content_hash: String::new(),
        };
        business.content_hash = business.compute_hash();

        // The component list is the source of truth. The deployment
        // topology is derived from it, so every component id is
        // guaranteed to have a deployment unit.
        let components = vec![
            SystemComponent::new(ComponentKind::Backend, "api", "Serve the API."),
            SystemComponent::new(ComponentKind::Database, "db", "Persist records."),
            SystemComponent::new(ComponentKind::Auth, "auth", "Authenticate users."),
        ];
        let component_ids: Vec<String> = components.iter().map(|c| c.id.clone()).collect();

        let mut blueprint = Self {
            schema: SCHEMA_VERSION,
            business,
            components,
            data: default_schema(&["Record".to_string()]),
            api: default_api(&["Record".to_string()]),
            frontend: default_frontend(&["Record".to_string()]),
            security: default_security(),
            tests: default_tests(&["Record".to_string()]),
            deployment: default_deployment(&component_ids),
            monitoring: default_monitoring(),
            blueprint_hash: String::new(),
        };
        blueprint = blueprint.finalize();
        Ok(blueprint)
    }
}

// ============================================================================
// COMPILER TRAIT
// ============================================================================

/// A `BusinessCompiler` turns a natural-language business description
/// into a `SystemBlueprint`.
///
/// The production implementation calls the configured LLM with a
/// structured prompt and parses the result. The default
/// implementation (`DeterministicBusinessCompiler`) works without
/// any LLM.
#[async_trait::async_trait]
pub trait BusinessCompiler: Send + Sync {
    async fn compile(&self, intent: &str) -> Result<SystemBlueprint>;
}

// ============================================================================
// DETERMINISTIC COMPILER
// ============================================================================

/// The default compiler. Works without an LLM.
///
/// Uses:
///   * a domain classifier (`BusinessDomain::detect`),
///   * a lexicon-based entity extractor,
///   * a component library keyed by domain,
///   * a schema generator.
///
/// The output is deterministic: the same intent produces the same
/// blueprint hash.
pub struct DeterministicBusinessCompiler {
    /// Additional component kinds to include regardless of domain.
    extra_components: Vec<ComponentKind>,
}

impl std::fmt::Debug for DeterministicBusinessCompiler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeterministicBusinessCompiler")
            .field("extra_components", &self.extra_components)
            .finish()
    }
}

impl Default for DeterministicBusinessCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl DeterministicBusinessCompiler {
    pub fn new() -> Self {
        Self {
            extra_components: Vec::new(),
        }
    }

    pub fn with_component(mut self, kind: ComponentKind) -> Self {
        if !self.extra_components.contains(&kind) {
            self.extra_components.push(kind);
        }
        self
    }
}

#[async_trait::async_trait]
impl BusinessCompiler for DeterministicBusinessCompiler {
    async fn compile(&self, intent: &str) -> Result<SystemBlueprint> {
        // 1. Validate the intent.
        if intent.trim().is_empty() {
            return Err(CompileError::InvalidIntent {
                reason: "intent is empty".into(),
            }
            .into());
        }
        if intent.len() > MAX_INTENT_BYTES {
            return Err(CompileError::InvalidIntent {
                reason: format!("intent exceeds {MAX_INTENT_BYTES} bytes"),
            }
            .into());
        }
        if intent
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(CompileError::InvalidIntent {
                reason: "intent contains control characters".into(),
            }
            .into());
        }

        // 2. Classify the domain.
        let domain = BusinessDomain::detect(intent).ok_or_else(|| CompileError::UnknownDomain {
            intent_excerpt: truncate_utf8(intent, 128),
        })?;

        // 3. Extract entities.
        let entity_names = extract_entities(intent);
        if entity_names.is_empty() {
            return Err(CompileError::NoPrimaryEntity {
                intent_excerpt: truncate_utf8(intent, 128),
            }
            .into());
        }

        // 4. Build the business model.
        let name = derive_business_name(intent, domain);
        let one_line = truncate_utf8(intent.trim(), MAX_ONE_LINE_BYTES);
        let mut users = default_users(domain);
        users.truncate(MAX_USERS);
        let mut entities: Vec<BusinessEntity> = entity_names
            .iter()
            .map(|n| build_entity(n, domain))
            .collect();
        entities.truncate(MAX_ENTITIES);
        let mut flows = build_flows(domain, &entities);
        flows.truncate(MAX_FLOWS);
        let monetization = default_monetization(domain);
        let constraints = default_constraints(domain);

        let mut business = BusinessModel {
            schema: SCHEMA_VERSION,
            domain,
            name,
            one_line,
            intent: intent.to_string(),
            users,
            entities: entities.clone(),
            flows,
            monetization: monetization.clone(),
            constraints,
            content_hash: String::new(),
        };
        business.content_hash = business.compute_hash();

        // 5. Build the system blueprint.
        let entity_names_vec: Vec<String> = entities.iter().map(|e| e.name.clone()).collect();
        let component_kinds = default_components(domain, &monetization);
        let mut components: Vec<SystemComponent> = component_kinds
            .iter()
            .map(|k| {
                let c = SystemComponent::new(*k, k.label(), responsibility_for(*k, domain));
                let mut c = c;
                for e in &entities {
                    if component_serves(k, e, domain) {
                        c = c.serving(&e.name);
                    }
                }
                c
            })
            .collect();
        for k in &self.extra_components {
            if !components.iter().any(|c| c.kind == *k) {
                components.push(SystemComponent::new(
                    *k,
                    k.label(),
                    responsibility_for(*k, domain),
                ));
            }
        }
        components.truncate(MAX_COMPONENTS);

        let data = default_schema(&entity_names_vec);
        let api = default_api(&entity_names_vec);
        let frontend = default_frontend(&entity_names_vec);
        let security = default_security();
        let tests = default_tests(&entity_names_vec);
        let deployment =
            default_deployment(&components.iter().map(|c| c.id.clone()).collect::<Vec<_>>());
        let monitoring = default_monitoring();

        let blueprint = SystemBlueprint {
            schema: SCHEMA_VERSION,
            business,
            components,
            data,
            api,
            frontend,
            security,
            tests,
            deployment,
            monitoring,
            blueprint_hash: String::new(),
        }
        .finalize();

        // 6. Validate.
        blueprint.validate()?;

        debug!(
            domain = domain.label(),
            entities = blueprint.business.entities.len(),
            components = blueprint.components.len(),
            endpoints = blueprint.api.endpoints.len(),
            hash = blueprint.blueprint_hash.get(..16).unwrap_or_default(),
            "business compiler produced blueprint"
        );

        Ok(blueprint)
    }
}

// ============================================================================
// EXTRACTION HELPERS
// ============================================================================

/// A lexicon of common business entities. Each entry maps a set of
/// trigger substrings to a canonical entity name and description.
const ENTITY_LEXICON: &[(&[&str], &str, &str)] = &[
    (&["lead", "leads"], "Lead", "A prospective customer."),
    (
        &["customer", "customers", "client"],
        "Customer",
        "A paying customer.",
    ),
    (&["order", "orders"], "Order", "A customer order."),
    (
        &["shipment", "shipments", "shipping", "freight", "parcel"],
        "Shipment",
        "A shipment or freight movement with rates.",
    ),
    (
        &["product", "products", "item"],
        "Product",
        "A sellable item.",
    ),
    (
        &["invoice", "invoices", "bill"],
        "Invoice",
        "A bill issued to a customer.",
    ),
    (
        &["subscription", "subscriptions", "plan"],
        "Subscription",
        "A recurring plan subscription.",
    ),
    (&["project", "projects"], "Project", "A body of work."),
    (
        &["task", "tasks", "todo", "todos"],
        "Task",
        "A unit of work.",
    ),
    (
        &["post", "posts", "article", "articles"],
        "Post",
        "A published item.",
    ),
    (&["comment", "comments"], "Comment", "A user comment."),
    (
        &["file", "files", "document", "documents"],
        "Document",
        "An uploaded or generated document.",
    ),
    (
        &["ticket", "tickets", "issue", "issues"],
        "Ticket",
        "A support or work ticket.",
    ),
    (
        &["message", "messages", "chat"],
        "Message",
        "A user message.",
    ),
    (
        &["notification", "notifications"],
        "Notification",
        "A system notification.",
    ),
    (
        &["payment", "payments", "transaction"],
        "Payment",
        "A payment record.",
    ),
    (&["cart", "carts", "basket"], "Cart", "A shopping cart."),
    (
        &["listing", "listings"],
        "Listing",
        "A marketplace listing.",
    ),
    (&["review", "reviews", "rating"], "Review", "A user review."),
    (&["category", "categories"], "Category", "A classification."),
    (
        &["team", "teams", "organization", "org"],
        "Organization",
        "A group of users.",
    ),
    (
        &["user", "users", "member", "members"],
        "User",
        "An authenticated user.",
    ),
    (&["account", "accounts"], "Account", "A user account."),
    (
        &["event", "events", "activity"],
        "Event",
        "A recorded event.",
    ),
    (
        &["inventory", "stock"],
        "InventoryItem",
        "An item in inventory.",
    ),
    (
        &["booking", "bookings", "reservation"],
        "Booking",
        "A scheduled booking.",
    ),
    (
        &["appointment", "appointments"],
        "Appointment",
        "A scheduled appointment.",
    ),
];

fn extract_entities(intent: &str) -> Vec<String> {
    let lower = intent.to_ascii_lowercase();
    let mut out: Vec<String> = Vec::new();
    for (triggers, canonical, _desc) in ENTITY_LEXICON {
        for t in *triggers {
            if lower.contains(t) {
                if !out.iter().any(|x| x == canonical) {
                    out.push((*canonical).to_string());
                }
                break;
            }
        }
    }
    // Always include User for auth-bearing domains.
    let domain = BusinessDomain::detect(intent).unwrap_or(BusinessDomain::WebApp);
    if !matches!(domain, BusinessDomain::Tool | BusinessDomain::ApiService)
        && !out.iter().any(|x| x == "User")
    {
        out.push("User".into());
    }
    // Cap.
    out.truncate(MAX_ENTITIES);
    out
}

fn build_entity(name: &str, domain: BusinessDomain) -> BusinessEntity {
    let desc = ENTITY_LEXICON
        .iter()
        .find(|(_, c, _)| *c == name)
        .map(|(_, _, d)| *d)
        .unwrap_or("A domain entity.");
    let mut e = BusinessEntity::new(name, desc);

    // Common fields per entity, driven by the canonical name.
    match name {
        "User" | "Account" | "Customer" | "Member" => {
            e = e
                .with_field(
                    EntityField::new("email", FieldType::Email)
                        .required()
                        .unique(),
                )
                .with_field(EntityField::new("display_name", FieldType::Text).required())
                .with_field(EntityField::new("password_hash", FieldType::Text).required())
                .without_user();
            e.kind = EntityKind::Record;
        }
        "Lead" => {
            e = e
                .with_field(EntityField::new("name", FieldType::Text).required())
                .with_field(EntityField::new("email", FieldType::Email))
                .with_field(EntityField::new("phone", FieldType::Text))
                .with_field(EntityField::new("status", FieldType::Enum).required())
                .with_field(EntityField::new("notes", FieldType::LongText));
        }
        "Order" => {
            e = e
                .with_field(EntityField::new("total_cents", FieldType::Money).required())
                .with_field(EntityField::new("status", FieldType::Enum).required())
                .with_field(EntityField::new("placed_at", FieldType::Timestamp).required());
        }
        "Product" => {
            e = e
                .with_field(EntityField::new("name", FieldType::Text).required())
                .with_field(EntityField::new("description", FieldType::LongText))
                .with_field(EntityField::new("price_cents", FieldType::Money).required())
                .with_field(EntityField::new("sku", FieldType::Text).unique());
        }
        "Post" | "Article" => {
            e = e
                .with_field(EntityField::new("title", FieldType::Text).required())
                .with_field(EntityField::new("body", FieldType::LongText).required())
                .with_field(EntityField::new("published", FieldType::Boolean));
        }
        "Comment" => {
            e.kind = EntityKind::ChildRecord;
            e = e
                .with_field(EntityField::new("body", FieldType::LongText).required())
                .belonging_to("Post");
        }
        "Message" => {
            e.kind = EntityKind::ChildRecord;
            e = e
                .with_field(EntityField::new("body", FieldType::LongText).required())
                .with_field(EntityField::new("read_at", FieldType::Timestamp));
        }
        "Notification" => {
            e.kind = EntityKind::Log;
            e = e
                .with_field(EntityField::new("title", FieldType::Text).required())
                .with_field(EntityField::new("body", FieldType::LongText))
                .with_field(EntityField::new("read", FieldType::Boolean));
        }
        "Payment" | "Transaction" => {
            e.kind = EntityKind::Log;
            e = e
                .with_field(EntityField::new("amount_cents", FieldType::Money).required())
                .with_field(EntityField::new("provider_ref", FieldType::Text).unique())
                .with_field(EntityField::new("status", FieldType::Enum).required());
        }
        "Document" | "File" => {
            e = e
                .with_field(EntityField::new("filename", FieldType::Text).required())
                .with_field(EntityField::new("media_type", FieldType::Text))
                .with_field(EntityField::new("size_bytes", FieldType::Integer))
                .with_field(EntityField::new("url", FieldType::Url));
        }
        "Ticket" | "Issue" => {
            e = e
                .with_field(EntityField::new("title", FieldType::Text).required())
                .with_field(EntityField::new("body", FieldType::LongText))
                .with_field(EntityField::new("status", FieldType::Enum).required())
                .with_field(EntityField::new("priority", FieldType::Enum));
        }
        "Category" => {
            e = e
                .with_field(
                    EntityField::new("name", FieldType::Text)
                        .required()
                        .unique(),
                )
                .with_field(
                    EntityField::new("slug", FieldType::Text)
                        .required()
                        .unique(),
                );
        }
        "Organization" | "Team" => {
            e = e
                .without_user()
                .with_field(EntityField::new("name", FieldType::Text).required())
                .with_field(
                    EntityField::new("slug", FieldType::Text)
                        .required()
                        .unique(),
                );
        }
        "Listing" => {
            e = e
                .with_field(EntityField::new("title", FieldType::Text).required())
                .with_field(EntityField::new("description", FieldType::LongText))
                .with_field(EntityField::new("price_cents", FieldType::Money).required())
                .belonging_to("User");
        }
        "Review" => {
            e.kind = EntityKind::ChildRecord;
            e = e
                .with_field(EntityField::new("rating", FieldType::Integer).required())
                .with_field(EntityField::new("body", FieldType::LongText));
        }
        "Booking" | "Appointment" | "Reservation" => {
            e = e
                .with_field(EntityField::new("starts_at", FieldType::Timestamp).required())
                .with_field(EntityField::new("ends_at", FieldType::Timestamp).required())
                .with_field(EntityField::new("status", FieldType::Enum).required());
        }
        "InventoryItem" => {
            e = e
                .with_field(EntityField::new("sku", FieldType::Text).required().unique())
                .with_field(EntityField::new("quantity", FieldType::Integer).required());
        }
        "Cart" => {
            e.kind = EntityKind::ChildRecord;
            e = e.with_field(EntityField::new("status", FieldType::Enum).required());
        }
        "Project" => {
            e = e
                .with_field(EntityField::new("name", FieldType::Text).required())
                .with_field(EntityField::new("description", FieldType::LongText))
                .with_field(EntityField::new("status", FieldType::Enum));
        }
        "Task" => {
            e.kind = EntityKind::ChildRecord;
            e = e
                .with_field(EntityField::new("title", FieldType::Text).required())
                .with_field(EntityField::new("done", FieldType::Boolean).required())
                .belonging_to("Project");
        }
        "Subscription" => {
            e = e
                .with_field(EntityField::new("plan", FieldType::Enum).required())
                .with_field(EntityField::new("status", FieldType::Enum).required())
                .with_field(EntityField::new("renews_at", FieldType::Timestamp));
        }
        "Invoice" => {
            e = e
                .with_field(EntityField::new("total_cents", FieldType::Money).required())
                .with_field(EntityField::new("paid_at", FieldType::Timestamp));
        }
        "Event" => {
            e.kind = EntityKind::Log;
            e = e
                .with_field(EntityField::new("kind", FieldType::Text).required())
                .with_field(EntityField::new("payload", FieldType::Json));
        }
        _ => {
            e = e.with_field(EntityField::new("name", FieldType::Text).required());
        }
    }

    // Domain-specific adjustments.
    match domain {
        BusinessDomain::Marketplace => {
            if name == "User" {
                e = e.without_user();
            }
            if !e.belongs_to.iter().any(|x| x == "User") {
                e = e.belonging_to("User");
            }
        }
        BusinessDomain::Social if name == "Post" => {
            e = e.belonging_to("User");
        }
        BusinessDomain::Saas
        | BusinessDomain::Social
        | BusinessDomain::ApiService
        | BusinessDomain::Automation
        | BusinessDomain::Tool
        | BusinessDomain::WebApp => {}
    }

    e
}

fn default_users(domain: BusinessDomain) -> Vec<BusinessUser> {
    match domain {
        BusinessDomain::Saas => vec![
            BusinessUser::new("Admin", "Administers the organization.").admin(),
            BusinessUser::new("Member", "Uses the product day to day."),
        ],
        BusinessDomain::Marketplace => vec![
            BusinessUser::new("Buyer", "Searches and purchases."),
            BusinessUser::new("Seller", "Lists and sells."),
            BusinessUser::new("Admin", "Moderates the marketplace.").admin(),
        ],
        BusinessDomain::Social => vec![
            BusinessUser::new("User", "Creates and consumes content."),
            BusinessUser::new("Moderator", "Enforces community rules.").admin(),
        ],
        BusinessDomain::ApiService => vec![
            BusinessUser::new("API Client", "Consumes the API.").no_auth(),
            BusinessUser::new("Operator", "Manages API keys and quotas.").admin(),
        ],
        BusinessDomain::Automation => {
            vec![BusinessUser::new("Operator", "Configures automations.")]
        }
        BusinessDomain::Tool => {
            vec![BusinessUser::new("Developer", "Installs and uses the tool.").no_auth()]
        }
        BusinessDomain::WebApp => vec![
            BusinessUser::new("User", "Uses the application."),
            BusinessUser::new("Admin", "Administers the application.").admin(),
        ],
    }
}

fn default_monetization(domain: BusinessDomain) -> Monetization {
    match domain {
        BusinessDomain::Saas => Monetization::subscription(),
        BusinessDomain::Marketplace => Monetization::transaction_fee(),
        BusinessDomain::ApiService => Monetization::freemium(),
        BusinessDomain::Social => Monetization::freemium(),
        BusinessDomain::Automation => Monetization::subscription(),
        BusinessDomain::Tool => Monetization::none(),
        BusinessDomain::WebApp => Monetization::none(),
    }
}

fn default_constraints(domain: BusinessDomain) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    out.push("Every user-facing write must be authenticated.".into());
    out.push("Every list endpoint must be paginated.".into());
    match domain {
        BusinessDomain::Saas | BusinessDomain::Marketplace | BusinessDomain::ApiService => {
            out.push("The system must be multi-tenant safe.".into());
        }
        BusinessDomain::Social => {
            out.push("Content moderation hooks must be present.".into());
        }
        BusinessDomain::Automation | BusinessDomain::Tool | BusinessDomain::WebApp => {}
    }
    out
}

fn build_flows(domain: BusinessDomain, entities: &[BusinessEntity]) -> Vec<UserFlow> {
    let mut flows: Vec<UserFlow> = Vec::new();

    // Auth flows (when the domain has auth).
    let has_auth = !matches!(domain, BusinessDomain::Tool | BusinessDomain::ApiService);
    if has_auth {
        flows.push(
            UserFlow::new(
                "Signup",
                FlowKind::Auth,
                "New User",
                "A new user creates an account.",
            )
            .with_step("User submits email + password.")
            .with_step("Server validates the password strength.")
            .with_step("Server stores the user with an Argon2id hash.")
            .with_step("Server issues a session cookie.")
            .with_step("User is redirected to the dashboard."),
        );
        flows.push(
            UserFlow::new(
                "Login",
                FlowKind::Auth,
                "User",
                "An existing user authenticates.",
            )
            .with_step("User submits email + password.")
            .with_step("Server verifies the Argon2id hash.")
            .with_step("Server issues a session cookie.")
            .with_step("User is redirected to the dashboard."),
        );
        flows.push(
            UserFlow::new(
                "Logout",
                FlowKind::Auth,
                "User",
                "The user ends their session.",
            )
            .with_step("User submits POST /logout.")
            .with_step("Server invalidates the session.")
            .with_step("User is redirected to /."),
        );
    }

    // CRUD flow per entity.
    for e in entities {
        let route = format!("/{}", e.table);
        flows.push(
            UserFlow::new(
                format!("Manage {}", e.name),
                FlowKind::Crud,
                "User",
                format!("Create, read, update, delete {}.", e.name),
            )
            .with_step(format!("GET {route} lists records (paginated)."))
            .with_step(format!("POST {route} creates a record."))
            .with_step(format!("GET {route}/:id reads a record."))
            .with_step(format!("PATCH {route}/:id updates a record."))
            .with_step(format!("DELETE {route}/:id deletes a record.")),
        );
    }

    // Billing flow (if the domain monetizes).
    if !matches!(domain, BusinessDomain::Tool | BusinessDomain::WebApp) {
        flows.push(
            UserFlow::new(
                "Subscribe",
                FlowKind::Billing,
                "User",
                "The user upgrades to a paid plan.",
            )
            .with_step("User selects a plan.")
            .with_step("Server creates a provider checkout session.")
            .with_step("User completes checkout.")
            .with_step("Server receives the provider webhook.")
            .with_step("Server activates the subscription."),
        );
    }

    flows.truncate(MAX_FLOWS);
    flows
}

fn default_components(domain: BusinessDomain, monetization: &Monetization) -> Vec<ComponentKind> {
    let mut out: Vec<ComponentKind> = vec![ComponentKind::Backend];
    out.push(ComponentKind::Database);
    out.push(ComponentKind::Auth);
    if monetization.requires_payments {
        out.push(ComponentKind::Payments);
    }
    match domain {
        BusinessDomain::Saas => {
            out.push(ComponentKind::Email);
            out.push(ComponentKind::BackgroundJobs);
            out.push(ComponentKind::Observability);
        }
        BusinessDomain::Marketplace => {
            out.push(ComponentKind::FileStorage);
            out.push(ComponentKind::Search);
            out.push(ComponentKind::Email);
            out.push(ComponentKind::Observability);
        }
        BusinessDomain::Social => {
            out.push(ComponentKind::FileStorage);
            out.push(ComponentKind::Notifications);
            out.push(ComponentKind::Cdn);
            out.push(ComponentKind::Observability);
        }
        BusinessDomain::ApiService => {
            out.push(ComponentKind::Cache);
            out.push(ComponentKind::Observability);
        }
        BusinessDomain::Automation => {
            out.push(ComponentKind::BackgroundJobs);
            out.push(ComponentKind::MessageQueue);
            out.push(ComponentKind::Observability);
        }
        BusinessDomain::Tool => {
            out.push(ComponentKind::Observability);
        }
        BusinessDomain::WebApp => {
            out.push(ComponentKind::Email);
            out.push(ComponentKind::Observability);
        }
    }
    out
}

fn responsibility_for(kind: ComponentKind, domain: BusinessDomain) -> String {
    match kind {
        ComponentKind::Frontend => format!("Serve the {} user interface.", domain.label()),
        ComponentKind::Backend => "Serve the API and enforce policy.".into(),
        ComponentKind::Database => "Persist records durably.".into(),
        ComponentKind::Auth => "Authenticate users and authorise actions.".into(),
        ComponentKind::Payments => "Process payments via a hosted provider.".into(),
        ComponentKind::FileStorage => "Store user-uploaded files.".into(),
        ComponentKind::BackgroundJobs => "Run deferred work.".into(),
        ComponentKind::Email => "Send transactional email.".into(),
        ComponentKind::Notifications => "Deliver in-app and email notifications.".into(),
        ComponentKind::Search => "Provide full-text and faceted search.".into(),
        ComponentKind::Analytics => "Record product analytics.".into(),
        ComponentKind::Cdn => "Serve static assets from the edge.".into(),
        ComponentKind::Cache => "Cache hot reads.".into(),
        ComponentKind::MessageQueue => "Provide a durable broker.".into(),
        ComponentKind::Observability => "Emit metrics, logs, and traces.".into(),
    }
}

fn component_serves(
    kind: &ComponentKind,
    entity: &BusinessEntity,
    _domain: BusinessDomain,
) -> bool {
    match kind {
        ComponentKind::Frontend | ComponentKind::Backend | ComponentKind::Database => true,
        ComponentKind::Search => matches!(
            entity.name.as_str(),
            "Product" | "Listing" | "Post" | "Document" | "Ticket"
        ),
        ComponentKind::FileStorage => matches!(
            entity.name.as_str(),
            "Document" | "Listing" | "Product" | "Post"
        ),
        ComponentKind::Notifications => matches!(
            entity.name.as_str(),
            "Message" | "Comment" | "Order" | "Ticket"
        ),
        ComponentKind::Auth
        | ComponentKind::Payments
        | ComponentKind::BackgroundJobs
        | ComponentKind::Email
        | ComponentKind::Analytics
        | ComponentKind::Cdn
        | ComponentKind::Cache
        | ComponentKind::MessageQueue
        | ComponentKind::Observability => false,
    }
}

fn default_schema(entity_names: &[String]) -> DataSchema {
    let mut schema = DataSchema::empty("postgresql");
    // Users table.
    schema = schema.with_table(TableSchema {
        name: "users".into(),
        columns: vec![
            ColumnSchema {
                name: "id".into(),
                sql_type: "uuid".into(),
                nullable: false,
                unique: true,
                references: None,
            },
            ColumnSchema {
                name: "email".into(),
                sql_type: "varchar(512)".into(),
                nullable: false,
                unique: true,
                references: None,
            },
            ColumnSchema {
                name: "display_name".into(),
                sql_type: "varchar(255)".into(),
                nullable: false,
                unique: false,
                references: None,
            },
            ColumnSchema {
                name: "password_hash".into(),
                sql_type: "text".into(),
                nullable: false,
                unique: false,
                references: None,
            },
            ColumnSchema {
                name: "created_at".into(),
                sql_type: "timestamptz".into(),
                nullable: false,
                unique: false,
                references: None,
            },
            ColumnSchema {
                name: "updated_at".into(),
                sql_type: "timestamptz".into(),
                nullable: false,
                unique: false,
                references: None,
            },
        ],
        indexes: vec![vec!["email".into()]],
    });

    // One table per entity (skip User — it maps to users).
    for name in entity_names {
        if name == "User" || name == "Account" || name == "Customer" || name == "Member" {
            continue;
        }
        let table = to_snake_plural(name);
        if schema.tables.iter().any(|t| t.name == table) {
            continue;
        }
        let entity = build_entity(name, BusinessDomain::WebApp);
        let mut columns: Vec<ColumnSchema> = vec![
            ColumnSchema {
                name: "id".into(),
                sql_type: "uuid".into(),
                nullable: false,
                unique: true,
                references: None,
            },
            ColumnSchema {
                name: "created_at".into(),
                sql_type: "timestamptz".into(),
                nullable: false,
                unique: false,
                references: None,
            },
            ColumnSchema {
                name: "updated_at".into(),
                sql_type: "timestamptz".into(),
                nullable: false,
                unique: false,
                references: None,
            },
        ];
        if entity.user_owned {
            columns.push(ColumnSchema {
                name: "owner_user_id".into(),
                sql_type: "uuid".into(),
                nullable: false,
                unique: false,
                references: Some("users(id)".into()),
            });
        }
        for f in &entity.fields {
            columns.push(ColumnSchema {
                name: f.name.clone(),
                sql_type: f.field_type.sql_type().to_string(),
                nullable: !f.required,
                unique: f.unique,
                references: None,
            });
        }
        schema = schema.with_table(TableSchema {
            name: table,
            columns,
            indexes: if entity.user_owned {
                vec![vec!["owner_user_id".into()]]
            } else {
                Vec::new()
            },
        });
    }

    schema
}

fn default_api(entity_names: &[String]) -> ApiSurface {
    let mut api = ApiSurface::empty("/api/v1");
    // Health.
    api = api.with_endpoint(ApiEndpoint {
        method: HttpMethod::Get,
        path: "/health".into(),
        description: "Liveness and readiness.".into(),
        auth: AuthRequirement::Public,
        entity: None,
    });
    // Auth.
    api = api.with_endpoint(ApiEndpoint {
        method: HttpMethod::Post,
        path: "/auth/signup".into(),
        description: "Create a user account.".into(),
        auth: AuthRequirement::Public,
        entity: None,
    });
    api = api.with_endpoint(ApiEndpoint {
        method: HttpMethod::Post,
        path: "/auth/login".into(),
        description: "Authenticate a user.".into(),
        auth: AuthRequirement::Public,
        entity: None,
    });
    api = api.with_endpoint(ApiEndpoint {
        method: HttpMethod::Post,
        path: "/auth/logout".into(),
        description: "End a session.".into(),
        auth: AuthRequirement::Authenticated,
        entity: None,
    });
    api = api.with_endpoint(ApiEndpoint {
        method: HttpMethod::Get,
        path: "/auth/me".into(),
        description: "Return the current user.".into(),
        auth: AuthRequirement::Authenticated,
        entity: None,
    });

    // CRUD per entity.
    for name in entity_names {
        let table = to_snake_plural(name);
        let base = format!("/{table}");
        let base_id = format!("/{table}/{{id}}");
        api = api.with_endpoint(ApiEndpoint {
            method: HttpMethod::Get,
            path: base.clone(),
            description: format!("List {table} (paginated)."),
            auth: AuthRequirement::Owner,
            entity: Some(name.clone()),
        });
        api = api.with_endpoint(ApiEndpoint {
            method: HttpMethod::Post,
            path: base.clone(),
            description: format!("Create a {name}."),
            auth: AuthRequirement::Owner,
            entity: Some(name.clone()),
        });
        api = api.with_endpoint(ApiEndpoint {
            method: HttpMethod::Get,
            path: base_id.clone(),
            description: format!("Read a {name} by id."),
            auth: AuthRequirement::Owner,
            entity: Some(name.clone()),
        });
        api = api.with_endpoint(ApiEndpoint {
            method: HttpMethod::Patch,
            path: base_id.clone(),
            description: format!("Update a {name}."),
            auth: AuthRequirement::Owner,
            entity: Some(name.clone()),
        });
        api = api.with_endpoint(ApiEndpoint {
            method: HttpMethod::Delete,
            path: base_id.clone(),
            description: format!("Delete a {name}."),
            auth: AuthRequirement::Owner,
            entity: Some(name.clone()),
        });
    }

    api
}

fn default_frontend(entity_names: &[String]) -> FrontendSpec {
    let mut fe = FrontendSpec::new("React + TypeScript", "Tailwind CSS");
    fe = fe.with_page(FrontendPage {
        route: "/".into(),
        name: "Landing".into(),
        purpose: "Marketing landing page.".into(),
        requires_auth: false,
    });
    fe = fe.with_page(FrontendPage {
        route: "/login".into(),
        name: "Login".into(),
        purpose: "Authenticate.".into(),
        requires_auth: false,
    });
    fe = fe.with_page(FrontendPage {
        route: "/signup".into(),
        name: "Signup".into(),
        purpose: "Create an account.".into(),
        requires_auth: false,
    });
    fe = fe.with_page(FrontendPage {
        route: "/app".into(),
        name: "Dashboard".into(),
        purpose: "Overview.".into(),
        requires_auth: true,
    });
    for name in entity_names {
        let table = to_snake_plural(name);
        fe = fe.with_page(FrontendPage {
            route: format!("/app/{table}"),
            name: format!("{name}List"),
            purpose: format!("List {table}."),
            requires_auth: true,
        });
        fe = fe.with_page(FrontendPage {
            route: format!("/app/{table}/:id"),
            name: format!("{name}Detail"),
            purpose: format!("View and edit a {name}."),
            requires_auth: true,
        });
    }
    fe
}

fn default_security() -> SecuritySpec {
    SecuritySpec::empty()
        .with_control(SecurityControl {
            id: "auth".into(),
            requirement: "Every mutating endpoint requires an authenticated session.".into(),
            verification: "An unauthenticated request to a mutating endpoint returns 401.".into(),
        })
        .with_control(SecurityControl {
            id: "owner".into(),
            requirement: "Every read/write of an owned resource checks ownership.".into(),
            verification: "A request for another user's resource returns 404.".into(),
        })
        .with_control(SecurityControl {
            id: "csrf".into(),
            requirement: "Cookie-authenticated mutations require a CSRF token.".into(),
            verification: "A mutation without a valid CSRF token returns 403.".into(),
        })
        .with_control(SecurityControl {
            id: "password_hash".into(),
            requirement: "Passwords are hashed with Argon2id and never logged.".into(),
            verification: "A stored password_hash column never contains the plaintext.".into(),
        })
        .with_control(SecurityControl {
            id: "rate_limit".into(),
            requirement: "Authentication endpoints are rate-limited per IP.".into(),
            verification: "A burst of login attempts is throttled.".into(),
        })
        .with_control(SecurityControl {
            id: "input_validation".into(),
            requirement: "Every request body is validated against a typed schema.".into(),
            verification: "A malformed body returns 400 with a field-level error.".into(),
        })
}

fn default_tests(entity_names: &[String]) -> TestPlan {
    let mut plan = TestPlan::empty();
    plan = plan.with_suite(TestSuite {
        name: "auth".into(),
        scope: TestScope::Integration,
        description: "Signup, login, logout, and session lifecycle.".into(),
        assertions: vec![
            "Signup creates a user with a hashed password.".into(),
            "Login with the correct password issues a session.".into(),
            "Login with the wrong password returns 401.".into(),
            "Logout invalidates the session.".into(),
        ],
    });
    for name in entity_names {
        let table = to_snake_plural(name);
        plan = plan.with_suite(TestSuite {
            name: format!("{table}_crud"),
            scope: TestScope::Integration,
            description: format!("CRUD integration tests for {name}."),
            assertions: vec![
                format!("A {name} can be created."),
                format!("A list of {table} can be paginated."),
                format!("A {name} can be read by id."),
                format!("A {name} can be updated."),
                format!("A {name} can be deleted."),
                "A request for another user's resource returns 404.".into(),
            ],
        });
    }
    plan = plan.with_suite(TestSuite {
        name: "security".into(),
        scope: TestScope::Security,
        description: "Security controls.".into(),
        assertions: vec![
            "An unauthenticated mutation is refused.".into(),
            "A CSRF-less mutation is refused.".into(),
            "A malformed body returns 400.".into(),
        ],
    });
    plan = plan.with_suite(TestSuite {
        name: "smoke".into(),
        scope: TestScope::EndToEnd,
        description: "End-to-end smoke test.".into(),
        assertions: vec![
            "The server starts and responds 200 on /health.".into(),
            "The frontend loads and renders the landing page.".into(),
        ],
    });
    plan
}

fn default_deployment(component_ids: &[String]) -> DeploymentTopology {
    let mut topo = DeploymentTopology::new(vec!["docker".into(), "docker-compose".into()]);
    for id in component_ids {
        let (target, health, stateless) = match id.as_str() {
            "database" | "db" => ("docker-compose-service", None, false),
            "backend" | "api" => ("docker-compose-service", Some("/health".into()), true),
            "frontend" | "web" => ("docker-compose-service", Some("/".into()), true),
            "auth" => ("docker-compose-service", Some("/auth/me".into()), true),
            _ => ("docker-compose-service", None, true),
        };
        topo = topo.with_unit(DeploymentUnit {
            component: id.to_string(),
            target: target.into(),
            health_path: health,
            stateless,
        });
    }
    topo
}

fn default_monitoring() -> MonitoringPlan {
    MonitoringPlan::empty()
        .with_health("/health")
        .with_health("/ready")
        .with_metric(MetricSpec {
            name: "http_requests_total".into(),
            kind: "counter".into(),
            description: "Total HTTP requests by method, path, and status.".into(),
        })
        .with_metric(MetricSpec {
            name: "http_request_duration_seconds".into(),
            kind: "histogram".into(),
            description: "HTTP request latency in seconds.".into(),
        })
        .with_metric(MetricSpec {
            name: "db_connections_active".into(),
            kind: "gauge".into(),
            description: "Active database connections.".into(),
        })
        .with_metric(MetricSpec {
            name: "auth_failures_total".into(),
            kind: "counter".into(),
            description: "Total failed authentication attempts.".into(),
        })
}

// ============================================================================
// NAME / PATH HELPERS
// ============================================================================

fn derive_business_name(intent: &str, domain: BusinessDomain) -> String {
    // Take the noun phrase after "for" if present.
    let lower = intent.to_ascii_lowercase();
    if let Some(idx) = lower.find(" for ") {
        let tail = intent.get(idx + 5..).unwrap_or_default();
        let candidate = tail
            .trim()
            .trim_end_matches('.')
            .trim_end_matches('!')
            .trim_end_matches('?');
        if !candidate.is_empty() && candidate.len() <= MAX_NAME_BYTES {
            // Capitalize the first letter.
            let mut chars = candidate.chars();
            let first = chars.next().unwrap_or(' ');
            let rest: String = chars.collect();
            let mut out = String::with_capacity(candidate.len());
            for c in first.to_uppercase() {
                out.push(c);
            }
            out.push_str(&rest);
            return truncate_string(out, MAX_NAME_BYTES);
        }
    }
    // Fallback: the domain label + " App".
    format!("{} App", capitalize(domain.label()))
}

fn to_snake_plural(name: &str) -> String {
    // PascalCase → snake_case.
    let mut out = String::with_capacity(name.len() + 4);
    for (i, c) in name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    // Pluralize.
    if out.ends_with('y') && out.len() > 1 {
        let mut s = out.get(..out.len() - 1).unwrap_or_default().to_string();
        s.push_str("ies");
        s
    } else if out.ends_with('s') || out.ends_with('x') || out.ends_with("ch") {
        out.push_str("es");
        out
    } else {
        out.push('s');
        out
    }
}

fn capitalize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut first = true;
    for c in s.chars() {
        if first {
            for u in c.to_uppercase() {
                out.push(u);
            }
            first = false;
        } else {
            out.push(c);
        }
    }
    out
}

fn files_for_component(comp: &SystemComponent, business: &BusinessModel) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    match comp.kind {
        ComponentKind::Frontend => {
            out.push("crates/web/".into());
            for p in &business.entities {
                out.push(format!("crates/web/src/pages/{}.tsx", p.name));
            }
        }
        ComponentKind::Backend => {
            out.push("crates/api/src/main.rs".into());
            out.push("crates/api/src/routes.rs".into());
        }
        ComponentKind::Database => {
            out.push("migrations/".into());
        }
        ComponentKind::Auth => {
            out.push("crates/api/src/auth.rs".into());
        }
        ComponentKind::Payments => {
            out.push("crates/api/src/payments.rs".into());
        }
        ComponentKind::FileStorage => {
            out.push("crates/api/src/storage.rs".into());
        }
        ComponentKind::BackgroundJobs => {
            out.push("crates/api/src/jobs.rs".into());
        }
        ComponentKind::Email => {
            out.push("crates/api/src/email.rs".into());
        }
        ComponentKind::Notifications => {
            out.push("crates/api/src/notifications.rs".into());
        }
        ComponentKind::Search => {
            out.push("crates/api/src/search.rs".into());
        }
        ComponentKind::Analytics => {
            out.push("crates/api/src/analytics.rs".into());
        }
        ComponentKind::Cdn => {
            out.push("deploy/cdn.toml".into());
        }
        ComponentKind::Cache => {
            out.push("crates/api/src/cache.rs".into());
        }
        ComponentKind::MessageQueue => {
            out.push("crates/api/src/queue.rs".into());
        }
        ComponentKind::Observability => {
            out.push("crates/api/src/observability.rs".into());
        }
    }
    out.truncate(32);
    out
}

fn entity_files(e: &BusinessEntity) -> Vec<String> {
    vec![
        format!("crates/api/src/models/{}.rs", e.table),
        format!("crates/api/src/handlers/{}.rs", e.table),
        format!("migrations/{}.sql", e.table),
        format!("crates/web/src/pages/{}.tsx", e.name),
    ]
}

// ============================================================================
// HELPERS
// ============================================================================

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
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

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default().to_string()
}

/// Convenience: compile an intent and immediately produce the
/// mission, the plan, and the AGENTS.md.
pub async fn compile_intent(
    compiler: &dyn BusinessCompiler,
    intent: &str,
) -> Result<CompiledBusiness> {
    let blueprint = compiler.compile(intent).await?;
    let mission = blueprint.to_mission()?;
    let plan = blueprint.to_plan()?;
    let agents_md = blueprint.to_agent_md();
    Ok(CompiledBusiness {
        blueprint,
        mission,
        plan,
        agents_md,
    })
}

/// The output of `compile_intent`.
#[derive(Debug)]
pub struct CompiledBusiness {
    pub blueprint: SystemBlueprint,
    pub mission: Mission,
    pub plan: Plan,
    pub agents_md: String,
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

    fn sample_intent() -> &'static str {
        "Build a SaaS for managing real estate leads"
    }

    // ---------------------------------------------------------------
    // Domain detection
    // ---------------------------------------------------------------

    #[test]
    fn domain_detects_saas() {
        assert_eq!(
            BusinessDomain::detect("build a SaaS for managing leads"),
            Some(BusinessDomain::Saas)
        );
    }

    #[test]
    fn domain_detects_marketplace() {
        assert_eq!(
            BusinessDomain::detect("build a marketplace for used cars"),
            Some(BusinessDomain::Marketplace)
        );
    }

    #[test]
    fn domain_detects_social() {
        assert_eq!(
            BusinessDomain::detect("build a social network for photographers"),
            Some(BusinessDomain::Social)
        );
    }

    #[test]
    fn domain_detects_api_service() {
        assert_eq!(
            BusinessDomain::detect("build a public API service for shipping rates"),
            Some(BusinessDomain::ApiService)
        );
    }

    #[test]
    fn domain_detects_automation() {
        assert_eq!(
            BusinessDomain::detect("build an automation for invoice processing"),
            Some(BusinessDomain::Automation)
        );
    }

    #[test]
    fn domain_detects_tool() {
        assert_eq!(
            BusinessDomain::detect("build a CLI for inspecting Postgres"),
            Some(BusinessDomain::Tool)
        );
    }

    #[test]
    fn domain_returns_none_for_gibberish() {
        assert_eq!(BusinessDomain::detect("xyzzy plugh"), None);
    }

    // ---------------------------------------------------------------
    // Entity extraction
    // ---------------------------------------------------------------

    #[test]
    fn extract_entities_finds_leads() {
        let e = extract_entities("build a SaaS for managing real estate leads");
        assert!(e.iter().any(|x| x == "Lead"), "{:?}", e);
    }

    #[test]
    fn extract_entities_finds_orders_and_products() {
        let e = extract_entities("an app for orders and products");
        assert!(e.iter().any(|x| x == "Order"), "{:?}", e);
        assert!(e.iter().any(|x| x == "Product"), "{:?}", e);
    }

    #[test]
    fn extract_entities_adds_user_for_auth_domains() {
        let e = extract_entities("build a SaaS for managing leads");
        assert!(e.iter().any(|x| x == "User"), "{:?}", e);
    }

    #[test]
    fn extract_entities_bounded() {
        let intent = "leads customers orders products posts comments files tickets messages notifications payments carts listings reviews";
        let e = extract_entities(intent);
        assert!(e.len() <= MAX_ENTITIES);
    }

    // ---------------------------------------------------------------
    // Compiler: happy paths
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn compiler_produces_valid_blueprint() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        b.validate().unwrap();
        assert!(b.verify(), "blueprint hashes must verify");
        assert_eq!(b.business.domain, BusinessDomain::Saas);
        assert!(!b.business.entities.is_empty());
        assert!(!b.components.is_empty());
        assert!(!b.api.endpoints.is_empty());
        assert!(!b.frontend.pages.is_empty());
        assert!(!b.tests.suites.is_empty());
    }

    #[tokio::test]
    async fn compiler_is_deterministic() {
        let c = DeterministicBusinessCompiler::new();
        let a = c.compile(sample_intent()).await.unwrap();
        let b = c.compile(sample_intent()).await.unwrap();
        assert_eq!(a.blueprint_hash, b.blueprint_hash);
        assert_eq!(a.business.content_hash, b.business.content_hash);
    }

    #[tokio::test]
    async fn compiler_rejects_empty_intent() {
        let c = DeterministicBusinessCompiler::new();
        assert!(c.compile("").await.is_err());
        assert!(c.compile("   ").await.is_err());
    }

    #[tokio::test]
    async fn compiler_rejects_oversized_intent() {
        let c = DeterministicBusinessCompiler::new();
        let big = "x".repeat(MAX_INTENT_BYTES + 1);
        assert!(c.compile(&big).await.is_err());
    }

    #[tokio::test]
    async fn compiler_rejects_control_chars() {
        let c = DeterministicBusinessCompiler::new();
        assert!(c.compile("build a SaaS\x01").await.is_err());
    }

    #[tokio::test]
    async fn compiler_rejects_unknown_domain() {
        let c = DeterministicBusinessCompiler::new();
        let r = c.compile("xyzzy plugh").await;
        assert!(r.is_err());
    }

    /// A bare-domain intent — one that names only a domain, not an
    /// entity — still compiles. `extract_entities` synthesises the
    /// `User` entity for every auth-bearing domain, so the blueprint
    /// has at least one entity even when the lexicon matches nothing
    /// else. This is intentional: the compiler is fail-closed on
    /// *unclassifiable* intents (see `compiler_rejects_unknown_domain`)
    /// but accepts a domain-only intent as a minimal viable product.
    #[tokio::test]
    async fn compiler_accepts_bare_domain_intent() {
        let c = DeterministicBusinessCompiler::new();
        let r = c.compile("build a SaaS").await;
        assert!(
            r.is_ok(),
            "a bare-domain intent should still compile: {:?}",
            r.err()
        );
        let b = r.unwrap();
        b.validate().expect("blueprint must validate");
        assert!(
            b.business.entities.iter().any(|e| e.name == "User"),
            "a bare-domain intent must synthesise a User entity"
        );
    }

    // ---------------------------------------------------------------
    // to_mission
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn to_mission_produces_valid_mission() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let m = b.to_mission().unwrap();
        assert!(!m.requirements.is_empty());
        assert!(!m.acceptance_criteria.is_empty());
        // Every criterion references a real requirement.
        let ids: BTreeSet<&str> = m.requirements.iter().map(|r| r.id.as_str()).collect();
        for ac in &m.acceptance_criteria {
            assert!(
                ids.contains(ac.requirement_id.as_str()),
                "criterion {} references unknown requirement {}",
                ac.id,
                ac.requirement_id
            );
        }
        assert!(!m.content_hash.is_empty());
    }

    #[tokio::test]
    async fn to_mission_is_deterministic() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let m1 = b.to_mission().unwrap();
        let m2 = b.to_mission().unwrap();
        assert_eq!(m1.content_hash, m2.content_hash);
    }

    /// **Regression.** No two requirements share a statement. The
    /// exact-match lookup in `to_plan` relies on this invariant.
    #[tokio::test]
    async fn to_mission_requirements_have_unique_statements() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let m = b.to_mission().unwrap();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for r in &m.requirements {
            assert!(
                seen.insert(r.statement.as_str()),
                "duplicate requirement statement: {}",
                r.statement
            );
        }
    }

    // ---------------------------------------------------------------
    // to_plan
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn to_plan_produces_valid_plan() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let p = b.to_plan().unwrap();
        p.validate().unwrap();
        assert!(!p.steps.is_empty());
        assert!(!p.requirements.is_empty());
        assert!(!p.acceptance_criteria.is_empty());
        // Every step has a non-empty verification.
        for s in &p.steps {
            assert!(!s.verification.trim().is_empty());
        }
    }

    /// **Regression test for the requirement mis-binding defect.**
    ///
    /// For a component whose kind label collides with the component
    /// id (e.g. `Auth` → `"auth"`), the deployment step and the
    /// component step must bind to *different* requirement ids. The
    /// previous substring-based lookup bound both to the *component*
    /// requirement and left the *deployment* requirement orphaned.
    #[tokio::test]
    async fn to_plan_binds_deployment_requirement_distinct_from_component() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let p = b.to_plan().unwrap();

        // Find the component step for Auth and the deployment step
        // for the `auth` component id.
        let component_step = p
            .steps
            .iter()
            .find(|s| s.title == "Implement the auth component")
            .expect("auth component step exists");
        let deployment_step = p
            .steps
            .iter()
            .find(|s| s.title == "Deploy component 'auth'")
            .expect("auth deployment step exists");

        // Both steps must carry at least one requirement id.
        assert!(
            !component_step.requirement_ids.is_empty(),
            "the component step must bind a requirement"
        );
        assert!(
            !deployment_step.requirement_ids.is_empty(),
            "the deployment step must bind a requirement"
        );

        // Their requirement ids must be disjoint. If the substring
        // lookup regressed, both would be the same id.
        let component_ids: BTreeSet<&str> = component_step
            .requirement_ids
            .iter()
            .map(|s| s.as_str())
            .collect();
        let deployment_ids: BTreeSet<&str> = deployment_step
            .requirement_ids
            .iter()
            .map(|s| s.as_str())
            .collect();
        assert!(
            component_ids.is_disjoint(&deployment_ids),
            "the auth component step and the auth deployment step must \
             bind disjoint requirement ids (component: {:?}, deployment: {:?})",
            component_ids,
            deployment_ids
        );
    }

    /// **Regression test for the exact-once property.**
    ///
    /// Every mission requirement must be produced by exactly one
    /// step, and no step may bind a requirement twice. The previous
    /// substring-based lookup silently orphaned requirements when a
    /// short label matched the wrong generator.
    #[tokio::test]
    async fn to_plan_produces_every_requirement_exactly_once() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let mission = b.to_mission().unwrap();
        let plan = b.to_plan().unwrap();

        // Count how many steps bind each requirement id.
        let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for s in &plan.steps {
            for rid in &s.requirement_ids {
                *counts.entry(rid.as_str()).or_insert(0) += 1;
            }
        }

        // Every mission requirement must be produced at least once.
        for r in &mission.requirements {
            assert!(
                counts.contains_key(r.id.as_str()),
                "requirement {} ({}) is not produced by any step",
                r.id,
                r.statement
            );
        }

        // And no requirement may be produced more than once. The
        // exact-once property is what makes the traceability
        // trustworthy; a requirement produced by two steps means the
        // substring lookup collided.
        for (rid, count) in &counts {
            assert_eq!(
                *count, 1,
                "requirement {} is produced by {} steps (expected 1)",
                rid, count
            );
        }

        // Sanity: the produced set must exactly match the mission
        // requirement set.
        let produced: BTreeSet<&str> = counts.keys().copied().collect();
        let expected: BTreeSet<&str> = mission.requirements.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(produced, expected);
    }

    #[tokio::test]
    async fn to_plan_is_deterministic() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let p1 = b.to_plan().unwrap();
        let p2 = b.to_plan().unwrap();
        assert_eq!(p1.fingerprint(), p2.fingerprint());
    }

    #[tokio::test]
    async fn to_plan_leaves_plan_unbound_for_caller_stamping() {
        // The compiler owns content, not authority: the plan it
        // produces carries no mission/ticket binding (both-or-neither
        // rule). The caller stamps both hashes when it has a real
        // planning ticket. A mission-only plan would claim authority
        // without proof.
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let p = b.to_plan().unwrap();
        p.validate().unwrap();
        assert!(p.mission_hash.is_none());
        assert!(p.planning_ticket_hash.is_none());
    }

    // ---------------------------------------------------------------
    // Requirement statement builder stability
    // ---------------------------------------------------------------

    /// **Regression test for statement-builder drift.**
    ///
    /// The exact-match lookup in `to_plan` relies on the builders
    /// producing the same string that `to_mission` recorded. If a
    /// future edit changed the format string in one place but not
    /// the other, every lookup would return `None` and every step
    /// would be unbound — silently. This test pins the formats.
    #[test]
    fn requirement_statement_helpers_are_stable() {
        let comp = SystemComponent::new(ComponentKind::Auth, "auth", "Authenticate users.");
        assert_eq!(
            component_statement(&comp),
            "The system must include a auth component (session cookies + Argon2id) that Authenticate users."
        );

        let e = BusinessEntity::new("Lead", "A prospective customer.")
            .with_field(EntityField::new("name", FieldType::Text).required());
        assert_eq!(
            entity_statement(&e),
            "The system must persist Lead records with fields: name"
        );

        let ctrl = SecurityControl {
            id: "csrf".into(),
            requirement: "Cookie-authenticated mutations require a CSRF token.".into(),
            verification: "A mutation without a valid CSRF token returns 403.".into(),
        };
        assert_eq!(
            security_statement(&ctrl),
            "Security control 'csrf' must be enforced: \
             Cookie-authenticated mutations require a CSRF token."
        );

        let s = TestSuite {
            name: "auth".into(),
            scope: TestScope::Integration,
            description: "Signup, login, logout, and session lifecycle.".into(),
            assertions: vec![],
        };
        assert_eq!(
            test_statement(&s),
            "A integration test suite 'auth' must exist: \
             Signup, login, logout, and session lifecycle."
        );

        let u = DeploymentUnit {
            component: "auth".into(),
            target: "docker-compose-service".into(),
            health_path: Some("/auth/me".into()),
            stateless: true,
        };
        assert_eq!(
            deployment_statement(&u),
            "Component 'auth' must be deployable to 'docker-compose-service'"
        );

        let mp = MonitoringPlan::empty()
            .with_health("/health")
            .with_health("/ready");
        assert_eq!(
            monitoring_statement(&mp),
            "The system must expose health endpoints: /health, /ready"
        );
    }

    // ---------------------------------------------------------------
    // to_agent_md
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn to_agent_md_contains_essentials() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let md = b.to_agent_md();
        assert!(md.starts_with("# AGENTS.md"));
        assert!(md.contains("## Users"));
        assert!(md.contains("## Entities"));
        assert!(md.contains("## Components"));
        assert!(md.contains("## API surface"));
        assert!(md.contains("## Security invariants"));
        assert!(md.contains("## Conventions"));
    }

    // ---------------------------------------------------------------
    // Schema render
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn schema_renders_valid_sql_outline() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let sql = b.data.render_sql();
        assert!(sql.contains("CREATE TABLE users"));
        assert!(sql.contains("CREATE TABLE leads"));
        assert!(sql.contains("uuid"));
    }

    // ---------------------------------------------------------------
    // API render
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn api_render_lists_endpoints() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let o = b.api.render_openapi_outline();
        assert!(o.contains("GET /health"));
        assert!(o.contains("POST /auth/signup"));
        assert!(o.contains("GET /leads"));
    }

    // ---------------------------------------------------------------
    // from_mission
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn from_mission_produces_valid_blueprint() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let m = b.to_mission().unwrap();
        let b2 = SystemBlueprint::from_mission(&m).unwrap();
        b2.validate().unwrap();
        assert!(b2.verify());
    }

    /// **Regression guard.** `from_mission` declares three
    /// components (`api`, `db`, `auth`). Every component must have a
    /// matching entry in `deployment.units`. The previous revision
    /// passed only `["api", "db"]` to `default_deployment`, so the
    /// `auth` component had no deployment unit. This test fails the
    /// build if a future edit reintroduces the inconsistency.
    #[tokio::test]
    async fn from_mission_deployment_covers_every_component() {
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(sample_intent()).await.unwrap();
        let m = b.to_mission().unwrap();
        let b2 = SystemBlueprint::from_mission(&m).unwrap();

        let component_ids: BTreeSet<&str> = b2.components.iter().map(|c| c.id.as_str()).collect();
        let deployment_ids: BTreeSet<&str> = b2
            .deployment
            .units
            .iter()
            .map(|u| u.component.as_str())
            .collect();

        for id in &component_ids {
            assert!(
                deployment_ids.contains(id),
                "component '{}' has no deployment unit in `from_mission`",
                id
            );
        }
    }

    // ---------------------------------------------------------------
    // CompiledBusiness convenience
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn compile_intent_returns_all_artifacts() {
        let c = DeterministicBusinessCompiler::new();
        let out = compile_intent(&c, sample_intent()).await.unwrap();
        out.plan.validate().unwrap();
        assert!(!out.agents_md.is_empty());
        // The compiled plan is valid and unbound; stamping is the
        // caller's job (see `to_plan_leaves_plan_unbound...`).
        assert!(out.plan.mission_hash.is_none());
    }

    // ---------------------------------------------------------------
    // Domain-specific behaviors
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn marketplace_has_payments_and_transaction_fee() {
        let c = DeterministicBusinessCompiler::new();
        let b = c
            .compile("build a marketplace for used cars")
            .await
            .unwrap();
        assert!(b.business.monetization.requires_payments);
        assert_eq!(b.business.monetization.model, "transaction_fee");
        assert!(b
            .components
            .iter()
            .any(|x| x.kind == ComponentKind::Payments));
    }

    #[tokio::test]
    async fn tool_has_no_payments() {
        let c = DeterministicBusinessCompiler::new();
        let b = c
            .compile("build a CLI for inspecting Postgres databases")
            .await
            .unwrap();
        assert!(!b.business.monetization.requires_payments);
    }

    #[tokio::test]
    async fn api_service_has_cache() {
        let c = DeterministicBusinessCompiler::new();
        let b = c
            .compile("build a public API service for shipping rates")
            .await
            .unwrap();
        assert!(b.components.iter().any(|x| x.kind == ComponentKind::Cache));
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn components_are_bounded() {
        let c = DeterministicBusinessCompiler::new()
            .with_component(ComponentKind::Analytics)
            .with_component(ComponentKind::MessageQueue)
            .with_component(ComponentKind::Cache)
            .with_component(ComponentKind::Search);
        let b = c.compile(sample_intent()).await.unwrap();
        assert!(b.components.len() <= MAX_COMPONENTS);
    }

    #[tokio::test]
    async fn entities_are_bounded() {
        let intent = "build a SaaS for managing leads customers orders products posts comments files tickets messages notifications payments carts listings reviews";
        let c = DeterministicBusinessCompiler::new();
        let b = c.compile(intent).await.unwrap();
        assert!(b.business.entities.len() <= MAX_ENTITIES);
    }

    // ---------------------------------------------------------------
    // Tampering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn verify_detects_tampered_blueprint() {
        let c = DeterministicBusinessCompiler::new();
        let mut b = c.compile(sample_intent()).await.unwrap();
        b.business.name = "Tampered".into();
        assert!(!b.verify());
    }

    #[tokio::test]
    async fn verify_detects_tampered_business_hash() {
        let c = DeterministicBusinessCompiler::new();
        let mut b = c.compile(sample_intent()).await.unwrap();
        b.business.content_hash = "0".repeat(64);
        assert!(!b.verify());
    }

    // ---------------------------------------------------------------
    // Component id uniqueness
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn validate_rejects_duplicate_component_ids() {
        let c = DeterministicBusinessCompiler::new();
        let mut b = c.compile(sample_intent()).await.unwrap();
        // Duplicate the first component id.
        let dup = b.components[0].clone();
        b.components.push(dup);
        assert!(b.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Deployment reference integrity
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn validate_rejects_deployment_of_unknown_component() {
        let c = DeterministicBusinessCompiler::new();
        let mut b = c.compile(sample_intent()).await.unwrap();
        b.deployment.units.push(DeploymentUnit {
            component: "no-such-component".into(),
            target: "docker-compose-service".into(),
            health_path: None,
            stateless: true,
        });
        assert!(b.validate().is_err());
    }
}
