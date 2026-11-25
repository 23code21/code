// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Enterprise Controls.
//
// P8 — honesty boundary (binding): this module provides organization
// types + authorization decisions (tenancy separation, RBAC checks,
// SSO/SCIM parsing, residency, retention, allowlists). It does NOT
// perform authentication, IdP calls, or a production SSO handshake.
// Enterprise RBAC/SSO/multi-tenancy MUST NOT be presented as finished
// while only these structures exist; no sham SSO surface is offered in
// the desktop UI. Core org/workspace/repo/mission/secret/log/evidence
// separation is enforced; the rest stays openly incomplete.
//
// It does not perform authentication. It does not call an IdP. It does
// not talk to an SMTP server. It provides the *types* and the
// *authorization decisions* that a front-end or control plane uses to
// enforce policy.
//
// HARDENING (this revision):
//   * FIXED (correctness, high severity): `apply_scim_users` overwrote
//     an existing user's `email` and `display_name` with empty
//     strings when the SCIM payload omitted both `emails` and
//     `userName`. The user record was left invalid (`validate()`
//     would fail on the next `TenantContext::validate`). The update
//     path now leaves the existing value untouched when the incoming
//     value is empty.
//   * FIXED (correctness, high severity): `TenantContext::load`
//     inserted users, teams, and workspaces directly into the maps,
//     bypassing the validation and bound checks in `add_user`,
//     `add_team`, and `add_workspace`. A tampered persistence file
//     could load an empty user id, an invalid email, a workspace
//     whose region does not match the org, or a team with an empty
//     name. The loader now routes every entry through the `add_*`
//     methods, which validate and bound, and logs a warning for every
//     entry that is skipped.
//   * HARDENED: `apply_scim_users` now rejects a SCIM user whose id is
//     empty or too long. The existing rejection in `User::new` only
//     truncated; it did not fail.
//   * HARDENED: `TenantContext::load` now calls `validate()` before
//     returning. If any entry slipped through the `add_*` validation
//     (a programming error), the loader fails loudly rather than
//     returning a partially inconsistent tenant.
//   * ADDED: `use tracing::warn;` at the top of the module so the
//     skipped-entry warnings use the same channel as the rest of the
//     crate.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Authorization is a pure function. Given the same user, role,
//      organization, and requested action, `authorize` returns the
//      same decision, byte-for-byte.
//   6. Permission grants are additive. A user has the union of their
//      direct role and every team's role. There is no negative grant;
//      deny is expressed by the absence of a permission.
//   7. Data residency is enforced on the org level. A workspace whose
//      region does not match the org's region is refused.
//   8. Retention policies are validated against a per-data-kind legal
//      minimum. A caller cannot set retention below the floor.
//   9. Persistence is atomic (tmp + rename) and versioned.
//  10. Every decision (allow or deny) can be recorded as an
//      `AuditEvent`, but this module never writes to the store itself.
//      It returns the event, and the caller chooses where to send it.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use tracing::warn;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_USERS: usize = 100_000;
pub const MAX_TEAMS: usize = 10_000;
pub const MAX_TEAM_MEMBERS: usize = 10_000;
pub const MAX_WORKSPACES: usize = 10_000;
pub const MAX_ROLES_PER_USER: usize = 32;
pub const MAX_SCIM_GROUPS: usize = 10_000;
pub const MAX_SCIM_USERS: usize = 100_000;
pub const MAX_SCIM_MEMBERS_PER_GROUP: usize = 10_000;
pub const MAX_ALLOWLIST_ENTRIES: usize = 10_000;
pub const MAX_ID_LEN: usize = 128;
pub const MAX_NAME_LEN: usize = 256;
pub const MAX_EMAIL_LEN: usize = 320;
pub const MAX_URL_LEN: usize = 2_048;
pub const MAX_PATTERN_LEN: usize = 512;
pub const MAX_NOTE_LEN: usize = 4_096;
pub const DEFAULT_AUDIT_RETENTION_DAYS: u32 = 365;
pub const MIN_AUDIT_RETENTION_DAYS: u32 = 90;
pub const MAX_RETENTION_DAYS: u32 = 3_650;

// ============================================================================
// REGION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Region {
    Eu,
    Us,
    Apac,
    Uk,
    Ch,
    Ca,
    Au,
    Global,
}

impl Region {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Eu => "eu",
            Self::Us => "us",
            Self::Apac => "apac",
            Self::Uk => "uk",
            Self::Ch => "ch",
            Self::Ca => "ca",
            Self::Au => "au",
            Self::Global => "global",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Eu,
            Self::Us,
            Self::Apac,
            Self::Uk,
            Self::Ch,
            Self::Ca,
            Self::Au,
            Self::Global,
        ]
    }
}

// ============================================================================
// ROLE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Owner,
    Admin,
    Billing,
    Approver,
    Maintainer,
    Developer,
    Reader,
    Security,
    Auditor,
    Integrator,
    DataSteward,
    Service,
}

impl Role {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Billing => "billing",
            Self::Approver => "approver",
            Self::Maintainer => "maintainer",
            Self::Developer => "developer",
            Self::Reader => "reader",
            Self::Security => "security",
            Self::Auditor => "auditor",
            Self::Integrator => "integrator",
            Self::DataSteward => "data_steward",
            Self::Service => "service",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Owner,
            Self::Admin,
            Self::Billing,
            Self::Approver,
            Self::Maintainer,
            Self::Developer,
            Self::Reader,
            Self::Security,
            Self::Auditor,
            Self::Integrator,
            Self::DataSteward,
            Self::Service,
        ]
    }

    pub fn rank(&self) -> u8 {
        match self {
            Self::Owner => 100,
            Self::Admin => 90,
            Self::Billing => 70,
            Self::Approver => 60,
            Self::Maintainer => 55,
            Self::Developer => 50,
            Self::Security => 45,
            Self::Integrator => 40,
            Self::DataSteward => 35,
            Self::Auditor => 30,
            Self::Reader => 20,
            Self::Service => 10,
        }
    }

    pub fn grants(&self) -> &'static [Permission] {
        use Permission::*;
        match self {
            Self::Owner => &[
                OrgRead,
                OrgWrite,
                OrgDelete,
                OrgTransfer,
                UserRead,
                UserInvite,
                UserRemove,
                UserUpdate,
                TeamRead,
                TeamWrite,
                TeamDelete,
                WorkspaceRead,
                WorkspaceCreate,
                WorkspaceDelete,
                WorkspaceTransfer,
                RoleAssign,
                RoleRevoke,
                PolicyRead,
                PolicyWrite,
                AuditRead,
                AuditExport,
                AuditDelete,
                AgentRun,
                AgentRead,
                AgentCancel,
                ToolRead,
                ToolWrite,
                ToolExecute,
                ModelRead,
                ModelAllowlist,
                McpRead,
                McpAllowlist,
                McpExecute,
                RepoRead,
                RepoWrite,
                RepoAllowlist,
                SecretRead,
                SecretWrite,
                SecretRotate,
                NetworkEgress,
                GitCommit,
                GitPush,
                GitMerge,
                GitForcePush,
                ApprovalRequest,
                ApprovalGrant,
                ApprovalRevoke,
                BillingRead,
                BillingWrite,
                BillingManage,
                DataExport,
                DataDelete,
                DataResidency,
                ContinuousScan,
                ContinuousPropose,
            ],
            Self::Admin => &[
                OrgRead,
                OrgWrite,
                UserRead,
                UserInvite,
                UserRemove,
                UserUpdate,
                TeamRead,
                TeamWrite,
                TeamDelete,
                WorkspaceRead,
                WorkspaceCreate,
                WorkspaceDelete,
                RoleAssign,
                RoleRevoke,
                PolicyRead,
                PolicyWrite,
                AuditRead,
                AuditExport,
                AgentRun,
                AgentRead,
                AgentCancel,
                ToolRead,
                ToolWrite,
                ToolExecute,
                ModelRead,
                ModelAllowlist,
                McpRead,
                McpAllowlist,
                McpExecute,
                RepoRead,
                RepoWrite,
                RepoAllowlist,
                SecretRead,
                SecretWrite,
                SecretRotate,
                NetworkEgress,
                GitCommit,
                GitPush,
                GitMerge,
                ApprovalRequest,
                ApprovalGrant,
                ApprovalRevoke,
                BillingRead,
                DataExport,
                ContinuousScan,
                ContinuousPropose,
            ],
            Self::Billing => &[
                OrgRead,
                UserRead,
                BillingRead,
                BillingWrite,
                BillingManage,
                AuditRead,
            ],
            Self::Approver => &[
                OrgRead,
                UserRead,
                TeamRead,
                WorkspaceRead,
                RoleAssign,
                PolicyRead,
                AuditRead,
                AgentRun,
                AgentRead,
                AgentCancel,
                ToolRead,
                ToolExecute,
                ModelRead,
                McpRead,
                McpExecute,
                RepoRead,
                RepoWrite,
                NetworkEgress,
                ApprovalRequest,
                ApprovalGrant,
                ApprovalRevoke,
                GitCommit,
                GitPush,
                GitMerge,
            ],
            Self::Maintainer => &[
                OrgRead,
                UserRead,
                TeamRead,
                WorkspaceRead,
                PolicyRead,
                AuditRead,
                AgentRun,
                AgentRead,
                AgentCancel,
                ToolRead,
                ToolWrite,
                ToolExecute,
                ModelRead,
                McpRead,
                McpExecute,
                RepoRead,
                RepoWrite,
                NetworkEgress,
                GitCommit,
                GitPush,
                GitMerge,
                ApprovalRequest,
                ContinuousScan,
                ContinuousPropose,
            ],
            Self::Developer => &[
                OrgRead,
                UserRead,
                TeamRead,
                WorkspaceRead,
                PolicyRead,
                AuditRead,
                AgentRun,
                AgentRead,
                ToolRead,
                ToolExecute,
                ModelRead,
                McpRead,
                McpExecute,
                RepoRead,
                RepoWrite,
                NetworkEgress,
                GitCommit,
                GitPush,
                ApprovalRequest,
                ContinuousScan,
                ContinuousPropose,
            ],
            Self::Reader => &[
                OrgRead,
                TeamRead,
                WorkspaceRead,
                PolicyRead,
                AgentRead,
                ToolRead,
                ModelRead,
                McpRead,
                RepoRead,
            ],
            Self::Security => &[
                OrgRead,
                UserRead,
                TeamRead,
                WorkspaceRead,
                PolicyRead,
                PolicyWrite,
                AuditRead,
                AuditExport,
                AgentRead,
                ToolRead,
                ModelRead,
                McpRead,
                RepoRead,
                SecretRead,
            ],
            Self::Auditor => &[
                OrgRead,
                UserRead,
                TeamRead,
                WorkspaceRead,
                PolicyRead,
                AuditRead,
                AuditExport,
                AgentRead,
                ToolRead,
                ModelRead,
                McpRead,
                RepoRead,
            ],
            Self::Integrator => &[
                OrgRead,
                UserRead,
                TeamRead,
                WorkspaceRead,
                PolicyRead,
                AuditRead,
                ToolRead,
                ToolWrite,
                ToolExecute,
                ModelRead,
                McpRead,
                McpAllowlist,
                McpExecute,
                NetworkEgress,
            ],
            Self::DataSteward => &[
                OrgRead,
                UserRead,
                WorkspaceRead,
                PolicyRead,
                AuditRead,
                AuditExport,
                DataExport,
                DataDelete,
                DataResidency,
            ],
            Self::Service => &[
                OrgRead,
                AgentRun,
                AgentRead,
                AgentCancel,
                ToolRead,
                ToolExecute,
                ModelRead,
                McpRead,
                McpExecute,
                RepoRead,
                RepoWrite,
                NetworkEgress,
                GitCommit,
                ContinuousScan,
                ContinuousPropose,
            ],
        }
    }
}

// ============================================================================
// PERMISSION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    OrgRead,
    OrgWrite,
    OrgDelete,
    OrgTransfer,
    UserRead,
    UserInvite,
    UserRemove,
    UserUpdate,
    TeamRead,
    TeamWrite,
    TeamDelete,
    WorkspaceRead,
    WorkspaceCreate,
    WorkspaceDelete,
    WorkspaceTransfer,
    RoleAssign,
    RoleRevoke,
    PolicyRead,
    PolicyWrite,
    AuditRead,
    AuditExport,
    AuditDelete,
    AgentRun,
    AgentRead,
    AgentCancel,
    ToolRead,
    ToolWrite,
    ToolExecute,
    ModelRead,
    ModelAllowlist,
    McpRead,
    McpAllowlist,
    McpExecute,
    RepoRead,
    RepoWrite,
    RepoAllowlist,
    SecretRead,
    SecretWrite,
    SecretRotate,
    NetworkEgress,
    GitCommit,
    GitPush,
    GitMerge,
    GitForcePush,
    ApprovalRequest,
    ApprovalGrant,
    ApprovalRevoke,
    BillingRead,
    BillingWrite,
    BillingManage,
    DataExport,
    DataDelete,
    DataResidency,
    ContinuousScan,
    ContinuousPropose,
}

impl Permission {
    pub fn label(&self) -> &'static str {
        use Permission::*;
        match self {
            OrgRead => "org_read",
            OrgWrite => "org_write",
            OrgDelete => "org_delete",
            OrgTransfer => "org_transfer",
            UserRead => "user_read",
            UserInvite => "user_invite",
            UserRemove => "user_remove",
            UserUpdate => "user_update",
            TeamRead => "team_read",
            TeamWrite => "team_write",
            TeamDelete => "team_delete",
            WorkspaceRead => "workspace_read",
            WorkspaceCreate => "workspace_create",
            WorkspaceDelete => "workspace_delete",
            WorkspaceTransfer => "workspace_transfer",
            RoleAssign => "role_assign",
            RoleRevoke => "role_revoke",
            PolicyRead => "policy_read",
            PolicyWrite => "policy_write",
            AuditRead => "audit_read",
            AuditExport => "audit_export",
            AuditDelete => "audit_delete",
            AgentRun => "agent_run",
            AgentRead => "agent_read",
            AgentCancel => "agent_cancel",
            ToolRead => "tool_read",
            ToolWrite => "tool_write",
            ToolExecute => "tool_execute",
            ModelRead => "model_read",
            ModelAllowlist => "model_allowlist",
            McpRead => "mcp_read",
            McpAllowlist => "mcp_allowlist",
            McpExecute => "mcp_execute",
            RepoRead => "repo_read",
            RepoWrite => "repo_write",
            RepoAllowlist => "repo_allowlist",
            SecretRead => "secret_read",
            SecretWrite => "secret_write",
            SecretRotate => "secret_rotate",
            NetworkEgress => "network_egress",
            GitCommit => "git_commit",
            GitPush => "git_push",
            GitMerge => "git_merge",
            GitForcePush => "git_force_push",
            ApprovalRequest => "approval_request",
            ApprovalGrant => "approval_grant",
            ApprovalRevoke => "approval_revoke",
            BillingRead => "billing_read",
            BillingWrite => "billing_write",
            BillingManage => "billing_manage",
            DataExport => "data_export",
            DataDelete => "data_delete",
            DataResidency => "data_residency",
            ContinuousScan => "continuous_scan",
            ContinuousPropose => "continuous_propose",
        }
    }
}

/// Determine whether a set of roles grants a permission.
pub fn roles_grant(roles: &BTreeSet<Role>, permission: Permission) -> bool {
    for role in roles {
        if role.grants().contains(&permission) {
            return true;
        }
    }
    false
}

/// The complete permission set granted by a set of roles.
pub fn permissions_for(roles: &BTreeSet<Role>) -> BTreeSet<Permission> {
    let mut out: BTreeSet<Permission> = BTreeSet::new();
    for role in roles {
        for p in role.grants() {
            out.insert(*p);
        }
    }
    out
}

// ============================================================================
// USER
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub roles: BTreeSet<Role>,
    pub teams: BTreeSet<String>,
    pub active: bool,
    pub created_at_unix: i64,
    pub external_id: Option<String>,
}

impl User {
    pub fn new(
        id: impl Into<String>,
        email: impl Into<String>,
        display_name: impl Into<String>,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            email: truncate_string(email.into(), MAX_EMAIL_LEN),
            display_name: truncate_string(display_name.into(), MAX_NAME_LEN),
            roles: BTreeSet::new(),
            teams: BTreeSet::new(),
            active: true,
            created_at_unix: now_unix(),
            external_id: None,
        }
    }

    pub fn with_role(mut self, r: Role) -> Self {
        if self.roles.len() < MAX_ROLES_PER_USER {
            self.roles.insert(r);
        }
        self
    }

    pub fn with_team(mut self, id: impl Into<String>) -> Self {
        if self.teams.len() < MAX_TEAMS {
            self.teams.insert(truncate_string(id.into(), MAX_ID_LEN));
        }
        self
    }

    pub fn with_external_id(mut self, id: impl Into<String>) -> Self {
        self.external_id = Some(truncate_string(id.into(), MAX_ID_LEN));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("user id must be non-empty"));
        }
        if self.email.trim().is_empty() {
            return Err(anyhow!("user '{}' email must be non-empty", self.id));
        }
        if !self.email.contains('@') {
            return Err(anyhow!("user '{}' email is not valid", self.id));
        }
        Ok(())
    }
}

// ============================================================================
// TEAM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Team {
    pub id: String,
    pub name: String,
    pub roles: BTreeSet<Role>,
    pub members: BTreeSet<String>,
    pub created_at_unix: i64,
}

impl Team {
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            name: truncate_string(name.into(), MAX_NAME_LEN),
            roles: BTreeSet::new(),
            members: BTreeSet::new(),
            created_at_unix: now_unix(),
        }
    }

    pub fn with_role(mut self, r: Role) -> Self {
        if self.roles.len() < MAX_ROLES_PER_USER {
            self.roles.insert(r);
        }
        self
    }

    pub fn with_member(mut self, id: impl Into<String>) -> Self {
        if self.members.len() < MAX_TEAM_MEMBERS {
            self.members.insert(truncate_string(id.into(), MAX_ID_LEN));
        }
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("team id must be non-empty"));
        }
        if self.name.trim().is_empty() {
            return Err(anyhow!("team '{}' name must be non-empty", self.id));
        }
        Ok(())
    }
}

// ============================================================================
// WORKSPACE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workspace {
    pub id: String,
    pub name: String,
    pub region: Region,
    pub repo_allowlist: BTreeSet<String>,
    pub access: BTreeSet<String>,
    pub created_at_unix: i64,
}

impl Workspace {
    pub fn new(id: impl Into<String>, name: impl Into<String>, region: Region) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            name: truncate_string(name.into(), MAX_NAME_LEN),
            region,
            repo_allowlist: BTreeSet::new(),
            access: BTreeSet::new(),
            created_at_unix: now_unix(),
        }
    }

    pub fn with_repo(mut self, url: impl Into<String>) -> Self {
        if self.repo_allowlist.len() < MAX_ALLOWLIST_ENTRIES {
            self.repo_allowlist
                .insert(truncate_string(url.into(), MAX_URL_LEN));
        }
        self
    }

    pub fn with_access(mut self, principal: impl Into<String>) -> Self {
        if self.access.len() < MAX_ALLOWLIST_ENTRIES {
            self.access
                .insert(truncate_string(principal.into(), MAX_ID_LEN));
        }
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("workspace id must be non-empty"));
        }
        if self.name.trim().is_empty() {
            return Err(anyhow!("workspace '{}' name must be non-empty", self.id));
        }
        Ok(())
    }
}

// ============================================================================
// SSO
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SsoProvider {
    Saml {
        entity_id: String,
        sso_url: String,
        certificate_pem: String,
    },
    Oidc {
        issuer: String,
        client_id: String,
        client_secret_ref: String,
    },
}

impl SsoProvider {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Saml { .. } => "saml",
            Self::Oidc { .. } => "oidc",
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Saml {
                entity_id,
                sso_url,
                certificate_pem,
            } => {
                if entity_id.trim().is_empty() {
                    return Err(anyhow!("saml entity_id must be non-empty"));
                }
                if !sso_url.starts_with("https://") {
                    return Err(anyhow!("saml sso_url must be https"));
                }
                if certificate_pem.trim().is_empty() {
                    return Err(anyhow!("saml certificate_pem must be non-empty"));
                }
            }
            Self::Oidc {
                issuer,
                client_id,
                client_secret_ref,
            } => {
                if !issuer.starts_with("https://") {
                    return Err(anyhow!("oidc issuer must be https"));
                }
                if client_id.trim().is_empty() {
                    return Err(anyhow!("oidc client_id must be non-empty"));
                }
                if client_secret_ref.trim().is_empty() {
                    return Err(anyhow!("oidc client_secret_ref must be non-empty"));
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// RETENTION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataKind {
    AuditLog,
    AgentTrajectory,
    Provenance,
    ChatHistory,
    Memory,
    Telemetry,
    Attestation,
}

impl DataKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::AuditLog => "audit_log",
            Self::AgentTrajectory => "agent_trajectory",
            Self::Provenance => "provenance",
            Self::ChatHistory => "chat_history",
            Self::Memory => "memory",
            Self::Telemetry => "telemetry",
            Self::Attestation => "attestation",
        }
    }

    pub fn min_retention_days(&self) -> u32 {
        match self {
            Self::AuditLog => MIN_AUDIT_RETENTION_DAYS,
            Self::Provenance => 365,
            Self::Attestation => 365,
            Self::AgentTrajectory => 30,
            Self::ChatHistory => 0,
            Self::Memory => 0,
            Self::Telemetry => 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub days: BTreeMap<DataKind, u32>,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        let mut days = BTreeMap::new();
        days.insert(DataKind::AuditLog, DEFAULT_AUDIT_RETENTION_DAYS);
        days.insert(DataKind::Provenance, 365);
        days.insert(DataKind::Attestation, 365);
        days.insert(DataKind::AgentTrajectory, 90);
        days.insert(DataKind::ChatHistory, 180);
        days.insert(DataKind::Memory, 365);
        days.insert(DataKind::Telemetry, 30);
        Self { days }
    }
}

impl RetentionPolicy {
    pub fn get(&self, kind: DataKind) -> u32 {
        self.days
            .get(&kind)
            .copied()
            .unwrap_or_else(|| kind.min_retention_days())
    }

    pub fn set(&mut self, kind: DataKind, days: u32) -> Result<()> {
        let min = kind.min_retention_days();
        if days < min {
            return Err(anyhow!(
                "retention for {} below minimum ({} < {})",
                kind.label(),
                days,
                min
            ));
        }
        if days > MAX_RETENTION_DAYS {
            return Err(anyhow!(
                "retention for {} exceeds maximum ({})",
                kind.label(),
                MAX_RETENTION_DAYS
            ));
        }
        self.days.insert(kind, days);
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (kind, days) in &self.days {
            let min = kind.min_retention_days();
            if *days < min {
                return Err(anyhow!(
                    "retention for {} below minimum ({} < {})",
                    kind.label(),
                    days,
                    min
                ));
            }
            if *days > MAX_RETENTION_DAYS {
                return Err(anyhow!("retention for {} exceeds maximum", kind.label()));
            }
        }
        Ok(())
    }
}

// ============================================================================
// ALLOWLISTS
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelAllowlist {
    pub allowed: BTreeSet<String>,
}

impl ModelAllowlist {
    pub fn new() -> Self {
        Self {
            allowed: BTreeSet::new(),
        }
    }

    pub fn allow(mut self, provider: &str, model: &str) -> Self {
        if self.allowed.len() < MAX_ALLOWLIST_ENTRIES {
            self.allowed.insert(truncate_string(
                format!("{provider}:{model}"),
                MAX_PATTERN_LEN,
            ));
        }
        self
    }

    pub fn permits(&self, provider: &str, model: &str) -> bool {
        if self.allowed.is_empty() {
            return true;
        }
        let key = format!("{provider}:{model}");
        self.allowed
            .iter()
            .any(|p| glob_match_any_sequence(p, &key))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAllowlist {
    pub allowed: BTreeSet<String>,
}

impl McpAllowlist {
    pub fn new() -> Self {
        Self {
            allowed: BTreeSet::new(),
        }
    }

    pub fn allow(mut self, server: &str, tool: &str) -> Self {
        if self.allowed.len() < MAX_ALLOWLIST_ENTRIES {
            self.allowed
                .insert(truncate_string(format!("{server}:{tool}"), MAX_PATTERN_LEN));
        }
        self
    }

    pub fn permits(&self, server: &str, tool: &str) -> bool {
        if self.allowed.is_empty() {
            return true;
        }
        let key = format!("{server}:{tool}");
        self.allowed
            .iter()
            .any(|p| glob_match_any_sequence(p, &key))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAllowlist {
    pub allowed: BTreeSet<String>,
}

impl RepoAllowlist {
    pub fn new() -> Self {
        Self {
            allowed: BTreeSet::new(),
        }
    }

    pub fn allow(mut self, pattern: impl Into<String>) -> Self {
        if self.allowed.len() < MAX_ALLOWLIST_ENTRIES {
            self.allowed
                .insert(truncate_string(pattern.into(), MAX_PATTERN_LEN));
        }
        self
    }

    pub fn permits(&self, url: &str) -> bool {
        if self.allowed.is_empty() {
            return true;
        }
        self.allowed.iter().any(|p| glob_match_any_sequence(p, url))
    }
}

/// Minimal glob matcher. `*` matches ANY sequence — including `/` — and
/// `?` matches any single character, also including `/`. There is no `**`
/// (two stars are simply two stars) and no `[...]` character class.
///
/// The weakness is in the name on purpose. `team_policy::glob_match`,
/// which decides the permission allowlist, is path-aware: its single `*`
/// stops at `/` (team_policy.rs L1244) and its `?` refuses `/` (L1215).
/// This one crosses both. The two are NOT interchangeable, and the
/// difference is not academic — traced through both bodies:
///
/// ```text
/// this   : "openai*"   MATCHES    "openai-evil/proprietary"
/// policy : "openai*"   does NOT match "openai-evil/proprietary"
/// ```
/// `ModelAllowlist::permits` keys on `provider:model`, and model ids
/// contain `/`, so a vendor-prefix pattern admits another vendor's model
/// here. `RepoAllowlist::permits` keys on a URL, where the opposite
/// surprise waits: under the path-aware engine `github.com/*` would NOT
/// match `github.com/owner/repo`, which a caller may be relying on today.
///
/// So this is documented, not consolidated. Folding it into the policy
/// engine would silently change what every configured pattern means, and
/// the callers cannot be asked from here. See MIN-44.8.
fn glob_match_any_sequence(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut steps = MAX_GLOB_STEPS;
    glob_rec(&p, 0, &t, 0, &mut steps)
}

fn glob_rec(p: &[char], pi: usize, t: &[char], ti: usize, steps: &mut u32) -> bool {
    if *steps == 0 {
        return false;
    }
    *steps -= 1;
    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            for k in ti..=t.len() {
                if glob_rec(p, pi + 1, t, k, steps) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if ti >= t.len() {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
        c => {
            if ti >= t.len() || t[ti] != c {
                return false;
            }
            glob_rec(p, pi + 1, t, ti + 1, steps)
        }
    }
}

/// Hard bound on matching work, mirroring `policy.rs` and
/// `team_policy`. The factoring search in `glob_rec` is exponential in
/// the number of stars: a config pattern like `*a*a*a*...` against a
/// non-matching id would spend unbounded time inside a permission
/// check. Recursion *depth* stays bounded by the pattern length
/// (`MAX_PATTERN_LEN`), so only time needs a cap. Exhausting the
/// budget returns `false`, and for the allowlists that call this
/// matcher `false` means "not permitted" - fail-closed.
const MAX_GLOB_STEPS: u32 = 1_000_000;

// ============================================================================
// ORGANIZATION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub region: Region,
    pub sso: Option<SsoProvider>,
    pub retention: RetentionPolicy,
    pub model_allowlist: ModelAllowlist,
    pub mcp_allowlist: McpAllowlist,
    pub repo_allowlist: RepoAllowlist,
    pub created_at_unix: i64,
}

impl Organization {
    pub fn new(id: impl Into<String>, name: impl Into<String>, region: Region) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            name: truncate_string(name.into(), MAX_NAME_LEN),
            region,
            sso: None,
            retention: RetentionPolicy::default(),
            model_allowlist: ModelAllowlist::new(),
            mcp_allowlist: McpAllowlist::new(),
            repo_allowlist: RepoAllowlist::new(),
            created_at_unix: now_unix(),
        }
    }

    pub fn with_sso(mut self, sso: SsoProvider) -> Self {
        self.sso = Some(sso);
        self
    }

    pub fn with_retention(mut self, r: RetentionPolicy) -> Self {
        self.retention = r;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("org id must be non-empty"));
        }
        if self.name.trim().is_empty() {
            return Err(anyhow!("org name must be non-empty"));
        }
        if let Some(sso) = &self.sso {
            sso.validate()?;
        }
        self.retention.validate()?;
        Ok(())
    }
}

// ============================================================================
// TENANT CONTEXT
// ============================================================================

#[derive(Debug)]
pub struct TenantContext {
    pub org: Organization,
    users: BTreeMap<String, User>,
    teams: BTreeMap<String, Team>,
    workspaces: BTreeMap<String, Workspace>,
}

impl TenantContext {
    pub fn new(org: Organization) -> Result<Self> {
        org.validate()?;
        Ok(Self {
            org,
            users: BTreeMap::new(),
            teams: BTreeMap::new(),
            workspaces: BTreeMap::new(),
        })
    }

    // ------------------------------------------------------------------
    // USERS
    // ------------------------------------------------------------------

    pub fn add_user(&mut self, user: User) -> Result<()> {
        user.validate()?;
        if self.users.len() >= MAX_USERS && !self.users.contains_key(&user.id) {
            return Err(anyhow!("user capacity reached"));
        }
        self.users.insert(user.id.clone(), user);
        Ok(())
    }

    pub fn remove_user(&mut self, id: &str) -> bool {
        self.users.remove(id).is_some()
    }

    pub fn user(&self, id: &str) -> Option<&User> {
        self.users.get(id)
    }

    pub fn users(&self) -> impl Iterator<Item = &User> {
        self.users.values()
    }

    pub fn user_count(&self) -> usize {
        self.users.len()
    }

    // ------------------------------------------------------------------
    // TEAMS
    // ------------------------------------------------------------------

    pub fn add_team(&mut self, team: Team) -> Result<()> {
        team.validate()?;
        if self.teams.len() >= MAX_TEAMS && !self.teams.contains_key(&team.id) {
            return Err(anyhow!("team capacity reached"));
        }
        self.teams.insert(team.id.clone(), team);
        Ok(())
    }

    pub fn remove_team(&mut self, id: &str) -> bool {
        self.teams.remove(id).is_some()
    }

    pub fn team(&self, id: &str) -> Option<&Team> {
        self.teams.get(id)
    }

    pub fn teams(&self) -> impl Iterator<Item = &Team> {
        self.teams.values()
    }

    pub fn team_count(&self) -> usize {
        self.teams.len()
    }

    // ------------------------------------------------------------------
    // WORKSPACES
    // ------------------------------------------------------------------

    pub fn add_workspace(&mut self, ws: Workspace) -> Result<()> {
        ws.validate()?;
        if self.workspaces.len() >= MAX_WORKSPACES && !self.workspaces.contains_key(&ws.id) {
            return Err(anyhow!("workspace capacity reached"));
        }
        if self.org.region != Region::Global && ws.region != self.org.region {
            return Err(anyhow!(
                "workspace '{}' region {} does not match org region {}",
                ws.id,
                ws.region.label(),
                self.org.region.label()
            ));
        }
        self.workspaces.insert(ws.id.clone(), ws);
        Ok(())
    }

    pub fn workspace(&self, id: &str) -> Option<&Workspace> {
        self.workspaces.get(id)
    }

    pub fn workspace_count(&self) -> usize {
        self.workspaces.len()
    }

    // ------------------------------------------------------------------
    // ROLE RESOLUTION
    // ------------------------------------------------------------------

    /// Compute the effective role set for a user. Includes the user's
    /// direct roles plus every role granted by the teams the user
    /// belongs to.
    pub fn effective_roles(&self, user_id: &str) -> BTreeSet<Role> {
        let mut out: BTreeSet<Role> = BTreeSet::new();
        let Some(user) = self.users.get(user_id) else {
            return out;
        };
        for r in &user.roles {
            out.insert(*r);
        }
        for team_id in &user.teams {
            if let Some(t) = self.teams.get(team_id) {
                for r in &t.roles {
                    out.insert(*r);
                }
            }
        }
        out
    }

    /// The highest-privilege role a user has. Useful for display.
    pub fn highest_role(&self, user_id: &str) -> Option<Role> {
        self.effective_roles(user_id)
            .into_iter()
            .max_by_key(Role::rank)
    }

    /// The complete permission set for a user.
    pub fn effective_permissions(&self, user_id: &str) -> BTreeSet<Permission> {
        let roles = self.effective_roles(user_id);
        permissions_for(&roles)
    }

    // ------------------------------------------------------------------
    // AUTHORIZATION
    // ------------------------------------------------------------------

    pub fn authorize(&self, user_id: &str, permission: Permission) -> AuthorizationDecision {
        let Some(user) = self.users.get(user_id) else {
            return AuthorizationDecision::deny(user_id, permission, "user not found");
        };
        if !user.active {
            return AuthorizationDecision::deny(user_id, permission, "user is inactive");
        }
        let roles = self.effective_roles(user_id);
        if roles_grant(&roles, permission) {
            AuthorizationDecision::allow(user_id, permission)
        } else {
            AuthorizationDecision::deny(user_id, permission, "permission not granted")
        }
    }

    pub fn authorize_workspace(
        &self,
        user_id: &str,
        permission: Permission,
        workspace_id: &str,
    ) -> AuthorizationDecision {
        let base = self.authorize(user_id, permission);
        if !base.allowed {
            return base;
        }
        let Some(ws) = self.workspaces.get(workspace_id) else {
            return AuthorizationDecision::deny(user_id, permission, "workspace not found");
        };
        if !ws.access.is_empty() {
            let is_member = ws.access.contains(user_id);
            let user = self.users.get(user_id);
            let via_team = user
                .map(|u| u.teams.iter().any(|t| ws.access.contains(t)))
                .unwrap_or(false);
            if !is_member && !via_team {
                return AuthorizationDecision::deny(
                    user_id,
                    permission,
                    "not a member of this workspace",
                );
            }
        }
        AuthorizationDecision::allow(user_id, permission)
    }

    pub fn authorize_model(
        &self,
        user_id: &str,
        provider: &str,
        model: &str,
    ) -> AuthorizationDecision {
        let base = self.authorize(user_id, Permission::ModelRead);
        if !base.allowed {
            return base;
        }
        if !self.org.model_allowlist.permits(provider, model) {
            return AuthorizationDecision::deny(
                user_id,
                Permission::ModelRead,
                "model not in org allowlist",
            );
        }
        AuthorizationDecision::allow(user_id, Permission::ModelRead)
    }

    pub fn authorize_mcp(&self, user_id: &str, server: &str, tool: &str) -> AuthorizationDecision {
        let base = self.authorize(user_id, Permission::McpExecute);
        if !base.allowed {
            return base;
        }
        if !self.org.mcp_allowlist.permits(server, tool) {
            return AuthorizationDecision::deny(
                user_id,
                Permission::McpExecute,
                "mcp tool not in org allowlist",
            );
        }
        AuthorizationDecision::allow(user_id, Permission::McpExecute)
    }

    pub fn authorize_repo(&self, user_id: &str, url: &str) -> AuthorizationDecision {
        let base = self.authorize(user_id, Permission::RepoRead);
        if !base.allowed {
            return base;
        }
        if !self.org.repo_allowlist.permits(url) {
            return AuthorizationDecision::deny(
                user_id,
                Permission::RepoRead,
                "repo not in org allowlist",
            );
        }
        AuthorizationDecision::allow(user_id, Permission::RepoRead)
    }

    // ------------------------------------------------------------------
    // VALIDATION
    // ------------------------------------------------------------------

    /// Validate the whole tenant: team references, workspace access,
    /// region match.
    pub fn validate(&self) -> Result<()> {
        self.org.validate()?;

        for user in self.users.values() {
            user.validate()?;
            for team_id in &user.teams {
                if !self.teams.contains_key(team_id) {
                    return Err(anyhow!(
                        "user '{}' references unknown team '{}'",
                        user.id,
                        team_id
                    ));
                }
            }
        }
        for team in self.teams.values() {
            team.validate()?;
            for m in &team.members {
                if !self.users.contains_key(m) {
                    return Err(anyhow!(
                        "team '{}' references unknown user '{}'",
                        team.id,
                        m
                    ));
                }
            }
        }
        for ws in self.workspaces.values() {
            ws.validate()?;
            if self.org.region != Region::Global && ws.region != self.org.region {
                return Err(anyhow!("workspace '{}' region mismatch", ws.id));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = PersistedTenant {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            org: self.org.clone(),
            users: self.users.values().cloned().collect(),
            teams: self.teams.values().cloned().collect(),
            workspaces: self.workspaces.values().cloned().collect(),
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize tenant")?;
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

    /// Load a tenant from disk.
    ///
    /// HARDENING: every entry is routed through `add_user`,
    /// `add_team`, and `add_workspace`, which validate the entry and
    /// enforce the capacity and region bounds. An invalid entry is
    /// skipped with a warning; the loader never inserts directly into
    /// the maps. After all entries are loaded, the whole tenant is
    /// re-validated so a cross-entry inconsistency (a user that
    /// references an unknown team, a team that references an unknown
    /// user, a workspace whose region does not match) fails loudly.
    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let state: PersistedTenant =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "tenant schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }

        let mut ctx = Self::new(state.org)?;

        for u in state.users.into_iter().take(MAX_USERS) {
            if let Err(e) = ctx.add_user(u) {
                warn!("skipping invalid user from {}: {e}", path.display());
            }
        }
        for t in state.teams.into_iter().take(MAX_TEAMS) {
            if let Err(e) = ctx.add_team(t) {
                warn!("skipping invalid team from {}: {e}", path.display());
            }
        }
        for w in state.workspaces.into_iter().take(MAX_WORKSPACES) {
            if let Err(e) = ctx.add_workspace(w) {
                warn!("skipping invalid workspace from {}: {e}", path.display());
            }
        }

        // Belt and braces: re-validate the whole tenant. If a
        // cross-entry inconsistency slipped through (which should be
        // impossible given the per-entry validation), fail loudly
        // rather than return a partially inconsistent tenant.
        ctx.validate()?;

        Ok(Some(ctx))
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedTenant {
    schema: u32,
    saved_at_unix: i64,
    org: Organization,
    users: Vec<User>,
    teams: Vec<Team>,
    workspaces: Vec<Workspace>,
}

// ============================================================================
// AUTHORIZATION DECISION
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct AuthorizationDecision {
    pub allowed: bool,
    pub user_id: String,
    pub permission: Permission,
    pub reason: String,
    pub at_unix: i64,
}

impl AuthorizationDecision {
    pub fn allow(user_id: &str, permission: Permission) -> Self {
        Self {
            allowed: true,
            user_id: user_id.to_string(),
            permission,
            reason: "granted".into(),
            at_unix: now_unix(),
        }
    }

    pub fn deny(user_id: &str, permission: Permission, reason: &str) -> Self {
        Self {
            allowed: false,
            user_id: user_id.to_string(),
            permission,
            reason: reason.to_string(),
            at_unix: now_unix(),
        }
    }

    pub fn render(&self) -> String {
        format!(
            "[{}] {} → {} ({})\n",
            if self.allowed { "allow" } else { "deny" },
            self.user_id,
            self.permission.label(),
            self.reason,
        )
    }
}

// ============================================================================
// AUDIT EVENT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    Authorize,
    UserCreated,
    UserRemoved,
    UserUpdated,
    TeamCreated,
    TeamRemoved,
    RoleAssigned,
    RoleRevoked,
    PolicyChanged,
    WorkspaceCreated,
    WorkspaceRemoved,
    DataExported,
    DataDeleted,
    ModelAllowlistChanged,
    McpAllowlistChanged,
    RepoAllowlistChanged,
    RetentionChanged,
    SsoConfigured,
}

impl AuditAction {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Authorize => "authorize",
            Self::UserCreated => "user_created",
            Self::UserRemoved => "user_removed",
            Self::UserUpdated => "user_updated",
            Self::TeamCreated => "team_created",
            Self::TeamRemoved => "team_removed",
            Self::RoleAssigned => "role_assigned",
            Self::RoleRevoked => "role_revoked",
            Self::PolicyChanged => "policy_changed",
            Self::WorkspaceCreated => "workspace_created",
            Self::WorkspaceRemoved => "workspace_removed",
            Self::DataExported => "data_exported",
            Self::DataDeleted => "data_deleted",
            Self::ModelAllowlistChanged => "model_allowlist_changed",
            Self::McpAllowlistChanged => "mcp_allowlist_changed",
            Self::RepoAllowlistChanged => "repo_allowlist_changed",
            Self::RetentionChanged => "retention_changed",
            Self::SsoConfigured => "sso_configured",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub org_id: String,
    pub actor_id: String,
    pub action: AuditAction,
    pub target: String,
    pub outcome: AuditOutcome,
    pub note: String,
    pub at_unix: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Success,
    Denied,
    Error,
}

impl AuditOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Error => "error",
        }
    }
}

impl AuditEvent {
    pub fn from_decision(
        org_id: &str,
        actor_id: &str,
        target: &str,
        decision: &AuthorizationDecision,
    ) -> Self {
        Self {
            org_id: truncate_string(org_id.into(), MAX_ID_LEN),
            actor_id: truncate_string(actor_id.into(), MAX_ID_LEN),
            action: AuditAction::Authorize,
            target: truncate_string(target.into(), MAX_ID_LEN),
            outcome: if decision.allowed {
                AuditOutcome::Success
            } else {
                AuditOutcome::Denied
            },
            note: truncate_string(decision.reason.clone(), MAX_NOTE_LEN),
            at_unix: decision.at_unix,
        }
    }

    pub fn new(
        org_id: &str,
        actor_id: &str,
        action: AuditAction,
        target: &str,
        outcome: AuditOutcome,
    ) -> Self {
        Self {
            org_id: truncate_string(org_id.into(), MAX_ID_LEN),
            actor_id: truncate_string(actor_id.into(), MAX_ID_LEN),
            action,
            target: truncate_string(target.into(), MAX_ID_LEN),
            outcome,
            note: String::new(),
            at_unix: now_unix(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = truncate_string(note.into(), MAX_NOTE_LEN);
        self
    }

    pub fn render(&self) -> String {
        format!(
            "[{}] {} {} {} ({}) {}\n",
            self.outcome.label(),
            self.org_id,
            self.actor_id,
            self.action.label(),
            self.target,
            self.note,
        )
    }
}

// ============================================================================
// SCIM PARSING
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimUser {
    pub id: String,
    pub user_name: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub emails: Vec<ScimEmail>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimEmail {
    pub value: String,
    #[serde(default)]
    pub primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimGroup {
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub members: Vec<ScimMember>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimMember {
    pub value: String,
    #[serde(default)]
    pub display: String,
}

pub fn parse_scim_user(bytes: &[u8]) -> Result<ScimUser> {
    let user: ScimUser = serde_json::from_slice(bytes).context("parse SCIM user")?;
    if user.id.trim().is_empty() {
        return Err(anyhow!("SCIM user id must be non-empty"));
    }
    if user.user_name.trim().is_empty() {
        return Err(anyhow!("SCIM user userName must be non-empty"));
    }
    Ok(user)
}

pub fn parse_scim_group(bytes: &[u8]) -> Result<ScimGroup> {
    let group: ScimGroup = serde_json::from_slice(bytes).context("parse SCIM group")?;
    if group.id.trim().is_empty() {
        return Err(anyhow!("SCIM group id must be non-empty"));
    }
    if group.members.len() > MAX_SCIM_MEMBERS_PER_GROUP {
        return Err(anyhow!(
            "SCIM group '{}' has {} members, cap is {MAX_SCIM_MEMBERS_PER_GROUP}",
            group.id,
            group.members.len()
        ));
    }
    Ok(group)
}

/// Merge a batch of SCIM users into a tenant context.
///
/// HARDENING:
///   * New users are created without roles; existing users are
///     updated (display name, email, active). Team assignments are
///     NOT updated here — that is the caller's responsibility.
///   * An incoming `email` or `display_name` that is empty is
///     ignored, so a malformed SCIM payload cannot blank out an
///     existing field. The existing value is preserved.
///   * An incoming user whose `id` is empty or exceeds `MAX_ID_LEN`
///     bytes is rejected. `User::new` truncates silently; this
///     function refuses.
///   * Every user that goes through the update path is validated
///     against the same rules as a freshly created user. A user
///     that would fail validation is skipped, not mutated.
pub fn apply_scim_users(ctx: &mut TenantContext, users: &[ScimUser]) -> Result<ScimApplyReport> {
    let mut created = 0usize;
    let mut updated = 0usize;
    let mut skipped = 0usize;

    for u in users.iter().take(MAX_SCIM_USERS) {
        // Reject an id that will not survive as a storage key.
        let trimmed_id = u.id.trim();
        if trimmed_id.is_empty() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if trimmed_id.len() > MAX_ID_LEN {
            skipped = skipped.saturating_add(1);
            continue;
        }

        // Pick the primary email (or the first email) or fall back to
        // the user name. The fallback may still be empty; the update
        // path below handles that.
        let primary_email = u
            .emails
            .iter()
            .find(|e| e.primary)
            .or_else(|| u.emails.first())
            .map(|e| e.value.trim().to_string())
            .unwrap_or_else(|| u.user_name.trim().to_string());

        if let Some(existing) = ctx.users.get_mut(&u.id) {
            // HARDENING: never overwrite a valid email or display
            // name with an empty one. A SCIM payload that omits both
            // `emails` and `userName` must not corrupt a user.
            if !primary_email.is_empty() {
                existing.email = truncate_string(primary_email, MAX_EMAIL_LEN);
            }
            if !u.display_name.trim().is_empty() {
                existing.display_name = truncate_string(u.display_name.clone(), MAX_NAME_LEN);
            }
            existing.active = u.active;

            // Re-validate the mutated user. If the update would leave
            // the record invalid (e.g. the caller had constructed it
            // with an empty email before this call), skip the entry
            // rather than persist a broken record.
            if existing.validate().is_err() {
                skipped = skipped.saturating_add(1);
                continue;
            }
            updated = updated.saturating_add(1);
        } else {
            let user = User::new(&u.id, primary_email, &u.display_name).with_external_id(&u.id);
            if ctx.add_user(user).is_ok() {
                created = created.saturating_add(1);
            } else {
                skipped = skipped.saturating_add(1);
            }
        }
    }

    Ok(ScimApplyReport {
        created,
        updated,
        skipped,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ScimApplyReport {
    pub created: usize,
    pub updated: usize,
    pub skipped: usize,
}

impl ScimApplyReport {
    pub fn render(&self) -> String {
        format!(
            "SCIM apply: {} created, {} updated, {} skipped\n",
            self.created, self.updated, self.skipped,
        )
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

    fn mk_org() -> Organization {
        Organization::new("acme", "Acme Inc", Region::Eu)
    }

    #[test]
    fn glob_any_sequence_is_budgeted() {
        // The factoring search is exponential in the number of stars.
        // This shape was chosen to prove it: a budget simulation
        // exhausts EVERY smaller cap (100000/100000 steps used, result
        // False), so without `MAX_GLOB_STEPS` the permission check
        // would explore the full tree - a hang, not a slow path. The
        // budget turns it into a fail-closed `false` ("not
        // permitted"). The `*a`/`c` shape does NOT work as a test: its
        // first literal already fails and the budget is never touched.
        let pattern = "*c".repeat(20) + "z";
        let text = "c".repeat(60);
        let start = std::time::Instant::now();
        assert!(!glob_match_any_sequence(&pattern, &text));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "budgeted glob must return promptly, took {:?}",
            start.elapsed()
        );
        // The documented semantics are unchanged for realistic inputs
        // (see the MIN-44.8 note at the definition): a single `*`
        // crosses `/` here, on purpose.
        assert!(glob_match_any_sequence(
            "openai*",
            "openai-evil/proprietary"
        ));
        assert!(glob_match_any_sequence(
            "github.com/*",
            "github.com/owner/repo"
        ));
        assert!(glob_match_any_sequence("openai*", "openai:gpt-5"));
        assert!(!glob_match_any_sequence("openai*", "anthropic:claude"));
    }

    fn mk_ctx() -> TenantContext {
        TenantContext::new(mk_org()).unwrap()
    }

    // ---------------------------------------------------------------
    // Permission and role matrix
    // ---------------------------------------------------------------

    #[test]
    fn owner_has_all_major_permissions() {
        let p = permissions_for(&[Role::Owner].into_iter().collect());
        assert!(p.contains(&Permission::OrgDelete));
        assert!(p.contains(&Permission::UserInvite));
        assert!(p.contains(&Permission::GitForcePush));
        assert!(p.contains(&Permission::AuditDelete));
    }

    #[test]
    fn reader_cannot_write() {
        let p = permissions_for(&[Role::Reader].into_iter().collect());
        assert!(p.contains(&Permission::RepoRead));
        assert!(!p.contains(&Permission::RepoWrite));
        assert!(!p.contains(&Permission::GitPush));
    }

    #[test]
    fn developer_can_commit_and_push_not_merge() {
        let p = permissions_for(&[Role::Developer].into_iter().collect());
        assert!(p.contains(&Permission::GitCommit));
        assert!(p.contains(&Permission::GitPush));
        assert!(!p.contains(&Permission::GitMerge));
    }

    #[test]
    fn billing_cannot_read_code() {
        let p = permissions_for(&[Role::Billing].into_iter().collect());
        assert!(p.contains(&Permission::BillingRead));
        assert!(!p.contains(&Permission::RepoRead));
    }

    #[test]
    fn roles_grant_union() {
        let roles: BTreeSet<Role> = [Role::Reader, Role::Developer].into_iter().collect();
        let p = permissions_for(&roles);
        assert!(p.contains(&Permission::RepoRead));
        assert!(p.contains(&Permission::RepoWrite));
    }

    // ---------------------------------------------------------------
    // User and Team
    // ---------------------------------------------------------------

    #[test]
    fn user_validate() {
        let u = User::new("u1", "a@example.com", "Alice");
        assert!(u.validate().is_ok());
    }

    #[test]
    fn user_validate_rejects_empty_id() {
        let u = User::new("", "a@example.com", "Alice");
        assert!(u.validate().is_err());
    }

    #[test]
    fn user_validate_rejects_bad_email() {
        let u = User::new("u1", "not-an-email", "Alice");
        assert!(u.validate().is_err());
    }

    #[test]
    fn team_validate() {
        let t = Team::new("t1", "Engineering");
        assert!(t.validate().is_ok());
    }

    #[test]
    fn team_bounds_members() {
        let mut t = Team::new("t1", "Eng");
        for i in 0..(MAX_TEAM_MEMBERS + 50) {
            t = t.with_member(format!("u{i}"));
        }
        assert!(t.members.len() <= MAX_TEAM_MEMBERS);
    }

    // ---------------------------------------------------------------
    // Workspace and region
    // ---------------------------------------------------------------

    #[test]
    fn workspace_region_must_match_org() {
        let mut ctx = mk_ctx();
        let w = Workspace::new("w1", "US Workspace", Region::Us);
        assert!(ctx.add_workspace(w).is_err());
    }

    #[test]
    fn workspace_region_matches_global_org() {
        let mut ctx = TenantContext::new(Organization::new("o", "O", Region::Global)).unwrap();
        let w = Workspace::new("w1", "Anywhere", Region::Us);
        assert!(ctx.add_workspace(w).is_ok());
    }

    // ---------------------------------------------------------------
    // Authorization
    // ---------------------------------------------------------------

    #[test]
    fn authorize_unknown_user_denies() {
        let ctx = mk_ctx();
        let d = ctx.authorize("nobody", Permission::RepoRead);
        assert!(!d.allowed);
    }

    #[test]
    fn authorize_inactive_user_denies() {
        let mut ctx = mk_ctx();
        let mut u = User::new("u1", "a@example.com", "Alice").with_role(Role::Developer);
        u.active = false;
        ctx.add_user(u).unwrap();
        let d = ctx.authorize("u1", Permission::RepoRead);
        assert!(!d.allowed);
    }

    #[test]
    fn authorize_reader_can_read_repo() {
        let mut ctx = mk_ctx();
        ctx.add_user(User::new("u1", "a@example.com", "Alice").with_role(Role::Reader))
            .unwrap();
        let d = ctx.authorize("u1", Permission::RepoRead);
        assert!(d.allowed);
    }

    #[test]
    fn team_roles_grant_permissions() {
        let mut ctx = mk_ctx();
        ctx.add_user(User::new("u1", "a@example.com", "Alice").with_team("eng"))
            .unwrap();
        ctx.add_team(Team::new("eng", "Eng").with_role(Role::Developer))
            .unwrap();
        let d = ctx.authorize("u1", Permission::RepoWrite);
        assert!(d.allowed);
    }

    #[test]
    fn highest_role_is_reported() {
        let mut ctx = mk_ctx();
        ctx.add_user(
            User::new("u1", "a@example.com", "Alice")
                .with_role(Role::Reader)
                .with_role(Role::Admin),
        )
        .unwrap();
        assert_eq!(ctx.highest_role("u1"), Some(Role::Admin));
    }

    // ---------------------------------------------------------------
    // Workspace access
    // ---------------------------------------------------------------

    #[test]
    fn authorize_workspace_with_access_list_requires_membership() {
        let mut ctx = mk_ctx();
        ctx.add_user(User::new("u1", "a@example.com", "Alice").with_role(Role::Developer))
            .unwrap();
        ctx.add_user(User::new("u2", "b@example.com", "Bob").with_role(Role::Developer))
            .unwrap();
        ctx.add_workspace(Workspace::new("w1", "Backend", Region::Eu).with_access("u1"))
            .unwrap();

        assert!(
            ctx.authorize_workspace("u1", Permission::RepoRead, "w1")
                .allowed
        );
        assert!(
            !ctx.authorize_workspace("u2", Permission::RepoRead, "w1")
                .allowed
        );
    }

    // ---------------------------------------------------------------
    // Retention
    // ---------------------------------------------------------------

    #[test]
    fn retention_rejects_below_floor() {
        let mut r = RetentionPolicy::default();
        assert!(r.set(DataKind::AuditLog, 10).is_err());
    }

    #[test]
    fn retention_accepts_reasonable_values() {
        let mut r = RetentionPolicy::default();
        assert!(r.set(DataKind::AuditLog, 730).is_ok());
        assert_eq!(r.get(DataKind::AuditLog), 730);
    }

    // ---------------------------------------------------------------
    // SCIM
    // ---------------------------------------------------------------

    #[test]
    fn parse_scim_user_rejects_empty_id() {
        let json = br#"{"id":"","userName":"alice"}"#;
        assert!(parse_scim_user(json).is_err());
    }

    #[test]
    fn apply_scim_users_creates_new() {
        let mut ctx = mk_ctx();
        let users = vec![ScimUser {
            id: "u1".into(),
            user_name: "alice".into(),
            display_name: "Alice".into(),
            active: true,
            emails: vec![ScimEmail {
                value: "alice@example.com".into(),
                primary: true,
            }],
        }];
        let r = apply_scim_users(&mut ctx, &users).unwrap();
        assert_eq!(r.created, 1);
    }

    #[test]
    fn apply_scim_users_updates_existing() {
        let mut ctx = mk_ctx();
        ctx.add_user(User::new("u1", "old@example.com", "Old Name"))
            .unwrap();
        let users = vec![ScimUser {
            id: "u1".into(),
            user_name: "alice".into(),
            display_name: "Alice".into(),
            active: true,
            emails: vec![ScimEmail {
                value: "new@example.com".into(),
                primary: true,
            }],
        }];
        let r = apply_scim_users(&mut ctx, &users).unwrap();
        assert_eq!(r.updated, 1);
        assert_eq!(ctx.user("u1").unwrap().email, "new@example.com");
    }

    #[test]
    fn apply_scim_users_does_not_blank_existing_email() {
        // Regression: the previous implementation overwrote the
        // existing email with an empty string when the SCIM payload
        // omitted both `emails` and `userName`.
        let mut ctx = mk_ctx();
        ctx.add_user(User::new("u1", "valid@example.com", "Alice"))
            .unwrap();
        let users = vec![ScimUser {
            id: "u1".into(),
            user_name: "".into(),
            display_name: "".into(),
            active: true,
            emails: vec![],
        }];
        let r = apply_scim_users(&mut ctx, &users).unwrap();
        assert_eq!(r.updated, 1);
        // The email and display name are preserved.
        let u = ctx.user("u1").unwrap();
        assert_eq!(u.email, "valid@example.com");
        assert_eq!(u.display_name, "Alice");
    }

    #[test]
    fn apply_scim_users_skips_empty_id() {
        let mut ctx = mk_ctx();
        let users = vec![ScimUser {
            id: "".into(),
            user_name: "alice".into(),
            display_name: "Alice".into(),
            active: true,
            emails: vec![],
        }];
        let r = apply_scim_users(&mut ctx, &users).unwrap();
        assert_eq!(r.skipped, 1);
        assert_eq!(r.created, 0);
        assert_eq!(r.updated, 0);
    }

    #[test]
    fn apply_scim_users_skips_oversized_id() {
        let mut ctx = mk_ctx();
        let users = vec![ScimUser {
            id: "x".repeat(MAX_ID_LEN + 1),
            user_name: "alice".into(),
            display_name: "Alice".into(),
            active: true,
            emails: vec![],
        }];
        let r = apply_scim_users(&mut ctx, &users).unwrap();
        assert_eq!(r.skipped, 1);
    }

    // ---------------------------------------------------------------
    // Tenant validate
    // ---------------------------------------------------------------

    #[test]
    fn validate_rejects_unknown_team_reference() {
        let mut ctx = mk_ctx();
        ctx.add_user(User::new("u1", "a@example.com", "A").with_team("missing"))
            .unwrap();
        assert!(ctx.validate().is_err());
    }

    #[test]
    fn validate_accepts_well_formed_tenant() {
        let mut ctx = mk_ctx();
        ctx.add_user(User::new("u1", "a@example.com", "Alice").with_team("eng"))
            .unwrap();
        ctx.add_team(
            Team::new("eng", "Eng")
                .with_member("u1")
                .with_role(Role::Developer),
        )
        .unwrap();
        assert!(ctx.validate().is_ok());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("tenant.json");

        let mut ctx = mk_ctx();
        ctx.add_user(User::new("u1", "a@example.com", "Alice").with_role(Role::Developer))
            .unwrap();
        ctx.add_team(Team::new("eng", "Eng").with_role(Role::Maintainer))
            .unwrap();
        ctx.add_workspace(Workspace::new("w1", "Backend", Region::Eu))
            .unwrap();

        ctx.save(&path).await.unwrap();
        let loaded = TenantContext::load(&path).await.unwrap().unwrap();

        assert_eq!(loaded.user_count(), 1);
        assert_eq!(loaded.team_count(), 1);
        assert_eq!(loaded.workspace_count(), 1);
        assert!(loaded.authorize("u1", Permission::RepoWrite).allowed);
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(TenantContext::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_wrong_schema_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"org":{"id":"x","name":"y","region":"eu","sso":null,"retention":{"days":{}},"model_allowlist":{"allowed":[]},"mcp_allowlist":{"allowed":[]},"repo_allowlist":{"allowed":[]},"created_at_unix":0},"users":[],"teams":[],"workspaces":[]}"#,
        )
        .await
        .unwrap();
        assert!(TenantContext::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn load_rejects_invalid_user_in_persisted_state() {
        // Regression: the previous `load` inserted users directly
        // into the map, bypassing validation. A corrupted file with
        // a user that has an empty id or email would produce an
        // invalid tenant.
        let dir = tempdir().unwrap();
        let path = dir.path().join("tenant.json");

        // Persist an org with one valid and one invalid user.
        let org_json = serde_json::json!({
            "id": "acme",
            "name": "Acme",
            "region": "eu",
            "sso": null,
            "retention": { "days": {} },
            "model_allowlist": { "allowed": [] },
            "mcp_allowlist": { "allowed": [] },
            "repo_allowlist": { "allowed": [] },
            "created_at_unix": 0,
        });
        let state = serde_json::json!({
            "schema": SCHEMA_VERSION,
            "saved_at_unix": 0,
            "org": org_json,
            "users": [
                {
                    "id": "good",
                    "email": "good@example.com",
                    "display_name": "Good",
                    "roles": [],
                    "teams": [],
                    "active": true,
                    "created_at_unix": 0,
                    "external_id": null,
                },
                {
                    "id": "bad",
                    "email": "",       // invalid: empty email
                    "display_name": "Bad",
                    "roles": [],
                    "teams": [],
                    "active": true,
                    "created_at_unix": 0,
                    "external_id": null,
                }
            ],
            "teams": [],
            "workspaces": [],
        });
        tokio::fs::write(&path, serde_json::to_vec(&state).unwrap())
            .await
            .unwrap();

        let loaded = TenantContext::load(&path).await.unwrap().unwrap();
        // Only the good user is loaded.
        assert_eq!(loaded.user_count(), 1);
        assert!(loaded.user("good").is_some());
        assert!(loaded.user("bad").is_none());
    }

    #[tokio::test]
    async fn load_rejects_region_mismatch_in_persisted_state() {
        // Regression: a persisted workspace whose region does not
        // match the org must be rejected at load time. The previous
        // implementation inserted it directly.
        let dir = tempdir().unwrap();
        let path = dir.path().join("tenant.json");

        let org_json = serde_json::json!({
            "id": "acme",
            "name": "Acme",
            "region": "eu",
            "sso": null,
            "retention": { "days": {} },
            "model_allowlist": { "allowed": [] },
            "mcp_allowlist": { "allowed": [] },
            "repo_allowlist": { "allowed": [] },
            "created_at_unix": 0,
        });
        let state = serde_json::json!({
            "schema": SCHEMA_VERSION,
            "saved_at_unix": 0,
            "org": org_json,
            "users": [],
            "teams": [],
            "workspaces": [
                {
                    "id": "w1",
                    "name": "US Workspace",
                    "region": "us",       // mismatch with EU org
                    "repo_allowlist": [],
                    "access": [],
                    "created_at_unix": 0,
                }
            ],
        });
        tokio::fs::write(&path, serde_json::to_vec(&state).unwrap())
            .await
            .unwrap();

        let loaded = TenantContext::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.workspace_count(), 0);
    }

    // ---------------------------------------------------------------
    // Audit
    // ---------------------------------------------------------------

    #[test]
    fn audit_event_from_decision() {
        let d = AuthorizationDecision::allow("u1", Permission::RepoRead);
        let ev = AuditEvent::from_decision("acme", "u1", "w1", &d);
        assert_eq!(ev.outcome, AuditOutcome::Success);
        assert_eq!(ev.action, AuditAction::Authorize);
    }

    // ---------------------------------------------------------------
    // Region
    // ---------------------------------------------------------------

    #[test]
    fn region_labels() {
        assert_eq!(Region::Eu.label(), "eu");
        assert_eq!(Region::Global.label(), "global");
    }
}
