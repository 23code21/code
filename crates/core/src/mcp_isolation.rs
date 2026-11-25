// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// MCP Server Isolation — B12 of the Phase-1 Security Boundary.
//
// Model Context Protocol servers run as *subprocesses*. Without
// hardening, a malicious or compromised server can:
//
//   * inherit the parent's environment (LD_PRELOAD, NODE_OPTIONS),
//   * inherit the parent's working directory,
//   * inherit the parent's file descriptors,
//   * speak to any host on the network,
//   * consume unbounded CPU, memory, or wall-clock time,
//   * return an unbounded response that OOMs the agent.
//
// This module provides the *policy layer* that hardens every spawn
// and every call. It is additive: it does not replace `mcp.rs`, it
// wraps the pieces of `mcp.rs` that spawn and call.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The subprocess environment is an *allowlist*. The parent's
//      environment is never inherited wholesale.
//   6. `harden_command` clears the environment, sets the working
//      directory, redirects stdio, and applies `kill_on_drop`.
//   7. Every request is mapped to a `RequestedAction` so the
//      `AuthorizedExecutor` can authorize it.
//   8. Every response is bounded. A server that streams past the
//      bound is refused, not truncated silently.
//   9. The kill switch is checked before any spawn and before any
//      authorization.
//  10. Servers are registered by name; an unregistered name is
//      refused before a subprocess is spawned.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
// `BTreeSet` is used only by `mod tests` (via `use super::*`); gating the
// import keeps lib builds warning-free without touching test code.
#[cfg(test)]
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::Command;
use tracing::warn;

use crate::execution_ticket::{Capability, RequestedAction};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum number of registered MCP servers.
pub const MAX_SERVERS: usize = 64;

/// Maximum length of a server name.
pub const MAX_SERVER_NAME_LEN: usize = 128;

/// Maximum length of a tool name.
pub const MAX_TOOL_NAME_LEN: usize = 256;

/// Maximum length of a resource URI.
pub const MAX_URI_LEN: usize = 4_096;

/// Maximum bytes of a request payload.
pub const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes of a response payload.
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum bytes of a rendered audit detail.
pub const MAX_AUDIT_DETAIL_LEN: usize = 1_024;

/// Maximum bytes of a single argv token.
pub const MAX_ARGV_TOKEN_LEN: usize = 8_192;

/// Maximum number of argv tokens.
pub const MAX_ARGV_TOKENS: usize = 512;

/// Default per-call timeout.
pub const DEFAULT_CALL_TIMEOUT_SECS: u64 = 300;

/// Hard cap on per-call timeout.
pub const HARD_CALL_TIMEOUT_SECS: u64 = 3_600;

/// Default per-spawn timeout.
pub const DEFAULT_SPAWN_TIMEOUT_SECS: u64 = 30;

/// Hard cap on per-spawn timeout.
pub const HARD_SPAWN_TIMEOUT_SECS: u64 = 300;

/// Environment variables passed through to MCP subprocesses.
///
/// This is a *subset* of the tool-layer allowlist: MCP servers do
/// not need `SSH_AUTH_SOCK`, `GIT_ASKPASS`, or any other
/// credential-bearing variable. The narrower the list, the smaller
/// the attack surface.
const MCP_KEPT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TERM",
    // Windows: an MCP server is an ordinary Windows process, usually a
    // Node or Python script. Both need the system directory, and
    // `USERPROFILE` is where they find their per-user package caches
    // when `HOME` is unset (stock Windows). Paths, not credentials.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "PYTHONPATH",
    "PYTHONUSERBASE",
    "VIRTUAL_ENV",
    "NODE_PATH",
    "NODE_ENV",
];

/// Environment variables that are *always* stripped, even if a
/// caller tries to re-add them. These are known hijack vectors.
const FORBIDDEN_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PERL5OPT",
    "RUBYOPT",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "SHELLOPTS",
];

/// The default working directory for MCP subprocesses: a workspace-
/// relative `sessions/` directory. If the caller does not provide
/// one, the server is refused.
pub const DEFAULT_MCP_CWD: &str = ".milo/mcp";

// ============================================================================
// POLICY
// ============================================================================

#[derive(Debug, Clone)]
pub struct McpIsolationPolicy {
    /// Whether a fresh sandbox is required for every spawn.
    pub require_sandbox: bool,
    /// Whether network access is allowed at all. `false` means the
    /// server must not open sockets. Enforced by the sandbox, not by
    /// this module.
    pub allow_network: bool,
    /// Whether the server may write outside its working directory.
    pub allow_write_outside_cwd: bool,
    /// Whether the server may read outside its working directory.
    pub allow_read_outside_cwd: bool,
    /// Per-call timeout.
    pub call_timeout_secs: u64,
    /// Per-spawn timeout.
    pub spawn_timeout_secs: u64,
    /// Maximum response bytes.
    pub max_response_bytes: usize,
    /// The workspace root. Every registered server's cwd must be a
    /// descendant of this root.
    pub workspace_root: PathBuf,
    /// Whether to strip the parent's stdin/stdout/stderr entirely.
    pub redirect_stdio: bool,
}

impl Default for McpIsolationPolicy {
    fn default() -> Self {
        Self {
            require_sandbox: true,
            allow_network: false,
            allow_write_outside_cwd: false,
            allow_read_outside_cwd: false,
            call_timeout_secs: DEFAULT_CALL_TIMEOUT_SECS,
            spawn_timeout_secs: DEFAULT_SPAWN_TIMEOUT_SECS,
            max_response_bytes: MAX_RESPONSE_BYTES,
            workspace_root: PathBuf::from("."),
            redirect_stdio: true,
        }
    }
}

impl McpIsolationPolicy {
    pub fn strict(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            ..Default::default()
        }
    }

    pub fn permissive(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            require_sandbox: false,
            allow_network: true,
            allow_write_outside_cwd: true,
            allow_read_outside_cwd: true,
            workspace_root: workspace_root.into(),
            ..Default::default()
        }
    }

    /// Set the per-call timeout. Stored as given; `validate`
    /// rejects zero/oversize values. Silently clamping here would
    /// turn a meaningless timeout (0 = no time at all) into a valid
    /// one behind the caller's back.
    pub fn with_call_timeout(mut self, secs: u64) -> Self {
        self.call_timeout_secs = secs;
        self
    }

    /// Set the spawn timeout. Stored as given; see above.
    pub fn with_spawn_timeout(mut self, secs: u64) -> Self {
        self.spawn_timeout_secs = secs;
        self
    }

    /// Set the response cap. Stored as given; see above.
    pub fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    pub fn with_network(mut self, on: bool) -> Self {
        self.allow_network = on;
        self
    }

    pub fn with_write_outside_cwd(mut self, on: bool) -> Self {
        self.allow_write_outside_cwd = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.call_timeout_secs == 0 || self.call_timeout_secs > HARD_CALL_TIMEOUT_SECS {
            return Err(anyhow!(
                "call_timeout_secs out of range: {}",
                self.call_timeout_secs
            ));
        }
        if self.spawn_timeout_secs == 0 || self.spawn_timeout_secs > HARD_SPAWN_TIMEOUT_SECS {
            return Err(anyhow!(
                "spawn_timeout_secs out of range: {}",
                self.spawn_timeout_secs
            ));
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > MAX_RESPONSE_BYTES {
            return Err(anyhow!(
                "max_response_bytes out of range: {}",
                self.max_response_bytes
            ));
        }
        if self.workspace_root.as_os_str().is_empty() {
            return Err(anyhow!("workspace_root must be set"));
        }
        Ok(())
    }

    pub fn summary(&self) -> String {
        format!(
            "sandbox={} network={} rw_outside={} ro_outside={} call_timeout={}s spawn_timeout={}s max_response={}B",
            self.require_sandbox,
            self.allow_network,
            self.allow_write_outside_cwd,
            self.allow_read_outside_cwd,
            self.call_timeout_secs,
            self.spawn_timeout_secs,
            self.max_response_bytes,
        )
    }
}

// ============================================================================
// SERVER SPEC
// ============================================================================

/// A registered MCP server. The `program` and `args` are the raw
/// spawn inputs. The `cwd` must be a descendant of the policy's
/// workspace root.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerSpec {
    pub name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    /// Explicit environment overrides. These are merged *on top of*
    /// the allowlist; they cannot re-add a forbidden variable.
    #[serde(default)]
    pub env_overrides: BTreeMap<String, String>,
}

impl McpServerSpec {
    pub fn new(
        name: impl Into<String>,
        program: impl Into<PathBuf>,
        cwd: impl Into<PathBuf>,
    ) -> Self {
        Self {
            name: truncate_string(name.into(), MAX_SERVER_NAME_LEN),
            program: program.into(),
            args: Vec::new(),
            cwd: cwd.into(),
            env_overrides: BTreeMap::new(),
        }
    }

    pub fn with_arg(mut self, a: impl Into<String>) -> Self {
        if self.args.len() < MAX_ARGV_TOKENS {
            self.args
                .push(truncate_string(a.into(), MAX_ARGV_TOKEN_LEN));
        }
        self
    }

    pub fn with_env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        let k = truncate_string(k.into(), 256);
        let v = truncate_string(v.into(), 8_192);
        // Refuse forbidden variables silently: they are dropped at
        // spawn time regardless, so this is a UX nicety.
        if !FORBIDDEN_ENV.iter().any(|f| f.eq_ignore_ascii_case(&k)) {
            self.env_overrides.insert(k, v);
        }
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(anyhow!("server name is empty"));
        }
        if !is_valid_server_name(&self.name) {
            return Err(anyhow!(
                "server name '{}' contains invalid characters",
                self.name
            ));
        }
        if self.program.as_os_str().is_empty() {
            return Err(anyhow!("server '{}' has empty program", self.name));
        }
        if self.args.len() > MAX_ARGV_TOKENS {
            return Err(anyhow!(
                "server '{}' has too many args: {}",
                self.name,
                self.args.len()
            ));
        }
        for a in &self.args {
            if a.len() > MAX_ARGV_TOKEN_LEN {
                return Err(anyhow!(
                    "server '{}' has an oversized arg ({} bytes)",
                    self.name,
                    a.len()
                ));
            }
            if a.contains('\0') {
                return Err(anyhow!("server '{}' has an arg containing NUL", self.name));
            }
        }
        if self.cwd.as_os_str().is_empty() {
            return Err(anyhow!("server '{}' has empty cwd", self.name));
        }
        for (k, v) in &self.env_overrides {
            if k.contains('\0') || k.contains('=') {
                return Err(anyhow!("server '{}' env key '{}' is invalid", self.name, k));
            }
            if v.contains('\0') {
                return Err(anyhow!(
                    "server '{}' env value for '{}' contains NUL",
                    self.name,
                    k
                ));
            }
            if FORBIDDEN_ENV.iter().any(|f| f.eq_ignore_ascii_case(k)) {
                return Err(anyhow!(
                    "server '{}' attempts to set forbidden env '{}'",
                    self.name,
                    k
                ));
            }
        }
        Ok(())
    }
}

fn is_valid_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SERVER_NAME_LEN
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

// ============================================================================
// REQUEST
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum McpRequest {
    /// List the tools a server exposes.
    ListTools { server: String },
    /// List the resources a server exposes.
    ListResources { server: String },
    /// Read a resource.
    ReadResource { server: String, uri: String },
    /// Call a tool.
    CallTool {
        server: String,
        tool: String,
        #[serde(default)]
        args: serde_json::Value,
    },
}

impl McpRequest {
    pub fn server(&self) -> &str {
        match self {
            Self::ListTools { server }
            | Self::ListResources { server }
            | Self::ReadResource { server, .. }
            | Self::CallTool { server, .. } => server,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::ListTools { .. } => "list_tools",
            Self::ListResources { .. } => "list_resources",
            Self::ReadResource { .. } => "read_resource",
            Self::CallTool { .. } => "call_tool",
        }
    }

    /// Render as a shell-shaped argv for the authorization layer.
    ///
    /// The `AuthorizedExecutor` recognizes `RequestedAction::RunCommand`
    /// with `cmd == "mcp"` and `args == [server, kind, ...]`. The
    /// capability scope is `mcp <server> <kind>`.
    pub fn to_requested_action(&self) -> RequestedAction {
        let mut args: Vec<String> = vec![
            clamp_arg(self.server().to_string()),
            self.kind().to_string(),
        ];
        if let Self::CallTool { tool, .. } = self {
            args.push(clamp_arg(tool.clone()));
        }
        if let Self::ReadResource { uri, .. } = self {
            args.push(clamp_arg(uri.clone()));
        }
        RequestedAction::RunCommand {
            cmd: "mcp".into(),
            args,
        }
    }

    /// The capability glob that authorizes this request.
    pub fn required_capability(&self) -> String {
        format!("mcp {} {}", self.server(), self.kind())
    }

    /// Validate shape and bounds. Called before any spawn.
    pub fn validate(&self) -> Result<()> {
        let s = self.server();
        if s.is_empty() {
            return Err(anyhow!("request server is empty"));
        }
        if !is_valid_server_name(s) {
            return Err(anyhow!("request server '{s}' has invalid characters"));
        }
        match self {
            Self::ListTools { .. } | Self::ListResources { .. } => Ok(()),
            Self::ReadResource { uri, .. } => {
                if uri.is_empty() {
                    return Err(anyhow!("resource uri is empty"));
                }
                if uri.len() > MAX_URI_LEN {
                    return Err(anyhow!("resource uri exceeds {MAX_URI_LEN} bytes"));
                }
                if uri.chars().any(char::is_control) {
                    return Err(anyhow!("resource uri contains control characters"));
                }
                Ok(())
            }
            Self::CallTool { tool, args, .. } => {
                if tool.is_empty() {
                    return Err(anyhow!("tool name is empty"));
                }
                if tool.len() > MAX_TOOL_NAME_LEN {
                    return Err(anyhow!("tool name exceeds {MAX_TOOL_NAME_LEN} bytes"));
                }
                if tool.chars().any(char::is_control) {
                    return Err(anyhow!("tool name contains control characters"));
                }
                let serialized =
                    serde_json::to_string(args).map_err(|e| anyhow!("serialize args: {e}"))?;
                if serialized.len() > MAX_REQUEST_BYTES {
                    return Err(anyhow!("request args exceed {MAX_REQUEST_BYTES} bytes"));
                }
                Ok(())
            }
        }
    }

    /// A short label suitable for logs and audit.
    pub fn summary(&self) -> String {
        match self {
            Self::ListTools { server } => {
                format!("mcp:list_tools:{server}")
            }
            Self::ListResources { server } => {
                format!("mcp:list_resources:{server}")
            }
            Self::ReadResource { server, uri } => {
                format!(
                    "mcp:read_resource:{server}:{}",
                    truncate_string(uri.clone(), 64)
                )
            }
            Self::CallTool { server, tool, .. } => {
                format!(
                    "mcp:call_tool:{server}:{}",
                    truncate_string(tool.clone(), 64)
                )
            }
        }
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpCallOutcome {
    Ok,
    RefusedByPolicy,
    RefusedByKillSwitch,
    ServerError,
    Timeout,
    OversizedResponse,
    ProtocolError,
}

impl McpCallOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::RefusedByPolicy => "refused_by_policy",
            Self::RefusedByKillSwitch => "refused_by_kill_switch",
            Self::ServerError => "server_error",
            Self::Timeout => "timeout",
            Self::OversizedResponse => "oversized_response",
            Self::ProtocolError => "protocol_error",
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Ok)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct McpCallRecord {
    pub request: String,
    pub outcome: McpCallOutcome,
    pub at_unix: i64,
    pub elapsed_ms: u64,
    pub response_bytes: usize,
}

// ============================================================================
// GUARD
// ============================================================================

/// Wraps an MCP server registry and hardens every spawn and call.
///
/// The guard is `Send + Sync` when the caller's registries are. It
/// holds no subprocess handle itself: spawning is the caller's job.
/// This module only *prepares* the command and *authorizes* the
/// call.
#[derive(Debug)]
pub struct McpIsolationGuard {
    policy: McpIsolationPolicy,
    servers: BTreeMap<String, McpServerSpec>,
    records: Vec<McpCallRecord>,
    call_count: u64,
    refusal_count: u64,
}

impl McpIsolationGuard {
    pub fn new(policy: McpIsolationPolicy) -> Result<Self> {
        policy.validate()?;
        Ok(Self {
            policy,
            servers: BTreeMap::new(),
            records: Vec::new(),
            call_count: 0,
            refusal_count: 0,
        })
    }

    pub fn policy(&self) -> &McpIsolationPolicy {
        &self.policy
    }

    pub fn server(&self, name: &str) -> Option<&McpServerSpec> {
        self.servers.get(name)
    }

    pub fn server_count(&self) -> usize {
        self.servers.len()
    }

    pub fn call_count(&self) -> u64 {
        self.call_count
    }

    pub fn refusal_count(&self) -> u64 {
        self.refusal_count
    }

    /// Register a server. The server's `cwd` must be a descendant of
    /// the policy's workspace root.
    pub fn register_server(&mut self, spec: McpServerSpec) -> Result<()> {
        // Kill switch: registration is a mutation of the guard's
        // internal state. Refuse when the switch is engaged.
        crate::kill_switch::check()?;

        spec.validate()?;
        if self.servers.len() >= MAX_SERVERS && !self.servers.contains_key(&spec.name) {
            return Err(anyhow!("server registry exceeds {MAX_SERVERS} entries"));
        }
        let canon_root = self
            .policy
            .workspace_root
            .canonicalize()
            .unwrap_or_else(|_| self.policy.workspace_root.clone());

        // The cwd must be a descendant of the workspace root.
        // We canonicalize the nearest existing ancestor to survive
        // a cwd that does not yet exist.
        let canon_cwd = canonicalize_nearest(&spec.cwd);
        if !canon_cwd.starts_with(&canon_root) {
            return Err(anyhow!(
                "server '{}' cwd '{}' escapes workspace root '{}'",
                spec.name,
                canon_cwd.display(),
                canon_root.display()
            ));
        }

        self.servers.insert(spec.name.clone(), spec);
        Ok(())
    }

    pub fn unregister_server(&mut self, name: &str) -> bool {
        self.servers.remove(name).is_some()
    }

    /// Prepare a hardened `tokio::process::Command` for a registered
    /// server. This is the *only* place that a caller should build an
    /// MCP subprocess command.
    ///
    /// Contract:
    ///   * The environment is cleared and rebuilt from the
    ///     allowlist plus the server's overrides.
    ///   * Forbidden variables are stripped even if a caller tried
    ///     to re-add them.
    ///   * The working directory is set.
    ///   * stdio is redirected per the policy.
    ///   * `kill_on_drop` is on.
    pub fn build_command(&self, server_name: &str) -> Result<Command> {
        // Kill switch: refuse to prepare a spawn.
        crate::kill_switch::check()?;

        let spec = self
            .servers
            .get(server_name)
            .ok_or_else(|| anyhow!("server '{server_name}' is not registered"))?;

        let mut cmd = crate::childproc::cmd_async(&spec.program);
        cmd.args(&spec.args)
            .current_dir(&spec.cwd)
            .kill_on_drop(true);

        // Environment: clear and rebuild from allowlist.
        cmd.env_clear();
        for &name in MCP_KEPT_ENV {
            if let Ok(v) = std::env::var(name) {
                cmd.env(name, v);
            }
        }
        // Apply overrides, skipping forbidden keys.
        for (k, v) in &spec.env_overrides {
            if FORBIDDEN_ENV.iter().any(|f| f.eq_ignore_ascii_case(k)) {
                warn!(
                    "mcp: refusing to set forbidden env '{}' on server '{}'",
                    k, spec.name
                );
                continue;
            }
            cmd.env(k, v);
        }

        // stdio.
        if self.policy.redirect_stdio {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
        }

        // Defensive: remove every forbidden variable that might have
        // snuck in through the parent's environment via a caller
        // who set it *before* this call. `env_clear` above already
        // removed them, but we add an explicit `env_remove` for each
        // so a future refactor that forgets `env_clear` still
        // fails closed.
        for &name in FORBIDDEN_ENV {
            cmd.env_remove(name);
        }

        Ok(cmd)
    }

    /// Authorize an MCP request. Returns the `RequestedAction` that
    /// the caller must present to the `AuthorizedExecutor`.
    pub fn authorize_request(&self, req: &McpRequest) -> Result<RequestedAction> {
        // Kill switch.
        crate::kill_switch::check()?;

        req.validate()?;
        if !self.servers.contains_key(req.server()) {
            return Err(anyhow!("mcp: server '{}' is not registered", req.server()));
        }
        Ok(req.to_requested_action())
    }

    /// Record the outcome of a call. Bounded by `MAX_RECORDS`.
    pub fn record_call(
        &mut self,
        req: &McpRequest,
        outcome: McpCallOutcome,
        response_bytes: usize,
        elapsed: Duration,
    ) {
        const MAX_RECORDS: usize = 4_096;
        self.call_count = self.call_count.saturating_add(1);
        if !outcome.is_success() {
            self.refusal_count = self.refusal_count.saturating_add(1);
        }
        if self.records.len() >= MAX_RECORDS {
            // Drop the oldest half in one move; avoids O(n²).
            let drop_n = self.records.len() / 2;
            self.records.drain(..drop_n);
        }
        self.records.push(McpCallRecord {
            request: truncate_string(req.summary(), 256),
            outcome,
            at_unix: now_unix(),
            elapsed_ms: u64::try_from(elapsed.as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
            response_bytes,
        });
    }

    pub fn recent_records(&self, limit: usize) -> Vec<&McpCallRecord> {
        let n = self.records.len().min(limit);
        let start = self.records.len().saturating_sub(n);
        self.records[start..].iter().collect()
    }

    pub fn snapshot(&self) -> McpIsolationSnapshot {
        let mut by_outcome: BTreeMap<&'static str, u64> = BTreeMap::new();
        for r in &self.records {
            *by_outcome.entry(r.outcome.label()).or_insert(0) += 1;
        }
        McpIsolationSnapshot {
            schema: SCHEMA_VERSION,
            servers_registered: self.servers.len(),
            calls_total: self.call_count,
            refusals_total: self.refusal_count,
            records: self.records.len(),
            by_outcome,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "mcp isolation: {} server(s), {} call(s), {} refusal(s)\n",
            self.servers.len(),
            self.call_count,
            self.refusal_count,
        ));
        out.push_str(&format!("  policy: {}\n", self.policy.summary()));
        let mut names: Vec<&String> = self.servers.keys().collect();
        names.sort();
        for n in names {
            if let Some(s) = self.servers.get(n) {
                out.push_str(&format!(
                    "  - {} → {} ({} arg(s), cwd={})\n",
                    s.name,
                    s.program.display(),
                    s.args.len(),
                    s.cwd.display(),
                ));
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct McpIsolationSnapshot {
    pub schema: u32,
    pub servers_registered: usize,
    pub calls_total: u64,
    pub refusals_total: u64,
    pub records: usize,
    pub by_outcome: BTreeMap<&'static str, u64>,
}

// ============================================================================
// AUDIT
// ============================================================================

/// A structured audit of a `McpServerSpec`. Used by `milo doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct McpServerAudit {
    pub name: String,
    pub program_absolute: bool,
    pub program_exists: bool,
    pub cwd_inside_workspace: bool,
    pub argv_bounded: bool,
    pub no_shell_tokens: bool,
    pub env_clean: bool,
    pub forbidden_env_found: Vec<String>,
    pub passed: bool,
}

impl McpServerAudit {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "mcp server '{}': {}\n",
            self.name,
            if self.passed { "PASS" } else { "FAIL" }
        ));
        out.push_str(&format!(
            "  program_absolute={} program_exists={}\n",
            self.program_absolute, self.program_exists
        ));
        out.push_str(&format!(
            "  cwd_inside_workspace={} argv_bounded={} no_shell_tokens={}\n",
            self.cwd_inside_workspace, self.argv_bounded, self.no_shell_tokens
        ));
        out.push_str(&format!("  env_clean={}\n", self.env_clean));
        if !self.forbidden_env_found.is_empty() {
            out.push_str(&format!(
                "  forbidden env: {}\n",
                self.forbidden_env_found.join(", ")
            ));
        }
        out
    }
}

pub fn audit_server(spec: &McpServerSpec, policy: &McpIsolationPolicy) -> McpServerAudit {
    let program_absolute = spec.program.is_absolute();
    let program_exists = spec.program.exists();
    let canon_root = policy
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| policy.workspace_root.clone());
    let canon_cwd = canonicalize_nearest(&spec.cwd);
    let cwd_inside_workspace = canon_cwd.starts_with(&canon_root);
    let argv_bounded = spec.args.len() <= MAX_ARGV_TOKENS
        && spec.args.iter().all(|a| a.len() <= MAX_ARGV_TOKEN_LEN);
    let no_shell_tokens = spec.args.iter().all(|a| !contains_shell_metachar(a));
    let mut forbidden_env_found: Vec<String> = Vec::new();
    for k in spec.env_overrides.keys() {
        if FORBIDDEN_ENV.iter().any(|f| f.eq_ignore_ascii_case(k)) {
            forbidden_env_found.push(k.clone());
        }
    }
    let env_clean = forbidden_env_found.is_empty();
    let passed = program_absolute
        && program_exists
        && cwd_inside_workspace
        && argv_bounded
        && no_shell_tokens
        && env_clean;

    McpServerAudit {
        name: spec.name.clone(),
        program_absolute,
        program_exists,
        cwd_inside_workspace,
        argv_bounded,
        no_shell_tokens,
        env_clean,
        forbidden_env_found,
        passed,
    }
}

fn contains_shell_metachar(s: &str) -> bool {
    // The spawn is argv-based and never goes through a shell. But a
    // *server* may pass its argv to a shell internally. We treat
    // shell metacharacters as a hardening smell.
    for c in s.chars() {
        if matches!(c, ';' | '|' | '&' | '$' | '`' | '\n' | '\r' | '<' | '>') {
            return true;
        }
    }
    false
}

// ============================================================================
// HELPERS
// ============================================================================

fn canonicalize_nearest(p: &Path) -> PathBuf {
    let mut cur = p.to_path_buf();
    loop {
        if let Ok(c) = cur.canonicalize() {
            return c;
        }
        match cur.parent() {
            Some(parent) => cur = parent.to_path_buf(),
            None => return p.to_path_buf(),
        }
    }
}

fn clamp_arg(mut s: String) -> String {
    if s.len() <= MAX_ARGV_TOKEN_LEN {
        return s;
    }
    let mut cut = MAX_ARGV_TOKEN_LEN;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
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
// CAPABILITY HELPERS
// ============================================================================

/// The canonical capability set for an MCP server that only lists
/// tools and resources and reads resources.
pub fn read_only_capabilities(server: &str) -> Vec<Capability> {
    vec![
        Capability::run_command(format!("mcp {server} list_tools")),
        Capability::run_command(format!("mcp {server} list_resources")),
        Capability::run_command(format!("mcp {server} read_resource *")),
    ]
}

/// The canonical capability set for a server that also calls tools.
pub fn call_capabilities(server: &str) -> Vec<Capability> {
    let mut caps = read_only_capabilities(server);
    caps.push(Capability::run_command(format!("mcp {server} call_tool *")));
    caps
}

// Suppress unused-import warning.
#[allow(dead_code)]
fn _keep(_: Instant) {}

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

    fn mk_policy(root: &Path) -> McpIsolationPolicy {
        McpIsolationPolicy::strict(root)
    }

    fn mk_spec(name: &str, root: &Path) -> McpServerSpec {
        McpServerSpec::new(name, "/bin/echo", root.join("srv"))
    }

    // ---------------------------------------------------------------
    // Policy
    // ---------------------------------------------------------------

    #[test]
    fn policy_default_is_strict() {
        let p = McpIsolationPolicy::default();
        assert!(p.require_sandbox);
        assert!(!p.allow_network);
        assert!(p.validate().is_ok());
    }

    #[test]
    fn policy_rejects_bad_timeout() {
        let p = McpIsolationPolicy::default().with_call_timeout(0);
        assert!(p.validate().is_err());
    }

    #[test]
    fn policy_summary() {
        let p = McpIsolationPolicy::default();
        let s = p.summary();
        assert!(s.contains("sandbox=true"));
        assert!(s.contains("network=false"));
    }

    // ---------------------------------------------------------------
    // Server spec
    // ---------------------------------------------------------------

    #[test]
    fn server_spec_validates() {
        let dir = tempdir().unwrap();
        let s = mk_spec("test", dir.path());
        assert!(s.validate().is_ok());
    }

    #[test]
    fn server_spec_rejects_bad_name() {
        let dir = tempdir().unwrap();
        let mut s = mk_spec("test", dir.path());
        s.name = "bad name".into();
        assert!(s.validate().is_err());
    }

    #[test]
    fn server_spec_rejects_nul_arg() {
        let dir = tempdir().unwrap();
        let s = mk_spec("test", dir.path()).with_arg("a\0b");
        assert!(s.validate().is_err());
    }

    #[test]
    fn server_spec_drops_forbidden_env() {
        let dir = tempdir().unwrap();
        let s = mk_spec("test", dir.path())
            .with_env("LD_PRELOAD", "/tmp/evil.so")
            .with_env("SAFE", "value");
        // LD_PRELOAD silently dropped.
        assert!(!s.env_overrides.contains_key("LD_PRELOAD"));
        assert!(s.env_overrides.contains_key("SAFE"));
    }

    #[test]
    fn server_spec_bounds_args() {
        let dir = tempdir().unwrap();
        let mut s = mk_spec("test", dir.path());
        for i in 0..(MAX_ARGV_TOKENS + 100) {
            s = s.with_arg(format!("a{i}"));
        }
        assert!(s.args.len() <= MAX_ARGV_TOKENS);
    }

    // ---------------------------------------------------------------
    // Request
    // ---------------------------------------------------------------

    #[test]
    fn request_validate_call_tool() {
        let r = McpRequest::CallTool {
            server: "srv".into(),
            tool: "read".into(),
            args: serde_json::json!({"path": "a"}),
        };
        assert!(r.validate().is_ok());
    }

    #[test]
    fn request_rejects_empty_tool() {
        let r = McpRequest::CallTool {
            server: "srv".into(),
            tool: "".into(),
            args: serde_json::Value::Null,
        };
        assert!(r.validate().is_err());
    }

    #[test]
    fn request_rejects_bad_server() {
        let r = McpRequest::ListTools {
            server: "bad name".into(),
        };
        assert!(r.validate().is_err());
    }

    #[test]
    fn request_to_action() {
        let r = McpRequest::CallTool {
            server: "srv".into(),
            tool: "read".into(),
            args: serde_json::Value::Null,
        };
        let a = r.to_requested_action();
        match a {
            RequestedAction::RunCommand { cmd, args } => {
                assert_eq!(cmd, "mcp");
                assert_eq!(args, vec!["srv", "call_tool", "read"]);
            }
            _ => panic!("wrong action"),
        }
    }

    #[test]
    fn request_summary_is_short() {
        let r = McpRequest::CallTool {
            server: "srv".into(),
            tool: "read".into(),
            args: serde_json::Value::Null,
        };
        let s = r.summary();
        assert!(s.contains("mcp:call_tool:srv"));
    }

    // ---------------------------------------------------------------
    // Guard: registration
    // ---------------------------------------------------------------

    #[test]
    fn guard_registers_valid_server() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        let spec = mk_spec("test", dir.path());
        assert!(guard.register_server(spec).is_ok());
        assert_eq!(guard.server_count(), 1);
    }

    #[test]
    fn guard_rejects_server_outside_workspace() {
        let _g = crate::kill_switch::test_guard();
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(root.path())).unwrap();
        let spec = McpServerSpec::new("test", "/bin/echo", outside.path());
        assert!(guard.register_server(spec).is_err());
    }

    #[test]
    fn guard_bounded_server_registry() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        for i in 0..(MAX_SERVERS + 10) {
            let spec = McpServerSpec::new(
                format!("srv{i}"),
                "/bin/echo",
                dir.path().join(format!("srv{i}")),
            );
            let _ = guard.register_server(spec);
        }
        assert!(guard.server_count() <= MAX_SERVERS);
    }

    #[test]
    fn guard_unregister() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("test", dir.path())).unwrap();
        assert!(guard.unregister_server("test"));
        assert_eq!(guard.server_count(), 0);
    }

    // ---------------------------------------------------------------
    // Guard: build_command
    // ---------------------------------------------------------------

    #[test]
    fn guard_build_command_hardens_env() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("test", dir.path())).unwrap();

        std::env::set_var("LD_PRELOAD", "/tmp/evil.so");
        let cmd = guard.build_command("test").unwrap();
        std::env::remove_var("LD_PRELOAD");

        let std_cmd = cmd.as_std();
        // Every env var in the command must be either in the
        // allowlist or an explicit override.
        let mut allowed: BTreeSet<&str> = MCP_KEPT_ENV.iter().copied().collect();
        allowed.insert("PATH");
        for (k, _) in std_cmd.get_envs() {
            let ks = k.to_string_lossy();
            assert!(allowed.contains(ks.as_ref()), "unexpected env var: {ks}");
        }
    }

    #[test]
    fn guard_build_command_requires_registration() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        assert!(guard.build_command("missing").is_err());
    }

    #[test]
    fn guard_build_command_killed_by_switch() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("test", dir.path())).unwrap();
        crate::kill_switch::engage_hard("test");
        assert!(guard.build_command("test").is_err());
    }

    // ---------------------------------------------------------------
    // Guard: authorize
    // ---------------------------------------------------------------

    #[test]
    fn guard_authorizes_registered_request() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("test", dir.path())).unwrap();
        let req = McpRequest::ListTools {
            server: "test".into(),
        };
        assert!(guard.authorize_request(&req).is_ok());
    }

    #[test]
    fn guard_refuses_unregistered_request() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        let req = McpRequest::ListTools {
            server: "missing".into(),
        };
        assert!(guard.authorize_request(&req).is_err());
    }

    #[test]
    fn guard_authorize_killed_by_switch() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("test", dir.path())).unwrap();
        crate::kill_switch::engage_soft("test");
        let req = McpRequest::ListTools {
            server: "test".into(),
        };
        assert!(guard.authorize_request(&req).is_err());
    }

    // ---------------------------------------------------------------
    // Guard: records
    // ---------------------------------------------------------------

    #[test]
    fn guard_records_calls() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("test", dir.path())).unwrap();
        let req = McpRequest::ListTools {
            server: "test".into(),
        };
        guard.record_call(&req, McpCallOutcome::Ok, 100, Duration::from_millis(5));
        guard.record_call(
            &req,
            McpCallOutcome::ServerError,
            0,
            Duration::from_millis(1),
        );
        assert_eq!(guard.call_count(), 2);
        assert_eq!(guard.refusal_count(), 1);
        let recent = guard.recent_records(10);
        assert_eq!(recent.len(), 2);
    }

    #[test]
    fn guard_records_are_bounded() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        let req = McpRequest::ListTools {
            server: "test".into(),
        };
        for _ in 0..10_000 {
            guard.record_call(&req, McpCallOutcome::Ok, 0, Duration::ZERO);
        }
        assert!(guard.records.len() <= 4_096);
    }

    #[test]
    fn guard_snapshot_is_consistent() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("test", dir.path())).unwrap();
        let req = McpRequest::ListTools {
            server: "test".into(),
        };
        guard.record_call(&req, McpCallOutcome::Ok, 100, Duration::ZERO);
        let s = guard.snapshot();
        assert_eq!(s.servers_registered, 1);
        assert_eq!(s.calls_total, 1);
        assert_eq!(s.refusals_total, 0);
    }

    #[test]
    fn guard_render() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("srv", dir.path())).unwrap();
        let s = guard.render();
        assert!(s.contains("mcp isolation"));
        assert!(s.contains("srv"));
    }

    // ---------------------------------------------------------------
    // Audit
    // ---------------------------------------------------------------

    #[test]
    fn audit_passes_for_clean_spec() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("fake"), "").unwrap();
        let spec = McpServerSpec::new("test", dir.path().join("fake"), dir.path());
        let policy = mk_policy(dir.path());
        let audit = audit_server(&spec, &policy);
        assert!(audit.program_absolute);
        assert!(audit.env_clean);
    }

    #[test]
    fn audit_detects_shell_tokens() {
        let dir = tempdir().unwrap();
        let spec = McpServerSpec::new("test", "/bin/echo", dir.path()).with_arg("echo; rm -rf /");
        let policy = mk_policy(dir.path());
        let audit = audit_server(&spec, &policy);
        assert!(!audit.no_shell_tokens);
    }

    #[test]
    fn audit_detects_outside_workspace() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let spec = McpServerSpec::new("test", "/bin/echo", outside.path());
        let policy = mk_policy(root.path());
        let audit = audit_server(&spec, &policy);
        assert!(!audit.cwd_inside_workspace);
    }

    #[test]
    fn audit_render() {
        let dir = tempdir().unwrap();
        let spec = mk_spec("test", dir.path());
        let policy = mk_policy(dir.path());
        let audit = audit_server(&spec, &policy);
        let s = audit.render();
        assert!(s.contains("mcp server"));
    }

    // ---------------------------------------------------------------
    // Capability helpers
    // ---------------------------------------------------------------

    #[test]
    fn read_only_capabilities_returns_three_capabilities() {
        let caps = read_only_capabilities("srv");
        assert_eq!(caps.len(), 3);
    }

    #[test]
    fn call_capabilities_extend_read_only() {
        let caps = call_capabilities("srv");
        assert_eq!(caps.len(), 4);
    }

    // ---------------------------------------------------------------
    // Determinism
    // ---------------------------------------------------------------

    #[test]
    fn authorization_is_deterministic() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mut guard = McpIsolationGuard::new(mk_policy(dir.path())).unwrap();
        guard.register_server(mk_spec("test", dir.path())).unwrap();
        let req = McpRequest::CallTool {
            server: "test".into(),
            tool: "read".into(),
            args: serde_json::json!({"x": 1}),
        };
        let a = guard.authorize_request(&req).unwrap();
        let b = guard.authorize_request(&req).unwrap();
        assert_eq!(a, b);
    }
}
