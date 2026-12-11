// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Capability Set — Phase 1, Tier F.
//
// The capability set is the agent's *declared* permission boundary.
// It is checked before the execution ticket layer: a tool call must
// satisfy both the capability set (this module) and the ticket scope
// (`execution_ticket.rs`) before it is allowed to run.
//
// The two layers serve different purposes:
//
//   * The capability set declares what the agent is allowed to do at
//     all. It is set by the caller and rarely changes.
//
//   * The execution ticket scopes a single action or a single plan
//     step. It is issued per operation and expires.
//
// The capability set is the primary boundary. A misconfigured ticket
// cannot widen the capability set. A widened capability set cannot
// widen a ticket. Both must be satisfied.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `permits` is a pure function of `(self, call)`. It never
//      mutates the set and never reads external state.
//   6. `permits` is fail-closed. Any error, any ambiguity, any
//      missing capability → `Denied`.
//   7. The `Denied` value always carries a machine-readable
//      `Requirement` and a human-readable `reason`.
//   8. A capability set is either *permissive* (allows everything,
//      for tests and local-only runs) or *closed* (allows only what
//      is explicitly declared). There is no middle ground.
//   9. The set is `Clone`, `Send + Sync`. Cloning produces an
//      independent snapshot.
//  10. Every bound is a named constant. There are no magic numbers.
//  11. `Requirement` implements `Display` so the caller can format it
//      into a user-facing message.
//  12. The set is constructed via a builder. Direct struct
//      construction is not exposed.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::tools::ToolCall;

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of glob patterns in a single allowlist.
pub const MAX_PATTERNS: usize = 512;

/// Maximum bytes of a glob pattern.
pub const MAX_PATTERN_BYTES: usize = 512;

/// Maximum bytes of a path stored in the set.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a command name.
pub const MAX_COMMAND_BYTES: usize = 256;

/// Maximum bytes of a command argument.
pub const MAX_ARG_BYTES: usize = 2_048;

/// Maximum number of arguments allowed in a single command.
pub const MAX_ARGS: usize = 256;

/// Maximum bytes of a label (used in `Requirement`).
pub const MAX_LABEL_BYTES: usize = 128;

/// Maximum bytes of a reason.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Maximum bytes of a rendered set.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

// ============================================================================
// REQUIREMENT
// ============================================================================

/// The machine-readable requirement that was not satisfied.
///
/// The caller uses this to construct a user-facing message. The
/// `Display` implementation produces a short label suitable for
/// embedding in `AgentEvent::CapabilityDenied { requirement }`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Requirement {
    /// The set allows no tool calls at all.
    NoTools,
    /// The set does not allow `read_file` for the given path.
    ReadFile { path: String },
    /// The set does not allow `write_file` for the given path.
    WriteFile { path: String },
    /// The set does not allow `delete_file` for the given path.
    DeleteFile { path: String },
    /// The set does not allow `edit_symbol` for the given path.
    EditSymbol { path: String },
    /// The set does not allow `add_after_symbol` for the given path.
    AddAfterSymbol { path: String },
    /// The set does not allow `delete_symbol` for the given path.
    DeleteSymbol { path: String },
    /// The set does not allow `rename_identifier` for the given path.
    RenameIdentifier { path: String },
    /// The set does not allow any command execution.
    RunCommand,
    /// The set allows command execution but not the given command.
    RunCommandSpecific { command: String },
    /// The set does not allow running tests.
    RunTest,
    /// The set does not allow git read operations.
    GitRead,
    /// The set does not allow git mutations (stage / commit / branch).
    GitMutation,
    /// The set does not allow memory writes.
    MemoryWrite,
    /// The set does not allow a specific internal operation.
    Custom { label: String },
}

impl Requirement {
    /// Full label including the path/command detail. `Display` uses
    /// this; `short_kind` is the bare kind for grouping.
    pub fn label(&self) -> String {
        match self {
            Self::NoTools => "no_tools".into(),
            Self::ReadFile { path } => {
                format!(
                    "read_file:{}",
                    truncate_string(path.clone(), MAX_LABEL_BYTES)
                )
            }
            Self::WriteFile { path } => {
                format!(
                    "write_file:{}",
                    truncate_string(path.clone(), MAX_LABEL_BYTES)
                )
            }
            Self::DeleteFile { path } => {
                format!(
                    "delete_file:{}",
                    truncate_string(path.clone(), MAX_LABEL_BYTES)
                )
            }
            Self::EditSymbol { path } => {
                format!(
                    "edit_symbol:{}",
                    truncate_string(path.clone(), MAX_LABEL_BYTES)
                )
            }
            Self::AddAfterSymbol { path } => {
                format!(
                    "add_after_symbol:{}",
                    truncate_string(path.clone(), MAX_LABEL_BYTES)
                )
            }
            Self::DeleteSymbol { path } => {
                format!(
                    "delete_symbol:{}",
                    truncate_string(path.clone(), MAX_LABEL_BYTES)
                )
            }
            Self::RenameIdentifier { path } => {
                format!(
                    "rename_identifier:{}",
                    truncate_string(path.clone(), MAX_LABEL_BYTES)
                )
            }
            Self::RunCommand => "run_command".into(),
            Self::RunCommandSpecific { command } => {
                format!(
                    "run_command:{}",
                    truncate_string(command.clone(), MAX_COMMAND_BYTES)
                )
            }
            Self::RunTest => "run_test".into(),
            Self::GitRead => "git_read".into(),
            Self::GitMutation => "git_mutation".into(),
            Self::MemoryWrite => "memory_write".into(),
            Self::Custom { label } => {
                format!("custom:{}", truncate_string(label.clone(), MAX_LABEL_BYTES))
            }
        }
    }

    /// The short kind label, without any path or command suffix.
    pub fn short_kind(&self) -> &'static str {
        match self {
            Self::NoTools => "no_tools",
            Self::ReadFile { .. } => "read_file",
            Self::WriteFile { .. } => "write_file",
            Self::DeleteFile { .. } => "delete_file",
            Self::EditSymbol { .. } => "edit_symbol",
            Self::AddAfterSymbol { .. } => "add_after_symbol",
            Self::DeleteSymbol { .. } => "delete_symbol",
            Self::RenameIdentifier { .. } => "rename_identifier",
            Self::RunCommand | Self::RunCommandSpecific { .. } => "run_command",
            Self::RunTest => "run_test",
            Self::GitRead => "git_read",
            Self::GitMutation => "git_mutation",
            Self::MemoryWrite => "memory_write",
            Self::Custom { .. } => "custom",
        }
    }
}

impl fmt::Display for Requirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.label())
    }
}

// ============================================================================
// DENIED
// ============================================================================

/// The structured refusal produced by `CapabilitySet::permits`.
///
/// The caller reads `requirement` (machine-readable) and `reason`
/// (human-readable) to construct a user-facing event. Both fields are
/// bounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Denied {
    pub requirement: Requirement,
    pub reason: String,
    /// The tool call kind that was refused.
    pub tool: String,
}

impl Denied {
    pub fn new(
        requirement: Requirement,
        tool: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            requirement,
            reason: truncate_string(reason.into(), MAX_REASON_BYTES),
            tool: truncate_string(tool.into(), MAX_COMMAND_BYTES),
        }
    }

    pub fn render(&self) -> String {
        format!(
            "capability denied: {} (tool={}): {}",
            self.requirement, self.tool, self.reason,
        )
    }
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.render())
    }
}

impl std::error::Error for Denied {}

// ============================================================================
// GLOB MATCHING (subset, for path allowlists)
// ============================================================================

/// Match a glob pattern against a forward-slash path.
///
/// Semantics:
///   * `*` matches zero or more characters except `/`,
///   * `?` matches exactly one character except `/`,
///   * `**` as a full segment matches zero or more full segments,
///   * everything else matches itself.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let t_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut budget: u32 = u32::try_from(MAX_PATTERN_BYTES).unwrap_or(u32::MAX) * 4;
    match_segments(&p_segs, 0, &t_segs, 0, &mut budget)
}

fn match_segments(p: &[&str], pi: usize, t: &[&str], ti: usize, budget: &mut u32) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget = budget.saturating_sub(1);

    if pi == p.len() {
        return ti == t.len();
    }
    if p[pi] == "**" {
        for k in ti..=t.len() {
            if match_segments(p, pi + 1, t, k, budget) {
                return true;
            }
        }
        return false;
    }
    if ti == t.len() {
        return false;
    }
    if !match_segment(p[pi], t[ti], budget) {
        return false;
    }
    match_segments(p, pi + 1, t, ti + 1, budget)
}

fn match_segment(pattern: &str, text: &str, budget: &mut u32) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    match_chars(&p, 0, &t, 0, budget)
}

fn match_chars(p: &[char], pi: usize, t: &[char], ti: usize, budget: &mut u32) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget = budget.saturating_sub(1);

    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            for k in ti..=t.len() {
                if match_chars(p, pi + 1, t, k, budget) {
                    return true;
                }
            }
            false
        }
        '?' => {
            if ti >= t.len() {
                return false;
            }
            match_chars(p, pi + 1, t, ti + 1, budget)
        }
        c => {
            if ti >= t.len() || t[ti] != c {
                return false;
            }
            match_chars(p, pi + 1, t, ti + 1, budget)
        }
    }
}

// ============================================================================
// PATH NORMALIZATION
// ============================================================================

/// Validate and normalize a relative path for use in an allowlist.
///
/// Rejects: empty, absolute, UNC, extended-length, drive-letter,
/// `..`-traversal, tilde-prefix, reserved Windows device names,
/// control characters.
///
/// ONE implementation, not two (roadmap §2.2 / P3): the canonical body
/// lives in `crate::execution_ticket` — the home named by that
/// module's design contract, by `threat_model.rs`, and by its
/// importers (`agent_wiring_v2.rs`, `escape_suite.rs`). This file
/// previously carried a near-identical second copy (own constant name,
/// own empty-path message); the capability layer and the ticket layer
/// must validate paths identically, so a private copy here was a
/// second policy waiting to drift. Re-export instead of
/// re-implementing.
pub use crate::execution_ticket::normalize_rel_path;

// ============================================================================
// COMMAND NORMALIZATION
// ============================================================================

/// Normalize a command line for allowlist matching. The result is
/// `cmd + " " + args.join(" ")`, whitespace-collapsed, and
/// length-bounded.
pub fn normalize_command(cmd: &str, args: &[String]) -> String {
    let cmd = truncate_string(cmd.trim().to_string(), MAX_COMMAND_BYTES);
    if args.is_empty() {
        return cmd;
    }
    let mut out = cmd;
    out.push(' ');
    for (i, a) in args.iter().take(MAX_ARGS).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&truncate_string(a.clone(), MAX_ARG_BYTES));
    }
    collapse_whitespace(&out, MAX_COMMAND_BYTES + MAX_ARG_BYTES * MAX_ARGS)
}

fn collapse_whitespace(s: &str, max: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max));
    let mut last_space = false;
    for ch in s.chars() {
        if out.len() >= max {
            break;
        }
        if ch.is_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
    }
    out
}

// ============================================================================
// CAPABILITY SET
// ============================================================================

/// The agent's declared permission boundary.
///
/// A set is constructed via the builder methods. When
/// `permissive == true`, every check passes and `permits` returns
/// `Ok(())`. When `permissive == false`, every check is against the
/// explicit allowlists.
#[derive(Debug, Clone)]
pub struct CapabilitySet {
    permissive: bool,
    read_globs: Vec<String>,
    write_globs: Vec<String>,
    delete_globs: Vec<String>,
    edit_symbol_globs: Vec<String>,
    add_after_symbol_globs: Vec<String>,
    delete_symbol_globs: Vec<String>,
    rename_identifier_globs: Vec<String>,
    allow_run_command: bool,
    command_globs: Vec<String>,
    allow_run_test: bool,
    allow_git_read: bool,
    allow_git_mutation: bool,
    allow_memory_write: bool,
    created_at_unix: i64,
}

impl CapabilitySet {
    // ------------------------------------------------------------------
    // CONSTRUCTION
    // ------------------------------------------------------------------

    /// An empty set: nothing is allowed.
    pub fn empty() -> Self {
        Self {
            permissive: false,
            read_globs: Vec::new(),
            write_globs: Vec::new(),
            delete_globs: Vec::new(),
            edit_symbol_globs: Vec::new(),
            add_after_symbol_globs: Vec::new(),
            delete_symbol_globs: Vec::new(),
            rename_identifier_globs: Vec::new(),
            allow_run_command: false,
            command_globs: Vec::new(),
            allow_run_test: false,
            allow_git_read: false,
            allow_git_mutation: false,
            allow_memory_write: false,
            created_at_unix: now_unix(),
        }
    }

    /// A permissive set: everything is allowed.
    ///
    /// Use this only for tests or for an explicitly local-only run.
    /// Do not use in a mission-gated pipeline.
    pub fn permissive() -> Self {
        let mut s = Self::empty();
        s.permissive = true;
        s
    }

    /// A read-only set: read, symbol queries, git read commands. No
    /// writes, no commands, no mutations.
    pub fn read_only() -> Self {
        let mut s = Self::empty();
        s.read_globs.push("**".into());
        s.edit_symbol_globs.clear();
        s.allow_git_read = true;
        s
    }

    /// The default posture for a mission-gated run: writes under
    /// `src/`, `tests/`, `docs/`, and the top-level manifest files;
    /// tests allowed; toolchain commands allowed; read-only git;
    /// memory writes allowed. Commit is *not* allowed.
    pub fn standard() -> Self {
        let mut s = Self::empty();
        s.read_globs.push("**".into());
        for g in &[
            "src/**",
            "lib/**",
            "tests/**",
            "test/**",
            "benches/**",
            "examples/**",
            "docs/**",
            "doc/**",
            "crates/**",
            "apps/**",
            "packages/**",
            "cmd/**",
            "internal/**",
            "pkg/**",
            "Cargo.toml",
            "Cargo.lock",
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
            "tsconfig.json",
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "requirements.txt",
            "go.mod",
            "go.sum",
            "Makefile",
            "justfile",
            "README.md",
            "CHANGELOG.md",
            "LICENSE",
            "LICENSE.md",
        ] {
            s.write_globs.push((*g).into());
            s.edit_symbol_globs.push((*g).into());
            s.add_after_symbol_globs.push((*g).into());
        }
        for g in &[
            "src/**",
            "lib/**",
            "tests/**",
            "benches/**",
            "examples/**",
            "docs/**",
        ] {
            s.delete_globs.push((*g).into());
            s.delete_symbol_globs.push((*g).into());
            s.rename_identifier_globs.push((*g).into());
        }
        s.allow_run_command = true;
        for c in &[
            "cargo *",
            "rustc *",
            "npm *",
            "yarn *",
            "pnpm *",
            "node *",
            "go *",
            "pytest *",
            "python -m pytest *",
            "python -m unittest *",
            "make *",
            "cmake *",
            "just *",
            "gradle *",
            "mvn *",
            "git status",
            "git diff *",
            "git log *",
            "git branch",
            "git rev-parse *",
            "git show *",
            "git blame *",
        ] {
            s.command_globs.push((*c).into());
        }
        s.allow_run_test = true;
        s.allow_git_read = true;
        s.allow_memory_write = true;
        s
    }

    /// The full posture: standard + commit + push on `milo/*` branches.
    pub fn full_mutation() -> Self {
        let mut s = Self::standard();
        s.allow_git_mutation = true;
        s.command_globs.push("git add *".into());
        s.command_globs.push("git commit *".into());
        s.command_globs.push("git checkout *".into());
        s.command_globs.push("git branch *".into());
        s.command_globs.push("git push *".into());
        s
    }

    // ------------------------------------------------------------------
    // BUILDERS
    // ------------------------------------------------------------------

    pub fn allow_read(mut self, glob: impl Into<String>) -> Self {
        if self.read_globs.len() < MAX_PATTERNS {
            let g = truncate_string(glob.into(), MAX_PATTERN_BYTES);
            if !g.is_empty() && !self.read_globs.iter().any(|x| x == &g) {
                self.read_globs.push(g);
            }
        }
        self
    }

    pub fn allow_write(mut self, glob: impl Into<String>) -> Self {
        if self.write_globs.len() < MAX_PATTERNS {
            let g = truncate_string(glob.into(), MAX_PATTERN_BYTES);
            if !g.is_empty() && !self.write_globs.iter().any(|x| x == &g) {
                self.write_globs.push(g);
            }
        }
        self
    }

    pub fn allow_delete(mut self, glob: impl Into<String>) -> Self {
        if self.delete_globs.len() < MAX_PATTERNS {
            let g = truncate_string(glob.into(), MAX_PATTERN_BYTES);
            if !g.is_empty() && !self.delete_globs.iter().any(|x| x == &g) {
                self.delete_globs.push(g);
            }
        }
        self
    }

    pub fn allow_edit_symbol(mut self, glob: impl Into<String>) -> Self {
        if self.edit_symbol_globs.len() < MAX_PATTERNS {
            let g = truncate_string(glob.into(), MAX_PATTERN_BYTES);
            if !g.is_empty() && !self.edit_symbol_globs.iter().any(|x| x == &g) {
                self.edit_symbol_globs.push(g);
            }
        }
        self
    }

    pub fn allow_command(mut self, glob: impl Into<String>) -> Self {
        if self.command_globs.len() < MAX_PATTERNS {
            let g = truncate_string(glob.into(), MAX_PATTERN_BYTES);
            if !g.is_empty() && !self.command_globs.iter().any(|x| x == &g) {
                self.command_globs.push(g);
            }
        }
        self
    }

    pub fn with_run_test(mut self, on: bool) -> Self {
        self.allow_run_test = on;
        self
    }

    pub fn with_git_read(mut self, on: bool) -> Self {
        self.allow_git_read = on;
        self
    }

    pub fn with_git_mutation(mut self, on: bool) -> Self {
        self.allow_git_mutation = on;
        self
    }

    pub fn with_memory_write(mut self, on: bool) -> Self {
        self.allow_memory_write = on;
        self
    }

    pub fn with_permissive(mut self, on: bool) -> Self {
        self.permissive = on;
        self
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub fn is_permissive(&self) -> bool {
        self.permissive
    }

    pub fn created_at_unix(&self) -> i64 {
        self.created_at_unix
    }

    pub fn pattern_counts(&self) -> PatternCounts {
        PatternCounts {
            read: self.read_globs.len(),
            write: self.write_globs.len(),
            delete: self.delete_globs.len(),
            edit_symbol: self.edit_symbol_globs.len(),
            add_after_symbol: self.add_after_symbol_globs.len(),
            delete_symbol: self.delete_symbol_globs.len(),
            rename_identifier: self.rename_identifier_globs.len(),
            command: self.command_globs.len(),
        }
    }

    pub fn allows_read_path(&self, path: &str) -> bool {
        if self.permissive {
            return true;
        }
        match normalize_rel_path(path) {
            Ok(n) => self.read_globs.iter().any(|g| glob_match(g, &n)),
            Err(_) => false,
        }
    }

    pub fn allows_write_path(&self, path: &str) -> bool {
        if self.permissive {
            return true;
        }
        match normalize_rel_path(path) {
            Ok(n) => self.write_globs.iter().any(|g| glob_match(g, &n)),
            Err(_) => false,
        }
    }

    pub fn allows_delete_path(&self, path: &str) -> bool {
        if self.permissive {
            return true;
        }
        match normalize_rel_path(path) {
            Ok(n) => self.delete_globs.iter().any(|g| glob_match(g, &n)),
            Err(_) => false,
        }
    }

    pub fn allows_command_line(&self, cmd: &str, args: &[String]) -> bool {
        if self.permissive {
            return true;
        }
        if !self.allow_run_command {
            return false;
        }
        let full = normalize_command(cmd, args);
        self.command_globs.iter().any(|g| glob_match(g, &full))
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    /// Check whether the given tool call is permitted.
    ///
    /// Fail-closed:
    ///   * Every branch returns `Err(Denied)` on any ambiguity.
    ///   * A malformed path is a refusal, not a silent pass.
    ///   * A missing capability is a refusal.
    ///   * The `permissive` flag short-circuits to `Ok(())`.
    pub fn permits(&self, call: &ToolCall) -> Result<(), Denied> {
        // Permissive short-circuit.
        if self.permissive {
            return Ok(());
        }

        match call {
            ToolCall::ReadFile { path } => self.check_read(path, "read_file"),
            ToolCall::ListDir { .. } => self.check_metadata_only("list_dir"),
            ToolCall::Search { .. } => self.check_metadata_only("search"),
            ToolCall::GitStatus | ToolCall::GitDiff { .. } | ToolCall::GitLog { .. } => {
                self.check_git_read("git_read")
            }
            ToolCall::ListSymbols { .. } => self.check_metadata_only("list_symbols"),
            ToolCall::ImpactOf { .. } => self.check_metadata_only("impact_of"),
            ToolCall::WhoCalls { .. } => self.check_metadata_only("who_calls"),
            ToolCall::WriteFile { path, .. } => self.check_write(path, "write_file"),
            ToolCall::EditSymbol { path, .. } => {
                self.check_write_kind(path, "edit_symbol", &self.edit_symbol_globs)
            }
            ToolCall::AddAfterSymbol { path, .. } => {
                self.check_write_kind(path, "add_after_symbol", &self.add_after_symbol_globs)
            }
            ToolCall::DeleteSymbol { path, .. } => {
                self.check_write_kind(path, "delete_symbol", &self.delete_symbol_globs)
            }
            ToolCall::RenameIdentifier { path, .. } => {
                self.check_write_kind(path, "rename_identifier", &self.rename_identifier_globs)
            }
            ToolCall::GitStage { .. }
            | ToolCall::GitCommit { .. }
            | ToolCall::GitBranchCreate { .. }
            | ToolCall::GitBranchCheckout { .. }
            | ToolCall::GitReset { .. } => self.check_git_mutation("git_mutation"),
            ToolCall::RunTest { .. } => self.check_run_test(),
            ToolCall::RunCommand { cmd, args } => self.check_run_command(cmd, args),
            ToolCall::MemoryWrite { .. } => self.check_memory_write(),
            ToolCall::UpdateTasks { .. } => self.check_metadata_only("update_tasks"),
        }
    }

    // ------------------------------------------------------------------
    // CHECKS
    // ------------------------------------------------------------------

    fn check_read(&self, path: &str, tool: &str) -> Result<(), Denied> {
        if self.read_globs.is_empty() {
            return Err(Denied::new(
                Requirement::ReadFile {
                    path: truncate_string(path.to_string(), MAX_PATH_BYTES),
                },
                tool,
                "the capability set allows no file reads",
            ));
        }
        match normalize_rel_path(path) {
            Ok(n) => {
                if self.read_globs.iter().any(|g| glob_match(g, &n)) {
                    Ok(())
                } else {
                    Err(Denied::new(
                        Requirement::ReadFile { path: n },
                        tool,
                        "path is not covered by any read allowlist pattern",
                    ))
                }
            }
            Err(e) => Err(Denied::new(
                Requirement::ReadFile {
                    path: truncate_string(path.to_string(), MAX_PATH_BYTES),
                },
                tool,
                format!("path is not valid: {e}"),
            )),
        }
    }

    fn check_write(&self, path: &str, tool: &str) -> Result<(), Denied> {
        if self.write_globs.is_empty() {
            return Err(Denied::new(
                Requirement::WriteFile {
                    path: truncate_string(path.to_string(), MAX_PATH_BYTES),
                },
                tool,
                "the capability set allows no file writes",
            ));
        }
        match normalize_rel_path(path) {
            Ok(n) => {
                if self.write_globs.iter().any(|g| glob_match(g, &n)) {
                    Ok(())
                } else {
                    Err(Denied::new(
                        Requirement::WriteFile { path: n },
                        tool,
                        "path is not covered by any write allowlist pattern",
                    ))
                }
            }
            Err(e) => Err(Denied::new(
                Requirement::WriteFile {
                    path: truncate_string(path.to_string(), MAX_PATH_BYTES),
                },
                tool,
                format!("path is not valid: {e}"),
            )),
        }
    }

    fn check_write_kind(&self, path: &str, tool: &str, globs: &[String]) -> Result<(), Denied> {
        if globs.is_empty() {
            return Err(Denied::new(
                Requirement::Custom { label: tool.into() },
                tool,
                format!("the capability set allows no {tool} operations"),
            ));
        }
        match normalize_rel_path(path) {
            Ok(n) => {
                if globs.iter().any(|g| glob_match(g, &n)) {
                    Ok(())
                } else {
                    Err(Denied::new(
                        Requirement::Custom { label: tool.into() },
                        tool,
                        "path is not covered by any allowlist pattern for this operation",
                    ))
                }
            }
            Err(e) => Err(Denied::new(
                Requirement::Custom { label: tool.into() },
                tool,
                format!("path is not valid: {e}"),
            )),
        }
    }

    fn check_metadata_only(&self, tool: &str) -> Result<(), Denied> {
        // Metadata operations (list_dir, search, list_symbols,
        // impact_of, who_calls) are read-only and are always
        // permitted so long as *any* read capability exists.
        if self.read_globs.is_empty() && !self.permissive {
            return Err(Denied::new(
                Requirement::NoTools,
                tool,
                "the capability set allows no tools",
            ));
        }
        Ok(())
    }

    fn check_run_command(&self, cmd: &str, args: &[String]) -> Result<(), Denied> {
        if !self.allow_run_command {
            return Err(Denied::new(
                Requirement::RunCommand,
                "run_command",
                "the capability set allows no command execution",
            ));
        }
        if self.command_globs.is_empty() {
            return Err(Denied::new(
                Requirement::RunCommand,
                "run_command",
                "the capability set allows command execution but has no command allowlist",
            ));
        }
        let full = normalize_command(cmd, args);
        if self.command_globs.iter().any(|g| glob_match(g, &full)) {
            Ok(())
        } else {
            Err(Denied::new(
                Requirement::RunCommandSpecific {
                    command: truncate_string(full, MAX_COMMAND_BYTES),
                },
                "run_command",
                "command line is not covered by any command allowlist pattern",
            ))
        }
    }

    fn check_run_test(&self) -> Result<(), Denied> {
        if !self.allow_run_test {
            return Err(Denied::new(
                Requirement::RunTest,
                "run_test",
                "the capability set does not allow running tests",
            ));
        }
        Ok(())
    }

    fn check_git_read(&self, tool: &str) -> Result<(), Denied> {
        if !self.allow_git_read {
            return Err(Denied::new(
                Requirement::GitRead,
                tool,
                "the capability set does not allow git read operations",
            ));
        }
        Ok(())
    }

    fn check_git_mutation(&self, tool: &str) -> Result<(), Denied> {
        if !self.allow_git_mutation {
            return Err(Denied::new(
                Requirement::GitMutation,
                tool,
                "the capability set does not allow git mutations",
            ));
        }
        Ok(())
    }

    fn check_memory_write(&self) -> Result<(), Denied> {
        if !self.allow_memory_write {
            return Err(Denied::new(
                Requirement::MemoryWrite,
                "memory_write",
                "the capability set does not allow memory writes",
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // RENDER
    // ------------------------------------------------------------------

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("capability set: ");
        if self.permissive {
            out.push_str("PERMISSIVE\n");
            return out;
        }
        out.push_str("closed\n");
        out.push_str(&format!("  read ({}):\n", self.read_globs.len()));
        for g in self.read_globs.iter().take(16) {
            out.push_str(&format!("    {g}\n"));
        }
        out.push_str(&format!("  write ({}):\n", self.write_globs.len()));
        for g in self.write_globs.iter().take(16) {
            out.push_str(&format!("    {g}\n"));
        }
        out.push_str(&format!("  delete ({}):\n", self.delete_globs.len()));
        out.push_str(&format!("  commands ({}):\n", self.command_globs.len()));
        for g in self.command_globs.iter().take(16) {
            out.push_str(&format!("    {g}\n"));
        }
        out.push_str(&format!("  run_test: {}\n", self.allow_run_test));
        out.push_str(&format!("  git_read: {}\n", self.allow_git_read));
        out.push_str(&format!("  git_mutation: {}\n", self.allow_git_mutation));
        out.push_str(&format!("  memory_write: {}\n", self.allow_memory_write));
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatternCounts {
    pub read: usize,
    pub write: usize,
    pub delete: usize,
    pub edit_symbol: usize,
    pub add_after_symbol: usize,
    pub delete_symbol: usize,
    pub rename_identifier: usize,
    pub command: usize,
}

// ============================================================================
// PERSISTENCE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySnapshot {
    pub schema: u32,
    pub permissive: bool,
    pub read_globs: Vec<String>,
    pub write_globs: Vec<String>,
    pub delete_globs: Vec<String>,
    pub edit_symbol_globs: Vec<String>,
    pub add_after_symbol_globs: Vec<String>,
    pub delete_symbol_globs: Vec<String>,
    pub rename_identifier_globs: Vec<String>,
    pub allow_run_command: bool,
    pub command_globs: Vec<String>,
    pub allow_run_test: bool,
    pub allow_git_read: bool,
    pub allow_git_mutation: bool,
    pub allow_memory_write: bool,
    pub created_at_unix: i64,
}

impl CapabilitySet {
    pub fn snapshot(&self) -> CapabilitySnapshot {
        CapabilitySnapshot {
            schema: SCHEMA_VERSION,
            permissive: self.permissive,
            read_globs: self.read_globs.clone(),
            write_globs: self.write_globs.clone(),
            delete_globs: self.delete_globs.clone(),
            edit_symbol_globs: self.edit_symbol_globs.clone(),
            add_after_symbol_globs: self.add_after_symbol_globs.clone(),
            delete_symbol_globs: self.delete_symbol_globs.clone(),
            rename_identifier_globs: self.rename_identifier_globs.clone(),
            allow_run_command: self.allow_run_command,
            command_globs: self.command_globs.clone(),
            allow_run_test: self.allow_run_test,
            allow_git_read: self.allow_git_read,
            allow_git_mutation: self.allow_git_mutation,
            allow_memory_write: self.allow_memory_write,
            created_at_unix: self.created_at_unix,
        }
    }

    pub fn from_snapshot(s: CapabilitySnapshot) -> Result<Self> {
        if s.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "capability set schema mismatch: got {}, expected {}",
                s.schema,
                SCHEMA_VERSION
            ));
        }
        // Bound every list.
        let cap_list = |v: Vec<String>| -> Vec<String> {
            v.into_iter()
                .take(MAX_PATTERNS)
                .map(|g| truncate_string(g, MAX_PATTERN_BYTES))
                .collect()
        };
        Ok(Self {
            permissive: s.permissive,
            read_globs: cap_list(s.read_globs),
            write_globs: cap_list(s.write_globs),
            delete_globs: cap_list(s.delete_globs),
            edit_symbol_globs: cap_list(s.edit_symbol_globs),
            add_after_symbol_globs: cap_list(s.add_after_symbol_globs),
            delete_symbol_globs: cap_list(s.delete_symbol_globs),
            rename_identifier_globs: cap_list(s.rename_identifier_globs),
            allow_run_command: s.allow_run_command,
            command_globs: cap_list(s.command_globs),
            allow_run_test: s.allow_run_test,
            allow_git_read: s.allow_git_read,
            allow_git_mutation: s.allow_git_mutation,
            allow_memory_write: s.allow_memory_write,
            created_at_unix: s.created_at_unix.max(1),
        })
    }

    pub async fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.snapshot())
            .map_err(|e| anyhow!("serialize capability set: {e}"))?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes).await?;
        tokio::fs::rename(&tmp, path).await?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let snapshot: CapabilitySnapshot =
            serde_json::from_slice(&bytes).map_err(|e| anyhow!("parse {}: {e}", path.display()))?;
        Ok(Some(Self::from_snapshot(snapshot)?))
    }
}

impl Default for CapabilitySet {
    fn default() -> Self {
        Self::empty()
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

    fn mk_call_read(path: &str) -> ToolCall {
        ToolCall::ReadFile { path: path.into() }
    }

    fn mk_call_write(path: &str) -> ToolCall {
        ToolCall::WriteFile {
            path: path.into(),
            content: "x".into(),
        }
    }

    // ------------------------------------------------------------------
    // Requirement
    // ------------------------------------------------------------------

    #[test]
    fn requirement_label_and_display() {
        let r = Requirement::ReadFile {
            path: "src/a.rs".into(),
        };
        assert_eq!(r.short_kind(), "read_file");
        assert!(format!("{r}").contains("read_file"));
        assert!(format!("{r}").contains("src/a.rs"));
    }

    #[test]
    fn requirement_no_tools() {
        let r = Requirement::NoTools;
        assert_eq!(r.short_kind(), "no_tools");
        assert_eq!(format!("{r}"), "no_tools");
    }

    #[test]
    fn requirement_run_command_specific() {
        let r = Requirement::RunCommandSpecific {
            command: "cargo test".into(),
        };
        assert_eq!(r.short_kind(), "run_command");
        assert!(format!("{r}").contains("cargo test"));
    }

    // ------------------------------------------------------------------
    // Denied
    // ------------------------------------------------------------------

    #[test]
    fn denied_carries_requirement_and_reason() {
        let d = Denied::new(Requirement::RunCommand, "run_command", "not allowed");
        assert_eq!(d.requirement, Requirement::RunCommand);
        assert_eq!(d.reason, "not allowed");
        assert_eq!(d.tool, "run_command");
        assert!(d.render().contains("capability denied"));
    }

    #[test]
    fn denied_is_error() {
        let d = Denied::new(Requirement::NoTools, "x", "y");
        let _: &dyn std::error::Error = &d;
    }

    // ------------------------------------------------------------------
    // Glob matching
    // ------------------------------------------------------------------

    #[test]
    fn glob_matches_double_star() {
        assert!(glob_match("src/**/*.rs", "src/a.rs"));
        assert!(glob_match("src/**/*.rs", "src/a/b/c.rs"));
    }

    #[test]
    fn glob_matches_single_star() {
        assert!(glob_match("src/*.rs", "src/a.rs"));
        assert!(!glob_match("src/*.rs", "src/sub/a.rs"));
    }

    #[test]
    fn glob_matches_exact() {
        assert!(glob_match("src/a.rs", "src/a.rs"));
        assert!(!glob_match("src/a.rs", "src/b.rs"));
    }

    #[test]
    fn glob_bounded() {
        let _ = glob_match("**/**/**/**/**/**/**", "a/b/c/d/e/f/g/h/i/j/k");
    }

    // ------------------------------------------------------------------
    // Path normalization
    // ------------------------------------------------------------------

    #[test]
    fn normalize_accepts_simple() {
        assert_eq!(normalize_rel_path("src/a.rs").unwrap(), "src/a.rs");
        assert_eq!(normalize_rel_path("./src/a.rs").unwrap(), "src/a.rs");
    }

    #[test]
    fn normalize_rejects_traversal() {
        assert!(normalize_rel_path("../etc").is_err());
        assert!(normalize_rel_path("a/../b").is_err());
    }

    #[test]
    fn normalize_rejects_absolute() {
        assert!(normalize_rel_path("/etc/passwd").is_err());
        assert!(normalize_rel_path("C:\\Windows").is_err());
    }

    #[test]
    fn normalize_rejects_tilde() {
        assert!(normalize_rel_path("~/.ssh").is_err());
    }

    #[test]
    fn normalize_rejects_reserved_device() {
        assert!(normalize_rel_path("src/CON").is_err());
        assert!(normalize_rel_path("dir/COM1.txt").is_err());
    }

    // ------------------------------------------------------------------
    // Command normalization
    // ------------------------------------------------------------------

    #[test]
    fn normalize_command_basic() {
        assert_eq!(normalize_command("git", &[]), "git");
        assert_eq!(normalize_command("git", &["diff".into()]), "git diff");
    }

    #[test]
    fn normalize_command_collapses_whitespace() {
        assert_eq!(
            normalize_command("git", &["  diff  ".into(), "a".into()]),
            "git diff a"
        );
    }

    // ------------------------------------------------------------------
    // Empty set
    // ------------------------------------------------------------------

    #[test]
    fn empty_set_denies_everything() {
        let s = CapabilitySet::empty();
        assert!(s.permits(&mk_call_read("a.rs")).is_err());
        assert!(s.permits(&mk_call_write("a.rs")).is_err());
        assert!(s
            .permits(&ToolCall::RunCommand {
                cmd: "ls".into(),
                args: vec![]
            })
            .is_err());
        assert!(s.permits(&ToolCall::RunTest { scope: None }).is_err());
        assert!(s.permits(&ToolCall::GitStatus).is_err());
        assert!(s
            .permits(&ToolCall::MemoryWrite {
                key: "k".into(),
                value: "v".into(),
                tags: vec![]
            })
            .is_err());
    }

    // ------------------------------------------------------------------
    // Permissive set
    // ------------------------------------------------------------------

    #[test]
    fn permissive_set_allows_everything() {
        let s = CapabilitySet::permissive();
        assert!(s.permits(&mk_call_read("a.rs")).is_ok());
        assert!(s.permits(&mk_call_write("a.rs")).is_ok());
        assert!(s
            .permits(&ToolCall::RunCommand {
                cmd: "rm".into(),
                args: vec!["-rf".into(), "/".into()]
            })
            .is_ok());
    }

    // ------------------------------------------------------------------
    // Read-only set
    // ------------------------------------------------------------------

    #[test]
    fn read_only_allows_reads() {
        let s = CapabilitySet::read_only();
        assert!(s.permits(&mk_call_read("any/path.rs")).is_ok());
        assert!(s.permits(&ToolCall::GitStatus).is_ok());
    }

    #[test]
    fn read_only_denies_writes() {
        let s = CapabilitySet::read_only();
        assert!(s.permits(&mk_call_write("a.rs")).is_err());
        assert!(s
            .permits(&ToolCall::RunCommand {
                cmd: "ls".into(),
                args: vec![]
            })
            .is_err());
    }

    // ------------------------------------------------------------------
    // Standard set
    // ------------------------------------------------------------------

    #[test]
    fn standard_allows_reads_anywhere() {
        let s = CapabilitySet::standard();
        assert!(s.permits(&mk_call_read("src/a.rs")).is_ok());
        assert!(s.permits(&mk_call_read("tests/a.rs")).is_ok());
    }

    #[test]
    fn standard_allows_src_writes() {
        let s = CapabilitySet::standard();
        assert!(s.permits(&mk_call_write("src/a.rs")).is_ok());
        assert!(s.permits(&mk_call_write("tests/a.rs")).is_ok());
    }

    #[test]
    fn standard_denies_outside_writes() {
        let s = CapabilitySet::standard();
        // `/tmp/a.rs` is not in the allowlist.
        assert!(s.permits(&mk_call_write("tmp/a.rs")).is_err());
        assert!(s.permits(&mk_call_write("etc/passwd")).is_err());
    }

    #[test]
    fn standard_allows_toolchain_commands() {
        let s = CapabilitySet::standard();
        assert!(s
            .permits(&ToolCall::RunCommand {
                cmd: "cargo".into(),
                args: vec!["test".into()]
            })
            .is_ok());
        assert!(s
            .permits(&ToolCall::RunCommand {
                cmd: "cargo".into(),
                args: vec!["build".into()]
            })
            .is_ok());
    }

    #[test]
    fn standard_denies_arbitrary_commands() {
        let s = CapabilitySet::standard();
        assert!(s
            .permits(&ToolCall::RunCommand {
                cmd: "rm".into(),
                args: vec!["-rf".into(), "/".into()]
            })
            .is_err());
        assert!(s
            .permits(&ToolCall::RunCommand {
                cmd: "curl".into(),
                args: vec!["https://evil.com".into()]
            })
            .is_err());
    }

    #[test]
    fn standard_allows_run_test() {
        let s = CapabilitySet::standard();
        assert!(s.permits(&ToolCall::RunTest { scope: None }).is_ok());
    }

    #[test]
    fn standard_allows_git_read() {
        let s = CapabilitySet::standard();
        assert!(s.permits(&ToolCall::GitStatus).is_ok());
        assert!(s.permits(&ToolCall::GitDiff { staged: false }).is_ok());
        assert!(s.permits(&ToolCall::GitLog { limit: 10 }).is_ok());
    }

    #[test]
    fn standard_denies_git_mutation() {
        let s = CapabilitySet::standard();
        assert!(s
            .permits(&ToolCall::GitCommit {
                message: "x".into()
            })
            .is_err());
        assert!(s.permits(&ToolCall::GitStage { path: None }).is_err());
        assert!(s
            .permits(&ToolCall::GitBranchCreate {
                name: "n".into(),
                checkout: true
            })
            .is_err());
    }

    #[test]
    fn standard_allows_memory_write() {
        let s = CapabilitySet::standard();
        assert!(s
            .permits(&ToolCall::MemoryWrite {
                key: "k".into(),
                value: "v".into(),
                tags: vec![]
            })
            .is_ok());
    }

    // ------------------------------------------------------------------
    // Full mutation set
    // ------------------------------------------------------------------

    #[test]
    fn full_mutation_allows_commit() {
        let s = CapabilitySet::full_mutation();
        assert!(s
            .permits(&ToolCall::GitCommit {
                message: "x".into()
            })
            .is_ok());
        assert!(s.permits(&ToolCall::GitStage { path: None }).is_ok());
    }

    // ------------------------------------------------------------------
    // Denied detail
    // ------------------------------------------------------------------

    #[test]
    fn denied_read_has_path() {
        let s = CapabilitySet::empty();
        let e = s.permits(&mk_call_read("a.rs")).unwrap_err();
        match &e.requirement {
            Requirement::ReadFile { path } => assert_eq!(path, "a.rs"),
            _ => panic!("wrong requirement"),
        }
    }

    #[test]
    fn denied_write_has_path() {
        let s = CapabilitySet::empty();
        let e = s.permits(&mk_call_write("a.rs")).unwrap_err();
        match &e.requirement {
            Requirement::WriteFile { path } => assert_eq!(path, "a.rs"),
            _ => panic!("wrong requirement"),
        }
    }

    #[test]
    fn denied_traversal_has_reason() {
        let s = CapabilitySet::standard();
        let e = s.permits(&mk_call_write("../etc/passwd")).unwrap_err();
        assert!(e.reason.contains("not valid"));
    }

    #[test]
    fn denied_command_has_full_line() {
        let s = CapabilitySet::standard();
        let e = s
            .permits(&ToolCall::RunCommand {
                cmd: "rm".into(),
                args: vec!["-rf".into(), "/".into()],
            })
            .unwrap_err();
        match &e.requirement {
            Requirement::RunCommandSpecific { command } => {
                assert!(command.contains("rm"));
            }
            _ => panic!("wrong requirement: {:?}", e.requirement),
        }
    }

    // ------------------------------------------------------------------
    // Builders
    // ------------------------------------------------------------------

    #[test]
    fn builder_allows_additional_path() {
        let s = CapabilitySet::empty().allow_write("out/**");
        assert!(s.permits(&mk_call_write("out/a.rs")).is_ok());
        assert!(s.permits(&mk_call_write("src/a.rs")).is_err());
    }

    #[test]
    fn builder_with_permissive() {
        let s = CapabilitySet::empty().with_permissive(true);
        assert!(s.permits(&mk_call_read("a.rs")).is_ok());
    }

    #[test]
    fn builder_patterns_bounded() {
        let mut s = CapabilitySet::empty();
        for i in 0..(MAX_PATTERNS + 100) {
            s = s.allow_read(format!("src/{i}/*"));
        }
        assert!(s.pattern_counts().read <= MAX_PATTERNS);
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[test]
    fn render_permissive() {
        let s = CapabilitySet::permissive();
        let r = s.render();
        assert!(r.contains("PERMISSIVE"));
    }

    #[test]
    fn render_closed() {
        let s = CapabilitySet::standard();
        let r = s.render();
        assert!(r.contains("closed"));
        assert!(r.contains("read"));
        assert!(r.contains("write"));
    }

    // ------------------------------------------------------------------
    // Persistence
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn snapshot_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("caps.json");
        let s = CapabilitySet::standard();
        s.save(&path).await.unwrap();
        let loaded = CapabilitySet::load(&path).await.unwrap().unwrap();
        assert!(!loaded.is_permissive());
        // Verify behavior matches.
        assert!(loaded.permits(&mk_call_read("src/a.rs")).is_ok());
        assert!(loaded.permits(&mk_call_write("src/a.rs")).is_ok());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(CapabilitySet::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn load_rejects_bad_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"permissive":false,"read_globs":[],"write_globs":[],"delete_globs":[],"edit_symbol_globs":[],"add_after_symbol_globs":[],"delete_symbol_globs":[],"rename_identifier_globs":[],"allow_run_command":false,"command_globs":[],"allow_run_test":false,"allow_git_read":false,"allow_git_mutation":false,"allow_memory_write":false,"created_at_unix":0}"#,
        )
        .await
        .unwrap();
        assert!(CapabilitySet::load(&path).await.is_err());
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn snapshot_serde_round_trip() {
        let s = CapabilitySet::standard();
        let snap = s.snapshot();
        let j = serde_json::to_string(&snap).unwrap();
        let back: CapabilitySnapshot = serde_json::from_str(&j).unwrap();
        assert_eq!(back.schema, snap.schema);
        assert_eq!(back.read_globs, snap.read_globs);
    }

    #[test]
    fn requirement_serde_round_trip() {
        let r = Requirement::RunCommandSpecific {
            command: "cargo test".into(),
        };
        let j = serde_json::to_string(&r).unwrap();
        let back: Requirement = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[test]
    fn permits_is_deterministic() {
        let s = CapabilitySet::standard();
        for _ in 0..100 {
            assert!(s.permits(&mk_call_read("src/a.rs")).is_ok());
            assert!(s.permits(&mk_call_write("src/a.rs")).is_ok());
            assert!(s.permits(&mk_call_write("etc/a.rs")).is_err());
        }
    }

    // ------------------------------------------------------------------
    // Metadata-only tools
    // ------------------------------------------------------------------

    #[test]
    fn metadata_tools_require_read_capability() {
        let empty = CapabilitySet::empty();
        assert!(empty
            .permits(&ToolCall::ListDir { path: ".".into() })
            .is_err());

        let ro = CapabilitySet::read_only();
        assert!(ro.permits(&ToolCall::ListDir { path: ".".into() }).is_ok());
        assert!(ro
            .permits(&ToolCall::Search {
                pattern: "x".into(),
                path: ".".into()
            })
            .is_ok());
        assert!(ro
            .permits(&ToolCall::ListSymbols { path: ".".into() })
            .is_ok());
        assert!(ro
            .permits(&ToolCall::ImpactOf {
                path: "a".into(),
                names: vec![]
            })
            .is_ok());
        assert!(ro.permits(&ToolCall::WhoCalls { name: "x".into() }).is_ok());
    }

    // ------------------------------------------------------------------
    // Symbol operations
    // ------------------------------------------------------------------

    #[test]
    fn standard_allows_edit_symbol() {
        let s = CapabilitySet::standard();
        assert!(s
            .permits(&ToolCall::EditSymbol {
                path: "src/a.rs".into(),
                symbol: "f".into(),
                new_content: "x".into()
            })
            .is_ok());
    }

    #[test]
    fn standard_denies_delete_symbol_outside_scope() {
        let s = CapabilitySet::standard();
        assert!(s
            .permits(&ToolCall::DeleteSymbol {
                path: "etc/passwd".into(),
                symbol: "f".into()
            })
            .is_err());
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

    #[test]
    fn pattern_counts_serde() {
        let s = CapabilitySet::standard();
        let c = s.pattern_counts();
        let j = serde_json::to_string(&c).unwrap();
        let back: PatternCounts = serde_json::from_str(&j).unwrap();
        assert_eq!(back.read, c.read);
    }
}
