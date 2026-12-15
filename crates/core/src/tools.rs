// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Tools — Phase 1, Tier C.
//
// The tool layer. Defines the `ToolCall` enum, the `ToolContext`
// dispatcher, and the `ToolResult` type. Every workspace-mutating
// operation the agent performs goes through exactly one of the
// `ToolCall` variants, and every one of them is dispatched by
// `ToolContext::execute`.
//
// The context is deliberately *thin*. It does not decide whether a
// call is allowed: that is the job of the capability set, the taint
// layer, and the execution ticket. It answers a single question:
// "given that this call is authorized, what is its result?"
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `safe_join` never returns a path outside `root`. It rejects
//      absolute paths, `..`-traversal, NUL bytes, UNC paths, and
//      Windows extended-length prefixes.
//   6. Every subprocess is spawned with an explicit argv, an
//      environment allowlist, a bounded timeout, and bounded
//      stdout/stderr capture.
//   7. Every file read is bounded by `MAX_FILE_READ_BYTES`. Larger
//      files produce a bounded excerpt, not an error.
//   8. Every file write is atomic (tmp + fsync + rename).
//   9. Every write produces a bounded unified diff, computed with
//      `similar`.
//  10. `ToolContext` is `Clone + Send + Sync`. Cloning is cheap: the
//      root, the enabled flag, and the config are the only state.
//  11. `ToolContext::execute` never panics. Every error becomes a
//      `ToolResult::error`.
//  12. Every bound is a named constant. There are no magic numbers.
//  13. Every path that reaches the filesystem has passed through
//      `safe_join`.
//  14. `is_destructive` is a pure classification. It never touches
//      the filesystem.
//  15. Tool dispatch is exhaustive. Adding a `ToolCall` variant is a
//      compile error at three sites: the `describe` function, the
//      `label` function, and the `execute` dispatcher.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::Mutex;

use crate::checkpoint::ensure_no_symlink_ancestor;
use crate::edit::{EditResult, Editor};
use crate::edit_tx::{EditCoordinator, TxError};
use crate::git::GitRepo;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes read from a file for `read_file`.
pub const MAX_FILE_READ_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum bytes written in a single `write_file`.
pub const MAX_FILE_WRITE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes of a diff attached to a `ToolResult`.
pub const MAX_DIFF_BYTES: usize = 256 * 1024;

/// Maximum bytes of a `ToolResult::output`.
pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes of an error message.
pub const MAX_ERROR_BYTES: usize = 4 * 1024;

/// Maximum directory entries returned by `list_dir`.
pub const MAX_LIST_ENTRIES: usize = 10_000;

/// Maximum search hits returned by `search`.
pub const MAX_SEARCH_HITS: usize = 1_000;

/// Maximum search file size scanned by `search`.
pub const MAX_SEARCH_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of files scanned by `search`.
pub const MAX_SEARCH_FILES: usize = 50_000;

/// Maximum bytes of a search pattern.
pub const MAX_SEARCH_PATTERN_BYTES: usize = 1_024;

/// Maximum bytes of a path in a `ToolCall`.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum number of command arguments.
pub const MAX_COMMAND_ARGS: usize = 256;

/// Maximum bytes of a command name.
pub const MAX_COMMAND_BYTES: usize = 256;

/// Maximum bytes of a command argument.
pub const MAX_COMMAND_ARG_BYTES: usize = 4_096;

/// Default subprocess timeout, in seconds.
pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 300;

/// Hard cap on the subprocess timeout.
pub const HARD_COMMAND_TIMEOUT_SECS: u64 = 3_600;

/// Maximum bytes of a subprocess stdout capture.
pub const MAX_STDOUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes of a subprocess stderr capture.
pub const MAX_STDERR_BYTES: usize = 1024 * 1024;

/// Maximum depth for directory walks.
pub const MAX_WALK_DEPTH: usize = 32;

/// Directories skipped by search and list operations.
pub const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".cache",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
];

/// Environment variables passed to any subprocess. Everything else
/// is cleared. This is the same allowlist used by `worktree.rs` and
/// `issue_to_pr.rs`.
const KEPT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    // Windows process environment. `env_clear()` removes these too, and
    // on Windows they are not optional: `cmd.exe`, `powershell.exe` and
    // anything hosting the CRT resolve the system directory and the
    // command interpreter through them, and git resolves the user's
    // home and global config through `USERPROFILE` when `HOME` is
    // unset (the normal case on stock Windows). Without them a tool
    // call fails for a reason that has nothing to do with the command
    // the caller asked for. `lsp.rs` and `mcp.rs` already keep this
    // set for exactly the same reason; this list had drifted.
    //
    // None of these are secrets: they are paths to the OS and to the
    // user's own profile, which the process already runs as.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    // Git-related, for `git` and tools that shell out to `git`.
    "GIT_SSH_COMMAND",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GIT_ASKPASS",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
];

/// Resolve the author for a commit with git's precedence: a complete
/// `GIT_AUTHOR_*` override wins, the repository's configured identity is
/// the fallback.
///
/// A free function so both rules are testable without a repository or a
/// mutated process environment. An incomplete override (name without
/// email) falls through instead of pairing one source with the other, and
/// two missing sources are `None` — never a default. A default here would
/// forge authorship, which is a worse outcome than refusing to commit.
pub fn resolve_author(
    env_name: Option<String>,
    env_email: Option<String>,
    configured: Option<(String, String)>,
) -> Option<(String, String)> {
    let env = match (env_name, env_email) {
        (Some(n), Some(e)) if !n.trim().is_empty() && !e.trim().is_empty() => {
            Some((n.trim().to_string(), e.trim().to_string()))
        }
        _ => None,
    };
    env.or(configured)
}

// ============================================================================
// TOOL CALL
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    #[default]
    Pending,
    Active,
    Done,
    Failed,
}

impl TaskStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
}

/// One step in the model-maintained task list (`update_tasks` tool).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTask {
    pub title: String,
    #[serde(default)]
    pub status: TaskStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ToolCall {
    ReadFile {
        path: String,
    },
    WriteFile {
        path: String,
        content: String,
    },
    ListDir {
        path: String,
    },
    Search {
        pattern: String,
        path: String,
    },
    RunCommand {
        cmd: String,
        #[serde(default)]
        args: Vec<String>,
    },
    RunTest {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
    },
    GitStatus,
    GitDiff {
        #[serde(default)]
        staged: bool,
    },
    GitLog {
        #[serde(default = "default_log_limit")]
        limit: usize,
    },
    GitStage {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    GitCommit {
        message: String,
    },
    GitBranchCreate {
        name: String,
        #[serde(default)]
        checkout: bool,
    },
    GitBranchCheckout {
        name: String,
    },
    GitReset {
        #[serde(default = "default_reset_n")]
        n: usize,
    },
    ListSymbols {
        path: String,
    },
    EditSymbol {
        path: String,
        symbol: String,
        new_content: String,
    },
    AddAfterSymbol {
        path: String,
        symbol: String,
        content: String,
    },
    DeleteSymbol {
        path: String,
        symbol: String,
    },
    RenameIdentifier {
        path: String,
        from: String,
        to: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        scope: Option<String>,
    },
    ImpactOf {
        path: String,
        #[serde(default)]
        names: Vec<String>,
    },
    WhoCalls {
        name: String,
    },
    MemoryWrite {
        key: String,
        value: String,
        #[serde(default)]
        tags: Vec<String>,
    },
    /// Replace the visible task list for this run. Agent-level: it
    /// touches no workspace state, it only drives the UI dropdown.
    UpdateTasks {
        #[serde(default)]
        tasks: Vec<UpdateTask>,
    },
}

fn default_log_limit() -> usize {
    10
}

fn default_reset_n() -> usize {
    1
}

impl ToolCall {
    /// A short, stable label for logs and events. Never contains
    /// user data.
    pub fn label(&self) -> &'static str {
        match self {
            Self::ReadFile { .. } => "read_file",
            Self::WriteFile { .. } => "write_file",
            Self::ListDir { .. } => "list_dir",
            Self::Search { .. } => "search",
            Self::RunCommand { .. } => "run_command",
            Self::RunTest { .. } => "run_test",
            Self::GitStatus => "git_status",
            Self::GitDiff { .. } => "git_diff",
            Self::GitLog { .. } => "git_log",
            Self::GitStage { .. } => "git_stage",
            Self::GitCommit { .. } => "git_commit",
            Self::GitBranchCreate { .. } => "git_branch_create",
            Self::GitBranchCheckout { .. } => "git_branch_checkout",
            Self::GitReset { .. } => "git_reset",
            Self::ListSymbols { .. } => "list_symbols",
            Self::EditSymbol { .. } => "edit_symbol",
            Self::AddAfterSymbol { .. } => "add_after_symbol",
            Self::DeleteSymbol { .. } => "delete_symbol",
            Self::RenameIdentifier { .. } => "rename_identifier",
            Self::ImpactOf { .. } => "impact_of",
            Self::WhoCalls { .. } => "who_calls",
            Self::MemoryWrite { .. } => "memory_write",
            Self::UpdateTasks { .. } => "update_tasks",
        }
    }

    /// A human-readable preview for the UI. Never contains secrets;
    /// truncates every field.
    pub fn describe(&self) -> String {
        match self {
            Self::ReadFile { path } => format!("Reading {path}"),
            Self::WriteFile { path, content } => {
                format!("Writing {path} ({} bytes)", content.len())
            }
            Self::ListDir { path } => format!("Listing {path}"),
            Self::Search { pattern, path } => {
                format!("Searching '{pattern}' in {path}")
            }
            Self::RunCommand { cmd, args } => {
                format!("Running {} {}", cmd, args.join(" "))
            }
            Self::RunTest { scope } => scope
                .as_ref()
                .map(|s| format!("Running tests ({s})"))
                .unwrap_or_else(|| "Running tests".into()),
            Self::GitStatus => "git status".into(),
            Self::GitDiff { staged } => {
                if *staged {
                    "git diff --staged".into()
                } else {
                    "git diff".into()
                }
            }
            Self::GitLog { limit } => format!("git log -n {limit}"),
            Self::GitStage { path } => path
                .as_ref()
                .map(|p| format!("git add {p}"))
                .unwrap_or_else(|| "git add -A".into()),
            Self::GitCommit { message } => {
                format!("git commit -m '{}'", truncate(message, 80))
            }
            Self::GitBranchCreate { name, checkout } => format!(
                "git branch {name}{}",
                if *checkout { " (checkout)" } else { "" }
            ),
            Self::GitBranchCheckout { name } => format!("git checkout {name}"),
            Self::GitReset { n } => format!("git reset --soft HEAD~{n}"),
            Self::ListSymbols { path } => format!("Listing symbols in {path}"),
            Self::EditSymbol { path, symbol, .. } => {
                format!("Editing '{symbol}' in {path}")
            }
            Self::AddAfterSymbol { path, symbol, .. } => {
                format!("Adding after '{symbol}' in {path}")
            }
            Self::DeleteSymbol { path, symbol } => {
                format!("Deleting '{symbol}' from {path}")
            }
            Self::RenameIdentifier { from, to, path, .. } => {
                format!("Renaming '{from}' → '{to}' in {path}")
            }
            Self::ImpactOf { path, names } => {
                format!("Impact of {} in {path}", names.join(", "))
            }
            Self::WhoCalls { name } => format!("Who calls '{name}'"),
            Self::MemoryWrite { key, .. } => format!("Remembering '{key}'"),
            Self::UpdateTasks { tasks } => {
                let done = tasks.iter().filter(|t| t.status == TaskStatus::Done).count();
                format!("Updating task list ({done}/{} done)", tasks.len())
            }
        }
    }

    /// Whether the call is a read-only observation.
    pub fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::ReadFile { .. }
                | Self::ListDir { .. }
                | Self::Search { .. }
                | Self::GitStatus
                | Self::GitDiff { .. }
                | Self::GitLog { .. }
                | Self::ListSymbols { .. }
                | Self::ImpactOf { .. }
                | Self::WhoCalls { .. }
                | Self::UpdateTasks { .. }
        )
    }

    /// Whether the call mutates the workspace.
    pub fn is_mutating(&self) -> bool {
        !self.is_read_only()
    }

    /// Whether the call is a "metadata" call handled by the agent
    /// rather than by the tool context.
    pub fn is_agent_level(&self) -> bool {
        matches!(
            self,
            Self::ImpactOf { .. } | Self::WhoCalls { .. } | Self::MemoryWrite { .. }
                | Self::UpdateTasks { .. }
        )
    }

    /// Validate the call's shape. Never returns `Ok` for a call with
    /// an empty or oversized field.
    pub fn validate(&self) -> Result<()> {
        let check_path = |p: &str| -> Result<()> {
            if p.is_empty() {
                return Err(anyhow!("path is empty"));
            }
            if p.len() > MAX_PATH_BYTES {
                return Err(anyhow!("path exceeds {MAX_PATH_BYTES} bytes"));
            }
            if p.contains('\0') {
                return Err(anyhow!("path contains NUL"));
            }
            Ok(())
        };
        let check_name = |n: &str, label: &str| -> Result<()> {
            if n.is_empty() {
                return Err(anyhow!("{label} is empty"));
            }
            if n.len() > MAX_COMMAND_BYTES {
                return Err(anyhow!("{label} exceeds {MAX_COMMAND_BYTES} bytes"));
            }
            if n.chars().any(char::is_control) {
                return Err(anyhow!("{label} contains control characters"));
            }
            Ok(())
        };
        match self {
            Self::ReadFile { path } | Self::ListDir { path } | Self::ListSymbols { path } => {
                check_path(path)?;
            }
            Self::WriteFile { path, content } => {
                check_path(path)?;
                if content.len() > MAX_FILE_WRITE_BYTES {
                    return Err(anyhow!(
                        "write content exceeds {MAX_FILE_WRITE_BYTES} bytes"
                    ));
                }
            }
            Self::Search { pattern, path } => {
                check_path(path)?;
                if pattern.is_empty() {
                    return Err(anyhow!("search pattern is empty"));
                }
                if pattern.len() > MAX_SEARCH_PATTERN_BYTES {
                    return Err(anyhow!(
                        "search pattern exceeds {MAX_SEARCH_PATTERN_BYTES} bytes"
                    ));
                }
            }
            Self::RunCommand { cmd, args } => {
                check_name(cmd, "cmd")?;
                if args.len() > MAX_COMMAND_ARGS {
                    return Err(anyhow!("too many command arguments: {}", args.len()));
                }
                for (i, a) in args.iter().enumerate() {
                    if a.len() > MAX_COMMAND_ARG_BYTES {
                        return Err(anyhow!(
                            "argument {i} exceeds {MAX_COMMAND_ARG_BYTES} bytes"
                        ));
                    }
                    if a.contains('\0') {
                        return Err(anyhow!("argument {i} contains NUL"));
                    }
                }
            }
            Self::RunTest { scope } => {
                if let Some(s) = scope {
                    if s.len() > MAX_COMMAND_ARG_BYTES {
                        return Err(anyhow!("scope exceeds {MAX_COMMAND_ARG_BYTES} bytes"));
                    }
                }
            }
            Self::GitStatus => {}
            Self::GitDiff { .. } => {}
            Self::GitLog { limit } => {
                if *limit > 100_000 {
                    return Err(anyhow!("git log limit too large"));
                }
            }
            Self::GitStage { path } => {
                if let Some(p) = path {
                    check_path(p)?;
                }
            }
            Self::GitCommit { message } => {
                if message.trim().is_empty() {
                    return Err(anyhow!("commit message is empty"));
                }
                if message.len() > 64 * 1024 {
                    return Err(anyhow!("commit message exceeds 64 KiB"));
                }
            }
            Self::GitBranchCreate { name, .. } | Self::GitBranchCheckout { name } => {
                check_name(name, "branch name")?;
            }
            Self::GitReset { n } => {
                if *n == 0 {
                    return Err(anyhow!("reset count must be >= 1"));
                }
            }
            Self::EditSymbol {
                path,
                symbol,
                new_content,
            } => {
                check_path(path)?;
                check_name(symbol, "symbol")?;
                if new_content.len() > MAX_FILE_WRITE_BYTES {
                    return Err(anyhow!("new_content exceeds {MAX_FILE_WRITE_BYTES} bytes"));
                }
            }
            Self::AddAfterSymbol {
                path,
                symbol,
                content,
            } => {
                check_path(path)?;
                check_name(symbol, "symbol")?;
                if content.len() > MAX_FILE_WRITE_BYTES {
                    return Err(anyhow!("content exceeds {MAX_FILE_WRITE_BYTES} bytes"));
                }
            }
            Self::DeleteSymbol { path, symbol } => {
                check_path(path)?;
                check_name(symbol, "symbol")?;
            }
            Self::RenameIdentifier {
                path,
                from,
                to,
                scope,
            } => {
                check_path(path)?;
                check_name(from, "from")?;
                check_name(to, "to")?;
                if let Some(s) = scope {
                    if s.len() > MAX_PATH_BYTES {
                        return Err(anyhow!("scope exceeds {MAX_PATH_BYTES} bytes"));
                    }
                }
            }
            Self::ImpactOf { path, names } => {
                check_path(path)?;
                if names.len() > 256 {
                    return Err(anyhow!("too many names in impact_of"));
                }
                for (i, n) in names.iter().enumerate() {
                    if n.is_empty() {
                        return Err(anyhow!("name {i} is empty"));
                    }
                }
            }
            Self::WhoCalls { name } => check_name(name, "name")?,
            Self::MemoryWrite { key, value, tags } => {
                check_name(key, "key")?;
                if value.len() > 64 * 1024 {
                    return Err(anyhow!("memory value exceeds 64 KiB"));
                }
                if tags.len() > 32 {
                    return Err(anyhow!("too many tags"));
                }
                for t in tags {
                    if t.len() > 128 {
                        return Err(anyhow!("tag exceeds 128 bytes"));
                    }
                }
            }
            Self::UpdateTasks { tasks } => {
                if tasks.is_empty() || tasks.len() > 50 {
                    return Err(anyhow!("update_tasks needs 1..=50 tasks"));
                }
                for t in tasks {
                    check_name(&t.title, "task title")?;
                    if t.title.len() > 256 {
                        return Err(anyhow!("task title exceeds 256 bytes"));
                    }
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// TOOL RESULT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolResult {
    /// Whether the tool succeeded.
    pub ok: bool,
    /// The tool's output. Bounded by `MAX_OUTPUT_BYTES`.
    pub output: String,
    /// An optional unified diff describing the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
}

impl ToolResult {
    /// Build a successful result. The output is bounded.
    pub fn ok(output: impl Into<String>) -> Self {
        Self {
            ok: true,
            output: truncate_string(output.into(), MAX_OUTPUT_BYTES),
            diff: None,
        }
    }

    /// Build a failed result. The error is bounded.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            output: truncate_string(message.into(), MAX_ERROR_BYTES),
            diff: None,
        }
    }

    /// Attach a diff, bounded by `MAX_DIFF_BYTES`.
    pub fn with_diff(mut self, diff: impl Into<String>) -> Self {
        let d = diff.into();
        self.diff = Some(truncate_string(d, MAX_DIFF_BYTES));
        self
    }

    /// Whether this result is an error.
    pub fn is_error(&self) -> bool {
        !self.ok
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(64);
        out.push_str(if self.ok { "[ok]" } else { "[error]" });
        out.push(' ');
        out.push_str(&truncate(&self.output, 512));
        out
    }
}

// ============================================================================
// TOOL CONTEXT
// ============================================================================

/// The tool context. It owns the workspace root and the enabled flag
/// and provides the single dispatcher (`execute`) through which every
/// tool call is routed.
#[derive(Clone, Debug)]
pub struct ToolContext {
    /// The canonicalized workspace root.
    pub root: PathBuf,
    /// When `false`, every execute call returns a "disabled" error
    /// without touching the filesystem.
    pub enabled: bool,
    /// The default timeout for subprocesses, in seconds.
    pub command_timeout_secs: u64,
    /// An optional editor configured for this context. When `None`,
    /// `execute` builds a fresh default editor per call.
    pub editor: Option<Arc<Editor>>,
    /// The transaction layer (Epic E: E03/E04/E06).
    ///
    /// When set, every MUTATING filesystem tool call — `write_file`,
    /// `edit_symbol`, `add_after_symbol`, `delete_symbol`,
    /// `rename_identifier` — runs inside an
    /// [`crate::edit_tx::EditTransaction`]: it takes a durable lease on
    /// the path, proves the file still holds the content it held when
    /// the transaction opened, performs the write through the existing
    /// atomic writer, records the result in a hash-chained journal, and
    /// restores the previous content if anything fails.
    ///
    /// When `None` the calls behave exactly as before — a single atomic
    /// write with no lease and no journal. That is not a downgrade
    /// hidden behind a default: it is the pre-transaction behaviour,
    /// kept for embedded callers that have no writable workspace root
    /// and for the agent consent path. Every CLI and desktop entry
    /// point constructs a coordinator, so a real run always gets it.
    pub transactions: Option<Arc<EditCoordinator>>,
}

impl ToolContext {
    /// Build a live context rooted at `root`. The root is
    /// canonicalized.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let root = root.canonicalize().unwrap_or(root);
        Self {
            root,
            enabled: true,
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
            editor: None,
            transactions: None,
        }
    }

    /// Build a disabled context. All calls return an error.
    pub fn disabled() -> Self {
        Self {
            root: std::env::temp_dir(),
            enabled: false,
            command_timeout_secs: DEFAULT_COMMAND_TIMEOUT_SECS,
            editor: None,
            transactions: None,
        }
    }

    /// Route every mutating filesystem call through the transaction
    /// layer. See [`ToolContext::transactions`].
    pub fn with_transactions(mut self, coordinator: Arc<EditCoordinator>) -> Self {
        self.transactions = Some(coordinator);
        self
    }

    /// The transaction coordinator, if one is attached.
    pub fn transactions(&self) -> Option<&Arc<EditCoordinator>> {
        self.transactions.as_ref()
    }

    pub fn with_command_timeout(mut self, secs: u64) -> Self {
        self.command_timeout_secs = secs.clamp(1, HARD_COMMAND_TIMEOUT_SECS);
        self
    }

    pub fn with_editor(mut self, editor: Arc<Editor>) -> Self {
        self.editor = Some(editor);
        self
    }

    pub fn with_enabled(mut self, on: bool) -> Self {
        self.enabled = on;
        self
    }

    // ------------------------------------------------------------------
    // DISPATCH
    // ------------------------------------------------------------------

    /// The kill-switch gate that every tool dispatch passes through.
    ///
    /// This is a named function rather than an inline
    /// `crate::kill_switch::check()?` at each site for two reasons.
    ///
    /// **It is the audit anchor.** `crate::hardening::gate` recognises
    /// `enforce_before_execution` as a gate call, which lets the audit
    /// assert that the gate is *first* in a body without depending on
    /// how the result is consumed (`?`, `.map_err`, `let _ =`).
    ///
    /// **It fixes the error type.** `ToolContext::execute` returns
    /// `Result<ToolResult>` with `anyhow::Error`, and the kill-switch
    /// engagement record is a structured error carrying the level and
    /// the reason. Flattening it here means both entry points report
    /// the same text, so an operator debugging an emergency stop sees
    /// one message rather than two shapes of the same message.
    ///
    /// The check itself is lock-free on the fast path: a single
    /// `AtomicU8::load(Acquire)`.
    pub fn enforce_before_execution() -> Result<()> {
        crate::kill_switch::check().map_err(|e| anyhow!("kill switch: {e}"))?;
        Ok(())
    }

    /// Execute a tool call.
    ///
    /// This is the *only* public entry point that touches the
    /// filesystem or spawns a subprocess. It never panics. Every
    /// error becomes a `ToolResult::error`.
    ///
    /// Destructive calls (`is_destructive`) are refused here with a
    /// `refusing destructive` error unless the caller uses
    /// `execute_approved`. The refusal is the last line of defense:
    /// the agent consent gate asks the human first, and only an
    /// approved call may use `execute_approved` (directly, or through
    /// `AuthorizedExecutor`, where ticket presentation is the
    /// approval). A bare `ToolContext` never runs `rm -rf`,
    /// `git reset --hard`, or their equivalents, no matter what a
    /// prompt-injected model asks for.
    ///
    /// The kill-switch gate is statement one, before the destructive
    /// check, so an engaged switch is reported as an engaged switch
    /// rather than as a destructive-call refusal. See
    /// [`ToolContext::enforce_before_execution`].
    pub async fn execute(&self, call: ToolCall) -> Result<ToolResult> {
        Self::enforce_before_execution()?;
        if is_destructive(&call) {
            return Ok(ToolResult::error(format!(
                "refusing destructive {}: requires explicit approval",
                call.label()
            )));
        }
        self.execute_approved(call).await
    }

    /// Execute a tool call with a prior approval on record.
    ///
    /// Identical to `execute` except the destructive-call refusal is
    /// skipped. Callers must only use this after consent was granted
    /// (agent consent gate) or a capability ticket was presented
    /// (`AuthorizedExecutor`). Test fixtures use it to exercise the
    /// operation itself rather than the approval gate.
    ///
    /// ## The kill-switch gate lives here
    ///
    /// This function is `pub` and it is the **terminal primitive**: every
    /// `ToolCall` variant, including `RunCommand`, `WriteFile`,
    /// `GitReset` and `GitCommit`, is dispatched from the `match` below.
    ///
    /// It used to perform no kill-switch check at all. Its four
    /// production callers each checked the switch first, so the switch
    /// was honoured in practice — but the guarantee was a property of
    /// four call sites rather than of the primitive. A fifth caller
    /// would have inherited full tool authority under an engaged switch
    /// with nothing to stop it.
    ///
    /// The gate is now statement one, here, so a new caller cannot
    /// forget it. `crate::hardening::gate::audit_execution_paths` audits
    /// that this stays true.
    pub async fn execute_approved(&self, call: ToolCall) -> Result<ToolResult> {
        // 0. Kill switch. Before validation, before the enabled check,
        //    before dispatch. The ordering is load-bearing: a gate after
        //    `validate()` would let a caller distinguish an invalid call
        //    from an engaged switch, which is an oracle, and a gate
        //    after the destructive check would return a refusal
        //    indistinguishable from the ordinary one.
        Self::enforce_before_execution()?;

        // 1. Validate.
        if let Err(e) = call.validate() {
            return Ok(ToolResult::error(format!("invalid call: {e:#}")));
        }

        // 2. Check the context is enabled.
        if !self.enabled {
            return Ok(ToolResult::error("tool context is disabled"));
        }

        // 3. Reject agent-level calls here. They are handled by the
        //    Agent's `run_agent_level` method.
        if call.is_agent_level() {
            return Ok(ToolResult::error(
                "agent-level tool; use Agent::run_agent_level",
            ));
        }

        // 4. Dispatch.
        match call {
            ToolCall::ReadFile { path } => self.read_file(&path).await,
            ToolCall::WriteFile { path, content } => self.write_file(&path, &content).await,
            ToolCall::ListDir { path } => self.list_dir(&path).await,
            ToolCall::Search { pattern, path } => self.search(&pattern, &path).await,
            ToolCall::RunCommand { cmd, args } => self.run_command(&cmd, &args).await,
            ToolCall::RunTest { scope } => self.run_test(scope.as_deref()).await,
            ToolCall::GitStatus => self.git_status().await,
            ToolCall::GitDiff { staged } => self.git_diff(staged).await,
            ToolCall::GitLog { limit } => self.git_log(limit).await,
            ToolCall::GitStage { path } => self.git_stage(path.as_deref()).await,
            ToolCall::GitCommit { message } => self.git_commit(&message).await,
            ToolCall::GitBranchCreate { name, checkout } => {
                self.git_branch_create(&name, checkout).await
            }
            ToolCall::GitBranchCheckout { name } => self.git_branch_checkout(&name).await,
            ToolCall::GitReset { n } => self.git_reset(n).await,
            ToolCall::ListSymbols { path } => self.list_symbols(&path).await,
            ToolCall::EditSymbol {
                path,
                symbol,
                new_content,
            } => self.edit_symbol(&path, &symbol, &new_content).await,
            ToolCall::AddAfterSymbol {
                path,
                symbol,
                content,
            } => self.add_after_symbol(&path, &symbol, &content).await,
            ToolCall::DeleteSymbol { path, symbol } => self.delete_symbol(&path, &symbol).await,
            ToolCall::RenameIdentifier {
                path,
                from,
                to,
                scope,
            } => {
                self.rename_identifier(&path, &from, &to, scope.as_deref())
                    .await
            }
            // Agent-level calls are handled above.
            ToolCall::ImpactOf { .. }
            | ToolCall::WhoCalls { .. }
            | ToolCall::UpdateTasks { .. }
            | ToolCall::MemoryWrite { .. } => Ok(ToolResult::error("unreachable agent-level tool")),
        }
    }

    // ============================================================================
    // TRANSACTED MUTATION  (Epic E: E03 / E04 / E06)
    // ============================================================================
    //
    // One helper, five call sites. A second implementation of this
    // sequence would be a second set of rules about when a file may be
    // written, and the two would drift on the failure path — which is
    // the only path that matters here.
    //
    // The sequence, and why each step is where it is:
    //
    //   adopt    capture the base hash (E04) BEFORE anything is written.
    //            After this point "what the file used to be" is fixed.
    //   lease    claim the path durably (E06). A concurrent holder gets
    //            a named conflict instead of a lost update.
    //   prepare  re-prove both. Nothing is written yet, so a refusal
    //            here costs nothing and leaves no trace.
    //   op       the existing atomic writer performs the byte swap.
    //   seal     read the result back off the disk and journal it. The
    //            record describes the disk, not an assumption.
    //   commit   mark committed, persist, release the lease.
    //
    // Every failure between `adopt` and `commit` restores the captured
    // base hash and aborts. There is no path that leaves a file changed
    // and unrecorded.
    async fn run_transactional<F, Fut, T>(
        &self,
        label: &str,
        path: &str,
        op: F,
    ) -> Result<(T, crate::edit_tx::TxOutcome), TxError>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        let Some(coord) = self.transactions.clone() else {
            // Unreachable from the five call sites, which all check
            // first. Kept as a refusal rather than an `expect` because
            // a panic here would be a claim about a call graph.
            return Err(TxError::Invalid {
                rel: path.to_string(),
                reason: "no transaction coordinator is attached".to_string(),
            });
        };
        let store = coord.store().clone();
        let owner = coord.owner().to_string();

        let mut tx = store.begin(&owner, label).await?;

        let key = match tx.adopt(path).await {
            Ok(k) => k,
            Err(e) => return Err(Self::abort_with(&mut tx, e).await),
        };
        if let Err(e) = tx.lease_all(coord.ttl_secs()).await {
            return Err(Self::abort_with(&mut tx, e).await);
        }
        if let Err(e) = tx.prepare().await {
            return Err(Self::abort_with(&mut tx, e).await);
        }

        let value = match op().await {
            Ok(v) => v,
            Err(e) => {
                // The writer may have renamed before failing. Restore
                // the captured base hash unconditionally instead of
                // assuming it left the file alone.
                let revert = tx.revert(&key).await;
                let _ = tx.abort().await;
                return Err(match revert {
                    Ok(_) => TxError::Invalid {
                        rel: key,
                        reason: format!("{label}: {e:#}"),
                    },
                    Err(re) => TxError::Invalid {
                        rel: key,
                        reason: format!(
                            "{label}: {e:#}; and the file could not be restored: {re:#}"
                        ),
                    },
                });
            }
        };

        if let Err(e) = tx.seal(&key).await {
            let revert = tx.revert(&key).await;
            let _ = tx.abort().await;
            return Err(match revert {
                Ok(_) => e,
                Err(re) => TxError::Invalid {
                    rel: key,
                    reason: format!(
                        "could not record the edit ({e:#}); the file was restored ({re:#})"
                    ),
                },
            });
        }

        let outcome = tx.commit().await?;
        Ok((value, outcome))
    }

    /// Abort a transaction and hand back the original error.
    ///
    /// A named function rather than a local closure returning an async
    /// block: the borrow of `tx` across the await has to be stated once,
    /// in one place, or it gets restated at four call sites and drifts.
    async fn abort_with(tx: &mut crate::edit_tx::EditTransaction, cause: TxError) -> TxError {
        let _ = tx.abort().await;
        cause
    }

    /// Render the transaction line appended to a mutating tool result.
    ///
    /// The id is what makes a tool result traceable to a journal: an
    /// operator reading a transcript can go straight to
    /// `.milo/edit-tx/journal/<id>.jsonl`.
    fn tx_line(outcome: &crate::edit_tx::TxOutcome) -> String {
        let shown = outcome.tx_id.len().min(12);
        let id = outcome.tx_id.get(..shown).unwrap_or("");
        format!(
            "  [transaction {id} — phase {phase}, {files} file(s)]\n",
            phase = outcome.phase.label(),
            files = outcome.files.len(),
        )
    }

    // ------------------------------------------------------------------
    // FILESYSTEM
    // ------------------------------------------------------------------

    async fn read_file(&self, path: &str) -> Result<ToolResult> {
        let full = match safe_join(&self.root, path) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("path refused: {e}"))),
        };
        if let Err(e) = refuse_symlink_escape(&self.root, &full, path) {
            return Ok(ToolResult::error(format!("{e:#}")));
        };
        let meta = match tokio::fs::metadata(&full).await {
            Ok(m) => m,
            Err(e) => {
                return Ok(ToolResult::error(format!("stat {path}: {e}")));
            }
        };
        if !meta.is_file() {
            return Ok(ToolResult::error(format!("{path} is not a file")));
        }
        if meta.len() > MAX_FILE_READ_BYTES {
            return Ok(ToolResult::error(format!(
                "{path} exceeds {MAX_FILE_READ_BYTES} bytes ({} given)",
                meta.len()
            )));
        }
        match tokio::fs::read(&full).await {
            Ok(bytes) => {
                if bytes.iter().take(8192).any(|&b| b == 0) {
                    return Ok(ToolResult::error(format!("{path} is a binary file")));
                }
                match String::from_utf8(bytes) {
                    Ok(s) => Ok(ToolResult::ok(s)),
                    Err(e) => Ok(ToolResult::error(format!("{path} is not valid UTF-8: {e}"))),
                }
            }
            Err(e) => Ok(ToolResult::error(format!("read {path}: {e}"))),
        }
    }

    async fn write_file(&self, path: &str, content: &str) -> Result<ToolResult> {
        let full = match safe_join(&self.root, path) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("path refused: {e}"))),
        };
        if let Err(e) = refuse_symlink_escape(&self.root, &full, path) {
            return Ok(ToolResult::error(format!("{e:#}")));
        };
        if content.len() > MAX_FILE_WRITE_BYTES {
            return Ok(ToolResult::error(format!(
                "content exceeds {MAX_FILE_WRITE_BYTES} bytes"
            )));
        }

        if self.transactions.is_some() {
            // Transactional path. See `run_transactional` for why the
            // values move into the closure rather than being borrowed.
            let full_for_tx = full.clone();
            let content_for_tx = content.to_string();
            let diff_path = path.to_string();
            let result = self
                .run_transactional("write_file", path, move || {
                    let full = full_for_tx.clone();
                    let content = content_for_tx.clone();
                    let diff_path = diff_path.clone();
                    async move {
                        let previous = tokio::fs::read_to_string(&full).await.ok();
                        write_atomic(&full, content.as_bytes()).await?;
                        let diff: Option<String> =
                            previous.map(|p| unified_diff(&p, &content, &diff_path));
                        Ok::<Option<String>, anyhow::Error>(diff)
                    }
                })
                .await;

            return match result {
                Ok((diff, outcome)) => {
                    let mut r = ToolResult::ok(format!(
                        "wrote {} bytes to {path}{}",
                        content.len(),
                        Self::tx_line(&outcome)
                    ));
                    if let Some(d) = diff {
                        r = r.with_diff(d);
                    }
                    Ok(r)
                }
                Err(e) => Ok(ToolResult::error(format!("write_file: {e}"))),
            };
        }

        // Read the previous version for the diff.
        let previous = tokio::fs::read_to_string(&full).await.ok();
        // Write atomically.
        if let Err(e) = write_atomic(&full, content.as_bytes()).await {
            return Ok(ToolResult::error(format!("write {path}: {e:#}")));
        }
        let diff = previous.map(|p| unified_diff(&p, content, path));
        let mut r = ToolResult::ok(format!("wrote {} bytes to {path}", content.len()));
        if let Some(d) = diff {
            r = r.with_diff(d);
        }
        Ok(r)
    }

    async fn list_dir(&self, path: &str) -> Result<ToolResult> {
        let full = match safe_join(&self.root, path) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("path refused: {e}"))),
        };
        if let Err(e) = refuse_symlink_escape(&self.root, &full, path) {
            return Ok(ToolResult::error(format!("{e:#}")));
        };
        let meta = match tokio::fs::metadata(&full).await {
            Ok(m) => m,
            Err(e) => return Ok(ToolResult::error(format!("stat {path}: {e}"))),
        };
        if !meta.is_dir() {
            return Ok(ToolResult::error(format!("{path} is not a directory")));
        }
        let mut entries: Vec<String> = Vec::new();
        let mut rd = match tokio::fs::read_dir(&full).await {
            Ok(r) => r,
            Err(e) => return Ok(ToolResult::error(format!("read_dir {path}: {e}"))),
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            if entries.len() >= MAX_LIST_ENTRIES {
                entries.push("…[truncated]".into());
                break;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let suffix = match entry.file_type().await {
                Ok(ft) if ft.is_dir() => "/",
                _ => "",
            };
            entries.push(format!("{name}{suffix}"));
        }
        entries.sort();
        Ok(ToolResult::ok(entries.join("\n")))
    }

    async fn search(&self, pattern: &str, path: &str) -> Result<ToolResult> {
        let full = match safe_join(&self.root, path) {
            Ok(p) => p,
            Err(e) => return Ok(ToolResult::error(format!("path refused: {e}"))),
        };
        if let Err(e) = refuse_symlink_escape(&self.root, &full, path) {
            return Ok(ToolResult::error(format!("{e:#}")));
        };
        let pattern_owned = pattern.to_string();
        let full_owned = full.clone();
        let result = tokio::task::spawn_blocking(move || search_sync(&full_owned, &pattern_owned))
            .await
            .map_err(|e| anyhow!("search join: {e}"))?;
        match result {
            Ok(hits) => Ok(ToolResult::ok(hits)),
            Err(e) => Ok(ToolResult::error(format!("search: {e:#}"))),
        }
    }

    // ------------------------------------------------------------------
    // COMMANDS
    // ------------------------------------------------------------------

    async fn run_command(&self, cmd: &str, args: &[String]) -> Result<ToolResult> {
        let timeout = Duration::from_secs(self.command_timeout_secs);
        match run_subprocess(&self.root, cmd, args, timeout).await {
            Ok(out) => Ok(out),
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    async fn run_test(&self, scope: Option<&str>) -> Result<ToolResult> {
        // Detect the test command from the workspace.
        let Some((cmd, args)) = detect_test_command(&self.root) else {
            return Ok(ToolResult::error(
                "no test runner detected (Cargo.toml, package.json, \
                     go.mod, pyproject.toml, Makefile)",
            ));
        };
        let mut all_args = args;
        if let Some(s) = scope {
            all_args.push(s.to_string());
        }
        let timeout = Duration::from_secs(self.command_timeout_secs);
        match run_subprocess(&self.root, &cmd, &all_args, timeout).await {
            Ok(out) => Ok(out),
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    // ------------------------------------------------------------------
    // GIT
    // ------------------------------------------------------------------

    async fn open_git(&self) -> Result<GitRepo> {
        GitRepo::open(&self.root)?
            .ok_or_else(|| anyhow!("no git repository at {}", self.root.display()))
    }

    async fn git_status(&self) -> Result<ToolResult> {
        match self.open_git().await {
            Ok(repo) => match repo.status() {
                Ok(s) => Ok(ToolResult::ok(s.render())),
                Err(e) => Ok(ToolResult::error(format!("git status: {e:#}"))),
            },
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    async fn git_diff(&self, staged: bool) -> Result<ToolResult> {
        match self.open_git().await {
            Ok(repo) => {
                let r = if staged {
                    repo.diff_staged()
                } else {
                    repo.diff_unstaged()
                };
                match r {
                    Ok(d) => {
                        let out = if d.is_empty() {
                            "(no changes)".into()
                        } else {
                            truncate_string(d, MAX_OUTPUT_BYTES)
                        };
                        Ok(ToolResult::ok(out))
                    }
                    Err(e) => Ok(ToolResult::error(format!("git diff: {e:#}"))),
                }
            }
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    async fn git_log(&self, limit: usize) -> Result<ToolResult> {
        match self.open_git().await {
            Ok(repo) => match repo.log(limit) {
                Ok(commits) => {
                    let mut out = String::new();
                    for c in &commits {
                        out.push_str(&c.render());
                        out.push('\n');
                    }
                    Ok(ToolResult::ok(out))
                }
                Err(e) => Ok(ToolResult::error(format!("git log: {e:#}"))),
            },
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    async fn git_stage(&self, path: Option<&str>) -> Result<ToolResult> {
        match self.open_git().await {
            Ok(repo) => {
                let r = if let Some(p) = path {
                    repo.stage(p)
                } else {
                    repo.stage_all()
                };
                match r {
                    Ok(()) => Ok(ToolResult::ok(if let Some(p) = path {
                        format!("staged {p}")
                    } else {
                        "staged all changes".into()
                    })),
                    Err(e) => Ok(ToolResult::error(format!("git stage: {e:#}"))),
                }
            }
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    async fn git_commit(&self, message: &str) -> Result<ToolResult> {
        let repo = match self.open_git().await {
            Ok(repo) => repo,
            Err(e) => return Ok(ToolResult::error(format!("{e:#}"))),
        };
        // git's precedence: an explicit `GIT_AUTHOR_*` override first,
        // then the repository's configured identity. There is deliberately
        // no default. The previous code fell back to "Milo <milo@local>",
        // so on a normal machine — where the identity lives in git config,
        // not in the environment — every agent commit was attributed to
        // the tool instead of the person who made the change.
        let Some((name, email)) = resolve_author(
            std::env::var("GIT_AUTHOR_NAME").ok(),
            std::env::var("GIT_AUTHOR_EMAIL").ok(),
            repo.author_identity().ok().flatten(),
        ) else {
            return Ok(ToolResult::error(
                "git commit: no author identity (set user.name and user.email in git \
                     config, or GIT_AUTHOR_NAME and GIT_AUTHOR_EMAIL)",
            ));
        };
        match repo.commit(message, &name, &email) {
            Ok(sha) => Ok(ToolResult::ok(format!("committed {sha}"))),
            Err(e) => Ok(ToolResult::error(format!("git commit: {e:#}"))),
        }
    }

    async fn git_branch_create(&self, name: &str, checkout: bool) -> Result<ToolResult> {
        match self.open_git().await {
            Ok(repo) => match repo.create_branch(name, checkout) {
                Ok(()) => Ok(ToolResult::ok(format!(
                    "created branch {name}{}",
                    if checkout { " (checked out)" } else { "" }
                ))),
                Err(e) => Ok(ToolResult::error(format!("git branch: {e:#}"))),
            },
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    async fn git_branch_checkout(&self, name: &str) -> Result<ToolResult> {
        match self.open_git().await {
            Ok(repo) => match repo.checkout_branch(name, false) {
                Ok(()) => Ok(ToolResult::ok(format!("checked out {name}"))),
                Err(e) => Ok(ToolResult::error(format!("git checkout: {e:#}"))),
            },
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    async fn git_reset(&self, n: usize) -> Result<ToolResult> {
        match self.open_git().await {
            Ok(repo) => match repo.reset_soft(n) {
                Ok(()) => Ok(ToolResult::ok(format!("reset HEAD~{n} (soft)"))),
                Err(e) => Ok(ToolResult::error(format!("git reset: {e:#}"))),
            },
            Err(e) => Ok(ToolResult::error(format!("{e:#}"))),
        }
    }

    // ------------------------------------------------------------------
    // SYMBOL OPERATIONS (edit.rs)
    // ------------------------------------------------------------------

    fn editor(&self) -> Result<Arc<Editor>> {
        match &self.editor {
            Some(e) => Ok(e.clone()),
            None => Ok(Arc::new(Editor::new(self.root.clone())?)),
        }
    }

    async fn list_symbols(&self, path: &str) -> Result<ToolResult> {
        let editor = match self.editor() {
            Ok(e) => e,
            Err(e) => {
                return Ok(ToolResult::error(format!("editor init: {e:#}")));
            }
        };
        match editor.list_symbols(path).await {
            Ok(symbols) => {
                if symbols.is_empty() {
                    return Ok(ToolResult::ok(format!("(no symbols found in {path})")));
                }
                let mut out = String::new();
                for s in &symbols {
                    out.push_str(&s.render());
                    out.push('\n');
                }
                Ok(ToolResult::ok(out))
            }
            Err(e) => Ok(ToolResult::error(format!("list_symbols: {e:#}"))),
        }
    }

    async fn edit_symbol(&self, path: &str, symbol: &str, new_content: &str) -> Result<ToolResult> {
        let editor = match self.editor() {
            Ok(e) => e,
            Err(e) => {
                return Ok(ToolResult::error(format!("editor init: {e:#}")));
            }
        };
        if self.transactions.is_some() {
            let ed = editor.clone();
            let p = path.to_string();
            let sym = symbol.to_string();
            let body = new_content.to_string();
            let result = self
                .run_transactional("edit_symbol", path, move || {
                    let ed = ed.clone();
                    let p = p.clone();
                    let sym = sym.clone();
                    let body = body.clone();
                    async move { ed.edit_symbol(&p, &sym, &body).await }
                })
                .await;
            return Self::render_edit("edit_symbol", result);
        }
        match editor.edit_symbol(path, symbol, new_content).await {
            Ok(r) => {
                let mut res = ToolResult::ok(r.render());
                if let Some(d) = r.diff {
                    res = res.with_diff(d);
                }
                Ok(res)
            }
            Err(e) => Ok(ToolResult::error(format!("edit_symbol: {e:#}"))),
        }
    }

    async fn add_after_symbol(
        &self,
        path: &str,
        symbol: &str,
        content: &str,
    ) -> Result<ToolResult> {
        let editor = match self.editor() {
            Ok(e) => e,
            Err(e) => {
                return Ok(ToolResult::error(format!("editor init: {e:#}")));
            }
        };
        if self.transactions.is_some() {
            let ed = editor.clone();
            let p = path.to_string();
            let sym = symbol.to_string();
            let body = content.to_string();
            let result = self
                .run_transactional("add_after_symbol", path, move || {
                    let ed = ed.clone();
                    let p = p.clone();
                    let sym = sym.clone();
                    let body = body.clone();
                    async move { ed.add_after_symbol(&p, &sym, &body).await }
                })
                .await;
            return Self::render_edit("add_after_symbol", result);
        }
        match editor.add_after_symbol(path, symbol, content).await {
            Ok(r) => {
                let mut res = ToolResult::ok(r.render());
                if let Some(d) = r.diff {
                    res = res.with_diff(d);
                }
                Ok(res)
            }
            Err(e) => Ok(ToolResult::error(format!("add_after_symbol: {e:#}"))),
        }
    }

    async fn delete_symbol(&self, path: &str, symbol: &str) -> Result<ToolResult> {
        let editor = match self.editor() {
            Ok(e) => e,
            Err(e) => {
                return Ok(ToolResult::error(format!("editor init: {e:#}")));
            }
        };
        if self.transactions.is_some() {
            let ed = editor.clone();
            let p = path.to_string();
            let sym = symbol.to_string();
            let result = self
                .run_transactional("delete_symbol", path, move || {
                    let ed = ed.clone();
                    let p = p.clone();
                    let sym = sym.clone();
                    async move { ed.delete_symbol(&p, &sym).await }
                })
                .await;
            return Self::render_edit("delete_symbol", result);
        }
        match editor.delete_symbol(path, symbol).await {
            Ok(r) => {
                let mut res = ToolResult::ok(r.render());
                if let Some(d) = r.diff {
                    res = res.with_diff(d);
                }
                Ok(res)
            }
            Err(e) => Ok(ToolResult::error(format!("delete_symbol: {e:#}"))),
        }
    }

    async fn rename_identifier(
        &self,
        path: &str,
        from: &str,
        to: &str,
        scope: Option<&str>,
    ) -> Result<ToolResult> {
        // Scope is recorded but not enforced by `edit.rs`: the
        // capability set is the authority on where an edit may occur.
        let _ = scope;
        let editor = match self.editor() {
            Ok(e) => e,
            Err(e) => {
                return Ok(ToolResult::error(format!("editor init: {e:#}")));
            }
        };
        if self.transactions.is_some() {
            let ed = editor.clone();
            let p = path.to_string();
            let f = from.to_string();
            let t = to.to_string();
            let result = self
                .run_transactional("rename_identifier", path, move || {
                    let ed = ed.clone();
                    let p = p.clone();
                    let f = f.clone();
                    let t = t.clone();
                    async move { ed.rename_identifier(&p, &f, &t).await }
                })
                .await;
            return Self::render_edit("rename_identifier", result);
        }
        match editor.rename_identifier(path, from, to).await {
            Ok(r) => {
                let mut res = ToolResult::ok(r.render());
                if let Some(d) = r.diff {
                    res = res.with_diff(d);
                }
                Ok(res)
            }
            Err(e) => Ok(ToolResult::error(format!("rename_identifier: {e:#}"))),
        }
    }

    /// Turn a transactional edit's `(EditResult, TxOutcome)` into a
    /// [`ToolResult`], keeping the diff and appending the trace line.
    fn render_edit(
        label: &str,
        result: Result<(EditResult, crate::edit_tx::TxOutcome), TxError>,
    ) -> Result<ToolResult> {
        match result {
            Ok((edit, outcome)) => {
                let mut res =
                    ToolResult::ok(format!("{}{}", edit.render(), Self::tx_line(&outcome)));
                if let Some(d) = edit.diff {
                    res = res.with_diff(d);
                }
                Ok(res)
            }
            Err(e) => Ok(ToolResult::error(format!("{label}: {e}"))),
        }
    }
}

// ============================================================================
// SAFE JOIN
// ============================================================================

/// Join `rel` onto `root`, refusing any path that could escape the
/// root.
///
/// Rejects:
///   * empty paths
///   * absolute paths (Unix and Windows)
///   * UNC paths (`\\server\share`) and extended-length prefixes
///   * `..` segments
///   * NUL bytes
///   * paths that exceed `MAX_PATH_BYTES`
pub fn safe_join(root: &Path, rel: &str) -> Result<PathBuf> {
    if rel.is_empty() {
        return Err(anyhow!("path is empty"));
    }
    if rel.len() > MAX_PATH_BYTES {
        return Err(anyhow!("path exceeds {MAX_PATH_BYTES} bytes"));
    }
    if rel.contains('\0') {
        return Err(anyhow!("path contains NUL"));
    }
    // Control characters (newline, tab, escapes) have no legitimate
    // use in a workspace path and enable log injection plus
    // downstream tool confusion. Reject them at the boundary.
    if rel.chars().any(char::is_control) {
        return Err(anyhow!("path contains control characters"));
    }
    // A leading tilde invites shell home-directory expansion in any
    // downstream consumer that performs it. The join itself would
    // stay inside the root, but the boundary refuses the ambiguity.
    if rel == "~" || rel.starts_with("~/") || rel.starts_with("~\\") {
        return Err(anyhow!("tilde expansion refused: {rel}"));
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(anyhow!("absolute path refused: {rel}"));
    }
    if rel.starts_with("\\\\") {
        return Err(anyhow!("UNC path refused: {rel}"));
    }
    if rel.starts_with("\\\\?\\") {
        return Err(anyhow!("extended-length path refused: {rel}"));
    }
    // Reject Windows drive letters.
    let b = rel.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err(anyhow!("drive-letter path refused: {rel}"));
    }

    let mut out = root.to_path_buf();
    for part in rel.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(anyhow!("path traversal refused: {rel}"));
        }
        // Dot-only components longer than `..` (`...`, `....`) are
        // never legitimate names and are the classic evasion shape
        // (`....//` collapses to `../` in naive normalizers
        // downstream). Refuse them at the boundary.
        if part.len() >= 2 && part.chars().all(|c| c == '.') {
            return Err(anyhow!("dot-only component refused: {part}"));
        }
        // Reject reserved Windows device names.
        let upper = part.to_ascii_uppercase();
        let stem = upper.split('.').next().unwrap_or(&upper);
        if is_reserved_windows_name(stem) {
            return Err(anyhow!("reserved device name refused: {part}"));
        }
        // Windows strips trailing dots and spaces from every component
        // (Win32 canonicalisation). The lexical name checked here would
        // then differ from the effective file: `x/evil.exe.` opens and
        // creates `x/evil.exe`, so a name- or extension-based policy
        // can be bypassed in either direction; and `CON ` is the console
        // once the space is stripped, slipping past the reserved-name
        // check above. Git refuses such components on Windows checkouts
        // as well (trailing dot or whitespace in a path is invalid
        // there), so they are never legitimate in this workspace.
        if part.ends_with('.') || part.ends_with(' ') {
            return Err(anyhow!("trailing dot or space refused: {part}"));
        }
        out.push(part);
    }

    // Final containment check (defense in depth: catches any case
    // we missed above).
    if !out.starts_with(root) {
        return Err(anyhow!("path escapes root: {rel}"));
    }
    Ok(out)
}

/// P3 symlink guard (Block PU follow-up, one-pass V5): `safe_join`
/// is purely lexical, so a symlink planted inside the root escapes
/// every check above (`metadata` follows links). Refuse a symlinked
/// final component plus any symlinked ancestor, fail-closed; the
/// TOCTOU race is shared with the edit/checkpoint paths and
/// documented at the helper. Returns `Err` for refusal (callers
/// render it as `ToolResult::error`, same as a `safe_join` refusal).
///
/// Windows note (17.10.2026): "symlink" is decided by
/// `checkpoint::is_link_like`, which on Windows is
/// `FILE_ATTRIBUTE_REPARSE_POINT` - every reparse point, junction
/// included. **No escape was found and none is claimed**: the previous
/// `FileType::is_symlink()` returns true for a junction too (measured),
/// so the behaviour of this function is unchanged. What changed is that
/// the rule is named once instead of being copied at 29 call sites, and
/// that it depends on the attribute rather than on a stdlib detail that
/// could be narrowed later. Unix behaviour is bit-for-bit unchanged.
fn refuse_symlink_escape(root: &Path, full: &Path, rel: &str) -> Result<()> {
    match std::fs::symlink_metadata(full) {
        Ok(m) if crate::checkpoint::is_link_like(&m) => {
            return Err(anyhow!("symlink refused: {rel}"));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(anyhow!("cannot verify {rel}: {e}"));
        }
    }
    ensure_no_symlink_ancestor(root, full)
}

/// The reserved Windows device names, as ONE list.
///
/// `pub` since 19.10. because a second copy of this rule appeared in
/// `edit::resolve_workspace_path` (found by
/// `safe-join-reuse-survey.js`). A reserved name is a device, not a
/// file: writing to `NUL` discards, `COM1` reaches a serial port. Same
/// shape as the link predicate - a rule written twice drifts, and the
/// copy nobody audits is the one that drifts.
pub const RESERVED_WINDOWS_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Is `stem` (upper-case, extension stripped) a reserved device name?
pub fn is_reserved_windows_name(stem: &str) -> bool {
    RESERVED_WINDOWS_NAMES.contains(&stem)
}

// ============================================================================
// DESTRUCTIVE CLASSIFICATION
// ============================================================================

/// Classify whether a tool call is destructive: capable of
/// irreversibly changing the workspace or its environment.
///
/// A destructive call must be confirmed by the user even if the
/// policy would otherwise auto-approve it.
pub fn is_destructive(call: &ToolCall) -> bool {
    match call {
        // Git history rewrites are destructive.
        ToolCall::GitReset { .. } => true,
        // A raw command may be anything.
        ToolCall::RunCommand { cmd, args } => is_destructive_command(cmd, args),
        // `git push` is reachable only through `RunCommand`.
        // Commits and branch operations are ordinary local work.
        ToolCall::GitCommit { .. }
        | ToolCall::GitBranchCreate { .. }
        | ToolCall::GitBranchCheckout { .. } => false,
        // Deleting a symbol is a local mutation but not destructive.
        ToolCall::DeleteSymbol { .. } => false,
        // Everything else is non-destructive from the policy's
        // perspective.
        ToolCall::ReadFile { .. }
        | ToolCall::WriteFile { .. }
        | ToolCall::ListDir { .. }
        | ToolCall::Search { .. }
        | ToolCall::RunTest { .. }
        | ToolCall::GitStatus
        | ToolCall::GitDiff { .. }
        | ToolCall::GitLog { .. }
        | ToolCall::GitStage { .. }
        | ToolCall::ListSymbols { .. }
        | ToolCall::EditSymbol { .. }
        | ToolCall::AddAfterSymbol { .. }
        | ToolCall::RenameIdentifier { .. }
        | ToolCall::ImpactOf { .. }
        | ToolCall::WhoCalls { .. }
        | ToolCall::UpdateTasks { .. }
        | ToolCall::MemoryWrite { .. } => false,
    }
}

fn is_destructive_command(cmd: &str, args: &[String]) -> bool {
    const INLINE_EVAL: &[(&str, &[&str])] = &[
        ("python", &["-c"]),
        ("python3", &["-c"]),
        ("py", &["-c"]),
        ("node", &["-e", "--eval"]),
        ("deno", &["eval"]),
        ("bun", &["-e", "--eval"]),
        ("perl", &["-e", "-E"]),
        ("ruby", &["-e"]),
        ("php", &["-r"]),
    ];
    // Normalize for matching: strip directories (`/sbin/rm` →
    // `rm`) and extensions (`mkfs.ext4` → `mkfs`, `rm.exe` →
    // `rm`). Evasion by path or suffix must not dodge the gate.
    // Matching stays conservative: normalization can only flag
    // MORE commands destructive, never fewer.
    let base = cmd
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(cmd)
        .split('.')
        .next()
        .unwrap_or(cmd);
    let c = base.trim().to_ascii_lowercase();
    if matches!(
        c.as_str(),
        "rm" | "rmdir" | "shred" | "mkfs" | "dd" | "fdisk" | "parted"
    ) {
        return true;
    }
    if c == "git" {
        let sub = args
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            sub.as_str(),
            "push" | "reset" | "clean" | "rebase" | "filter-branch"
        ) {
            return true;
        }
        // `git checkout -f` or `git checkout .` are destructive.
        if sub == "checkout" {
            let has_force = args.iter().any(|a| a == "-f" || a == "--force");
            let has_dot = args.iter().any(|a| a == ".");
            if has_force || has_dot {
                return true;
            }
        }
        if sub == "branch" {
            let has_delete = args
                .iter()
                .any(|a| a == "-D" || a == "-d" || a == "--delete");
            if has_delete {
                return true;
            }
        }
    }
    if matches!(
        c.as_str(),
        "sh" | "bash" | "zsh" | "fish" | "powershell" | "cmd"
    ) {
        // A shell invocation with `-c` is by definition arbitrary.
        return args.iter().any(|a| a == "-c" || a == "/c");
    }
    // Same rule, same reason: an interpreter handed source on the command
    // line is arbitrary execution. `python -c "import shutil;
    // shutil.rmtree(...)"` has exactly the effect of the `rm -rf` this
    // gate refuses, and it reached the `false` at the end of this
    // function before this branch existed - a hole in a gate whose own
    // comment one branch above already states the rule, just applied to
    // six shells instead of to interpreters.
    //
    // The flags do not agree per interpreter, hence the table. Flagging a
    // harmless `-c` is the intended trade, and the precedent is the
    // branch above: `bash -c "echo hi"` is already destructive here. A
    // false prompt costs one click; a missed one costs the filesystem.
    for (name, flags) in INLINE_EVAL {
        if c == *name {
            return args.iter().any(|a| flags.contains(&a.as_str()));
        }
    }
    if c == "sudo" || c == "su" {
        return true;
    }
    if c == "docker" || c == "podman" {
        let sub = args
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            sub.as_str(),
            "rm" | "rmi" | "prune" | "system" | "kill" | "stop"
        ) {
            return true;
        }
    }
    if c == "kubectl" {
        let sub = args
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(sub.as_str(), "delete" | "drain" | "cordon" | "taint") {
            return true;
        }
    }
    if c == "find" {
        // `find . -delete` removes everything it matches, which is `rm`
        // with a pattern instead of a path - same intent, so it belongs
        // on this list without needing a new rule. Matched exactly, and
        // that is deliberate: GNU find flags are case-sensitive, so
        // `-DELETE` is a different (invalid) flag, not an evasion.
        //
        // `find . -exec rm {} +` is NOT handled here, and neither are
        // `busybox rm -rf /` or `xargs rm`. Those need a rule this
        // function does not have: that a destructive command stays
        // destructive when it is an *argument* to a wrapper rather than
        // the command itself. Adding it changes what a normal `find`,
        // `grep` or `xargs` call costs, so it is a decision to make
        // deliberately, not a gap to patch quietly.
        if args.iter().any(|a| a == "-delete") {
            return true;
        }
    }
    false
}

// ============================================================================
// SUBPROCESS
// ============================================================================

async fn run_subprocess(
    cwd: &Path,
    cmd: &str,
    args: &[String],
    timeout: Duration,
) -> Result<ToolResult> {
    let mut command = crate::childproc::cmd_async(cmd);
    command
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Environment allowlist.
    command.env_clear();
    for &name in KEPT_ENV {
        if let Ok(v) = std::env::var(name) {
            command.env(name, v);
        }
    }
    // Prevent prompts that would block the process.
    command.env("GIT_TERMINAL_PROMPT", "0");
    command.env("CI", "true");

    // Own process group (P5 — no orphaned grandchildren). A tool that
    // spawns children (`make`, `npm`, shell wrappers, `cargo test`
    // runners) leaves grandchildren behind when only the direct child
    // is killed on timeout/drop; those can keep file handles (or the
    // workspace lock) alive. The group is what makes the tree killable
    // as a whole: on Unix it is signalled with `kill(-pgid)`, on
    // Windows the child is put into a kill-on-close job object.
    // Unix: new process group; Windows: CREATE_NEW_PROCESS_GROUP (0x200).
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        command.creation_flags(crate::childproc::WINDOWS_HIDDEN);
    }

    // The command has to be stoppable as a TREE. `TreeGuard::prepare`
    // runs before the spawn (the Windows side needs a timestamp from
    // before it, to recognise the child's handle later), and `attach`
    // fails closed: if the construct cannot be established, the command
    // does not run at all.
    let mut tree = match crate::sandbox::process_tree::TreeGuard::prepare() {
        Ok(t) => t,
        Err(e) => return Err(anyhow!("{cmd}: {e}")),
    };

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Err(anyhow!("spawn {cmd}: {e}"));
        }
    };
    if let Err(e) = tree.attach(&child) {
        // The child is already running. Stop it before refusing: a
        // command whose tree cannot be bounded must not keep running.
        let _ = child.start_kill();
        return Err(anyhow!("{cmd}: {e}"));
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    // Read stdout and stderr concurrently with a shared timeout.
    let stdout_task = tokio::spawn(async move {
        let mut out = Vec::new();
        if let Some(mut s) = stdout {
            let mut chunk = [0u8; 8192];
            loop {
                match s.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if out.len() < MAX_STDOUT_BYTES {
                            let remaining = MAX_STDOUT_BYTES - out.len();
                            let take = n.min(remaining);
                            out.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        out
    });

    let stderr_task = tokio::spawn(async move {
        let mut out = Vec::new();
        if let Some(mut s) = stderr {
            let mut chunk = [0u8; 8192];
            loop {
                match s.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if out.len() < MAX_STDERR_BYTES {
                            let remaining = MAX_STDERR_BYTES - out.len();
                            let take = n.min(remaining);
                            out.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        out
    });

    let status = match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            // The tree goes with the child: a command that failed must
            // not leave descendants running either.
            let _ = tree.kill_tree();
            let _ = child.start_kill();
            return Err(anyhow!("wait {cmd}: {e}"));
        }
        Err(_) => {
            // The timeout is a boundary: after it, NOTHING of this
            // command may still be running. Killing only the direct
            // child leaves its grandchildren alive, holding file
            // handles and the workspace lock.
            let _ = tree.kill_tree();
            let _ = child.start_kill();
            return Err(anyhow!("{cmd} timed out after {timeout:?}"));
        }
    };

    let stdout = match stdout_task.await {
        Ok(b) => b,
        // BUGFIX: a failed reader task (panic/cancel) must not become
        // empty output on an Ok result — that hides infra failure as
        // "(no output)". Fail the command instead. (UNVERIFIED.)
        Err(e) => return Err(anyhow!("stdout reader failed: {e}")),
    };
    let stderr = match stderr_task.await {
        Ok(b) => b,
        Err(e) => return Err(anyhow!("stderr reader failed: {e}")),
    };

    let stdout_str = String::from_utf8_lossy(&stdout).to_string();
    let stderr_str = String::from_utf8_lossy(&stderr).to_string();

    let ok = status.success();
    let mut out = String::new();
    if !stdout_str.is_empty() {
        out.push_str(&stdout_str);
    }
    if !stderr_str.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("[stderr]\n");
        out.push_str(&stderr_str);
    }
    if out.is_empty() {
        out = if ok {
            "(no output)".into()
        } else {
            format!("command exited with status {:?}", status.code())
        };
    }
    out = truncate_string(out, MAX_OUTPUT_BYTES);

    // The command finished on its own. Leave anything it started
    // running: a tool may legitimately start something that outlives
    // it. (The guard would otherwise kill the tree on drop.)
    tree.disarm();

    if ok {
        Ok(ToolResult::ok(out))
    } else {
        // A non-zero exit is a legitimate result; the caller will
        // decide whether it is a failure. We mark `ok = false` and
        // preserve the output for the caller's diagnosis.
        Ok(ToolResult {
            ok: false,
            output: out,
            diff: None,
        })
    }
}

// ============================================================================
// TEST DETECTION
// ============================================================================

/// Detect the workspace's test command from its manifests.
fn detect_test_command(root: &Path) -> Option<(String, Vec<String>)> {
    if root.join("Cargo.toml").is_file() {
        return Some(("cargo".into(), vec!["test".into()]));
    }
    if root.join("package.json").is_file() {
        // Prefer `npm test` if a `test` script exists.
        if let Ok(s) = std::fs::read_to_string(root.join("package.json")) {
            if s.contains("\"test\"") {
                return Some(("npm".into(), vec!["test".into()]));
            }
        }
    }
    if root.join("go.mod").is_file() {
        return Some(("go".into(), vec!["test".into(), "./...".into()]));
    }
    if root.join("pyproject.toml").is_file() || root.join("requirements.txt").is_file() {
        return Some(("pytest".into(), vec![]));
    }
    if root.join("Makefile").is_file() {
        return Some(("make".into(), vec!["test".into()]));
    }
    if root.join("justfile").is_file() {
        return Some(("just".into(), vec!["test".into()]));
    }
    None
}

// ============================================================================
// SEARCH (sync)
// ============================================================================

fn search_sync(root: &Path, pattern: &str) -> Result<String> {
    if pattern.is_empty() {
        return Err(anyhow!("search pattern is empty"));
    }
    if pattern.len() > MAX_SEARCH_PATTERN_BYTES {
        return Err(anyhow!("pattern exceeds {MAX_SEARCH_PATTERN_BYTES} bytes"));
    }

    let mut hits: Vec<String> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut files_seen = 0usize;

    'outer: while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if hits.len() >= MAX_SEARCH_HITS {
                break 'outer;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if SKIP_DIRS.iter().any(|d| *d == name) {
                continue;
            }
            let path = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push((path, depth.saturating_add(1)));
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            files_seen = files_seen.saturating_add(1);
            if files_seen > MAX_SEARCH_FILES {
                break 'outer;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.len() > MAX_SEARCH_FILE_BYTES {
                continue;
            }
            let Ok(content) = std::fs::read(&path) else {
                continue;
            };
            if content.iter().take(8192).any(|&b| b == 0) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&content) else {
                continue;
            };
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            for (idx, line) in text.lines().enumerate() {
                if line.contains(pattern) {
                    hits.push(format!("{}:{}:{}", rel, idx + 1, truncate(line, 200)));
                    if hits.len() >= MAX_SEARCH_HITS {
                        break 'outer;
                    }
                }
            }
        }
    }

    if hits.is_empty() {
        Ok(format!("(no matches for '{pattern}')"))
    } else {
        Ok(hits.join("\n"))
    }
}

// ============================================================================
// DIFF
// ============================================================================

/// Produce a bounded unified diff between two strings.
fn unified_diff(old: &str, new: &str, path: &str) -> String {
    use similar::TextDiff;
    let diff = TextDiff::from_lines(old, new);
    let mut out = String::with_capacity(1_024);
    out.push_str(&format!("--- a/{path}\n+++ b/{path}\n"));
    for group in diff.grouped_ops(3) {
        // BUGFIX: grouped_ops never yields an empty group in practice, but
        // an unwrap() here would panic the whole diff path on a library
        // behavior change. Skip defensively instead. (UNVERIFIED.)
        let (Some(first), Some(last)) = (group.first(), group.last()) else {
            continue;
        };
        let old_range = first.old_range().start..last.old_range().end;
        let new_range = first.new_range().start..last.new_range().end;
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            old_range.start + 1,
            old_range.len(),
            new_range.start + 1,
            new_range.len(),
        ));
        for op in group {
            for change in diff.iter_changes(&op) {
                let sign = match change.tag() {
                    similar::ChangeTag::Delete => "-",
                    similar::ChangeTag::Insert => "+",
                    similar::ChangeTag::Equal => " ",
                };
                out.push_str(sign);
                out.push_str(change.value());
                if !change.value().ends_with('\n') {
                    out.push('\n');
                }
                if out.len() > MAX_DIFF_BYTES {
                    out.push_str("…[diff truncated]\n");
                    return out;
                }
            }
        }
    }
    out
}

// ============================================================================
// ATOMIC WRITE
// ============================================================================

/// Atomic write — a delegate to the canonical implementation.
///
/// This used to be a private re-implementation, and it was weaker in four
/// ways that matter on a write path:
///
///   * `File::create` on a PREDICTABLE temp path follows a pre-planted
///     symlink, so a write can be redirected outside the workspace
///     (CWE-377 / CWE-59). `checkpoint::write_atomic` uses
///     `create_new(true)`, which fails instead of following.
///   * `path.with_extension("milo.tools.tmp")` maps both `foo.rs` and
///     `foo.txt` to the SAME temp name, so same-stem siblings clobber
///     each other. (`edit.rs` had already fixed exactly this in its own
///     copy — two copies, one bug fixed in one of them.)
///   * no symlink refusal on the destination.
///   * no parent-directory fsync, so the rename does not survive a crash.
///
/// The signature is identical (`&Path`, `&[u8]` -> `anyhow::Result<()>`),
/// so delegation is type-safe by construction.
///
/// Behaviour change, stated plainly: a write that previously succeeded
/// THROUGH a symlink now fails. That is the intended policy and is what
/// `write_atomic_refuses_symlink_target` pins on the canonical side.
/// UNVERIFIED — no test run.
async fn write_atomic(path: &Path, content: &[u8]) -> Result<()> {
    crate::checkpoint::write_atomic(path, content).await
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

#[expect(
    clippy::string_slice,
    reason = "the cut index is walked down to a char boundary"
)]
fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

// Suppress unused import warnings under narrow cfg.
#[allow(dead_code)]
fn _silence(_: &Mutex<()>) {}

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

    // ------------------------------------------------------------------
    // ToolCall validation
    // ------------------------------------------------------------------

    #[test]
    fn validate_read_file_ok() {
        let c = ToolCall::ReadFile {
            path: "a.rs".into(),
        };
        assert!(c.validate().is_ok());
    }

    #[test]
    fn validate_read_file_empty_path_rejected() {
        let c = ToolCall::ReadFile { path: "".into() };
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_read_file_nul_rejected() {
        let c = ToolCall::ReadFile {
            path: "a\0b".into(),
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_write_file_oversized_content_rejected() {
        let c = ToolCall::WriteFile {
            path: "a".into(),
            content: "x".repeat(MAX_FILE_WRITE_BYTES + 1),
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_run_command_ok() {
        let c = ToolCall::RunCommand {
            cmd: "ls".into(),
            args: vec!["-la".into()],
        };
        assert!(c.validate().is_ok());
    }

    #[test]
    fn validate_run_command_empty_cmd_rejected() {
        let c = ToolCall::RunCommand {
            cmd: "".into(),
            args: vec![],
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_run_command_too_many_args_rejected() {
        let c = ToolCall::RunCommand {
            cmd: "ls".into(),
            args: (0..(MAX_COMMAND_ARGS + 1))
                .map(|i| format!("a{i}"))
                .collect(),
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn validate_git_commit_empty_message_rejected() {
        let c = ToolCall::GitCommit { message: "".into() };
        assert!(c.validate().is_err());
    }

    #[test]
    fn author_resolution_never_invents_an_identity() {
        let configured = Some(("T".to_string(), "t@e".to_string()));

        // No override: the configured identity is used, as git does.
        assert_eq!(resolve_author(None, None, configured.clone()), configured);

        // A complete override wins.
        assert_eq!(
            resolve_author(Some("E".into()), Some("e@x".into()), configured.clone()),
            Some(("E".to_string(), "e@x".to_string()))
        );

        // A half override falls through rather than pairing "E" with the
        // configured email. Mixing the two sources would produce an author
        // that exists in neither.
        assert_eq!(
            resolve_author(Some("E".into()), None, configured.clone()),
            configured
        );
        assert_eq!(
            resolve_author(None, Some("e@x".into()), configured.clone()),
            configured
        );

        // Nothing anywhere is None. This is the case the old code answered
        // with "Milo <milo@local>", which must never be an answer.
        assert_eq!(resolve_author(None, None, None), None);
        assert_eq!(
            resolve_author(Some("  ".into()), Some(" ".into()), None),
            None
        );
    }

    #[test]
    fn validate_git_reset_zero_rejected() {
        let c = ToolCall::GitReset { n: 0 };
        assert!(c.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Labels and describe
    // ------------------------------------------------------------------

    #[test]
    fn labels_are_stable() {
        assert_eq!(ToolCall::ReadFile { path: "x".into() }.label(), "read_file");
        assert_eq!(ToolCall::GitStatus.label(), "git_status");
        assert_eq!(
            ToolCall::MemoryWrite {
                key: "k".into(),
                value: "v".into(),
                tags: vec![]
            }
            .label(),
            "memory_write"
        );
    }

    #[test]
    fn describe_truncates_commit_message() {
        let long = "x".repeat(1000);
        let c = ToolCall::GitCommit { message: long };
        let d = c.describe();
        assert!(d.len() < 200);
    }

    // ------------------------------------------------------------------
    // Read-only classification
    // ------------------------------------------------------------------

    #[test]
    fn read_only_classification() {
        assert!(ToolCall::ReadFile { path: "x".into() }.is_read_only());
        assert!(ToolCall::ListDir { path: "x".into() }.is_read_only());
        assert!(ToolCall::GitStatus.is_read_only());
        assert!(!ToolCall::WriteFile {
            path: "x".into(),
            content: "y".into()
        }
        .is_read_only());
        assert!(!ToolCall::GitCommit {
            message: "x".into()
        }
        .is_read_only());
    }

    #[test]
    fn agent_level_classification() {
        assert!(ToolCall::MemoryWrite {
            key: "k".into(),
            value: "v".into(),
            tags: vec![]
        }
        .is_agent_level());
        assert!(ToolCall::ImpactOf {
            path: "p".into(),
            names: vec![]
        }
        .is_agent_level());
        assert!(!ToolCall::ReadFile { path: "x".into() }.is_agent_level());
    }

    // ------------------------------------------------------------------
    // Destructive classification
    // ------------------------------------------------------------------

    #[test]
    fn is_destructive_on_rm() {
        let c = ToolCall::RunCommand {
            cmd: "rm".into(),
            args: vec!["-rf".into(), "/".into()],
        };
        assert!(is_destructive(&c));
    }

    #[test]
    fn is_destructive_on_git_push() {
        let c = ToolCall::RunCommand {
            cmd: "git".into(),
            args: vec!["push".into()],
        };
        assert!(is_destructive(&c));
    }

    #[test]
    fn is_destructive_on_git_reset() {
        let c = ToolCall::GitReset { n: 1 };
        assert!(is_destructive(&c));
    }

    #[test]
    fn is_destructive_on_shell() {
        let c = ToolCall::RunCommand {
            cmd: "bash".into(),
            args: vec!["-c".into(), "echo hi".into()],
        };
        assert!(is_destructive(&c));
    }

    #[test]
    fn is_destructive_on_interpreter_inline_eval() {
        // The same rule the shell branch above applies: source handed to
        // an interpreter on the command line is arbitrary execution.
        for (cmd, args) in [
            ("python", vec!["-c", "import shutil; shutil.rmtree('/')"]),
            ("python3", vec!["-c", "import os"]),
            ("py", vec!["-c", "pass"]),
            ("node", vec!["-e", "require('fs').rmSync('/')"]),
            ("deno", vec!["eval", "Deno.removeSync('/')"]),
            ("bun", vec!["-e", "Bun.file('/').delete()"]),
            ("perl", vec!["-e", "unlink '/'"]),
            ("ruby", vec!["-e", "FileUtils.rm_rf('/')"]),
            ("php", vec!["-r", "system('rm -rf /');"]),
        ] {
            let c = ToolCall::RunCommand {
                cmd: cmd.into(),
                args: args.into_iter().map(String::from).collect(),
            };
            assert!(
                is_destructive(&c),
                "{cmd} with inline eval must classify destructive"
            );
        }
    }

    #[test]
    fn find_delete_is_destructive_but_plain_find_is_not() {
        // `find . -delete` deletes what it matches: only forms that
        // actually carry `-delete` classify destructive.
        for args in [
            vec![".", "-delete"],
            vec![".", "-name", "*.rs", "-delete"],
            vec![".", "-mtime", "+30", "-delete"],
        ] {
            let c = ToolCall::RunCommand {
                cmd: "find".into(),
                args: args.iter().map(|s| s.to_string()).collect(),
            };
            assert!(
                is_destructive(&c),
                "find with -delete must classify destructive"
            );
        }
        // The overwhelmingly common read-only form stays allowed, or the
        // gate would be noise on every codebase sweep.
        for args in [
            vec![".", "-name", "*.rs"],
            vec!["/workspace", "-type", "f"],
            vec![".", "-newer", "Cargo.toml"],
        ] {
            let c = ToolCall::RunCommand {
                cmd: "find".into(),
                args: args.into_iter().map(String::from).collect(),
            };
            assert!(!is_destructive(&c), "plain find must stay non-destructive");
        }
    }

    #[test]
    fn interpreter_script_invocation_is_not_inline_eval() {
        // The point of the rule is inline source, not interpreters. A
        // script file or a flagless run stays non-destructive, or the gate
        // would be unusable.
        for (cmd, args) in [
            ("python", vec!["scripts/build.py"]),
            ("python3", vec!["--version"]),
            ("node", vec!["app.js"]),
            ("perl", vec!["script.pl"]),
            ("ruby", vec!["-Ilib", "spec.rb"]),
            ("php", vec!["index.php"]),
        ] {
            let c = ToolCall::RunCommand {
                cmd: cmd.into(),
                args: args.into_iter().map(String::from).collect(),
            };
            assert!(
                !is_destructive(&c),
                "{cmd} running a script must stay non-destructive"
            );
        }
    }

    #[test]
    fn is_destructive_normalizes_paths_and_suffixes() {
        // Evasion by path prefix or file extension must not dodge
        // the gate.
        for cmd in [
            "mkfs.ext4",
            "mkfs.ext3",
            "/sbin/mkfs",
            "C:\\Windows\\System32\\dd.exe",
            "rm.exe",
            "SHRED",
        ] {
            let c = ToolCall::RunCommand {
                cmd: cmd.into(),
                args: vec![],
            };
            assert!(is_destructive(&c), "{cmd} must classify destructive");
        }
        // Benign lookalikes stay non-destructive.
        for cmd in ["cargo", "myrm", "format", "gitrm"] {
            let c = ToolCall::RunCommand {
                cmd: cmd.into(),
                args: vec![],
            };
            assert!(!is_destructive(&c), "{cmd} must stay non-destructive");
        }
    }

    #[test]
    fn is_not_destructive_on_cargo() {
        let c = ToolCall::RunCommand {
            cmd: "cargo".into(),
            args: vec!["test".into()],
        };
        assert!(!is_destructive(&c));
    }

    #[test]
    fn is_not_destructive_on_read() {
        let c = ToolCall::ReadFile { path: "x".into() };
        assert!(!is_destructive(&c));
    }

    // ------------------------------------------------------------------
    // safe_join
    // ------------------------------------------------------------------

    #[test]
    fn safe_join_accepts_simple() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let joined = safe_join(root, "a/b.rs").unwrap();
        assert!(joined.starts_with(root));
        let s = joined.to_string_lossy().replace('\\', "/");
        assert!(s.ends_with("a/b.rs"));
    }

    #[test]
    fn safe_join_rejects_traversal() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "../etc/passwd").is_err());
        assert!(safe_join(dir.path(), "a/../b").is_err());
        assert!(safe_join(dir.path(), "a/b/../../c").is_err());
        assert!(safe_join(dir.path(), "....//....//etc").is_err());
        assert!(safe_join(dir.path(), "a/.../b").is_err());
    }

    #[test]
    fn safe_join_rejects_absolute() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "/etc/passwd").is_err());
        assert!(safe_join(dir.path(), "C:\\Windows").is_err());
    }

    #[test]
    fn safe_join_rejects_unc() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "\\\\server\\share").is_err());
    }

    #[test]
    fn safe_join_rejects_extended_length() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "\\\\?\\C:\\Windows").is_err());
    }

    #[test]
    fn safe_join_rejects_nul() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "a\0b").is_err());
    }

    #[test]
    fn safe_join_rejects_control_characters() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "src/a.rs\n/etc/passwd").is_err());
        assert!(safe_join(dir.path(), "src\ta.rs").is_err());
        assert!(safe_join(dir.path(), "src/a.rs\x1b[0m").is_err());
    }

    #[test]
    fn safe_join_rejects_leading_tilde() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "~/.ssh/id_rsa").is_err());
        assert!(safe_join(dir.path(), "~").is_err());
        // A tilde that is not leading is a legal (if odd) name.
        assert!(safe_join(dir.path(), "a/~/b").is_ok());
    }

    #[test]
    fn safe_join_rejects_empty() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "").is_err());
    }

    #[test]
    fn safe_join_rejects_reserved_device_names() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "src/CON").is_err());
        assert!(safe_join(dir.path(), "dir/COM1.txt").is_err());
        assert!(safe_join(dir.path(), "src/PRN.rs").is_err());
    }

    #[test]
    fn safe_join_rejects_trailing_dot_and_space() {
        // Win32 canonicalisation strips trailing dots and spaces from
        // every component, so the lexical name would not be the file
        // that gets written: `evil.exe.` creates `evil.exe`, and
        // `CON ` is the console. Each case below was allowed before
        // this rule (verified against the component-loop port).
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "x/evil.exe.").is_err());
        assert!(safe_join(dir.path(), "x/evil.exe ").is_err());
        assert!(safe_join(dir.path(), "x/notes.md.").is_err());
        assert!(safe_join(dir.path(), "CON ").is_err());
        // A space in the MIDDLE of a component is not stripped by
        // Win32 and stays a legal (if odd) name: still accepted.
        assert!(safe_join(dir.path(), "src/COM1 .txt").is_ok());
        // Mid-name dots are untouched: still accepted.
        assert!(safe_join(dir.path(), "archive.tar.gz").is_ok());
    }

    #[test]
    fn safe_join_accepts_similar_names() {
        let dir = tempdir().unwrap();
        assert!(safe_join(dir.path(), "src/CONFIG.toml").is_ok());
        assert!(safe_join(dir.path(), "src/NULLY.txt").is_ok());
    }

    #[test]
    fn safe_join_collapses_dots() {
        let dir = tempdir().unwrap();
        let j = safe_join(dir.path(), "a/./b").unwrap();
        assert!(j.to_string_lossy().replace('\\', "/").ends_with("a/b"));
    }

    // ------------------------------------------------------------------
    // Context: disabled
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn disabled_context_refuses_everything() {
        let ctx = ToolContext::disabled();
        let r = ctx
            .execute(ToolCall::ReadFile { path: "x".into() })
            .await
            .unwrap();
        assert!(!r.ok);
    }

    // ------------------------------------------------------------------
    // Context: read_file
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn read_file_returns_content() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "hello")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::ReadFile {
                path: "a.txt".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        assert_eq!(r.output, "hello");
    }

    #[tokio::test]
    async fn read_file_refuses_file_over_the_read_cap() {
        // The DoS defence is a REFUSAL, not a truncation: a file over
        // `MAX_FILE_READ_BYTES` is rejected on its metadata length
        // before a single byte is read, so the process never allocates
        // it. `threat_model.rs` T-DOS-01 used to claim read_file
        // "truncates" and to cite an escape-suite case that did not
        // exist; this is the test that actually proves the boundary.
        let dir = tempdir().unwrap();
        let path = dir.path().join("huge.bin");
        let chunk = vec![b'a'; 1024 * 1024];
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&path).unwrap();
            for _ in 0..=4 {
                f.write_all(&chunk).unwrap();
            }
            f.flush().unwrap();
        }
        assert!(
            std::fs::metadata(&path).unwrap().len() > MAX_FILE_READ_BYTES,
            "fixture must exceed the cap for this test to mean anything"
        );
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::ReadFile {
                path: "huge.bin".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok, "an oversized file must be refused, not returned");
        assert!(
            r.output.contains("exceeds"),
            "the refusal must say why: {}",
            r.output
        );
        // And nothing near the file's real size came back.
        assert!(
            r.output.len() < MAX_FILE_READ_BYTES as usize,
            "refusal text must stay small"
        );
    }

    #[tokio::test]
    async fn read_file_missing_returns_error() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::ReadFile {
                path: "nope.txt".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok);
    }

    #[tokio::test]
    async fn read_file_rejects_traversal() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::ReadFile {
                path: "../etc/passwd".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok);
    }

    // ------------------------------------------------------------------
    // Symlink escape (Block PU follow-up): `safe_join` is lexical, so
    // these prove the `refuse_symlink_escape` layer. Unix-only for
    // the link-planting cases (Windows needs a privilege the CI box
    // may not grant); the helper's regular-file path is covered
    // everywhere by the tests below it.
    // ------------------------------------------------------------------

    #[test]
    fn refuse_symlink_escape_accepts_regular_file() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("a.txt");
        std::fs::write(&p, "x").unwrap();
        assert!(refuse_symlink_escape(dir.path(), &p, "a.txt").is_ok());
    }

    #[test]
    fn refuse_symlink_escape_accepts_nonexistent_tail() {
        // New-file writes must not be refused: only ancestors walk.
        let dir = tempdir().unwrap();
        let p = dir.path().join("new.txt");
        assert!(refuse_symlink_escape(dir.path(), &p, "new.txt").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn refuse_symlink_escape_refuses_linked_file() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, "secret").unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join("link.txt")).unwrap();
        let r = refuse_symlink_escape(dir.path(), &dir.path().join("link.txt"), "link.txt");
        assert!(r.is_err());
        assert!(format!("{r:#}").contains("symlink"));
    }

    #[cfg(unix)]
    #[test]
    fn refuse_symlink_escape_refuses_linked_ancestor() {
        let dir = tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("a.txt"), "x").unwrap();
        std::os::unix::fs::symlink(&real, dir.path().join("linked")).unwrap();
        let r = refuse_symlink_escape(
            dir.path(),
            &dir.path().join("linked").join("a.txt"),
            "linked/a.txt",
        );
        assert!(r.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_file_refuses_symlink_to_outside() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        tokio::fs::write(&outside, "secret").await.unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join("link.txt")).unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::ReadFile {
                path: "link.txt".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok);
        assert!(r.output.contains("symlink"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_file_refuses_symlink_to_outside() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside.txt");
        tokio::fs::write(&outside, "original").await.unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join("link.txt")).unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::WriteFile {
                path: "link.txt".into(),
                content: "pwned".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok);
        // Outside file untouched.
        assert_eq!(
            tokio::fs::read_to_string(&outside).await.unwrap(),
            "original"
        );
    }

    // ------------------------------------------------------------------
    // Windows junctions (17.10.2026): these cover the ONE
    // link shape a Windows box without privileges can plant.
    // `std::os::windows::fs::symlink_*` needs
    // SeCreateSymbolicLinkPrivilege (measured here: unelevated symlink
    // creation fails with UnauthorizedAccess), which is why every case
    // above is `cfg(unix)` and therefore never compiled on this
    // platform. A **junction** needs no privilege - `mklink /J` works
    // unelevated - so these tests run here and put the guard on record
    // where it can actually be watched.
    //
    // **They prove no hole.** The first version of this block asserted
    // that a junction is invisible to `FileType::is_symlink()` and had
    // therefore slipped through; the measurement refuted that - Rust
    // returns true for it. So these are regression tests for a property
    // that already held. They keep their negative controls (a plain
    // directory and a plain file stay accepted) precisely so that a
    // future "fix" cannot buy a green run by refusing everything.
    // ------------------------------------------------------------------

    #[cfg(windows)]
    fn plant_junction(link: &Path, target: &Path) -> bool {
        // `mklink` is a shell builtin wrapper; `Command` quotes the
        // arguments for us, so paths with spaces survive.
        crate::childproc::cmd("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(windows)]
    #[test]
    fn is_link_like_matches_rust_and_covers_a_junction() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = dir.path().join("linked");
        let regular = dir.path().join("plain.txt");
        std::fs::write(&regular, "x").unwrap();
        if !plant_junction(&link, &target) {
            eprintln!("SKIP: mklink /J refused on this box");
            return;
        }
        // MEASURED, and it corrected the premise this test was first
        // written with: on Windows `FileType::is_symlink()` is TRUE
        // for a junction. Rust decides it from
        // FILE_ATTRIBUTE_REPARSE_POINT, and a junction IS a reparse
        // point - which is why the tag-precise variants
        // `FileType::is_symlink_dir` / `_file` exist alongside it.
        //
        // Stated plainly because the opposite claim would be a false
        // security claim: the pre-existing `is_symlink()` guard
        // ALREADY refused junctions. No escape was demonstrated, and
        // the junction probe in `junction-probe.log` only proved the
        // opposite direction (the link is transparent, which says
        // nothing about what the metadata guard does).
        //
        // What `is_link_like` adds is one named predicate instead of
        // 29 private copies, and a dependency on the attribute bit
        // rather than on a stdlib detail a future toolchain could
        // narrow to the symlink tag alone.
        let meta = std::fs::symlink_metadata(&link).unwrap();
        assert!(
            meta.file_type().is_symlink(),
            "premise: on Windows a junction reports is_symlink() = true"
        );
        assert!(
            crate::checkpoint::is_link_like(&meta),
            "the canonical predicate must see the junction too"
        );
        // Negative control: a regular file is neither, so the predicate
        // is not a blanket `true`.
        let plain = std::fs::symlink_metadata(&regular).unwrap();
        assert!(!plain.file_type().is_symlink());
        assert!(!crate::checkpoint::is_link_like(&plain));
    }

    #[cfg(windows)]
    #[test]
    fn refuse_symlink_escape_refuses_junction_ancestor() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("a.txt"), "x").unwrap();
        let link = dir.path().join("linked");
        if !plant_junction(&link, &outside) {
            eprintln!("SKIP: mklink /J refused on this box");
            return;
        }
        let r = refuse_symlink_escape(dir.path(), &link.join("a.txt"), "linked/a.txt");
        assert!(r.is_err(), "junction ancestor must be refused");
        // Negative control: the same call through a real directory
        // stays allowed, so the refusal above is the junction and not
        // the walk.
        std::fs::create_dir(dir.path().join("real")).unwrap();
        assert!(refuse_symlink_escape(
            dir.path(),
            &dir.path().join("real").join("a.txt"),
            "real/a.txt"
        )
        .is_ok());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn read_file_refuses_junction_to_outside() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        tokio::fs::write(outside.join("secret.txt"), "secret")
            .await
            .unwrap();
        let link = dir.path().join("linked");
        if !plant_junction(&link, &outside) {
            eprintln!("SKIP: mklink /J refused on this box");
            return;
        }
        let ctx = ToolContext::new(dir.path().to_path_buf());
        let r = ctx
            .execute(ToolCall::ReadFile {
                path: "linked/secret.txt".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok, "reading through a junction must be refused");
        assert!(
            !r.output.contains("secret"),
            "the outside content must not be returned: {}",
            r.output
        );
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn write_file_refuses_junction_to_outside() {
        let dir = tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        tokio::fs::write(outside.join("target.txt"), "original")
            .await
            .unwrap();
        let link = dir.path().join("linked");
        if !plant_junction(&link, &outside) {
            eprintln!("SKIP: mklink /J refused on this box");
            return;
        }
        let ctx = ToolContext::new(dir.path().to_path_buf());
        let r = ctx
            .execute(ToolCall::WriteFile {
                path: "linked/target.txt".into(),
                content: "pwned".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok, "writing through a junction must be refused");
        assert_eq!(
            tokio::fs::read_to_string(outside.join("target.txt"))
                .await
                .unwrap(),
            "original",
            "the outside file must be untouched"
        );
    }

    #[tokio::test]
    async fn read_file_rejects_binary() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("bin.dat"), b"\x00\x01\x02\x03")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::ReadFile {
                path: "bin.dat".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok);
    }

    // ------------------------------------------------------------------
    // Context: write_file
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn write_file_creates_content() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::WriteFile {
                path: "out.txt".into(),
                content: "hello".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        let content = tokio::fs::read_to_string(dir.path().join("out.txt"))
            .await
            .unwrap();
        assert_eq!(content, "hello");
    }

    #[tokio::test]
    async fn write_file_creates_parent_dirs() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::WriteFile {
                path: "a/b/c.txt".into(),
                content: "deep".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        assert!(dir.path().join("a/b/c.txt").exists());
    }

    #[tokio::test]
    async fn write_file_includes_diff() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "old")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::WriteFile {
                path: "a.txt".into(),
                content: "new".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        assert!(r.diff.is_some());
        let d = r.diff.unwrap();
        assert!(d.contains("--- a/a.txt"));
        assert!(d.contains("-old"));
        assert!(d.contains("+new"));
    }

    #[tokio::test]
    async fn write_file_rejects_traversal() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::WriteFile {
                path: "../evil".into(),
                content: "x".into(),
            })
            .await
            .unwrap();
        assert!(!r.ok);
    }

    // ------------------------------------------------------------------
    // Context: list_dir
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn list_dir_returns_sorted_entries() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("b.txt"), "x")
            .await
            .unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "x")
            .await
            .unwrap();
        tokio::fs::create_dir(dir.path().join("sub")).await.unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::ListDir { path: ".".into() })
            .await
            .unwrap();
        assert!(r.ok);
        let lines: Vec<&str> = r.output.lines().collect();
        assert!(lines.contains(&"a.txt"));
        assert!(lines.contains(&"b.txt"));
        assert!(lines.contains(&"sub/"));
    }

    // ------------------------------------------------------------------
    // Context: search
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn search_finds_matches() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "hello world\nfoo bar\n")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::Search {
                pattern: "world".into(),
                path: ".".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        assert!(r.output.contains("a.txt"));
        assert!(r.output.contains("world"));
    }

    #[tokio::test]
    async fn search_returns_none_message() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "nothing here")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::Search {
                pattern: "xyz".into(),
                path: ".".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        assert!(r.output.contains("no matches"));
    }

    // ------------------------------------------------------------------
    // Context: run_command
    // ------------------------------------------------------------------

    #[tokio::test]
    #[cfg(unix)]
    async fn run_command_echo_succeeds() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::RunCommand {
                cmd: "echo".into(),
                args: vec!["hello".into()],
            })
            .await
            .unwrap();
        assert!(r.ok);
        assert!(r.output.contains("hello"));
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn run_command_echo_succeeds() {
        // `echo` is a `cmd.exe` builtin on Windows, not a binary, so
        // invoke it through the shell explicitly. Unix keeps the
        // direct-exec path above. `cmd /C` is destructive, so the
        // approved path is used (approval is implicit in tests).
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute_approved(ToolCall::RunCommand {
                cmd: "cmd".into(),
                args: vec!["/C".into(), "echo hello".into()],
            })
            .await
            .unwrap();
        assert!(r.ok);
        assert!(r.output.contains("hello"));
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn run_command_failure_is_marked_not_ok() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::RunCommand {
                cmd: "false".into(),
                args: vec![],
            })
            .await
            .unwrap();
        assert!(!r.ok);
    }

    #[tokio::test]
    #[cfg(windows)]
    async fn run_command_failure_is_marked_not_ok() {
        // `false` does not exist on Windows; `cmd /C exit 1`
        // produces the same non-zero exit the test asserts on.
        // `cmd /C` is destructive: the approved path keeps this a
        // test of exit-code handling, not of the approval gate.
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute_approved(ToolCall::RunCommand {
                cmd: "cmd".into(),
                args: vec!["/C".into(), "exit 1".into()],
            })
            .await
            .unwrap();
        assert!(!r.ok);
    }

    #[tokio::test]
    async fn run_command_missing_binary_returns_error() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::RunCommand {
                cmd: "this-binary-does-not-exist-xyz".into(),
                args: vec![],
            })
            .await
            .unwrap();
        assert!(!r.ok);
    }

    #[tokio::test]
    async fn bare_execute_refuses_destructive_commands() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        for (cmd, args) in [
            ("rm", vec!["-rf".into(), "/".into()]),
            ("git", vec!["reset".into(), "--hard".into()]),
            ("git", vec!["clean".into(), "-fdx".into()]),
            ("sh", vec!["-c".into(), "echo hi".into()]),
        ] {
            let r = ctx
                .execute(ToolCall::RunCommand {
                    cmd: cmd.into(),
                    args,
                })
                .await
                .unwrap();
            assert!(!r.ok, "bare execute must refuse {cmd}");
            assert!(
                r.output.contains("refusing destructive"),
                "refusal must say so, got: {}",
                r.output
            );
        }
        // Non-destructive calls still pass through the bare path.
        let r = ctx.execute(ToolCall::GitStatus).await.unwrap();
        assert!(
            !r.output.contains("refusing destructive"),
            "status must not hit the destructive gate, got: {}",
            r.output
        );
    }

    #[tokio::test]
    async fn approved_execute_runs_destructive_classification() {
        // The gate is about approval, not classification: an
        // approved `git` invocation reaches the subprocess (and
        // fails here only because the temp dir is not a repo).
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute_approved(ToolCall::RunCommand {
                cmd: "git".into(),
                args: vec!["reset".into(), "--hard".into()],
            })
            .await
            .unwrap();
        assert!(
            !r.output.contains("refusing destructive"),
            "approved calls must not hit the gate, got: {}",
            r.output
        );
    }

    // ------------------------------------------------------------------
    // Context: git
    // ------------------------------------------------------------------

    fn init_git(dir: &Path) {
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .arg("init")
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "user.email", "t@e"])
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "user.name", "T"])
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "commit.gpgsign", "false"])
            .output();
    }

    #[tokio::test]
    async fn git_status_runs() {
        let dir = tempdir().unwrap();
        init_git(dir.path());
        let ctx = ToolContext::new(dir.path());
        let r = ctx.execute(ToolCall::GitStatus).await.unwrap();
        assert!(r.ok);
        assert!(r.output.contains("git status"));
    }

    #[tokio::test]
    async fn git_status_no_repo_errors() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx.execute(ToolCall::GitStatus).await.unwrap();
        assert!(!r.ok);
    }

    #[tokio::test]
    async fn git_commit_and_log_round_trip() {
        let dir = tempdir().unwrap();
        init_git(dir.path());
        tokio::fs::write(dir.path().join("a.txt"), "x")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        ctx.execute(ToolCall::GitStage { path: None })
            .await
            .unwrap();
        let r = ctx
            .execute_approved(ToolCall::GitCommit {
                message: "initial".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        // The commit is authored by the repository's configured identity,
        // not by a placeholder. "Milo <milo@local>" attributing the user's
        // work to the tool was the defect this pins down.
        //
        // `GIT_AUTHOR_*` legitimately overrides the configured identity
        // (that is git's own precedence), so the expectation follows the
        // same rule rather than assuming the environment is clean.
        let expected_name = match std::env::var("GIT_AUTHOR_NAME") {
            Ok(n) if !n.trim().is_empty() => n.trim().to_string(),
            _ => "T".to_string(),
        };
        let expected_email = match std::env::var("GIT_AUTHOR_EMAIL") {
            Ok(e) if !e.trim().is_empty() => e.trim().to_string(),
            _ => "t@e".to_string(),
        };
        let repo = GitRepo::open(dir.path()).unwrap().unwrap();
        let commit = repo.log(1).unwrap().remove(0);
        assert_eq!(commit.author_name, expected_name);
        assert_eq!(commit.author_email, expected_email);
        assert_ne!(
            commit.author_email, "milo@local",
            "the tool must never invent an author"
        );
        let r = ctx.execute(ToolCall::GitLog { limit: 5 }).await.unwrap();
        assert!(r.ok);
        assert!(r.output.contains("initial"));
    }

    #[tokio::test]
    async fn git_branch_create_and_checkout() {
        let dir = tempdir().unwrap();
        init_git(dir.path());
        tokio::fs::write(dir.path().join("a.txt"), "x")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        ctx.execute(ToolCall::GitStage { path: None })
            .await
            .unwrap();
        ctx.execute_approved(ToolCall::GitCommit {
            message: "initial".into(),
        })
        .await
        .unwrap();
        let r = ctx
            .execute_approved(ToolCall::GitBranchCreate {
                name: "feature".into(),
                checkout: false,
            })
            .await
            .unwrap();
        assert!(r.ok);
        let r = ctx
            .execute_approved(ToolCall::GitBranchCheckout {
                name: "feature".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
    }

    // ------------------------------------------------------------------
    // Context: symbol operations
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn list_symbols_returns_rust_fn() {
        let dir = tempdir().unwrap();
        tokio::fs::write(
            dir.path().join("a.rs"),
            "pub fn foo() {}\npub struct Bar {}\n",
        )
        .await
        .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::ListSymbols {
                path: "a.rs".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        assert!(r.output.contains("foo"));
        assert!(r.output.contains("Bar"));
    }

    #[tokio::test]
    async fn edit_symbol_replaces_body() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.rs"), "pub fn foo() {\n    1\n}\n")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::EditSymbol {
                path: "a.rs".into(),
                symbol: "foo".into(),
                new_content: "pub fn foo() {\n    2\n}\n".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        let content = tokio::fs::read_to_string(dir.path().join("a.rs"))
            .await
            .unwrap();
        assert!(content.contains("2"));
    }

    #[tokio::test]
    async fn delete_symbol_works() {
        let dir = tempdir().unwrap();
        tokio::fs::write(
            dir.path().join("a.rs"),
            "pub fn foo() {}\npub fn bar() {}\n",
        )
        .await
        .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::DeleteSymbol {
                path: "a.rs".into(),
                symbol: "foo".into(),
            })
            .await
            .unwrap();
        assert!(r.ok);
        let content = tokio::fs::read_to_string(dir.path().join("a.rs"))
            .await
            .unwrap();
        assert!(!content.contains("fn foo"));
    }

    #[tokio::test]
    async fn rename_identifier_works() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.rs"), "fn foo() { foo(); }\n")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::RenameIdentifier {
                path: "a.rs".into(),
                from: "foo".into(),
                to: "bar".into(),
                scope: None,
            })
            .await
            .unwrap();
        assert!(r.ok);
        let content = tokio::fs::read_to_string(dir.path().join("a.rs"))
            .await
            .unwrap();
        assert!(!content.contains("foo"));
        assert_eq!(content.matches("bar").count(), 2);
    }

    // ------------------------------------------------------------------
    // Agent-level rejection
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn agent_level_tool_rejected_by_context() {
        let dir = tempdir().unwrap();
        let ctx = ToolContext::new(dir.path());
        let r = ctx
            .execute(ToolCall::MemoryWrite {
                key: "k".into(),
                value: "v".into(),
                tags: vec![],
            })
            .await
            .unwrap();
        assert!(!r.ok);
        assert!(r.output.contains("agent-level"));
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn read_is_deterministic() {
        let dir = tempdir().unwrap();
        tokio::fs::write(dir.path().join("a.txt"), "hello")
            .await
            .unwrap();
        let ctx = ToolContext::new(dir.path());
        let r1 = ctx
            .execute(ToolCall::ReadFile {
                path: "a.txt".into(),
            })
            .await
            .unwrap();
        let r2 = ctx
            .execute(ToolCall::ReadFile {
                path: "a.txt".into(),
            })
            .await
            .unwrap();
        assert_eq!(r1.output, r2.output);
        assert_eq!(r1.ok, r2.ok);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn tool_call_serde_round_trip() {
        let c = ToolCall::WriteFile {
            path: "a.rs".into(),
            content: "x".into(),
        };
        let j = serde_json::to_string(&c).unwrap();
        let back: ToolCall = serde_json::from_str(&j).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn tool_call_denies_unknown_fields() {
        let j = r#"{"kind":"read_file","path":"a.rs","surprise":true}"#;
        assert!(serde_json::from_str::<ToolCall>(j).is_err());
    }

    #[test]
    fn tool_result_serde_round_trip() {
        let r = ToolResult::ok("hello").with_diff("d");
        let j = serde_json::to_string(&r).unwrap();
        let back: ToolResult = serde_json::from_str(&j).unwrap();
        assert_eq!(back.ok, r.ok);
        assert_eq!(back.output, r.output);
        assert_eq!(back.diff, r.diff);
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
    fn is_reserved_windows_name_detects() {
        assert!(is_reserved_windows_name("CON"));
        assert!(is_reserved_windows_name("COM1"));
        assert!(!is_reserved_windows_name("CONFIG"));
        assert!(!is_reserved_windows_name(""));
    }

    #[test]
    fn detect_test_command_cargo() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]").unwrap();
        let d = detect_test_command(dir.path());
        assert!(d.is_some());
        let (cmd, _) = d.unwrap();
        assert_eq!(cmd, "cargo");
    }

    #[test]
    fn detect_test_command_none_for_empty() {
        let dir = tempdir().unwrap();
        assert!(detect_test_command(dir.path()).is_none());
    }

    #[test]
    fn unified_diff_contains_hunks() {
        let d = unified_diff("a\nb\nc\n", "a\nB\nc\n", "x.txt");
        assert!(d.contains("--- a/x.txt"));
        assert!(d.contains("+++ b/x.txt"));
        assert!(d.contains("-b"));
        assert!(d.contains("+B"));
    }

    // ------------------------------------------------------------------
    // Subprocess timeouts
    // ------------------------------------------------------------------

    /// A command that runs past its timeout must fail, and the failure
    /// must say so: the caller distinguishes "timed out" from every
    /// other error, and the wording is part of that contract.
    ///
    /// The tree guard is in the path now (see `sandbox::process_tree`),
    /// so this also proves that the guard does not swallow the timeout
    /// or turn it into a different error.
    #[tokio::test]
    async fn a_timed_out_command_reports_the_timeout() {
        let dir = tempdir().unwrap();
        let (program, args): (&str, Vec<String>) = if cfg!(windows) {
            (
                "cmd",
                vec!["/c".to_string(), "ping -n 30 127.0.0.1 > nul".to_string()],
            )
        } else {
            ("sh", vec!["-c".to_string(), "sleep 30".to_string()])
        };
        let err = run_subprocess(dir.path(), program, &args, Duration::from_millis(800))
            .await
            .expect_err("a command that outlives its timeout must fail");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("timed out"),
            "the error must name the timeout: {msg}"
        );
    }
}
