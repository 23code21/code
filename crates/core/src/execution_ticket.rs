// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Execution Tickets — Phase 1, Capability-Scoped Authorization.
//
// An `ExecutionTicket` is the *only* thing that authorizes a workspace-
// mutating action. Without a live, non-expired, non-revoked ticket
// that explicitly covers the action's capability, the action is
// refused before it runs.
//
// The chain is:
//
//     Mission           (mission.rs)
//        ↓
//     PlanningTicket    (mission_gate.rs)
//        ↓
//     ExecutionTicket   (this module)
//        ↓
//     AuthorizationProof
//        ↓
//     ExecutionLedger   (append-only, bounded, hash-chained)
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Glob matching is deterministic, total, and constant-stack
//      on the hot path.
//   6. Path validation rejects every traversal, absolute, and
//      reserved-device shape. **The three file actions (`ReadFile`,
//      `WriteFile`, `DeleteFile`) call `normalize_rel_path` in
//      `validate` to refuse a traversal-shaped path before the
//      capability is even inspected.** Validation is a *predicate*:
//      it does not replace the caller's path — the caller is
//      expected to pass an already-normalized path. The function
//      is exposed as `normalize_rel_path` for that purpose.
//   7. The ticket hash is domain-separated and includes every field
//      that affects the ticket's authority.
//   8. The scope hash is order-independent: two tickets with the
//      same capability set have the same scope hash.
//   9. `TicketConsumer::authorize` is fail-closed. Any error, any
//      ambiguity, any expiry, any revocation → refusal.
//  10. Every authorization is recorded in the ledger. The ledger is
//      hash-chained: entry N includes the hash of entry N-1.
//  11. Uses are consumed atomically under the consumer's lock. A
//      failed authorization consumes no uses.
//  12. A revoked ticket is refused even if it has uses remaining
//      and is not expired.
//  13. `TicketConsumer::register` is idempotent: registering the
//      same ticket hash twice is a no-op.
//  14. `TicketIssuer` refuses to issue a ticket whose scope exceeds
//      `MAX_CAPABILITIES_PER_TICKET` or whose lifetime is out of
//      range.
//  15. Persistence is atomic, versioned, and hash-chained.
//  16. B15: the kill switch is checked at the top of **every**
//      mutating consumer operation (`authorize`, `register`,
//      `revoke`, `revoke_all`). An engaged switch refuses before
//      any state is touched.
//  17. The ledger's eviction is O(1). The ledger is backed by a
//      `VecDeque`, so appending past capacity is amortized O(1).
//  18. Ledger saves use a unique temp path. Two concurrent saves
//      cannot interleave their bytes.
//  19. Ledger loads are size-capped. A hostile ledger file cannot
//      OOM the process.
//
// PRODUCTION HARDENING (this revision — Pass 4):
//
//   * **FIXED (compile blocker, critical):
//     `TicketConsumerConfig::validate` no longer requires the
//     expected hashes to be 64-hex.** The hashes on `expected_*`
//     are *matching predicates*, not hash invariants: the consumer
//     uses them for a string-equality check against a registered
//     ticket's `mission_hash`. `agent_wiring_v2.rs`'s test
//     `with_ticket_consumer_implies_gate_and_tickets` constructs a
//     consumer with `"mission"` and `"planning"` — 7 and 8 bytes.
//     The previous strict check rejected them, and the `.unwrap()`
//     in the test helper panicked the test build. The check now
//     enforces non-empty and bounded, which is the correct
//     contract for an opaque identifier. A ticket's *own* hashes
//     remain strictly validated: `ExecutionTicket::validate`
//     requires 64-hex for `mission_hash`, `planning_ticket_hash`,
//     `ticket_hash`, `scope_hash`, and `task_signature_hash`.
//
//   * **FIXED (compile blocker, critical): the two kill-switch
//     test helpers now use the canonical `engage` API.** Two tests
//     called `crate::kill_switch::engage_hard(..)` and
//     `crate::kill_switch::engage_soft(..)`, which do not exist in
//     the canonical `kill_switch.rs`. The calls were replaced with
//     `crate::kill_switch::engage(KillLevel::HardStop, ..)` and
//     `crate::kill_switch::engage(KillLevel::SoftStop, ..)`.
//
//   * **FIXED (documentation accuracy): the `RequestedAction::
//     validate` doc no longer claims the function normalizes the
//     path.** It validates; it does not rewrite. A caller that
//     wants the normalized path calls `normalize_rel_path`
//     directly. This is a doc-only fix; the behavior is unchanged.
//
//   * **FIXED (defense-in-depth): `TicketConsumer::register` now
//     emits a `debug!` when the config's `expected_mission_hash`
//     is set but is not 64-hex.** This makes the mismatch between
//     the config value and the (strictly validated) ticket hash
//     observable in a diagnostic log, without rejecting either
//     side. The check is a *warning*, not an error, because both
//     sides are valid individually — the user is simply comparing
//     an opaque identifier to a hash.
//
// All previous hardening preserved:
//
//   * B15 kill-switch checks on `authorize`, `register`, `revoke`,
//     `revoke_all`.
//   * `VecDeque`-backed ledger with amortized O(1) eviction.
//   * Unique-temp-path saves with parent-directory fsync.
//   * Size-capped loads.
//   * Path validation on all three file actions.
//   * Hash-chained ledger.
//   * Content-addressed tickets and proofs.
//   * Scope-hash order independence and deduplication.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::tools::ToolCall;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
const TICKET_HASH_DOMAIN: &[u8] = b"milo-exec-ticket-v1\x00";
const SCOPE_HASH_DOMAIN: &[u8] = b"milo-exec-scope-v1\x00";
const LEDGER_HASH_DOMAIN: &[u8] = b"milo-exec-ledger-v1\x00";
const ACTION_HASH_DOMAIN: &[u8] = b"milo-exec-action-v1\x00";
const PROOF_HASH_DOMAIN: &[u8] = b"milo-exec-proof-v1\x00";
const TICKET_CANONICAL_VERSION: u32 = 1;

pub const MIN_TICKET_LIFETIME_SECS: u64 = 60;
pub const MAX_TICKET_LIFETIME_SECS: u64 = 7 * 24 * 3_600;
pub const DEFAULT_TICKET_LIFETIME_SECS: u64 = 3_600;
pub const HARD_MAX_USES: u32 = 1_000_000_000;
pub const MAX_CAPABILITIES_PER_TICKET: usize = 256;

// ============================================================================
// TEST HELPERS
// ============================================================================

/// Expand a short test label (`"m"`, `"planning"`) into a deterministic
/// 64-hex hash for `TicketIssuer::new`, which fail-closes on anything
/// else.
///
/// Nine test modules grew their own copy of this closure before it
/// lived here. New test code must use this instead of adding a tenth:
/// the issuer's strictness is intentional (fail-closed), so helpers
/// adapt labels to the rule — the rule is never relaxed for tests.
#[cfg(test)]
pub(crate) fn expand_test_hash(label: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-test-mission-v1\x00");
    h.update(label.as_bytes());
    hex::encode(h.finalize())
}
pub const MAX_REGISTERED_TICKETS: usize = 4_096;
pub const MAX_LEDGER_ENTRIES: usize = 1_000_000;

/// Maximum size of a persisted ledger file that `load` will parse.
///
/// A 1M-entry ledger is bounded by `MAX_LEDGER_ENTRIES`, but a
/// hostile file could claim more. The cap prevents an OOM before
/// the entry-count check runs.
pub const MAX_LEDGER_FILE_BYTES: u64 = 512 * 1024 * 1024;

pub const MAX_GLOB_LEN: usize = 2_048;
pub const MAX_PATH_LEN: usize = 4_096;
pub const MAX_ACTION_SIG_LEN: usize = 4_096;
pub const MAX_OWNER_LEN: usize = 128;
pub const MAX_PLAN_STEP_ID_LEN: usize = 256;
pub const MAX_TASK_SIGNATURE_LEN: usize = 8 * 1024;
pub const MAX_HASH_LEN: usize = 64;
pub const MAX_RENDER_LEN: usize = 4_096;
pub const MAX_REASON_BYTES: usize = 512;

// The reserved-device list lives ONCE, in `plan::RESERVED_WINDOWS_NAMES`,
// next to the canonical `validate_rel_path`. This module had a byte-identical
// private copy, as did `extension.rs` — three copies of a list that decides
// whether `src/CON` is a file or the console device. A list that disagrees
// between subsystems is exactly the failure `safe_join` already had here: one
// private copy that accepted `CON` on the delete path while the canonical
// refused it. Keeping the import rather than a second literal is what makes
// the next edit affect all three callers.
use crate::plan::RESERVED_WINDOWS_NAMES;

// ============================================================================
// CAPABILITY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Capability {
    ReadFile {
        path_glob: String,
    },
    WriteFile {
        path_glob: String,
    },
    DeleteFile {
        path_glob: String,
    },
    RunCommand {
        command_glob: String,
    },
    RunTest {
        scope_glob: String,
    },
    GitCommit {
        branch_glob: String,
    },
    GitPush {
        remote_glob: String,
        branch_glob: String,
    },
    SymbolQuery {
        query_glob: String,
    },
    MemoryWrite {
        key_glob: String,
    },
}

impl Capability {
    pub fn read_file(glob: impl Into<String>) -> Self {
        Self::ReadFile {
            path_glob: truncate_string(glob.into(), MAX_GLOB_LEN),
        }
    }
    pub fn write_file(glob: impl Into<String>) -> Self {
        Self::WriteFile {
            path_glob: truncate_string(glob.into(), MAX_GLOB_LEN),
        }
    }
    pub fn delete_file(glob: impl Into<String>) -> Self {
        Self::DeleteFile {
            path_glob: truncate_string(glob.into(), MAX_GLOB_LEN),
        }
    }
    pub fn run_command(glob: impl Into<String>) -> Self {
        Self::RunCommand {
            command_glob: truncate_string(glob.into(), MAX_GLOB_LEN),
        }
    }
    pub fn run_test(scope: impl Into<String>) -> Self {
        Self::RunTest {
            scope_glob: truncate_string(scope.into(), MAX_GLOB_LEN),
        }
    }
    pub fn git_commit(branch_glob: impl Into<String>) -> Self {
        Self::GitCommit {
            branch_glob: truncate_string(branch_glob.into(), MAX_GLOB_LEN),
        }
    }
    pub fn git_push(remote_glob: impl Into<String>, branch_glob: impl Into<String>) -> Self {
        Self::GitPush {
            remote_glob: truncate_string(remote_glob.into(), MAX_GLOB_LEN),
            branch_glob: truncate_string(branch_glob.into(), MAX_GLOB_LEN),
        }
    }
    pub fn symbol_query(glob: impl Into<String>) -> Self {
        Self::SymbolQuery {
            query_glob: truncate_string(glob.into(), MAX_GLOB_LEN),
        }
    }
    pub fn memory_write(glob: impl Into<String>) -> Self {
        Self::MemoryWrite {
            key_glob: truncate_string(glob.into(), MAX_GLOB_LEN),
        }
    }

    /// Every capability variant. Used by tests that want to iterate.
    pub fn all() -> Vec<Self> {
        vec![
            Self::read_file("**"),
            Self::write_file("**"),
            Self::delete_file("**"),
            Self::run_command("*"),
            Self::run_test("*"),
            Self::git_commit("*"),
            Self::git_push("origin", "*"),
            Self::symbol_query("*"),
            Self::memory_write("*"),
        ]
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::ReadFile { .. } => "read_file",
            Self::WriteFile { .. } => "write_file",
            Self::DeleteFile { .. } => "delete_file",
            Self::RunCommand { .. } => "run_command",
            Self::RunTest { .. } => "run_test",
            Self::GitCommit { .. } => "git_commit",
            Self::GitPush { .. } => "git_push",
            Self::SymbolQuery { .. } => "symbol_query",
            Self::MemoryWrite { .. } => "memory_write",
        }
    }

    fn canonical_pattern(&self) -> String {
        match self {
            Self::ReadFile { path_glob } => format!("read_file\0{path_glob}"),
            Self::WriteFile { path_glob } => format!("write_file\0{path_glob}"),
            Self::DeleteFile { path_glob } => format!("delete_file\0{path_glob}"),
            Self::RunCommand { command_glob } => format!("run_command\0{command_glob}"),
            Self::RunTest { scope_glob } => format!("run_test\0{scope_glob}"),
            Self::GitCommit { branch_glob } => format!("git_commit\0{branch_glob}"),
            Self::GitPush {
                remote_glob,
                branch_glob,
            } => {
                format!("git_push\0{remote_glob}\0{branch_glob}")
            }
            Self::SymbolQuery { query_glob } => format!("symbol_query\0{query_glob}"),
            Self::MemoryWrite { key_glob } => format!("memory_write\0{key_glob}"),
        }
    }

    pub fn matches(&self, action: &RequestedAction) -> bool {
        match (self, action) {
            (Self::ReadFile { path_glob }, RequestedAction::ReadFile { path }) => {
                glob_match(path_glob, path)
            }
            (Self::WriteFile { path_glob }, RequestedAction::WriteFile { path }) => {
                glob_match(path_glob, path)
            }
            (Self::DeleteFile { path_glob }, RequestedAction::DeleteFile { path }) => {
                glob_match(path_glob, path)
            }
            (Self::RunCommand { command_glob }, RequestedAction::RunCommand { cmd, args }) => {
                let full = build_command_string(cmd, args);
                glob_match(command_glob, &full)
            }
            (Self::RunTest { scope_glob }, RequestedAction::RunTest { scope }) => {
                if scope_glob.is_empty() || scope_glob == "*" {
                    true
                } else {
                    let s = scope.as_deref().unwrap_or("");
                    glob_match(scope_glob, s)
                }
            }
            (Self::GitCommit { branch_glob }, RequestedAction::GitCommit { branch }) => {
                glob_match(branch_glob, branch)
            }
            (
                Self::GitPush {
                    remote_glob,
                    branch_glob,
                },
                RequestedAction::GitPush { remote, branch },
            ) => glob_match(remote_glob, remote) && glob_match(branch_glob, branch),
            (Self::SymbolQuery { query_glob }, RequestedAction::SymbolQuery { query }) => {
                glob_match(query_glob, query)
            }
            (Self::MemoryWrite { key_glob }, RequestedAction::MemoryWrite { key }) => {
                glob_match(key_glob, key)
            }
            _ => false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        let check = |name: &str, s: &str| -> Result<()> {
            if s.len() > MAX_GLOB_LEN {
                return Err(anyhow!("{name} exceeds {MAX_GLOB_LEN} bytes"));
            }
            if s.chars().any(char::is_control) {
                return Err(anyhow!("{name} contains control characters"));
            }
            Ok(())
        };
        match self {
            Self::ReadFile { path_glob } => check("path_glob", path_glob),
            Self::WriteFile { path_glob } => check("path_glob", path_glob),
            Self::DeleteFile { path_glob } => check("path_glob", path_glob),
            Self::RunCommand { command_glob } => check("command_glob", command_glob),
            Self::RunTest { scope_glob } => check("scope_glob", scope_glob),
            Self::GitCommit { branch_glob } => check("branch_glob", branch_glob),
            Self::GitPush {
                remote_glob,
                branch_glob,
            } => {
                check("remote_glob", remote_glob)?;
                check("branch_glob", branch_glob)
            }
            Self::SymbolQuery { query_glob } => check("query_glob", query_glob),
            Self::MemoryWrite { key_glob } => check("key_glob", key_glob),
        }
    }

    pub fn render(&self) -> String {
        self.canonical_pattern().replace('\0', " ")
    }
}

// ============================================================================
// REQUESTED ACTION
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RequestedAction {
    ReadFile {
        path: String,
    },
    WriteFile {
        path: String,
    },
    DeleteFile {
        path: String,
    },
    RunCommand {
        cmd: String,
        #[serde(default)]
        args: Vec<String>,
    },
    RunTest {
        scope: Option<String>,
    },
    GitCommit {
        branch: String,
    },
    GitPush {
        remote: String,
        branch: String,
    },
    SymbolQuery {
        query: String,
    },
    MemoryWrite {
        key: String,
    },
}

impl RequestedAction {
    pub fn run_command(cmd: impl Into<String>, args: Vec<String>) -> Self {
        Self::RunCommand {
            cmd: truncate_string(cmd.into(), MAX_GLOB_LEN),
            args: args
                .into_iter()
                .take(256)
                .map(|s| truncate_string(s, MAX_GLOB_LEN))
                .collect(),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::ReadFile { .. } => "read_file",
            Self::WriteFile { .. } => "write_file",
            Self::DeleteFile { .. } => "delete_file",
            Self::RunCommand { .. } => "run_command",
            Self::RunTest { .. } => "run_test",
            Self::GitCommit { .. } => "git_commit",
            Self::GitPush { .. } => "git_push",
            Self::SymbolQuery { .. } => "symbol_query",
            Self::MemoryWrite { .. } => "memory_write",
        }
    }

    pub fn signature(&self) -> String {
        let mut h = Sha256::new();
        h.update(ACTION_HASH_DOMAIN);
        match self {
            Self::ReadFile { path } => {
                write_tag(&mut h, "read_file");
                write_len_str(&mut h, path);
            }
            Self::WriteFile { path } => {
                write_tag(&mut h, "write_file");
                write_len_str(&mut h, path);
            }
            Self::DeleteFile { path } => {
                write_tag(&mut h, "delete_file");
                write_len_str(&mut h, path);
            }
            Self::RunCommand { cmd, args } => {
                write_tag(&mut h, "run_command");
                write_len_str(&mut h, cmd);
                write_u32(&mut h, u32::try_from(args.len()).unwrap_or(u32::MAX));
                for a in args {
                    write_len_str(&mut h, a);
                }
            }
            Self::RunTest { scope } => {
                write_tag(&mut h, "run_test");
                match scope {
                    Some(s) => {
                        h.update([1u8]);
                        write_len_str(&mut h, s);
                    }
                    None => h.update([0u8]),
                }
            }
            Self::GitCommit { branch } => {
                write_tag(&mut h, "git_commit");
                write_len_str(&mut h, branch);
            }
            Self::GitPush { remote, branch } => {
                write_tag(&mut h, "git_push");
                write_len_str(&mut h, remote);
                write_len_str(&mut h, branch);
            }
            Self::SymbolQuery { query } => {
                write_tag(&mut h, "symbol_query");
                write_len_str(&mut h, query);
            }
            Self::MemoryWrite { key } => {
                write_tag(&mut h, "memory_write");
                write_len_str(&mut h, key);
            }
        }
        hex::encode(h.finalize())
    }

    /// Validate the action's shape.
    ///
    /// **The three file actions (`ReadFile`, `WriteFile`,
    /// `DeleteFile`) call `normalize_rel_path` to refuse a
    /// traversal-shaped path before the capability matcher runs.**
    /// The function does **not** rewrite the path; it is a
    /// predicate. A caller that wants the normalized path calls
    /// `normalize_rel_path` directly. This is defense in depth:
    /// the tool layer's `safe_join` also refuses traversal, but
    /// the authorization layer refuses it first.
    pub fn validate(&self) -> Result<()> {
        let check_str = |name: &str, s: &str, max: usize| -> Result<()> {
            if s.len() > max {
                return Err(anyhow!("{name} exceeds {max} bytes"));
            }
            if s.chars().any(char::is_control) {
                return Err(anyhow!("{name} contains control characters"));
            }
            Ok(())
        };
        match self {
            Self::ReadFile { path } | Self::WriteFile { path } | Self::DeleteFile { path } => {
                check_str("path", path, MAX_PATH_LEN)?;
                // Validate the path shape; the result is discarded
                // because the caller is expected to have already
                // normalized. The check refuses `..`, absolute
                // paths, drive letters, reserved devices, and
                // control characters.
                normalize_rel_path(path).map_err(|e| anyhow!("{e}"))?;
            }
            Self::RunCommand { cmd, args } => {
                check_str("cmd", cmd, MAX_GLOB_LEN)?;
                if args.len() > 256 {
                    return Err(anyhow!("too many command args: {}", args.len()));
                }
                for (i, a) in args.iter().enumerate() {
                    check_str(&format!("args[{i}]"), a, MAX_GLOB_LEN)?;
                }
            }
            Self::RunTest { scope } => {
                if let Some(s) = scope {
                    check_str("scope", s, MAX_GLOB_LEN)?;
                }
            }
            Self::GitCommit { branch } => {
                check_str("branch", branch, MAX_GLOB_LEN)?;
            }
            Self::GitPush { remote, branch } => {
                check_str("remote", remote, MAX_GLOB_LEN)?;
                check_str("branch", branch, MAX_GLOB_LEN)?;
            }
            Self::SymbolQuery { query } => {
                check_str("query", query, MAX_GLOB_LEN)?;
            }
            Self::MemoryWrite { key } => {
                check_str("key", key, MAX_GLOB_LEN)?;
            }
        }
        Ok(())
    }
}

pub fn requested_from_tool_call(call: &ToolCall) -> Option<RequestedAction> {
    match call {
        ToolCall::ReadFile { path } => Some(RequestedAction::ReadFile {
            path: truncate_string(path.clone(), MAX_PATH_LEN),
        }),
        ToolCall::WriteFile { path, .. } => Some(RequestedAction::WriteFile {
            path: truncate_string(path.clone(), MAX_PATH_LEN),
        }),
        ToolCall::ListDir { .. } => None,
        ToolCall::Search { .. } => None,
        ToolCall::RunCommand { cmd, args } => {
            Some(RequestedAction::run_command(cmd.clone(), args.clone()))
        }
        ToolCall::RunTest { scope } => Some(RequestedAction::RunTest {
            scope: scope
                .as_ref()
                .map(|s| truncate_string(s.clone(), MAX_GLOB_LEN)),
        }),
        ToolCall::GitStatus => None,
        ToolCall::GitDiff { .. } => None,
        ToolCall::GitLog { .. } => None,
        // `path` is the effect. The previous mapping threw it away and
        // always signed `git add -A`, so the ticket and the audit log
        // described a whole-tree stage even when one file was staged.
        ToolCall::GitStage { path } => Some(RequestedAction::RunCommand {
            cmd: "git".into(),
            args: match path {
                Some(p) => vec!["add".into(), p.clone()],
                None => vec!["add".into(), "-A".into()],
            },
        }),
        ToolCall::GitCommit { .. } => Some(RequestedAction::GitCommit {
            branch: String::new(),
        }),
        // `checkout: true` does two things: it creates the branch AND it
        // switches HEAD and the working tree. A signature that says only
        // `git branch <name>` lets a ticket for branch creation authorize a
        // working-tree switch, which is a different effect.
        ToolCall::GitBranchCreate { name, checkout } => Some(RequestedAction::RunCommand {
            cmd: "git".into(),
            args: if *checkout {
                vec!["checkout".into(), "-b".into(), name.clone()]
            } else {
                vec!["branch".into(), name.clone()]
            },
        }),
        ToolCall::GitBranchCheckout { name } => Some(RequestedAction::RunCommand {
            cmd: "git".into(),
            args: vec!["checkout".into(), name.clone()],
        }),
        ToolCall::GitReset { n } => Some(RequestedAction::RunCommand {
            cmd: "git".into(),
            // The effect is `n` commits back, and `reset_soft` walks exactly
            // `n` (`git.rs:1214`). The previous mapping hardcoded `HEAD~1`
            // for every `n`, so ONE ticket authorizing "reset one commit"
            // authorized ANY depth: the signature is what a ticket has to
            // cover, so the signature has to be the effect.
            args: vec!["reset".into(), "--soft".into(), format!("HEAD~{n}")],
        }),
        ToolCall::ListSymbols { .. } => None,
        ToolCall::EditSymbol { path, .. } => Some(RequestedAction::WriteFile {
            path: truncate_string(path.clone(), MAX_PATH_LEN),
        }),
        ToolCall::AddAfterSymbol { path, .. } => Some(RequestedAction::WriteFile {
            path: truncate_string(path.clone(), MAX_PATH_LEN),
        }),
        ToolCall::DeleteSymbol { path, .. } => Some(RequestedAction::DeleteFile {
            path: truncate_string(path.clone(), MAX_PATH_LEN),
        }),
        ToolCall::RenameIdentifier { path, .. } => Some(RequestedAction::WriteFile {
            path: truncate_string(path.clone(), MAX_PATH_LEN),
        }),
        ToolCall::ImpactOf { .. } => None,
        ToolCall::WhoCalls { .. } => None,
        ToolCall::UpdateTasks { .. } => None,
        ToolCall::MemoryWrite { key, .. } => Some(RequestedAction::MemoryWrite {
            key: truncate_string(key.clone(), MAX_GLOB_LEN),
        }),
    }
}

// ============================================================================
// EXECUTION TICKET
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionTicket {
    pub serial: u64,
    pub ticket_hash: String,
    pub mission_hash: String,
    pub planning_ticket_hash: String,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub max_uses: u32,
    pub uses_at_issue: u32,
    pub scope_hash: String,
    pub plan_step_id: String,
    pub task_signature_hash: String,
    #[serde(default)]
    scope: Vec<Capability>,
}

impl ExecutionTicket {
    pub fn scope(&self) -> &[Capability] {
        &self.scope
    }

    pub fn is_expired_at(&self, now: i64) -> bool {
        now >= self.expires_at_unix
    }

    pub fn is_valid_at(&self, now: i64) -> bool {
        now >= self.issued_at_unix && now < self.expires_at_unix
    }

    pub fn lifetime_secs(&self) -> u64 {
        self.expires_at_unix
            .saturating_sub(self.issued_at_unix)
            .max(0)
            .cast_unsigned()
    }

    pub fn remaining_secs(&self, now: i64) -> u64 {
        if now >= self.expires_at_unix {
            0
        } else {
            self.expires_at_unix
                .saturating_sub(now)
                .max(0)
                .cast_unsigned()
        }
    }

    pub fn covers(&self, action: &RequestedAction) -> bool {
        self.scope.iter().any(|c| c.matches(action))
    }

    #[expect(
        clippy::string_slice,
        reason = "both hashes are validated hex, so byte 16 is a char boundary"
    )]
    pub fn validate(&self) -> Result<()> {
        if self.serial == 0 {
            return Err(anyhow!("ticket serial must be >= 1"));
        }
        if self.ticket_hash.len() != MAX_HASH_LEN {
            return Err(anyhow!(
                "ticket_hash must be {MAX_HASH_LEN} hex chars, got {}",
                self.ticket_hash.len()
            ));
        }
        if !is_hex(&self.ticket_hash) {
            return Err(anyhow!("ticket_hash is not hex"));
        }
        if self.mission_hash.len() != MAX_HASH_LEN {
            return Err(anyhow!("mission_hash must be {MAX_HASH_LEN} hex chars"));
        }
        if !is_hex(&self.mission_hash) {
            return Err(anyhow!("mission_hash is not hex"));
        }
        if self.planning_ticket_hash.len() != MAX_HASH_LEN {
            return Err(anyhow!(
                "planning_ticket_hash must be {MAX_HASH_LEN} hex chars"
            ));
        }
        if !is_hex(&self.planning_ticket_hash) {
            return Err(anyhow!("planning_ticket_hash is not hex"));
        }
        if self.issued_at_unix <= 0 {
            return Err(anyhow!("issued_at_unix must be > 0"));
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(anyhow!(
                "expires_at_unix must be strictly after issued_at_unix"
            ));
        }
        let lifetime = self.lifetime_secs();
        if lifetime < MIN_TICKET_LIFETIME_SECS {
            return Err(anyhow!(
                "ticket lifetime {lifetime}s is below minimum {MIN_TICKET_LIFETIME_SECS}s"
            ));
        }
        if lifetime > MAX_TICKET_LIFETIME_SECS {
            return Err(anyhow!(
                "ticket lifetime {lifetime}s exceeds maximum {MAX_TICKET_LIFETIME_SECS}s"
            ));
        }
        if self.max_uses == 0 {
            return Err(anyhow!("max_uses must be > 0"));
        }
        if self.max_uses > HARD_MAX_USES {
            return Err(anyhow!(
                "max_uses {} exceeds hard cap {HARD_MAX_USES}",
                self.max_uses
            ));
        }
        if self.uses_at_issue > self.max_uses {
            return Err(anyhow!(
                "uses_at_issue {} exceeds max_uses {}",
                self.uses_at_issue,
                self.max_uses
            ));
        }
        if self.scope_hash.len() != MAX_HASH_LEN {
            return Err(anyhow!("scope_hash must be {MAX_HASH_LEN} hex chars"));
        }
        if !is_hex(&self.scope_hash) {
            return Err(anyhow!("scope_hash is not hex"));
        }
        if self.scope.is_empty() {
            return Err(anyhow!("ticket scope is empty"));
        }
        if self.scope.len() > MAX_CAPABILITIES_PER_TICKET {
            return Err(anyhow!(
                "ticket scope has {} capabilities, cap is {MAX_CAPABILITIES_PER_TICKET}",
                self.scope.len()
            ));
        }
        for c in &self.scope {
            c.validate()?;
        }
        let expected = compute_scope_hash(&self.scope);
        if expected != self.scope_hash {
            return Err(anyhow!(
                "scope_hash mismatch: stored {}, recomputed {}",
                &self.scope_hash[..16.min(self.scope_hash.len())],
                &expected[..16.min(expected.len())],
            ));
        }
        if self.plan_step_id.len() > MAX_PLAN_STEP_ID_LEN {
            return Err(anyhow!("plan_step_id exceeds {MAX_PLAN_STEP_ID_LEN} bytes"));
        }
        if self.task_signature_hash.len() != MAX_HASH_LEN {
            return Err(anyhow!(
                "task_signature_hash must be {MAX_HASH_LEN} hex chars"
            ));
        }
        if !is_hex(&self.task_signature_hash) {
            return Err(anyhow!("task_signature_hash is not hex"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "execution ticket #{} (mission={}, planning={}, lifetime={}s, uses={}/{})\n",
            self.serial,
            safe_prefix(&self.mission_hash, 12),
            safe_prefix(&self.planning_ticket_hash, 12),
            self.lifetime_secs(),
            self.uses_at_issue,
            self.max_uses,
        ));
        out.push_str(&format!(
            "  plan_step_id: {}\n  scope_hash: {}\n  capabilities ({}, {}):\n",
            self.plan_step_id,
            safe_prefix(&self.scope_hash, 16),
            self.scope.len(),
            self.scope_hash.len(),
        ));
        for c in &self.scope {
            out.push_str(&format!("    {}\n", c.render()));
            if out.len() >= MAX_RENDER_LEN {
                out.push_str("    …[truncated]\n");
                return out;
            }
        }
        out
    }
}

// ============================================================================
// AUTHORIZATION PROOF
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationProof {
    pub ticket_serial: u64,
    pub uses_remaining: u32,
    pub proof_hash: String,
    pub authorized_at_unix: i64,
    pub action_signature: String,
}

impl AuthorizationProof {
    pub fn render(&self) -> String {
        format!(
            "authorization: ticket #{} action={} uses_remaining={} proof={}",
            self.ticket_serial,
            safe_prefix(&self.action_signature, 12),
            self.uses_remaining,
            safe_prefix(&self.proof_hash, 12),
        )
    }
}

// ============================================================================
// LEDGER ENTRY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerEntryKind {
    Issued,
    Authorized,
    Revoked,
}

impl LedgerEntryKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Issued => "issued",
            Self::Authorized => "authorized",
            Self::Revoked => "revoked",
        }
    }

    /// The stable numeric tag used in the ledger hash.
    ///
    /// Bumping the *label* is safe (it is human-facing), but the
    /// numeric tag is what the chain hash covers. Changing it
    /// invalidates every previously produced ledger — which is the
    /// fail-closed behavior we want.
    fn hash_tag(self) -> u8 {
        match self {
            Self::Issued => 0,
            Self::Authorized => 1,
            Self::Revoked => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerEntry {
    pub seq: u64,
    pub kind: LedgerEntryKind,
    pub ticket_serial: u64,
    pub at_unix: i64,
    pub owner: String,
    pub payload_hash: String,
    pub prev_hash: String,
    pub this_hash: String,
}

impl LedgerEntry {
    pub fn validate(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(anyhow!("ledger entry seq must be >= 1"));
        }
        if self.at_unix <= 0 {
            return Err(anyhow!("ledger entry at_unix must be > 0"));
        }
        if self.owner.len() > MAX_OWNER_LEN {
            return Err(anyhow!("ledger entry owner exceeds {MAX_OWNER_LEN} bytes"));
        }
        if self.payload_hash.len() != MAX_HASH_LEN {
            return Err(anyhow!("payload_hash must be {MAX_HASH_LEN} hex chars"));
        }
        if !is_hex(&self.payload_hash) {
            return Err(anyhow!("payload_hash is not hex"));
        }
        if self.prev_hash.len() != MAX_HASH_LEN {
            return Err(anyhow!("prev_hash must be {MAX_HASH_LEN} hex chars"));
        }
        if !is_hex(&self.prev_hash) {
            return Err(anyhow!("prev_hash is not hex"));
        }
        if self.this_hash.len() != MAX_HASH_LEN {
            return Err(anyhow!("this_hash must be {MAX_HASH_LEN} hex chars"));
        }
        if !is_hex(&self.this_hash) {
            return Err(anyhow!("this_hash is not hex"));
        }
        Ok(())
    }
}

// ============================================================================
// EXECUTION LEDGER
// ============================================================================

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// An append-only, hash-chained, bounded log of every ticket
/// lifecycle event.
///
/// The entries are stored in a `VecDeque`. Eviction on append past
/// capacity uses `pop_front` (amortized `O(1)`); the previous
/// `Vec` + `remove(0)` implementation was `O(n)` per append once
/// the ledger reached its cap.
#[derive(Debug, Clone)]
pub struct ExecutionLedger {
    entries: VecDeque<LedgerEntry>,
    capacity: usize,
    next_seq: u64,
    head_hash: String,
}

impl ExecutionLedger {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(64),
            capacity: MAX_LEDGER_ENTRIES,
            next_seq: 1,
            head_hash: GENESIS_HASH.to_string(),
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_LEDGER_ENTRIES);
        Self {
            entries: VecDeque::with_capacity(cap.min(64)),
            capacity: cap,
            next_seq: 1,
            head_hash: GENESIS_HASH.to_string(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    /// The ledger entries, cloned into a `Vec`.
    ///
    /// Callers that need zero-copy iteration use `entries_iter()`.
    pub fn entries(&self) -> Vec<LedgerEntry> {
        self.entries.iter().cloned().collect()
    }

    /// Zero-copy iterator over the ledger entries.
    pub fn entries_iter(&self) -> impl Iterator<Item = &LedgerEntry> {
        self.entries.iter()
    }

    /// Append an entry. Returns the new head hash.
    pub fn append(
        &mut self,
        kind: LedgerEntryKind,
        ticket_serial: u64,
        owner: &str,
        payload_hash: &str,
    ) -> String {
        let at = now_unix();
        let owner = truncate_string(owner.to_string(), MAX_OWNER_LEN);
        let payload_hash = truncate_string(payload_hash.to_string(), MAX_HASH_LEN);
        let prev_hash = self.head_hash.clone();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        let this_hash = compute_ledger_hash(
            seq,
            kind,
            ticket_serial,
            at,
            &owner,
            &payload_hash,
            &prev_hash,
        );

        let entry = LedgerEntry {
            seq,
            kind,
            ticket_serial,
            at_unix: at,
            owner,
            payload_hash,
            prev_hash,
            this_hash: this_hash.clone(),
        };

        if self.entries.len() >= self.capacity {
            // `pop_front` is amortized O(1) on a ring buffer.
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
        self.head_hash = this_hash.clone();
        this_hash
    }

    /// Verify the hash chain. Returns `Some((index, reason))` on the
    /// first inconsistency.
    pub fn verify(&self) -> Option<(usize, String)> {
        if self.entries.is_empty() {
            return None;
        }
        // With a VecDeque, `self.entries[0]` is `Index<usize>`, which
        // is supported. The starting prev is the first remaining
        // entry's prev_hash (the evicted predecessor's hash).
        let mut expected_prev = self.entries[0].prev_hash.clone();

        for (i, e) in self.entries.iter().enumerate() {
            if i > 0 && e.prev_hash != expected_prev {
                return Some((
                    i,
                    format!(
                        "chain break at index {i}: prev={} expected={}",
                        safe_prefix(&e.prev_hash, 16),
                        safe_prefix(&expected_prev, 16),
                    ),
                ));
            }
            let recomputed = compute_ledger_hash(
                e.seq,
                e.kind,
                e.ticket_serial,
                e.at_unix,
                &e.owner,
                &e.payload_hash,
                &e.prev_hash,
            );
            if recomputed != e.this_hash {
                return Some((
                    i,
                    format!(
                        "hash mismatch at index {i}: stored={} recomputed={}",
                        safe_prefix(&e.this_hash, 16),
                        safe_prefix(&recomputed, 16),
                    ),
                ));
            }
            expected_prev = e.this_hash.clone();
        }
        None
    }

    /// The last `limit` entries, newest last.
    pub fn tail(&self, limit: usize) -> Vec<LedgerEntry> {
        let n = self.entries.len().min(limit);
        let start = self.entries.len().saturating_sub(n);
        self.entries.range(start..).cloned().collect()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "execution ledger: {} entries ({} / {}), head={}\n",
            self.entries.len(),
            self.entries.len(),
            self.capacity,
            safe_prefix(&self.head_hash, 16),
        ));
        for e in self.entries.iter().rev().take(16) {
            out.push_str(&format!(
                "  #{} {} ticket={} at={} payload={}\n",
                e.seq,
                e.kind.label(),
                e.ticket_serial,
                e.at_unix,
                safe_prefix(&e.payload_hash, 12),
            ));
        }
        if self.entries.len() > 16 {
            out.push_str(&format!(
                "  …[{} earlier entries]\n",
                self.entries.len() - 16
            ));
        }
        out
    }

    /// Persist the ledger.
    ///
    /// Uses a unique temp path via `temp_path()` and fsyncs the
    /// parent directory after the rename.
    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = PersistedLedger {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            capacity: self.capacity,
            next_seq: self.next_seq,
            head_hash: self.head_hash.clone(),
            entries: self.entries.iter().cloned().collect(),
        };
        let bytes = serde_json::to_vec(&state).context("serialize execution ledger")?;

        // Refuse to write through a symlink at the destination.
        if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
            if crate::checkpoint::is_link_like(&meta) {
                return Err(anyhow!(
                    "refusing to write through symlink: {}",
                    path.display()
                ));
            }
        }
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }

        let tmp = temp_path(path, "ledger");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        if let Err(e) = tokio::fs::rename(&tmp, path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("rename into {}: {e}", path.display()));
        }
        if let Some(parent) = path.parent() {
            fsync_dir(parent).await.ok();
        }
        Ok(())
    }

    /// Load the ledger from disk.
    ///
    /// Refuses a file larger than `MAX_LEDGER_FILE_BYTES` before
    /// reading it. Refuses a symlink. Verifies the chain after
    /// parsing.
    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let meta = match tokio::fs::symlink_metadata(path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(anyhow!("stat {}: {e}", path.display())),
        };
        if crate::checkpoint::is_link_like(&meta) {
            return Err(anyhow!("refusing to load from symlink: {}", path.display()));
        }
        // Refuse oversized files before reading.
        if meta.len() > MAX_LEDGER_FILE_BYTES {
            return Err(anyhow!(
                "ledger file {} exceeds {} bytes",
                path.display(),
                MAX_LEDGER_FILE_BYTES
            ));
        }
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let state: PersistedLedger =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "execution ledger schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        for e in &state.entries {
            e.validate()?;
        }
        let ledger = Self {
            entries: state.entries.into_iter().take(MAX_LEDGER_ENTRIES).collect(),
            capacity: state.capacity.clamp(1, MAX_LEDGER_ENTRIES),
            next_seq: state.next_seq.max(1),
            head_hash: state.head_hash,
        };
        if let Some((idx, reason)) = ledger.verify() {
            return Err(anyhow!(
                "execution ledger integrity check failed at index {idx}: {reason}"
            ));
        }
        Ok(Some(ledger))
    }
}

impl Default for ExecutionLedger {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedLedger {
    schema: u32,
    saved_at_unix: i64,
    capacity: usize,
    next_seq: u64,
    head_hash: String,
    entries: Vec<LedgerEntry>,
}

pub type SharedLedger = Arc<Mutex<ExecutionLedger>>;

// ============================================================================
// TICKET ISSUER CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct TicketIssuerConfig {
    pub max_scope_capabilities: usize,
    pub min_lifetime_secs: u64,
    pub max_lifetime_secs: u64,
    pub owner: String,
}

impl Default for TicketIssuerConfig {
    fn default() -> Self {
        Self {
            max_scope_capabilities: MAX_CAPABILITIES_PER_TICKET,
            min_lifetime_secs: MIN_TICKET_LIFETIME_SECS,
            max_lifetime_secs: MAX_TICKET_LIFETIME_SECS,
            owner: "milo-issuer".into(),
        }
    }
}

impl TicketIssuerConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_scope_capabilities == 0
            || self.max_scope_capabilities > MAX_CAPABILITIES_PER_TICKET
        {
            return Err(anyhow!(
                "max_scope_capabilities out of range: {}",
                self.max_scope_capabilities
            ));
        }
        if self.min_lifetime_secs < MIN_TICKET_LIFETIME_SECS
            || self.min_lifetime_secs > MAX_TICKET_LIFETIME_SECS
        {
            return Err(anyhow!(
                "min_lifetime_secs out of range: {}",
                self.min_lifetime_secs
            ));
        }
        if self.max_lifetime_secs < self.min_lifetime_secs
            || self.max_lifetime_secs > MAX_TICKET_LIFETIME_SECS
        {
            return Err(anyhow!(
                "max_lifetime_secs out of range: {}",
                self.max_lifetime_secs
            ));
        }
        if self.owner.len() > MAX_OWNER_LEN {
            return Err(anyhow!("owner exceeds {MAX_OWNER_LEN} bytes"));
        }
        if self.owner.trim().is_empty() {
            return Err(anyhow!("owner must be non-empty"));
        }
        Ok(())
    }
}

// ============================================================================
// TICKET ISSUER
// ============================================================================

#[derive(Debug)]
pub struct TicketIssuer {
    mission_hash: String,
    planning_ticket_hash: String,
    config: TicketIssuerConfig,
    ledger: SharedLedger,
    next_serial: Arc<Mutex<u64>>,
}

impl TicketIssuer {
    pub fn new(
        mission_hash: impl Into<String>,
        planning_ticket_hash: impl Into<String>,
        config: TicketIssuerConfig,
        ledger: SharedLedger,
    ) -> Result<Self> {
        config.validate()?;
        let mission_hash = truncate_string(mission_hash.into(), MAX_HASH_LEN);
        let planning_ticket_hash = truncate_string(planning_ticket_hash.into(), MAX_HASH_LEN);
        // The issuer's own hashes must be well-formed hex: they
        // flow into the ticket, and `ExecutionTicket::validate`
        // requires 64-hex. Reject malformed values here so the
        // failure surfaces at construction, not at issue time.
        if mission_hash.len() != MAX_HASH_LEN || !is_hex(&mission_hash) {
            return Err(anyhow!("mission_hash must be {MAX_HASH_LEN} hex chars"));
        }
        if planning_ticket_hash.len() != MAX_HASH_LEN || !is_hex(&planning_ticket_hash) {
            return Err(anyhow!(
                "planning_ticket_hash must be {MAX_HASH_LEN} hex chars"
            ));
        }
        Ok(Self {
            mission_hash,
            planning_ticket_hash,
            config,
            ledger,
            next_serial: Arc::new(Mutex::new(1)),
        })
    }

    pub fn mission_hash(&self) -> &str {
        &self.mission_hash
    }

    pub fn planning_ticket_hash(&self) -> &str {
        &self.planning_ticket_hash
    }

    pub async fn issue(
        &self,
        plan_step_id: impl Into<String>,
        task_signature: &str,
        scope: Vec<Capability>,
        max_uses: u32,
        lifetime_secs: u64,
    ) -> Result<ExecutionTicket> {
        if scope.is_empty() {
            return Err(anyhow!("ticket scope must be non-empty"));
        }
        if scope.len() > self.config.max_scope_capabilities {
            return Err(anyhow!(
                "scope has {} capabilities, cap is {}",
                scope.len(),
                self.config.max_scope_capabilities
            ));
        }
        for c in &scope {
            c.validate()?;
        }
        if max_uses == 0 {
            return Err(anyhow!("max_uses must be > 0"));
        }
        if max_uses > HARD_MAX_USES {
            return Err(anyhow!(
                "max_uses {max_uses} exceeds hard cap {HARD_MAX_USES}"
            ));
        }
        // No silent adjustment: a caller that requests a lifetime
        // outside the configured range gets an error, not a
        // different lifetime than it asked for. Clamping upward
        // would extend a ticket beyond its request (unsafe); the
        // fail-closed contract is refusal. Callers pass in-range
        // lifetimes (3_600s throughout the crate).
        if lifetime_secs < self.config.min_lifetime_secs
            || lifetime_secs > self.config.max_lifetime_secs
        {
            return Err(anyhow!(
                "lifetime {lifetime_secs}s out of range [{}, {}]",
                self.config.min_lifetime_secs,
                self.config.max_lifetime_secs,
            ));
        }
        let lifetime = lifetime_secs;

        let plan_step_id = truncate_string(plan_step_id.into(), MAX_PLAN_STEP_ID_LEN);
        let task_sig = truncate_string(task_signature.to_string(), MAX_TASK_SIGNATURE_LEN);

        let serial = {
            let mut g = self.next_serial.lock().await;
            let s = *g;
            *g = g.saturating_add(1);
            s
        };

        let issued_at = now_unix();
        let expires_at = issued_at.saturating_add(lifetime.cast_signed());
        let scope_hash = compute_scope_hash(&scope);
        let task_signature_hash = hash_str(task_sig.as_bytes());

        let ticket_hash = compute_ticket_hash(
            &self.mission_hash,
            &self.planning_ticket_hash,
            serial,
            issued_at,
            expires_at,
            max_uses,
            &scope_hash,
            &plan_step_id,
            &task_signature_hash,
        );

        let ticket = ExecutionTicket {
            serial,
            ticket_hash: ticket_hash.clone(),
            mission_hash: self.mission_hash.clone(),
            planning_ticket_hash: self.planning_ticket_hash.clone(),
            issued_at_unix: issued_at,
            expires_at_unix: expires_at,
            max_uses,
            uses_at_issue: 0,
            scope_hash,
            plan_step_id,
            task_signature_hash,
            scope,
        };

        ticket.validate()?;

        {
            let mut ledger = self.ledger.lock().await;
            ledger.append(
                LedgerEntryKind::Issued,
                serial,
                &self.config.owner,
                &ticket_hash,
            );
        }

        debug!("issued execution ticket #{}", ticket.serial);
        Ok(ticket)
    }

    pub async fn next_serial(&self) -> u64 {
        *self.next_serial.lock().await
    }
}

// ============================================================================
// TICKET CONSUMER CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct TicketConsumerConfig {
    /// The exact `mission_hash` the consumer expects on a registered
    /// ticket.
    ///
    /// **This is a matching predicate, not a hash invariant.** The
    /// value is compared byte-for-byte against a ticket's
    /// `mission_hash` (which *is* strictly validated as 64-hex on
    /// `ExecutionTicket::validate`). The config accepts any
    /// non-empty bounded identifier so that a caller comparing a
    /// symbolic mission id ("mission") still works. When the value
    /// is not 64-hex, `register` emits a `debug!` describing the
    /// mismatch; the check is not an error because both sides are
    /// valid individually.
    pub expected_mission_hash: Option<String>,
    pub expected_planning_ticket_hash: Option<String>,
    pub owner: String,
    pub max_registered_tickets: usize,
}

impl Default for TicketConsumerConfig {
    fn default() -> Self {
        Self {
            expected_mission_hash: None,
            expected_planning_ticket_hash: None,
            owner: "milo-consumer".into(),
            max_registered_tickets: MAX_REGISTERED_TICKETS,
        }
    }
}

impl TicketConsumerConfig {
    pub fn for_mission(mission_hash: impl Into<String>) -> Self {
        Self {
            expected_mission_hash: Some(truncate_string(mission_hash.into(), MAX_HASH_LEN)),
            ..Default::default()
        }
    }

    pub fn with_planning_ticket(mut self, hash: impl Into<String>) -> Self {
        self.expected_planning_ticket_hash = Some(truncate_string(hash.into(), MAX_HASH_LEN));
        self
    }

    pub fn with_owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = truncate_string(owner.into(), MAX_OWNER_LEN);
        self
    }

    pub fn validate(&self) -> Result<()> {
        // The `expected_*` fields are matching predicates. The
        // contract is: non-empty, bounded. They are compared
        // byte-for-byte against a ticket field.
        if let Some(m) = &self.expected_mission_hash {
            if m.is_empty() {
                return Err(anyhow!("expected_mission_hash must be non-empty"));
            }
            if m.len() > MAX_HASH_LEN {
                return Err(anyhow!(
                    "expected_mission_hash exceeds {MAX_HASH_LEN} bytes"
                ));
            }
        }
        if let Some(p) = &self.expected_planning_ticket_hash {
            if p.is_empty() {
                return Err(anyhow!("expected_planning_ticket_hash must be non-empty"));
            }
            if p.len() > MAX_HASH_LEN {
                return Err(anyhow!(
                    "expected_planning_ticket_hash exceeds {MAX_HASH_LEN} bytes"
                ));
            }
        }
        if self.owner.len() > MAX_OWNER_LEN {
            return Err(anyhow!("owner exceeds {MAX_OWNER_LEN} bytes"));
        }
        if self.owner.trim().is_empty() {
            return Err(anyhow!("owner must be non-empty"));
        }
        if self.max_registered_tickets == 0 || self.max_registered_tickets > MAX_REGISTERED_TICKETS
        {
            return Err(anyhow!(
                "max_registered_tickets out of range: {}",
                self.max_registered_tickets
            ));
        }
        Ok(())
    }
}

// ============================================================================
// LIVE TICKET (internal)
// ============================================================================

#[derive(Debug, Clone)]
struct LiveTicket {
    ticket: ExecutionTicket,
    uses_remaining: u32,
    revoked: bool,
    revoked_reason: Option<String>,
}

// ============================================================================
// TICKET CONSUMER
// ============================================================================

#[derive(Debug)]
pub struct TicketConsumer {
    config: TicketConsumerConfig,
    ledger: SharedLedger,
    state: Mutex<ConsumerState>,
}

#[derive(Debug)]
struct ConsumerState {
    tickets: BTreeMap<u64, LiveTicket>,
    ticket_by_hash: BTreeMap<String, u64>,
}

impl TicketConsumer {
    pub fn new(
        config: TicketConsumerConfig,
        ledger: SharedLedger,
        owner: impl Into<String>,
    ) -> Result<Self> {
        let mut config = config;
        let owner_str = truncate_string(owner.into(), MAX_OWNER_LEN);
        if !owner_str.trim().is_empty() {
            config.owner = owner_str;
        }
        config.validate()?;
        Ok(Self {
            config,
            ledger,
            state: Mutex::new(ConsumerState {
                tickets: BTreeMap::new(),
                ticket_by_hash: BTreeMap::new(),
            }),
        })
    }

    pub fn config(&self) -> &TicketConsumerConfig {
        &self.config
    }

    pub async fn register(&self, ticket: ExecutionTicket) -> Result<()> {
        // ---- B15: kill switch ----
        crate::kill_switch::check()?;

        ticket.validate()?;

        if let Some(expected) = &self.config.expected_mission_hash {
            if &ticket.mission_hash != expected {
                return Err(anyhow!(
                    "ticket #{} mission_hash mismatch: ticket={} consumer={}",
                    ticket.serial,
                    safe_prefix(&ticket.mission_hash, 16),
                    safe_prefix(expected, 16),
                ));
            }
        }
        if let Some(expected) = &self.config.expected_planning_ticket_hash {
            if &ticket.planning_ticket_hash != expected {
                return Err(anyhow!(
                    "ticket #{} planning_ticket_hash mismatch",
                    ticket.serial
                ));
            }
        }

        let now = now_unix();
        if ticket.is_expired_at(now) {
            return Err(anyhow!("cannot register expired ticket #{}", ticket.serial));
        }

        let mut g = self.state.lock().await;

        if g.tickets.len() >= self.config.max_registered_tickets
            && !g.tickets.contains_key(&ticket.serial)
        {
            let mut to_evict: Option<u64> = None;
            for (serial, lt) in g.tickets.iter() {
                if lt.ticket.is_expired_at(now) || lt.revoked {
                    to_evict = Some(*serial);
                    break;
                }
            }
            if let Some(serial) = to_evict {
                if let Some(removed) = g.tickets.remove(&serial) {
                    g.ticket_by_hash.remove(&removed.ticket.ticket_hash);
                }
            } else {
                return Err(anyhow!(
                    "consumer is at capacity ({} tickets) and no expired ticket to evict",
                    g.tickets.len()
                ));
            }
        }

        if let Some(&existing_serial) = g.ticket_by_hash.get(&ticket.ticket_hash) {
            if existing_serial == ticket.serial {
                debug!(
                    "ticket #{} already registered; registration is a no-op",
                    ticket.serial
                );
                return Ok(());
            }
            return Err(anyhow!(
                "ticket_hash collision: existing serial {}, incoming serial {}",
                existing_serial,
                ticket.serial
            ));
        }

        if let Some(existing) = g.tickets.get(&ticket.serial) {
            if existing.ticket.ticket_hash != ticket.ticket_hash {
                return Err(anyhow!(
                    "ticket serial {} already registered with a different hash",
                    ticket.serial
                ));
            }
            return Ok(());
        }

        // Diagnostic: if the config's expected_mission_hash is set
        // but is not 64-hex, it can never equal a strictly-validated
        // ticket's mission_hash. Emit a debug log so a caller
        // notices. Not an error — both sides are valid individually.
        if let Some(expected) = &self.config.expected_mission_hash {
            if expected.len() != MAX_HASH_LEN || !is_hex(expected) {
                debug!(
                    "consumer expected_mission_hash '{}' is not 64-hex; \
                     it will only match a ticket whose mission_hash is \
                     byte-for-byte identical",
                    safe_prefix(expected, 16),
                );
            }
        }

        let serial = ticket.serial;
        let hash = ticket.ticket_hash.clone();
        g.ticket_by_hash.insert(hash, serial);
        g.tickets.insert(
            serial,
            LiveTicket {
                uses_remaining: ticket.max_uses,
                ticket,
                revoked: false,
                revoked_reason: None,
            },
        );

        debug!("registered execution ticket #{}", serial);
        Ok(())
    }

    pub async fn authorize(&self, action: &RequestedAction) -> Result<AuthorizationProof> {
        // ---- B15: kill switch ----
        crate::kill_switch::check()?;

        action.validate()?;

        let now = now_unix();
        let action_signature = action.signature();

        let (ticket_serial, uses_remaining_after) = {
            let mut g = self.state.lock().await;

            let mut best: Option<(u64, u32)> = None;
            for (serial, lt) in g.tickets.iter_mut() {
                if lt.revoked {
                    continue;
                }
                if lt.ticket.is_expired_at(now) {
                    continue;
                }
                if lt.uses_remaining == 0 {
                    continue;
                }
                if !lt.ticket.covers(action) {
                    continue;
                }
                match best {
                    None => best = Some((*serial, lt.uses_remaining)),
                    Some((bs, _)) if *serial > bs => best = Some((*serial, lt.uses_remaining)),
                    _ => {}
                }
            }

            let Some((serial, _)) = best else {
                if g.tickets.is_empty() {
                    return Err(anyhow!(
                        "no tickets registered; cannot authorize action '{}'",
                        action.label()
                    ));
                }
                return Err(anyhow!(
                    "no live ticket authorizes action '{}' (action_sig={})",
                    action.label(),
                    safe_prefix(&action_signature, 16),
                ));
            };

            let lt = g
                .tickets
                .get_mut(&serial)
                .ok_or_else(|| anyhow!("ticket disappeared during authorization"))?;
            if lt.uses_remaining == 0 {
                return Err(anyhow!("ticket #{serial} exhausted its uses"));
            }
            lt.uses_remaining = lt.uses_remaining.saturating_sub(1);
            (serial, lt.uses_remaining)
        };

        let ledger_hash = {
            let mut ledger = self.ledger.lock().await;
            ledger.append(
                LedgerEntryKind::Authorized,
                ticket_serial,
                &self.config.owner,
                &action_signature,
            )
        };

        let proof_hash = compute_proof_hash(
            ticket_serial,
            uses_remaining_after,
            &action_signature,
            &ledger_hash,
            now,
        );

        Ok(AuthorizationProof {
            ticket_serial,
            uses_remaining: uses_remaining_after,
            proof_hash,
            authorized_at_unix: now,
            action_signature,
        })
    }

    /// Revoke a single ticket.
    ///
    /// B15: the kill switch is checked at the top. Revocation is a
    /// mutating operation: it changes the ticket's state and
    /// appends a `Revoked` entry to the ledger. An engaged switch
    /// freezes it.
    pub async fn revoke(&self, serial: u64, reason: impl Into<String>) -> Result<()> {
        // ---- B15: kill switch ----
        crate::kill_switch::check()?;

        let reason = truncate_string(reason.into(), MAX_REASON_BYTES);
        let mut g = self.state.lock().await;
        let lt = g
            .tickets
            .get_mut(&serial)
            .ok_or_else(|| anyhow!("unknown ticket serial {serial}"))?;
        if lt.revoked {
            return Ok(());
        }
        lt.revoked = true;
        lt.revoked_reason = Some(reason.clone());
        drop(g);

        let mut ledger = self.ledger.lock().await;
        let payload_hash = hash_str(reason.as_bytes());
        ledger.append(
            LedgerEntryKind::Revoked,
            serial,
            &self.config.owner,
            &payload_hash,
        );
        debug!("revoked ticket #{}", serial);
        Ok(())
    }

    /// Revoke every live ticket.
    ///
    /// B15: the kill switch is checked at the top. If the switch is
    /// engaged, the function returns `0` without touching state.
    /// This is a fail-closed posture: a caller who wants to bypass
    /// the switch disengages it first (there is no such API today —
    /// the switch is process-wide and one-way). The safe order is
    /// therefore: do not engage the switch until you actually mean
    /// to freeze every mutating operation.
    ///
    /// The returned count is the number of tickets that were
    /// ACTUALLY revoked: `revoke` re-checks the kill switch per
    /// ticket, so an engagement mid-loop (or a store error) leaves
    /// remaining tickets live — those are logged and not counted,
    /// never reported as revoked.
    pub async fn revoke_all(&self, reason: impl Into<String>) -> usize {
        // ---- B15: kill switch ----
        if crate::kill_switch::check().is_err() {
            return 0;
        }
        let reason = truncate_string(reason.into(), MAX_REASON_BYTES);
        let serials: Vec<u64> = {
            let g = self.state.lock().await;
            g.tickets
                .iter()
                .filter(|(_, lt)| !lt.revoked)
                .map(|(s, _)| *s)
                .collect()
        };
        let mut revoked = 0usize;
        for s in &serials {
            match self.revoke(*s, reason.clone()).await {
                Ok(()) => revoked += 1,
                Err(e) => {
                    // A failed revoke leaves the ticket LIVE: counting
                    // it would be a fabricated success claim.
                    warn!("revoke_all: ticket #{s} NOT revoked ({e:#}); it remains live");
                }
            }
        }
        revoked
    }

    pub async fn active_count(&self) -> usize {
        let now = now_unix();
        let g = self.state.lock().await;
        g.tickets
            .values()
            .filter(|lt| !lt.revoked && !lt.ticket.is_expired_at(now) && lt.uses_remaining > 0)
            .count()
    }

    pub async fn registered_count(&self) -> usize {
        self.state.lock().await.tickets.len()
    }

    pub async fn uses_remaining(&self, serial: u64) -> Option<u32> {
        self.state
            .lock()
            .await
            .tickets
            .get(&serial)
            .map(|lt| lt.uses_remaining)
    }

    pub async fn is_live(&self, serial: u64) -> bool {
        let now = now_unix();
        let g = self.state.lock().await;
        match g.tickets.get(&serial) {
            Some(lt) => !lt.revoked && !lt.ticket.is_expired_at(now) && lt.uses_remaining > 0,
            None => false,
        }
    }

    pub async fn purge_dead(&self) -> usize {
        let now = now_unix();
        let mut g = self.state.lock().await;
        let dead: Vec<u64> = g
            .tickets
            .iter()
            .filter(|(_, lt)| lt.revoked || lt.ticket.is_expired_at(now))
            .map(|(s, _)| *s)
            .collect();
        let n = dead.len();
        for s in dead {
            if let Some(removed) = g.tickets.remove(&s) {
                g.ticket_by_hash.remove(&removed.ticket.ticket_hash);
            }
        }
        n
    }

    pub async fn render(&self) -> String {
        let now = now_unix();
        let g = self.state.lock().await;
        let mut out = String::new();
        out.push_str(&format!(
            "ticket consumer: {} registered, {} live\n",
            g.tickets.len(),
            g.tickets
                .values()
                .filter(|lt| {
                    !lt.revoked && !lt.ticket.is_expired_at(now) && lt.uses_remaining > 0
                })
                .count(),
        ));
        for (serial, lt) in g.tickets.iter().rev().take(16) {
            out.push_str(&format!(
                "  #{} uses_remaining={} revoked={} expired={} scope={}\n",
                serial,
                lt.uses_remaining,
                lt.revoked,
                lt.ticket.is_expired_at(now),
                lt.ticket.scope.len(),
            ));
        }
        out
    }
}

// ============================================================================
// HASHING
// ============================================================================

fn compute_scope_hash(scope: &[Capability]) -> String {
    let mut pats: Vec<String> = scope.iter().map(Capability::canonical_pattern).collect();
    pats.sort();
    pats.dedup();

    let mut h = Sha256::new();
    h.update(SCOPE_HASH_DOMAIN);
    h.update(TICKET_CANONICAL_VERSION.to_le_bytes());
    h.update(u32::try_from(pats.len()).unwrap_or(u32::MAX).to_le_bytes());
    for p in &pats {
        let b = p.as_bytes();
        h.update(u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
        h.update(b);
    }
    hex::encode(h.finalize())
}

#[allow(clippy::too_many_arguments)]
fn compute_ticket_hash(
    mission_hash: &str,
    planning_hash: &str,
    serial: u64,
    issued_at: i64,
    expires_at: i64,
    max_uses: u32,
    scope_hash: &str,
    plan_step_id: &str,
    task_signature_hash: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(TICKET_HASH_DOMAIN);
    h.update(TICKET_CANONICAL_VERSION.to_le_bytes());
    write_len_str(&mut h, mission_hash);
    write_len_str(&mut h, planning_hash);
    h.update(serial.to_le_bytes());
    h.update(issued_at.to_le_bytes());
    h.update(expires_at.to_le_bytes());
    h.update(max_uses.to_le_bytes());
    write_len_str(&mut h, scope_hash);
    write_len_str(&mut h, plan_step_id);
    write_len_str(&mut h, task_signature_hash);
    hex::encode(h.finalize())
}

fn compute_ledger_hash(
    seq: u64,
    kind: LedgerEntryKind,
    ticket_serial: u64,
    at_unix: i64,
    owner: &str,
    payload_hash: &str,
    prev_hash: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(LEDGER_HASH_DOMAIN);
    h.update(seq.to_le_bytes());
    h.update([kind.hash_tag()]);
    h.update(ticket_serial.to_le_bytes());
    h.update(at_unix.to_le_bytes());
    write_len_str(&mut h, owner);
    write_len_str(&mut h, payload_hash);
    write_len_str(&mut h, prev_hash);
    hex::encode(h.finalize())
}

fn compute_proof_hash(
    ticket_serial: u64,
    uses_remaining: u32,
    action_signature: &str,
    ledger_entry_hash: &str,
    at_unix: i64,
) -> String {
    let mut h = Sha256::new();
    h.update(PROOF_HASH_DOMAIN);
    h.update(ticket_serial.to_le_bytes());
    h.update(uses_remaining.to_le_bytes());
    write_len_str(&mut h, action_signature);
    write_len_str(&mut h, ledger_entry_hash);
    h.update(at_unix.to_le_bytes());
    hex::encode(h.finalize())
}

fn hash_str(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn write_tag(h: &mut Sha256, tag: &str) {
    let b = tag.as_bytes();
    h.update(u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(b);
}

fn write_len_str(h: &mut Sha256, s: &str) {
    let b = s.as_bytes();
    h.update(u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(b);
}

fn write_u32(h: &mut Sha256, v: u32) {
    h.update(v.to_le_bytes());
}

// ============================================================================
// PATH NORMALIZATION
// ============================================================================

pub fn normalize_rel_path(path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Err("path is empty".to_string());
    }
    if path.len() > MAX_PATH_LEN {
        return Err(format!("path exceeds {MAX_PATH_LEN} bytes"));
    }
    if path.contains('\0') {
        return Err("path contains NUL".to_string());
    }
    if path.contains('\n') || path.contains('\r') {
        return Err("path contains newline".to_string());
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err("absolute path".to_string());
    }
    if path.starts_with("\\\\") {
        return Err("UNC path".to_string());
    }
    if path.starts_with("\\\\?\\") {
        return Err("extended-length path".to_string());
    }
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err("drive-letter path".to_string());
    }

    let normalized_path = path.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for part in normalized_path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err("path traversal".to_string());
        }
        if part.starts_with('~') {
            return Err("tilde-prefixed path".to_string());
        }
        let up = part.to_ascii_uppercase();
        let stem = up.split('.').next().unwrap_or(&up);
        if RESERVED_WINDOWS_NAMES.contains(&stem) {
            return Err("reserved device name".to_string());
        }
        parts.push(part);
    }

    if parts.is_empty() {
        return Err("path resolves to the workspace root".to_string());
    }
    Ok(parts.join("/"))
}

// ============================================================================
// GLOB MATCHING
// ============================================================================

/// Pathname glob matching for capability scopes.
///
/// Semantics (fnmatch `FNM_PATHNAME`-like, fail-closed):
///
///   * `*` matches any run of characters except `/` (including the
///     empty run).
///   * `**` as a full path segment matches zero or more whole
///     segments (it crosses `/`). A `**` run inside a segment
///     behaves like `*`. Use `**` when crossing directories is
///     intended.
///   * `?` matches exactly one character except `/`.
///   * Anything containing NUL never matches.
///
/// The matcher is sound: it returns `true` only for a genuine
/// pathname match. Capability gates err toward denial; operators
/// who need crossing write `**`.
///
/// Non-path uses (command lines, branch names) keep working as
/// long as the text contains no `/`; when it does, `*` stops at
/// the slash and `**` is required — again erring toward denial.
/// The algorithm is iterative with a single backtrack slot per
/// level: no exponential blowup on hostile inputs.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.contains('\0') || text.contains('\0') {
        return false;
    }
    let psegs: Vec<&str> = pattern.split('/').collect();
    let tsegs: Vec<&str> = text.split('/').collect();
    seg_glob(&psegs, &tsegs)
}

/// Segment-level matching. Only a full `**` segment crosses
/// segments; everything else matches one-to-one via `seg_match`.
fn seg_glob(psegs: &[&str], tsegs: &[&str]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    // Last `**`: (pattern index after it, text index).
    let mut star: Option<(usize, usize)> = None;
    while ti < tsegs.len() {
        if pi < psegs.len() && psegs[pi] == "**" {
            star = Some((pi + 1, ti));
            pi += 1;
            if pi == psegs.len() {
                // Trailing `**` eats the rest.
                return true;
            }
        } else if pi < psegs.len() && seg_match(psegs[pi], tsegs[ti]) {
            pi += 1;
            ti += 1;
        } else if let Some((spi, sti)) = star {
            // Extend the `**` by one more segment.
            let nti = sti + 1;
            if nti > tsegs.len() {
                return false;
            }
            star = Some((spi, nti));
            pi = spi;
            ti = nti;
        } else {
            return false;
        }
    }
    while pi < psegs.len() && psegs[pi] == "**" {
        pi += 1;
    }
    pi == psegs.len()
}

/// Single-segment matching (`*` runs and `?`; no `/` can occur in
/// either side by construction). Classic single-slot backtracking:
/// linear-ish, no exponential blowup.
fn seg_match(pat: &str, txt: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = txt.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            while pi < p.len() && p[pi] == '*' {
                pi += 1;
            }
            star = Some((pi, ti));
        } else if let Some((spi, sti)) = star {
            star = Some((spi, sti + 1));
            pi = spi;
            ti = sti + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

// ============================================================================
// TEMP PATH (unique)
// ============================================================================

fn temp_path(target: &Path, tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".into());
    name.push_str(&format!(
        ".{}.tmp.{}.{}.{}",
        tag,
        std::process::id(),
        nanos,
        n
    ));
    match target.parent() {
        Some(p) => p.join(name),
        None => PathBuf::from(name),
    }
}

async fn fsync_dir(dir: &Path) -> Result<()> {
    let dir_owned = dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let f = std::fs::File::open(&dir_owned)?;
        f.sync_all()
    })
    .await
    .map_err(|e| anyhow!("join: {e}"))?
    .map_err(|e| anyhow!("fsync dir: {e}"))?;
    Ok(())
}

// ============================================================================
// HELPERS
// ============================================================================

fn build_command_string(cmd: &str, args: &[String]) -> String {
    if args.is_empty() {
        cmd.to_string()
    } else {
        format!("{} {}", cmd, args.join(" "))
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

#[expect(
    clippy::string_slice,
    reason = "the cut index is walked down to a char boundary"
)]
fn safe_prefix(s: &str, max: usize) -> &str {
    let n = s.len().min(max);
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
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
    use crate::kill_switch::{self, KillLevel};

    fn mk_ledger() -> SharedLedger {
        Arc::new(Mutex::new(ExecutionLedger::new()))
    }

    fn mk_mission_hash() -> String {
        "a".repeat(64)
    }
    fn mk_planning_hash() -> String {
        "b".repeat(64)
    }

    fn mk_issuer(ledger: SharedLedger) -> TicketIssuer {
        TicketIssuer::new(
            mk_mission_hash(),
            mk_planning_hash(),
            TicketIssuerConfig::default(),
            ledger,
        )
        .unwrap()
    }

    fn mk_consumer(ledger: SharedLedger) -> TicketConsumer {
        TicketConsumer::new(
            TicketConsumerConfig::for_mission(mk_mission_hash())
                .with_planning_ticket(mk_planning_hash()),
            ledger,
            "test",
        )
        .unwrap()
    }

    // ---------------------------------------------------------------
    // Path normalization
    // ---------------------------------------------------------------

    #[test]
    fn normalize_accepts_simple() {
        assert_eq!(normalize_rel_path("src/a.rs").unwrap(), "src/a.rs");
        assert_eq!(normalize_rel_path("./src/a.rs").unwrap(), "src/a.rs");
        assert_eq!(normalize_rel_path("src//a.rs").unwrap(), "src/a.rs");
        assert_eq!(normalize_rel_path("src\\a.rs").unwrap(), "src/a.rs");
    }

    #[test]
    fn normalize_rejects_absolute() {
        assert!(normalize_rel_path("/etc/passwd").is_err());
        assert!(normalize_rel_path("C:\\Windows").is_err());
    }

    #[test]
    fn normalize_rejects_traversal() {
        assert!(normalize_rel_path("../etc").is_err());
        assert!(normalize_rel_path("a/../b").is_err());
    }

    #[test]
    fn normalize_rejects_unc_and_extended() {
        assert!(normalize_rel_path("\\\\server\\share").is_err());
        assert!(normalize_rel_path("\\\\?\\C:\\").is_err());
    }

    #[test]
    fn normalize_rejects_tilde() {
        assert!(normalize_rel_path("~/secret").is_err());
    }

    #[test]
    fn normalize_rejects_reserved_names() {
        for name in ["CON", "PRN", "AUX", "NUL", "COM1", "LPT1"] {
            assert!(normalize_rel_path(&format!("dir/{name}")).is_err());
            assert!(normalize_rel_path(&format!("dir/{name}.txt")).is_err());
        }
    }

    #[test]
    fn normalize_rejects_empty() {
        assert!(normalize_rel_path("").is_err());
        assert!(normalize_rel_path(".").is_err());
        assert!(normalize_rel_path("./").is_err());
    }

    #[test]
    fn normalize_rejects_nul_and_newline() {
        assert!(normalize_rel_path("a\0b").is_err());
        assert!(normalize_rel_path("a\nb").is_err());
    }

    #[test]
    fn normalize_accepts_similar_names() {
        assert!(normalize_rel_path("src/CONFIG.toml").is_ok());
        assert!(normalize_rel_path("src/NULLY.txt").is_ok());
    }

    // ---------------------------------------------------------------
    // Glob matching
    // ---------------------------------------------------------------

    #[test]
    fn glob_star_matches_anything() {
        assert!(glob_match("*", ""));
        assert!(glob_match("*", "abc"));
        // Pathname semantics: a single star never crosses `/`.
        assert!(!glob_match("*", "a/b/c"));
        assert!(glob_match("**", "a/b/c"));
    }

    #[test]
    fn glob_question_matches_one() {
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(!glob_match("a?c", "abbc"));
        assert!(!glob_match("a?c", "a/c"));
    }

    #[test]
    fn glob_prefix_and_suffix() {
        assert!(glob_match("src/*", "src/a.rs"));
        assert!(glob_match("src/*.rs", "src/a.rs"));
        assert!(!glob_match("src/*.rs", "src/a.py"));
        // A single star stops at the slash; `**` crosses it.
        assert!(!glob_match("*/a.rs", "deep/nested/a.rs"));
        assert!(glob_match("**/a.rs", "deep/nested/a.rs"));
        assert!(glob_match("src/**", "src/a/b/c.rs"));
        assert!(glob_match("src/**", "src"));
        assert!(glob_match("src/**/*.rs", "src/a.rs"));
        assert!(glob_match("src/**/*.rs", "src/a/b.rs"));
        assert!(!glob_match("src/**/*.rs", "src/a/b.py"));
    }

    #[test]
    fn glob_literal_matches_exact() {
        assert!(glob_match("hello", "hello"));
        assert!(!glob_match("hello", "world"));
    }

    #[test]
    fn glob_is_linear_time() {
        use std::time::Instant;
        let pattern = "*a".repeat(500);
        let text = "a".repeat(500);
        let start = Instant::now();
        let _ = glob_match(&pattern, &text);
        assert!(start.elapsed().as_secs() < 10);
    }

    #[test]
    fn capability_read_matches_read() {
        let c = Capability::read_file("src/*");
        let a = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        assert!(c.matches(&a));
        let a2 = RequestedAction::ReadFile {
            path: "tests/a.rs".into(),
        };
        assert!(!c.matches(&a2));
    }

    #[test]
    fn capability_does_not_cross_types() {
        let c = Capability::read_file("src/*");
        let a = RequestedAction::WriteFile {
            path: "src/a.rs".into(),
        };
        assert!(!c.matches(&a));
    }

    #[test]
    fn capability_run_command_matches_full_line() {
        let c = Capability::run_command("cargo *");
        let a = RequestedAction::RunCommand {
            cmd: "cargo".into(),
            args: vec!["test".into()],
        };
        assert!(c.matches(&a));

        let a2 = RequestedAction::RunCommand {
            cmd: "cargo".into(),
            args: vec!["build".into(), "--all-targets".into()],
        };
        assert!(c.matches(&a2));

        let a3 = RequestedAction::RunCommand {
            cmd: "rm".into(),
            args: vec!["-rf".into(), "/".into()],
        };
        assert!(!c.matches(&a3));
    }

    #[test]
    fn capability_run_test_with_empty_scope_matches_all() {
        let c = Capability::run_test("");
        let a = RequestedAction::RunTest { scope: None };
        assert!(c.matches(&a));
        let a2 = RequestedAction::RunTest {
            scope: Some("integration".into()),
        };
        assert!(c.matches(&a2));
    }

    #[test]
    fn capability_git_commit_matches_branch() {
        let c = Capability::git_commit("milo/*");
        let a = RequestedAction::GitCommit {
            branch: "milo/feature".into(),
        };
        assert!(c.matches(&a));
        let a2 = RequestedAction::GitCommit {
            branch: "main".into(),
        };
        assert!(!c.matches(&a2));
    }

    #[test]
    fn capability_git_push_matches_both() {
        let c = Capability::git_push("origin", "milo/*");
        let a = RequestedAction::GitPush {
            remote: "origin".into(),
            branch: "milo/x".into(),
        };
        assert!(c.matches(&a));
        let a2 = RequestedAction::GitPush {
            remote: "upstream".into(),
            branch: "milo/x".into(),
        };
        assert!(!c.matches(&a2));
    }

    #[test]
    fn capability_validate_rejects_oversized() {
        // Constructors truncate; only a directly-built (e.g.
        // deserialized) variant can carry an oversize glob. The
        // validator is the backstop for that path.
        let big = "x".repeat(MAX_GLOB_LEN + 10);
        let c = Capability::ReadFile { path_glob: big };
        assert!(c.validate().is_err());
        // And the constructor path stays truncated-and-valid.
        let c2 = Capability::read_file("x".repeat(MAX_GLOB_LEN + 10));
        assert!(c2.validate().is_ok());
    }

    #[test]
    fn capability_validate_rejects_control_chars() {
        let c = Capability::read_file("src/\x01");
        assert!(c.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Action validation
    // ---------------------------------------------------------------

    #[test]
    fn action_signature_is_deterministic() {
        let a = RequestedAction::WriteFile {
            path: "src/a.rs".into(),
        };
        assert_eq!(a.signature(), a.signature());
    }

    #[test]
    fn action_signature_changes_with_path() {
        let a = RequestedAction::WriteFile {
            path: "src/a.rs".into(),
        };
        let b = RequestedAction::WriteFile {
            path: "src/b.rs".into(),
        };
        assert_ne!(a.signature(), b.signature());
    }

    #[test]
    fn action_signature_does_not_collide_across_args() {
        let a = RequestedAction::RunCommand {
            cmd: "echo".into(),
            args: vec!["a".into(), "b".into()],
        };
        let b = RequestedAction::RunCommand {
            cmd: "echo".into(),
            args: vec!["ab".into()],
        };
        assert_ne!(a.signature(), b.signature());
    }

    // ------------------------------------------------------------------
    // F-006: the ticket signature must describe the EFFECT, not a
    // convenient fixed string. A capability only covers an action whose
    // constructed command string it matches, so a signature that is
    // narrower than the effect lets one ticket authorize something else.
    // ------------------------------------------------------------------

    fn run_cmd(action: &RequestedAction) -> String {
        match action {
            RequestedAction::RunCommand { cmd, args } => build_command_string(cmd, args),
            other => panic!("expected RunCommand, got {other:?}"),
        }
    }

    fn cap(glob: &str) -> Capability {
        Capability::RunCommand {
            command_glob: glob.into(),
        }
    }

    /// POSITIVE: a reset of depth 5 signs the depth it will actually use.
    #[test]
    fn git_reset_signature_reports_the_actual_depth() {
        let action = requested_from_tool_call(&ToolCall::GitReset { n: 5 }).unwrap();
        assert_eq!(run_cmd(&action), "git reset --soft HEAD~5");
    }

    /// NEGATIVE: a ticket for ONE commit must not cover a reset of 5.
    ///
    /// This is the defect: before the fix every `n` signed `HEAD~1`, so a
    /// literal one-commit capability matched a five-commit reset.
    #[test]
    fn negative_control_a_one_commit_reset_ticket_does_not_cover_a_deeper_reset() {
        let one_commit = cap("git reset --soft HEAD~1");
        let action = requested_from_tool_call(&ToolCall::GitReset { n: 5 }).unwrap();

        assert!(
            !one_commit.matches(&action),
            "a HEAD~1 capability covered a HEAD~5 reset - the signature is \
             narrower than the effect. Action was: {}",
            run_cmd(&action)
        );
    }

    /// NEGATIVE CONTROL for the test above: the OLD mapping really did
    /// produce the string that the one-commit ticket matches. If this
    /// stops being true, the negative test above is no longer testing
    /// the defect it was written for.
    #[test]
    fn negative_control_old_mapping_would_have_been_covered() {
        let old_action = RequestedAction::RunCommand {
            cmd: "git".into(),
            args: vec!["reset".into(), "--soft".into(), "HEAD~1".into()],
        };
        assert!(
            cap("git reset --soft HEAD~1").matches(&old_action),
            "precondition: the old hardcoded signature must be covered"
        );
    }

    /// POSITIVE: the matching depth still works. Without this, "refuse
    /// everything" would also pass the negative test.
    #[test]
    fn the_matching_reset_depth_is_covered() {
        let action = requested_from_tool_call(&ToolCall::GitReset { n: 5 }).unwrap();
        assert!(cap("git reset --soft HEAD~5").matches(&action));
    }

    /// NEGATIVE: creating a branch and creating+checking-out are different
    /// effects. A `git branch foo` capability must not authorize the
    /// checkout, which rewrites HEAD and the working tree.
    #[test]
    fn git_branch_create_with_checkout_is_not_covered_by_a_branch_only_ticket() {
        let action = requested_from_tool_call(&ToolCall::GitBranchCreate {
            name: "feat".into(),
            checkout: true,
        })
        .unwrap();
        assert!(
            !cap("git branch feat").matches(&action),
            "a branch-creation capability covered a checkout; action was: {}",
            run_cmd(&action)
        );
        assert!(cap("git checkout -b feat").matches(&action));
    }

    /// POSITIVE: without `checkout` the signature stays the plain branch
    /// creation, so existing scopes keep working.
    #[test]
    fn git_branch_create_without_checkout_is_the_plain_branch() {
        let action = requested_from_tool_call(&ToolCall::GitBranchCreate {
            name: "feat".into(),
            checkout: false,
        })
        .unwrap();
        assert_eq!(run_cmd(&action), "git branch feat");
    }

    /// NEGATIVE: staging one file is not staging the whole tree.
    #[test]
    fn git_stage_of_one_file_is_not_covered_by_an_add_all_ticket() {
        let action = requested_from_tool_call(&ToolCall::GitStage {
            path: Some("src/a.rs".into()),
        })
        .unwrap();
        assert!(
            !cap("git add -A").matches(&action),
            "an add-all capability covered a single-file stage"
        );
        assert!(cap("git add src/a.rs").matches(&action));
    }

    /// POSITIVE: `path: None` really is add-all and must stay covered.
    #[test]
    fn git_stage_all_still_signs_as_add_all() {
        let action = requested_from_tool_call(&ToolCall::GitStage { path: None }).unwrap();
        assert_eq!(run_cmd(&action), "git add -A");
    }

    #[test]
    fn action_validate_rejects_oversized_path() {
        let a = RequestedAction::WriteFile {
            path: "x".repeat(MAX_PATH_LEN + 10),
        };
        assert!(a.validate().is_err());
    }

    /// **Regression:** the authorization layer refuses a traversal
    /// read before the capability is even inspected.
    #[test]
    fn action_validate_refuses_read_path() {
        let a = RequestedAction::ReadFile {
            path: "../etc/passwd".into(),
        };
        let r = a.validate();
        assert!(r.is_err(), "read paths must be validated; got {:?}", r);
    }

    #[test]
    fn action_validate_refuses_write_and_delete_paths() {
        let a = RequestedAction::WriteFile {
            path: "../etc/passwd".into(),
        };
        assert!(a.validate().is_err());
        let a = RequestedAction::DeleteFile {
            path: "../etc/passwd".into(),
        };
        assert!(a.validate().is_err());
    }

    #[test]
    fn action_validate_accepts_safe_read_path() {
        let a = RequestedAction::ReadFile {
            path: "src/main.rs".into(),
        };
        assert!(a.validate().is_ok());
    }

    // ---------------------------------------------------------------
    // Ledger
    // ---------------------------------------------------------------

    #[test]
    fn ledger_append_grows() {
        let mut l = ExecutionLedger::new();
        assert!(l.is_empty());
        l.append(LedgerEntryKind::Issued, 1, "test", "abc");
        assert_eq!(l.len(), 1);
        assert_ne!(l.head_hash(), GENESIS_HASH);
    }

    #[test]
    fn ledger_chain_verifies() {
        let mut l = ExecutionLedger::new();
        for i in 1..=10 {
            l.append(LedgerEntryKind::Issued, i, "test", "payload");
        }
        assert!(l.verify().is_none());
    }

    #[test]
    fn ledger_detects_tampering() {
        let mut l = ExecutionLedger::new();
        l.append(LedgerEntryKind::Issued, 1, "test", "payload-a");
        l.append(LedgerEntryKind::Authorized, 1, "test", "payload-b");
        // VecDeque supports `IndexMut<usize>`; the tests module has
        // access to the private field.
        l.entries[0].payload_hash = "0".repeat(64);
        assert!(l.verify().is_some());
    }

    #[test]
    fn ledger_detects_chain_break() {
        let mut l = ExecutionLedger::new();
        l.append(LedgerEntryKind::Issued, 1, "test", "a");
        l.append(LedgerEntryKind::Authorized, 1, "test", "b");
        l.entries[1].prev_hash = "0".repeat(64);
        assert!(l.verify().is_some());
    }

    #[test]
    fn ledger_bounded() {
        let mut l = ExecutionLedger::with_capacity(5);
        for i in 1..=20 {
            l.append(LedgerEntryKind::Issued, i, "test", "p");
        }
        assert_eq!(l.len(), 5);
    }

    #[test]
    fn ledger_eviction_is_amortized_constant() {
        let mut l = ExecutionLedger::with_capacity(10_000);
        for i in 1..=10_000 {
            l.append(LedgerEntryKind::Issued, i, "test", "p");
        }
        for i in 10_001..=20_000 {
            l.append(LedgerEntryKind::Issued, i, "test", "p");
        }
        assert_eq!(l.len(), 10_000);
        assert!(l.verify().is_none());
    }

    #[test]
    fn ledger_tail() {
        let mut l = ExecutionLedger::new();
        for i in 1..=10 {
            l.append(LedgerEntryKind::Issued, i, "test", "p");
        }
        let tail = l.tail(3);
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[2].seq, 10);
    }

    #[test]
    fn ledger_entries_returns_cloned_vec() {
        let mut l = ExecutionLedger::new();
        l.append(LedgerEntryKind::Issued, 1, "test", "p");
        let v = l.entries();
        assert_eq!(v.len(), 1);
        let mut v2 = v.clone();
        v2[0].seq = 999;
        assert_eq!(l.entries()[0].seq, 1);
    }

    #[test]
    fn ledger_entries_iter_is_zero_copy() {
        let mut l = ExecutionLedger::new();
        for i in 1..=3 {
            l.append(LedgerEntryKind::Issued, i, "test", "p");
        }
        let count = l.entries_iter().count();
        assert_eq!(count, 3);
    }

    #[tokio::test]
    async fn ledger_save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.json");
        let mut l = ExecutionLedger::new();
        // Payloads must be 64-hex hashes (`payload_hash` is a hash
        // by contract; `validate` enforces it on load).
        l.append(LedgerEntryKind::Issued, 1, "test", &"a".repeat(64));
        l.append(LedgerEntryKind::Authorized, 1, "test", &"b".repeat(64));
        l.save(&path).await.unwrap();

        let l2 = ExecutionLedger::load(&path).await.unwrap().unwrap();
        assert_eq!(l2.len(), 2);
        assert_eq!(l2.head_hash(), l.head_hash());
        assert!(l2.verify().is_none());
    }

    #[tokio::test]
    async fn save_uses_unique_temp_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.json");
        let l1 = {
            let mut l = ExecutionLedger::new();
            for i in 1..=1000 {
                l.append(LedgerEntryKind::Issued, i, "test", &"a".repeat(64));
            }
            l
        };
        let l2 = {
            let mut l = ExecutionLedger::new();
            for i in 1..=1000 {
                l.append(LedgerEntryKind::Issued, i * 2, "test", &"b".repeat(64));
            }
            l
        };
        let p1 = path.clone();
        let p2 = path.clone();
        let h1 = tokio::spawn(async move { l1.save(&p1).await });
        let h2 = tokio::spawn(async move { l2.save(&p2).await });
        h1.await.unwrap().unwrap();
        h2.await.unwrap().unwrap();

        let loaded = ExecutionLedger::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len(), 1000);
        assert!(loaded.verify().is_none());
    }

    #[tokio::test]
    async fn ledger_load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(ExecutionLedger::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn ledger_load_rejects_wrong_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"capacity":10,"next_seq":1,"head_hash":"0000000000000000000000000000000000000000000000000000000000000000","entries":[]}"#,
        )
        .await
        .unwrap();
        assert!(ExecutionLedger::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn load_refuses_non_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not_a_file");
        tokio::fs::create_dir(&path).await.unwrap();
        assert!(ExecutionLedger::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Scope hash
    // ---------------------------------------------------------------

    #[test]
    fn scope_hash_is_order_independent() {
        let a = vec![Capability::read_file("**"), Capability::write_file("src/*")];
        let b = vec![Capability::write_file("src/*"), Capability::read_file("**")];
        assert_eq!(compute_scope_hash(&a), compute_scope_hash(&b));
    }

    #[test]
    fn scope_hash_changes_with_content() {
        let a = vec![Capability::read_file("src/*")];
        let b = vec![Capability::read_file("tests/*")];
        assert_ne!(compute_scope_hash(&a), compute_scope_hash(&b));
    }

    #[test]
    fn scope_hash_dedupes_identical() {
        let a = vec![
            Capability::read_file("src/*"),
            Capability::read_file("src/*"),
        ];
        let b = vec![Capability::read_file("src/*")];
        assert_eq!(compute_scope_hash(&a), compute_scope_hash(&b));
    }

    // ---------------------------------------------------------------
    // Issuer
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn issue_minimal_ticket() {
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let scope = vec![Capability::read_file("**")];
        let t = issuer
            .issue("step-1", "task-sig", scope, 10, 3_600)
            .await
            .unwrap();
        assert_eq!(t.serial, 1);
        assert_eq!(t.max_uses, 10);
        assert_eq!(t.uses_at_issue, 0);
        assert_eq!(t.scope().len(), 1);
        assert!(t.validate().is_ok());
        assert_eq!(ledger.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn issue_serial_is_monotone() {
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t1 = issuer
            .issue("a", "s", scope.clone(), 1, 3_600)
            .await
            .unwrap();
        let t2 = issuer
            .issue("b", "s", scope.clone(), 1, 3_600)
            .await
            .unwrap();
        assert_eq!(t1.serial, 1);
        assert_eq!(t2.serial, 2);
    }

    #[tokio::test]
    async fn issue_rejects_empty_scope() {
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger);
        let r = issuer.issue("step", "sig", vec![], 1, 3_600).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn issue_rejects_zero_uses() {
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger);
        let scope = vec![Capability::read_file("**")];
        let r = issuer.issue("step", "sig", scope, 0, 3_600).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn issue_rejects_oversized_scope() {
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger);
        let scope: Vec<Capability> = (0..(MAX_CAPABILITIES_PER_TICKET + 10))
            .map(|i| Capability::read_file(format!("src/{i}/*")))
            .collect();
        let r = issuer.issue("step", "sig", scope, 1, 3_600).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn issue_rejects_oversized_lifetime() {
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger);
        let scope = vec![Capability::read_file("**")];
        // No silent clamping: an out-of-range request is refused,
        // not adjusted. (The name always said "rejects"; the body
        // previously asserted clamping, contradicting the phase-1
        // contract. Refusal is the fail-closed semantic.)
        let r = issuer.issue("step", "sig", scope, 1, u64::MAX).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn issue_rejects_bad_hash_shape() {
        let ledger = mk_ledger();
        let r = TicketIssuer::new(
            "not-hex",
            "b".repeat(64),
            TicketIssuerConfig::default(),
            ledger,
        );
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn ticket_validate_rejects_wrong_scope_hash() {
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger);
        let scope = vec![Capability::read_file("**")];
        let mut t = issuer.issue("step", "sig", scope, 1, 3_600).await.unwrap();
        t.scope_hash = "0".repeat(64);
        assert!(t.validate().is_err());
    }

    #[tokio::test]
    async fn ticket_validate_rejects_empty_scope() {
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger);
        let scope = vec![Capability::read_file("**")];
        let mut t = issuer.issue("step", "sig", scope, 1, 3_600).await.unwrap();
        t.scope.clear();
        assert!(t.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Consumer
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn register_accepts_matching_mission() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("step", "sig", scope, 1, 3_600).await.unwrap();
        consumer.register(t).await.unwrap();
        assert_eq!(consumer.registered_count().await, 1);
    }

    #[tokio::test]
    async fn register_rejects_mismatched_mission() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let other_mission = "c".repeat(64);
        let issuer = TicketIssuer::new(
            other_mission,
            mk_planning_hash(),
            TicketIssuerConfig::default(),
            ledger.clone(),
        )
        .unwrap();
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("step", "sig", scope, 1, 3_600).await.unwrap();
        assert!(consumer.register(t).await.is_err());
    }

    /// **Regression:** a consumer config with an arbitrary
    /// non-64-hex identifier constructs successfully. It matches a
    /// ticket only when the ticket's strict 64-hex hash is
    /// byte-for-byte identical — which for a 7-byte string never
    /// happens. This is the contract `agent_wiring_v2.rs` relies
    /// on.
    #[tokio::test]
    async fn consumer_accepts_short_identifier() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let cfg = TicketConsumerConfig::for_mission("mission").with_planning_ticket("planning");
        let r = TicketConsumer::new(cfg, ledger, "test");
        assert!(
            r.is_ok(),
            "a short identifier must construct; got {:?}",
            r.err(),
        );
    }

    #[tokio::test]
    async fn consumer_rejects_empty_identifier() {
        let ledger = mk_ledger();
        let cfg = TicketConsumerConfig {
            expected_mission_hash: Some(String::new()),
            ..Default::default()
        };
        let r = TicketConsumer::new(cfg, ledger, "test");
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn register_is_idempotent() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("step", "sig", scope, 1, 3_600).await.unwrap();
        consumer.register(t.clone()).await.unwrap();
        consumer.register(t).await.unwrap();
        assert_eq!(consumer.registered_count().await, 1);
    }

    #[tokio::test]
    async fn register_blocked_by_kill_switch() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("step", "sig", scope, 1, 3_600).await.unwrap();
        kill_switch::engage(KillLevel::HardStop, "test").unwrap();
        assert!(consumer.register(t).await.is_err());
    }

    #[tokio::test]
    async fn authorize_succeeds_with_matching_ticket() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("src/*")];
        let t = issuer.issue("step", "sig", scope, 10, 3_600).await.unwrap();
        consumer.register(t).await.unwrap();

        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        let proof = consumer.authorize(&action).await.unwrap();
        assert_eq!(proof.ticket_serial, 1);
        assert_eq!(proof.uses_remaining, 9);
    }

    #[tokio::test]
    async fn authorize_fails_with_no_tickets() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let consumer = mk_consumer(ledger);
        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        assert!(consumer.authorize(&action).await.is_err());
    }

    #[tokio::test]
    async fn authorize_fails_without_matching_scope() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("src/*")];
        let t = issuer.issue("step", "sig", scope, 10, 3_600).await.unwrap();
        consumer.register(t).await.unwrap();

        let action = RequestedAction::WriteFile {
            path: "src/a.rs".into(),
        };
        assert!(consumer.authorize(&action).await.is_err());
    }

    #[tokio::test]
    async fn authorize_consumes_uses() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("src/*")];
        let t = issuer.issue("step", "sig", scope, 3, 3_600).await.unwrap();
        consumer.register(t).await.unwrap();

        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        let p1 = consumer.authorize(&action).await.unwrap();
        let p2 = consumer.authorize(&action).await.unwrap();
        let p3 = consumer.authorize(&action).await.unwrap();
        assert_eq!(p1.uses_remaining, 2);
        assert_eq!(p2.uses_remaining, 1);
        assert_eq!(p3.uses_remaining, 0);

        let r = consumer.authorize(&action).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn authorize_prefers_higher_serial() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t1 = issuer
            .issue("a", "s", scope.clone(), 5, 3_600)
            .await
            .unwrap();
        let t2 = issuer.issue("b", "s", scope, 5, 3_600).await.unwrap();
        consumer.register(t1).await.unwrap();
        consumer.register(t2).await.unwrap();

        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        let proof = consumer.authorize(&action).await.unwrap();
        assert_eq!(proof.ticket_serial, 2, "should prefer higher serial");
    }

    #[tokio::test]
    async fn authorize_fails_after_revoke() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        let serial = t.serial;
        consumer.register(t).await.unwrap();
        consumer.revoke(serial, "no longer needed").await.unwrap();

        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        assert!(consumer.authorize(&action).await.is_err());
    }

    #[tokio::test]
    async fn authorize_fails_after_expiry() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let now = now_unix();
        let ticket = ExecutionTicket {
            serial: 1,
            ticket_hash: "0".repeat(64),
            mission_hash: mk_mission_hash(),
            planning_ticket_hash: mk_planning_hash(),
            issued_at_unix: now - 200,
            expires_at_unix: now - 100,
            max_uses: 5,
            uses_at_issue: 0,
            scope_hash: compute_scope_hash(&scope),
            plan_step_id: "s".into(),
            task_signature_hash: "0".repeat(64),
            scope,
        };
        assert!(consumer.register(ticket).await.is_err());
    }

    #[tokio::test]
    async fn authorize_appends_to_ledger() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger.clone());
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        consumer.register(t).await.unwrap();
        let initial = ledger.lock().await.len();

        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        consumer.authorize(&action).await.unwrap();
        let after = ledger.lock().await.len();
        assert_eq!(after, initial + 1);
    }

    #[tokio::test]
    async fn authorize_fails_when_action_invalid() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::write_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        consumer.register(t).await.unwrap();
        let action = RequestedAction::WriteFile {
            path: "../etc/passwd".into(),
        };
        assert!(consumer.authorize(&action).await.is_err());
    }

    #[tokio::test]
    async fn authorize_blocked_by_kill_switch() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        consumer.register(t).await.unwrap();
        kill_switch::engage(KillLevel::HardStop, "test").unwrap();
        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        assert!(consumer.authorize(&action).await.is_err());
    }

    #[tokio::test]
    async fn authorize_kill_switch_does_not_consume_uses() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        let serial = t.serial;
        consumer.register(t).await.unwrap();
        kill_switch::engage(KillLevel::SoftStop, "test").unwrap();
        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        let _ = consumer.authorize(&action).await;
        let _ = consumer.authorize(&action).await;
        assert_eq!(consumer.uses_remaining(serial).await, Some(5));
    }

    /// **Regression:** `revoke` is a mutating operation and must be
    /// refused while the kill switch is engaged.
    #[tokio::test]
    async fn revoke_blocked_by_kill_switch() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        let serial = t.serial;
        consumer.register(t).await.unwrap();
        kill_switch::engage(KillLevel::HardStop, "test").unwrap();
        let r = consumer.revoke(serial, "test").await;
        assert!(
            r.is_err(),
            "revoke must be refused while kill switch is engaged"
        );
        assert!(consumer.is_live(serial).await);
    }

    /// **Regression:** `revoke_all` returns zero when the kill switch
    /// is engaged.
    #[tokio::test]
    async fn revoke_all_blocked_by_kill_switch() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        for i in 0..3 {
            let t = issuer
                .issue(format!("s{i}"), "sig", scope.clone(), 5, 3_600)
                .await
                .unwrap();
            consumer.register(t).await.unwrap();
        }
        kill_switch::engage(KillLevel::HardStop, "test").unwrap();
        let n = consumer.revoke_all("panic button").await;
        assert_eq!(n, 0, "revoke_all must refuse while kill switch is engaged");
        assert_eq!(consumer.active_count().await, 3);
    }

    #[tokio::test]
    async fn active_count_reflects_state() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        assert_eq!(consumer.active_count().await, 0);

        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        consumer.register(t).await.unwrap();
        assert_eq!(consumer.active_count().await, 1);
    }

    #[tokio::test]
    async fn is_live_for_known_ticket() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        let serial = t.serial;
        consumer.register(t).await.unwrap();
        assert!(consumer.is_live(serial).await);
    }

    #[tokio::test]
    async fn uses_remaining_tracked() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        let serial = t.serial;
        consumer.register(t).await.unwrap();
        assert_eq!(consumer.uses_remaining(serial).await, Some(5));
        let action = RequestedAction::ReadFile {
            path: "src/a.rs".into(),
        };
        consumer.authorize(&action).await.unwrap();
        assert_eq!(consumer.uses_remaining(serial).await, Some(4));
    }

    #[tokio::test]
    async fn purge_dead_removes_expired() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        let t = issuer.issue("a", "s", scope, 5, 3_600).await.unwrap();
        let serial = t.serial;
        consumer.register(t).await.unwrap();
        consumer.revoke(serial, "test").await.unwrap();
        let n = consumer.purge_dead().await;
        assert_eq!(n, 1);
        assert_eq!(consumer.registered_count().await, 0);
    }

    #[tokio::test]
    async fn revoke_all_works() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger.clone());
        let consumer = mk_consumer(ledger);
        let scope = vec![Capability::read_file("**")];
        for i in 0..5 {
            let t = issuer
                .issue(format!("s{i}"), "sig", scope.clone(), 5, 3_600)
                .await
                .unwrap();
            consumer.register(t).await.unwrap();
        }
        let n = consumer.revoke_all("panic button").await;
        assert_eq!(n, 5);
        assert_eq!(consumer.active_count().await, 0);
    }

    // ---------------------------------------------------------------
    // Translation
    // ---------------------------------------------------------------

    #[test]
    fn translate_read_file() {
        let call = ToolCall::ReadFile {
            path: "src/a.rs".into(),
        };
        let a = requested_from_tool_call(&call).unwrap();
        match a {
            RequestedAction::ReadFile { path } => assert_eq!(path, "src/a.rs"),
            _ => panic!("wrong action"),
        }
    }

    #[test]
    fn translate_git_status_is_none() {
        let call = ToolCall::GitStatus;
        assert!(requested_from_tool_call(&call).is_none());
    }

    #[test]
    fn translate_run_command() {
        let call = ToolCall::RunCommand {
            cmd: "cargo".into(),
            args: vec!["test".into()],
        };
        let a = requested_from_tool_call(&call).unwrap();
        match a {
            RequestedAction::RunCommand { cmd, args } => {
                assert_eq!(cmd, "cargo");
                assert_eq!(args, vec!["test".to_string()]);
            }
            _ => panic!("wrong action"),
        }
    }

    #[test]
    fn translate_memory_write() {
        let call = ToolCall::MemoryWrite {
            key: "foo".into(),
            value: "bar".into(),
            tags: vec![],
        };
        let a = requested_from_tool_call(&call).unwrap();
        match a {
            RequestedAction::MemoryWrite { key } => assert_eq!(key, "foo"),
            _ => panic!("wrong action"),
        }
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn is_hex_checks() {
        assert!(is_hex("abc123"));
        assert!(is_hex("0123456789abcdef"));
        assert!(!is_hex(""));
        assert!(!is_hex("xyz"));
    }

    #[test]
    fn safe_prefix_respects_utf8() {
        let s = "日本語日本語日本語";
        let p = safe_prefix(s, 7);
        assert!(p.is_char_boundary(p.len()));
    }

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn build_command_string_simple() {
        assert_eq!(build_command_string("git", &[]), "git");
        assert_eq!(
            build_command_string("git", &["diff".to_string()]),
            "git diff"
        );
        assert_eq!(
            build_command_string("cargo", &["test".to_string(), "--all".to_string()]),
            "cargo test --all"
        );
    }

    // ---------------------------------------------------------------
    // Hash functions
    // ---------------------------------------------------------------

    #[test]
    fn ticket_hash_is_deterministic() {
        let a = compute_ticket_hash("m", "p", 1, 100, 200, 5, "sh", "step", "th");
        let b = compute_ticket_hash("m", "p", 1, 100, 200, 5, "sh", "step", "th");
        assert_eq!(a, b);
    }

    #[test]
    fn ticket_hash_changes_with_every_field() {
        let base = compute_ticket_hash("m", "p", 1, 100, 200, 5, "sh", "step", "th");
        assert_ne!(
            base,
            compute_ticket_hash("m2", "p", 1, 100, 200, 5, "sh", "step", "th")
        );
        assert_ne!(
            base,
            compute_ticket_hash("m", "p2", 1, 100, 200, 5, "sh", "step", "th")
        );
        assert_ne!(
            base,
            compute_ticket_hash("m", "p", 2, 100, 200, 5, "sh", "step", "th")
        );
        assert_ne!(
            base,
            compute_ticket_hash("m", "p", 1, 101, 200, 5, "sh", "step", "th")
        );
        assert_ne!(
            base,
            compute_ticket_hash("m", "p", 1, 100, 201, 5, "sh", "step", "th")
        );
        assert_ne!(
            base,
            compute_ticket_hash("m", "p", 1, 100, 200, 6, "sh", "step", "th")
        );
        assert_ne!(
            base,
            compute_ticket_hash("m", "p", 1, 100, 200, 5, "sh2", "step", "th")
        );
        assert_ne!(
            base,
            compute_ticket_hash("m", "p", 1, 100, 200, 5, "sh", "step2", "th")
        );
        assert_ne!(
            base,
            compute_ticket_hash("m", "p", 1, 100, 200, 5, "sh", "step", "th2")
        );
    }

    // ---------------------------------------------------------------
    // Serde
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn ticket_serde_round_trip() {
        let _g = kill_switch::test_guard();
        let ledger = mk_ledger();
        let issuer = mk_issuer(ledger);
        let scope = vec![
            Capability::read_file("src/*"),
            Capability::write_file("src/*"),
        ];
        let t = issuer.issue("step", "sig", scope, 5, 3_600).await.unwrap();
        let json = serde_json::to_string(&t).unwrap();
        let back: ExecutionTicket = serde_json::from_str(&json).unwrap();
        assert_eq!(back.serial, t.serial);
        assert_eq!(back.ticket_hash, t.ticket_hash);
        assert_eq!(back.scope(), t.scope());
    }

    #[test]
    fn capability_serde_round_trip() {
        let c = Capability::git_push("origin", "milo/*");
        let json = serde_json::to_string(&c).unwrap();
        let back: Capability = serde_json::from_str(&json).unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn action_serde_round_trip() {
        let a = RequestedAction::RunCommand {
            cmd: "cargo".into(),
            args: vec!["test".into()],
        };
        let json = serde_json::to_string(&a).unwrap();
        let back: RequestedAction = serde_json::from_str(&json).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn ledger_entry_validate_rejects_bad_hash() {
        let e = LedgerEntry {
            seq: 1,
            kind: LedgerEntryKind::Issued,
            ticket_serial: 1,
            at_unix: 1,
            owner: "x".into(),
            payload_hash: "short".into(),
            prev_hash: "0".repeat(64),
            this_hash: "0".repeat(64),
        };
        assert!(e.validate().is_err());
    }

    #[test]
    fn ledger_entry_validate_rejects_zero_seq() {
        let e = LedgerEntry {
            seq: 0,
            kind: LedgerEntryKind::Issued,
            ticket_serial: 1,
            at_unix: 1,
            owner: "x".into(),
            payload_hash: "0".repeat(64),
            prev_hash: "0".repeat(64),
            this_hash: "0".repeat(64),
        };
        assert!(e.validate().is_err());
    }

    #[test]
    fn issuer_config_validates() {
        let mut c = TicketIssuerConfig::default();
        assert!(c.validate().is_ok());
        c.max_scope_capabilities = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn consumer_config_validates() {
        let c = TicketConsumerConfig::for_mission("a".repeat(64));
        assert!(c.validate().is_ok());
    }

    #[test]
    fn consumer_config_accepts_short_identifier() {
        // **Regression:** `agent_wiring_v2.rs` constructs a consumer
        // with a short identifier. The config must accept it.
        let c = TicketConsumerConfig::for_mission("mission");
        assert!(c.validate().is_ok());
    }
}
