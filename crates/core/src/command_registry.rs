// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// THE CANONICAL SLASH-COMMAND REGISTRY
// ============================================================================
//
// This module is the single source of truth for every slash command the
// product exposes. It exists because there were two of everything before:
// a registry literal inside `apps/desktop/src-tauri/src/main.rs`, a second
// partition list next to it, a third section table beside that, and a
// prose suffix ("(unavailable in this build)") that the release-gate test
// then had to match with `str::ends_with`. Four representations of one
// fact, three of them strings, none of them checked against each other by
// the compiler.
//
// The shape here removes that class of defect structurally:
//
//   * `CommandId` is a closed enum with one variant per command. A
//     dispatcher matches on it, so a command that has no arm is a COMPILE
//     ERROR, and an arm for a command that does not exist is also a
//     compile error. Neither was checkable before: both were strings.
//
//   * `Section` is a closed enum too, so "a command in a section that
//     `SECTION_ORDER` forgot" cannot be written.
//
//   * Availability is a typed `CommandStatus` carrying the reason, not a
//     sentence appended to the help text. The UI reads `ok` / `reason`;
//     it never pattern-matches English prose to decide whether a control
//     is live.
//
//   * The table below is the only place prose lives. `args`, `help` and
//     `label` are table entries; `name`, `section` and `status` are
//     derived from the enum and cannot drift from it.
//
// WHAT IS NOT HERE, ON PURPOSE
//
// * No I/O. The registry is a pure table so both the desktop shell and
//   `milo commands` can read it, and so it can be unit-tested without a
//   running app. Persistence lives in the desktop; ordering of history
//   lives in `db.rs`.
//
// * No business logic. A command that needs a workspace resolves one at
//   dispatch time. This table says what exists and whether it works; the
//   desktop's `send_message` says what it does.
//
// * No `Command`-enum kernel verbs. `crate::commands::Command` is a
//   different surface (the kernel control plane: doctor / run / deploy /
//   vm-start / sre-tick / shutdown) and deliberately not merged in: those
//   are not slash commands and never will be.
//
// ZERO-FICTION CONTRACT
//
// `CommandStatus::Unavailable(reason)` is not a placeholder for "TODO".
// Every reason below names the thing that is missing, so `/help`, the
// palette and a disabled button all tell the user the same true sentence.
// Promoting a command from `Unavailable` to `Available` therefore requires
// (a) deleting a reason and (b) writing the arm — the diff cannot be a
// one-character flip that ships a button for nothing.

use serde::Serialize;

// ============================================================================
// SECTION
// ============================================================================

/// The UI grouping of a command. Closed, so the order table and the
/// membership table cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    /// Session identity and orientation.
    Session,
    /// Turning intent into a plan and acting on it.
    Plan,
    /// What the run changed on disk.
    Changes,
    /// Proof: verification, evidence, coverage, review.
    Quality,
    /// Posture: security scans, SBOM, IaC, migrations.
    Security,
    /// Read-only views over the workspace.
    Inventory,
    /// Standing system actions that outlive a task.
    System,
    /// Commands this build registers but cannot run. A stub always lands
    /// here and nowhere else, so "the Unavailable group grew" is a
    /// one-line diff rather than an audit of every command.
    Unavailable,
}

impl Section {
    /// The heading a front end renders. Also the value shipped as
    /// `CommandSpec::section`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Session => "Session",
            Self::Plan => "Plan",
            Self::Changes => "Changes",
            Self::Quality => "Quality",
            Self::Security => "Security",
            Self::Inventory => "Inventory",
            Self::System => "System",
            Self::Unavailable => "Unavailable",
        }
    }

    /// Every section, in the order a session actually runs: orient, plan,
    /// change, prove, stand back, and finally the honest bucket.
    pub const ORDER: &'static [Self] = &[
        Self::Session,
        Self::Plan,
        Self::Changes,
        Self::Quality,
        Self::Security,
        Self::Inventory,
        Self::System,
        Self::Unavailable,
    ];

    /// Rank of a section in [`Self::ORDER`].
    ///
    /// `u8`, not `usize`: the value is serialised as `sectionOrder` and
    /// there are eight sections. Returning `u8` from the start means no
    /// call site needs `as u8`, which under this workspace's lint policy
    /// (`cast_possible_truncation = warn`, and CI compiles with
    /// `-D warnings`) would be a hard build failure for a conversion that
    /// cannot actually truncate.
    pub const fn rank(self) -> u8 {
        match self {
            Self::Session => 0,
            Self::Plan => 1,
            Self::Changes => 2,
            Self::Quality => 3,
            Self::Security => 4,
            Self::Inventory => 5,
            Self::System => 6,
            Self::Unavailable => 7,
        }
    }
}

// ============================================================================
// STATUS
// ============================================================================

/// Whether a registered command can actually run, and if not, why.
///
/// `Unavailable` carries the reason as data. There is deliberately no
/// third variant and no `Unknown`: a command is either wired or it says
/// what is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "availability", rename_all = "snake_case")]
pub enum CommandStatus {
    /// A real implementation answers for this command.
    Available,
    /// Registered, discoverable, honestly inert.
    Unavailable {
        /// The specific missing capability. Never empty, never generic.
        reason: &'static str,
    },
}

impl CommandStatus {
    pub const fn ok(self) -> bool {
        matches!(self, Self::Available)
    }

    /// `Some` exactly when `ok()` is `false`. `ok == false` without a
    /// reason is not representable.
    pub const fn reason(self) -> Option<&'static str> {
        match self {
            Self::Available => None,
            Self::Unavailable { reason } => Some(reason),
        }
    }
}

// ============================================================================
// ID
// ============================================================================

/// Every slash command in the product. Closed on purpose: this enum is the
/// switch a dispatcher matches on, so growing it without a handler is a
/// compile error rather than a runtime "unknown command".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum CommandId {
    // -- Session ---------------------------------------------------------
    Status,
    Context,
    // -- Plan ------------------------------------------------------------
    Plan,
    Execute,
    // -- Changes ---------------------------------------------------------
    Diff,
    Log,
    Branch,
    // -- Quality ---------------------------------------------------------
    Verify,
    Evidence,
    Coverage,
    Reviews,
    // -- Security --------------------------------------------------------
    Security,
    Sbom,
    Iac,
    Migration,
    // -- Inventory -------------------------------------------------------
    Fleet,
    Search,
    Docs,
    Sched,
    Agents,
    Skills,
    // -- System ----------------------------------------------------------
    Model,
    Account,
    Billing,
    Help,
    // -- Formerly unavailable --------------------------------------------
    // Audit and Simulate live here because promotion does not move the
    // variant: the discriminant indexes `SPECS`. `section()` and
    // `status()` are the authority on where a command appears now.
    Approve,
    Pause,
    Resume,
    Cancel,
    Rollback,
    Test,
    Audit,
    Memory,
    Commit,
    Pr,
    Handoff,
    Compare,
    Simulate,
    Replay,
    Export,
    Voice,
    Picture,
    Video,
}

impl CommandId {
    /// The wire name, with the leading slash. This is what a front end
    /// sends and what a dispatcher sees after the slash is stripped.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Status => "/status",
            Self::Context => "/context",
            Self::Plan => "/plan",
            Self::Execute => "/execute",
            Self::Diff => "/diff",
            Self::Log => "/log",
            Self::Branch => "/branch",
            Self::Verify => "/verify",
            Self::Evidence => "/evidence",
            Self::Coverage => "/coverage",
            Self::Reviews => "/reviews",
            Self::Security => "/security",
            Self::Sbom => "/sbom",
            Self::Iac => "/iac",
            Self::Migration => "/migration",
            Self::Fleet => "/fleet",
            Self::Search => "/search",
            Self::Docs => "/docs",
            Self::Sched => "/sched",
            Self::Agents => "/agents",
            Self::Skills => "/skills",
            Self::Model => "/model",
            Self::Account => "/account",
            Self::Billing => "/billing",
            Self::Help => "/help",
            Self::Approve => "/approve",
            Self::Pause => "/pause",
            Self::Resume => "/resume",
            Self::Cancel => "/cancel",
            Self::Rollback => "/rollback",
            Self::Test => "/test",
            Self::Audit => "/audit",
            Self::Memory => "/memory",
            Self::Commit => "/commit",
            Self::Pr => "/pr",
            Self::Handoff => "/handoff",
            Self::Compare => "/compare",
            Self::Simulate => "/simulate",
            Self::Replay => "/replay",
            Self::Export => "/export",
            Self::Voice => "/voice",
            Self::Picture => "/picture",
            Self::Video => "/video",
        }
    }

    /// The wire name without the slash. The form a `match` arm and a
    /// status-bar readout use.
    pub const fn bare(self) -> &'static str {
        // `name()` always returns "/x"; stripping one byte at const time
        // is not expressible, so the split is spelled out. A test asserts
        // the two functions agree for every variant, which is what makes
        // the duplication safe.
        match self {
            Self::Status => "status",
            Self::Context => "context",
            Self::Plan => "plan",
            Self::Execute => "execute",
            Self::Diff => "diff",
            Self::Log => "log",
            Self::Branch => "branch",
            Self::Verify => "verify",
            Self::Evidence => "evidence",
            Self::Coverage => "coverage",
            Self::Reviews => "reviews",
            Self::Security => "security",
            Self::Sbom => "sbom",
            Self::Iac => "iac",
            Self::Migration => "migration",
            Self::Fleet => "fleet",
            Self::Search => "search",
            Self::Docs => "docs",
            Self::Sched => "sched",
            Self::Agents => "agents",
            Self::Skills => "skills",
            Self::Model => "model",
            Self::Account => "account",
            Self::Billing => "billing",
            Self::Help => "help",
            Self::Approve => "approve",
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::Cancel => "cancel",
            Self::Rollback => "rollback",
            Self::Test => "test",
            Self::Audit => "audit",
            Self::Memory => "memory",
            Self::Commit => "commit",
            Self::Pr => "pr",
            Self::Handoff => "handoff",
            Self::Compare => "compare",
            Self::Simulate => "simulate",
            Self::Replay => "replay",
            Self::Export => "export",
            Self::Voice => "voice",
            Self::Picture => "picture",
            Self::Video => "video",
        }
    }

    /// Which UI surface the command belongs to.
    ///
    /// EXHAUSTIVE ON PURPOSE. An earlier revision ended in
    /// `_ => Section::Unavailable`, which is a trap: a command added
    /// tomorrow silently lands in the honest bucket, ships to the palette
    /// marked unavailable, and nobody notices until a user reports that
    /// the button is grey. Listing every variant means adding a command is
    /// a compile error until someone decides where it belongs — which is
    /// a decision worth making by hand.
    pub const fn section(self) -> Section {
        match self {
            Self::Status | Self::Context => Section::Session,
            Self::Plan | Self::Execute | Self::Simulate => Section::Plan,
            Self::Diff
            | Self::Log
            | Self::Branch
            | Self::Rollback
            | Self::Compare
            | Self::Commit => Section::Changes,
            // `/test` runs the workspace's own test suite, which makes it
            // proof beside `/verify`. It moves out of the Unavailable
            // bucket with its promotion; the variant keeps its
            // discriminant (the table is indexed by it), the section does
            // not.
            Self::Verify
            | Self::Evidence
            | Self::Coverage
            | Self::Reviews
            | Self::Audit
            | Self::Replay
            | Self::Export
            | Self::Test => Section::Quality,
            Self::Security | Self::Sbom | Self::Iac | Self::Migration => Section::Security,
            // `/memory` sits here for the same reason `/docs` does: it is
            // a view over what is PERSISTED about the workspace. It moves
            // out of the Unavailable bucket with its promotion; the
            // variant keeps its discriminant (the table is indexed by
            // it), the section does not.
            Self::Fleet
            | Self::Search
            | Self::Docs
            | Self::Sched
            | Self::Agents
            | Self::Skills
            | Self::Memory => Section::Inventory,
            Self::Model | Self::Account | Self::Billing | Self::Help => Section::System,
            // The honest bucket. Every one of these is spelled out so that
            // promoting one is a deliberate edit here and in `status()`,
            // not a silent reclassification.
            Self::Approve
            | Self::Pause
            | Self::Resume
            | Self::Cancel
            | Self::Pr
            | Self::Handoff
            | Self::Voice
            | Self::Picture
            | Self::Video => Section::Unavailable,
        }
    }

    /// Availability. Every stub reason names a specific missing control
    /// plane, so the sentence a user reads is the sentence that is true.
    ///
    /// Exhaustive for the same reason `section()` is: the two functions
    /// have to agree (a stub is in the Unavailable bucket and nowhere
    /// else), and agreement that depends on two wildcards agreeing is not
    /// agreement.
    pub const fn status(self) -> CommandStatus {
        match self {
            Self::Status
            | Self::Context
            | Self::Plan
            | Self::Execute
            | Self::Diff
            | Self::Log
            | Self::Branch
            | Self::Verify
            | Self::Evidence
            | Self::Coverage
            | Self::Reviews
            | Self::Audit
            | Self::Security
            | Self::Sbom
            | Self::Iac
            | Self::Migration
            | Self::Fleet
            | Self::Search
            | Self::Docs
            | Self::Sched
            | Self::Agents
            | Self::Skills
            | Self::Model
            | Self::Account
            | Self::Billing
            | Self::Simulate
            | Self::Replay
            | Self::Export
            | Self::Rollback
            | Self::Compare
            | Self::Commit
            | Self::Memory
            | Self::Test
            | Self::Help => CommandStatus::Available,

            Self::Approve => CommandStatus::Unavailable {
                // The desktop DOES park a pending review confirmation
                // (`AppState::pending_exec`, one slot per chat, ten
                // minutes TTL), so the old reason — "no pending-action
                // queue in this build" — was not true. It is answered
                // from the card in the transcript (`confirm_review_exec`),
                // not by a slash command, so the command stays a stub
                // and now names the real reason.
                reason: "the parked review confirmation is answered from the transcript card \
                         (`confirm_review_exec`), not by a slash command; /execute parks it",
            },
            Self::Pause => CommandStatus::Unavailable {
                // Core does have pausable task state (`TaskState::Paused`,
                // `TransitionCause::UserPaused`), so the old reason was
                // too broad. The desktop's per-run task machine is a
                // local variable: no command can reach it and no loop
                // polls it, so a pause would be a label without a stop.
                reason:
                    "no run can be suspended: the desktop's per-run task machine is a local variable \
                          that no command reaches and nothing polls, so a pause would be a label \
                          without a stop",
            },
            Self::Resume => CommandStatus::Unavailable {
                reason: "nothing to resume: no run is ever suspended, a run ends when it ends",
            },
            Self::Cancel => CommandStatus::Unavailable {
                // Core has a cancellable loop (`agent_loop` with a
                // `CancellationToken` and a `MissionEvent::Cancelled`),
                // but the desktop does not drive it: the run path calls
                // `Agent::run`, which has no cancel channel. Saying
                // "the build cannot cancel" would be the wrong claim,
                // so the reason names the path that cannot.
                reason: "the desktop runs `Agent`, which has no cancel channel; the cancellable \
                         `agent_loop` is not the path this surface drives",
            },
            // `/test` was here with the reason "the desktop drives no test
            // runner". That named a missing ARM, not a missing subsystem:
            // the runner (`ToolContext::execute` + `ToolCall::RunTest`) is
            // in the default build and publicly reachable. The desktop arm
            // now drives it, so the command is Available and the reason is
            // gone.
            Self::Pr => CommandStatus::Unavailable {
                reason: "no pull-request provider is configured in this build",
            },
            Self::Handoff => CommandStatus::Unavailable {
                reason: "mission state transfer has no control plane in this build",
            },
            Self::Voice => CommandStatus::Unavailable {
                reason: "voice is the microphone and speaker controls in the top bar, not a slash \
                         command",
            },
            Self::Picture => CommandStatus::Unavailable {
                reason: "image generation requires BFL API key and Pro+ subscription",
            },
            Self::Video => CommandStatus::Unavailable {
                reason: "video generation requires BytePlus API key and Pro+ subscription",
            },
        }
    }

    /// The prose entry for this command.
    pub const fn spec(self) -> &'static CommandSpec {
        // `SPECS` is indexed by `repr(u8)`. `specs_are_indexed_by_id`
        // proves the invariant the index relies on, so this cannot return
        // another command's entry.
        &SPECS[self as usize]
    }

    /// Resolve a user-typed token. Accepts `/status` and `status`;
    /// everything else is `None`, which a dispatcher turns into the
    /// unknown-command refusal.
    ///
    /// Exact match only, and case-sensitive on purpose: a command is a
    /// machine name, and accepting `/Status` would mean two spellings for
    /// one thing in the history.
    pub fn parse(token: &str) -> Option<Self> {
        let bare = token.strip_prefix('/').unwrap_or(token);
        SPECS.iter().find(|s| s.id.bare() == bare).map(|s| s.id)
    }

    /// True when this command takes at least one argument, required or
    /// optional. Used for the usage line: `/log [n]` has a usage even
    /// though the argument may be omitted.
    pub const fn takes_argument(self) -> bool {
        let args = self.spec().args.as_bytes();
        let mut i = 0;
        while i < args.len() {
            if args[i] == b'<' || args[i] == b'[' {
                return true;
            }
            i += 1;
        }
        false
    }

    /// True when the template marks a *required* argument (`<…>`).
    ///
    /// This, not [`takes_argument`](Self::takes_argument), is what
    /// `needs_arg` publishes. A button for `/log [n]` must run with its
    /// default; opening an editor for an argument the user is not
    /// required to supply turns a working button back into a slash
    /// command with extra steps.
    pub const fn requires_argument(self) -> bool {
        let args = self.spec().args.as_bytes();
        let mut i = 0;
        while i < args.len() {
            if args[i] == b'<' {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Whether this command mutates the workspace, a review, or account
    /// state. Mutating commands must answer through the same consent and
    /// workspace-write boundary as any other mutating path; a read-only
    /// command must not claim that boundary.
    ///
    /// `/memory` is deliberately NOT in this set. It records notes, but
    /// into Milo's own data directory (`<data_dir>/memory`), never into
    /// the user's repository — the same rule `/export` follows. A file
    /// appearing in `git status` because a command was used is a
    /// workspace mutation, and this one does not do that.
    pub const fn mutating(self) -> bool {
        matches!(
            self,
            Self::Execute
                | Self::Billing
                | Self::Model
                | Self::Plan
                | Self::Coverage
                // `/rollback` writes the previous content of the files
                // the agent changed back into the workspace. That is a
                // workspace mutation, so it goes through the same
                // workspace-write gate as the file view.
                | Self::Rollback
                // `/commit` stages those same files and writes a commit
                // object — also a workspace mutation, same gate.
                | Self::Commit
                // `/test` runs the workspace's test suite through the
                // core's runner, which writes build output, fixtures and
                // snapshots into the workspace. That is a workspace
                // mutation, so it answers through the same boundary as
                // `/commit` and `/rollback`.
                | Self::Test
                // `/picture` and `/video` consume credits from the user's
                // subscription pool — billing state mutation.
                | Self::Picture
                | Self::Video
        )
    }
}

// ============================================================================
// TABLE
// ============================================================================

/// The prose half of a command entry. `name`, `section` and `status` are
/// derived from `id` and are therefore not stored here — there is no way
/// for a stored section to disagree with the one the dispatcher groups by.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct CommandSpec {
    pub id: CommandId,
    /// Argument template. Empty means none; `<x>` means required; `[x]`
    /// means optional.
    pub args: &'static str,
    /// One sentence, no trailing period requirement, no adjectives.
    pub help: &'static str,
    /// Button caption. One word, no slash — it has to fit in a button.
    pub label: &'static str,
}

/// The registry, in presentation order.
///
/// Indexed by `CommandId as usize` — see [`CommandId::spec`]. Adding a
/// variant to the enum without an entry here is a bounds failure at first
/// use and a failing test at CI; the `registry_is_indexed_by_id` test
/// makes the ordering explicit rather than incidental.
pub const SPECS: &[CommandSpec] = &[
    // -- Session ---------------------------------------------------------
    CommandSpec {
        id: CommandId::Status,
        args: "",
        help: "Session, workspace, and run status.",
        label: "Status",
    },
    CommandSpec {
        id: CommandId::Context,
        args: "",
        help: "Bounded workspace inventory (files, directories, git branch).",
        label: "Context",
    },
    // -- Plan ------------------------------------------------------------
    CommandSpec {
        id: CommandId::Plan,
        args: "<goal>",
        help: "Deterministic offline blueprint from intent. No LLM, no execution.",
        label: "Plan",
    },
    CommandSpec {
        id: CommandId::Execute,
        args: "<review-id>",
        help: "Run a decided review after explicit confirmation.",
        label: "Execute",
    },
    // -- Changes ---------------------------------------------------------
    CommandSpec {
        id: CommandId::Diff,
        args: "",
        help: "Working tree against HEAD over the bound workspace.",
        label: "Diff",
    },
    CommandSpec {
        id: CommandId::Log,
        args: "[n]",
        help: "Last-n commits over the bound workspace.",
        label: "Log",
    },
    CommandSpec {
        id: CommandId::Branch,
        args: "",
        help: "Current branch, ahead/behind, head hash.",
        label: "Branch",
    },
    // -- Quality ---------------------------------------------------------
    CommandSpec {
        id: CommandId::Verify,
        args: "",
        help: "Minimal Phase-1 proof over the bound workspace.",
        label: "Verify",
    },
    CommandSpec {
        id: CommandId::Evidence,
        args: "",
        help: "Provenance references per review item.",
        label: "Evidence",
    },
    CommandSpec {
        id: CommandId::Coverage,
        args: "<mission.json> <evidence.json>",
        help: "Requirements-to-evidence matrix over two workspace files.",
        label: "Coverage",
    },
    CommandSpec {
        id: CommandId::Reviews,
        args: "[id]",
        help: "List the review queue, or show one review.",
        label: "Reviews",
    },
    // -- Security --------------------------------------------------------
    CommandSpec {
        id: CommandId::Security,
        args: "",
        help: "Current security state.",
        label: "Security",
    },
    CommandSpec {
        id: CommandId::Sbom,
        args: "",
        help: "CycloneDX SBOM for the bound workspace's lockfiles.",
        label: "SBOM",
    },
    CommandSpec {
        id: CommandId::Iac,
        args: "",
        help: "Validate Dockerfile, Compose and Terraform files.",
        label: "IaC",
    },
    CommandSpec {
        id: CommandId::Migration,
        args: "<spec.json>",
        help: "Run a database migration spec in an isolated temp database.",
        label: "Migration",
    },
    // -- Inventory -------------------------------------------------------
    CommandSpec {
        id: CommandId::Fleet,
        args: "",
        help: "Local worker fleet: session, runs, terminals, provider.",
        label: "Fleet",
    },
    CommandSpec {
        id: CommandId::Search,
        args: "<text>",
        help: "Literal content search over the bound workspace.",
        label: "Search",
    },
    CommandSpec {
        id: CommandId::Docs,
        args: "",
        help: "Persisted governance docs: threat model and review queue.",
        label: "Docs",
    },
    CommandSpec {
        id: CommandId::Sched,
        args: "",
        help: "List time triggers. Add, remove and run-once stay in `milo sched`.",
        label: "Schedule",
    },
    CommandSpec {
        id: CommandId::Agents,
        args: "",
        help: "Live run, pending-exec and terminal snapshot.",
        label: "Agents",
    },
    CommandSpec {
        id: CommandId::Skills,
        args: "[name]",
        help: "List skill packs, or show one pack.",
        label: "Skills",
    },
    // -- System ----------------------------------------------------------
    CommandSpec {
        id: CommandId::Model,
        args: "[name]",
        help: "Show or select the active model provider.",
        label: "Model",
    },
    CommandSpec {
        id: CommandId::Account,
        args: "",
        help: "Sign-in status.",
        label: "Account",
    },
    CommandSpec {
        id: CommandId::Billing,
        args: "[plan]",
        help: "Plan and credits; with a plan, start a checkout when configured.",
        label: "Billing",
    },
    CommandSpec {
        id: CommandId::Help,
        args: "",
        help: "Every command, grouped, with the unavailable ones named.",
        label: "Help",
    },
    // -- Formerly unavailable --------------------------------------------
    // A promoted command keeps its slot: `spec()` is indexed by
    // `CommandId as usize`, so moving it would renumber every later
    // variant and silently attach the wrong spec to the wrong id. The
    // section a command lives in comes from `section()`; this heading
    // only records where the stub block started.
    CommandSpec {
        id: CommandId::Approve,
        args: "",
        help: "Approve the pending action.",
        label: "Approve",
    },
    CommandSpec {
        id: CommandId::Pause,
        args: "",
        help: "Pause the active mission.",
        label: "Pause",
    },
    CommandSpec {
        id: CommandId::Resume,
        args: "",
        help: "Resume the paused mission.",
        label: "Resume",
    },
    CommandSpec {
        id: CommandId::Cancel,
        args: "",
        help: "Cancel the active mission.",
        label: "Cancel",
    },
    CommandSpec {
        id: CommandId::Rollback,
        args: "[n]",
        help: "Undo the last file change the agent made; needs the workspace-write gate.",
        label: "Rollback",
    },
    CommandSpec {
        id: CommandId::Test,
        // The runner appends the scope as one FILTER argument of the
        // detected suite (`cargo test <name>`); it is not resolved as a
        // path, so the template and the help say "filter" rather than
        // implying a file the command opens. Derived from the runner
        // signature `run_test(&self, scope: Option<&str>)`, which pushes
        // the scope onto the detected command's argument list.
        args: "[filter]",
        // Written to what the arm actually does: run the workspace's own
        // suite through the core runner and pass its real output through.
        // The old text ("Run a test or verification target") promised a
        // choice of targets the dispatcher never offered. The help names
        // the gate too, because a test run writes into the workspace.
        help: "Run the workspace's test suite through the core runner; the optional argument is a suite filter, not a path, and it needs the workspace-write gate.",
        label: "Test",
    },
    CommandSpec {
        id: CommandId::Audit,
        args: "[limit]",
        // Written to what the handler actually does, not to what it
        // might do: the persisted `audit_log` table, newest first, with
        // payloads decrypted and secret-redacted. Bounded and read-only;
        // it never writes a row of its own.
        help: "Recent audit-trail entries from the vault's audit log (read-only).",
        label: "Audit",
    },
    CommandSpec {
        id: CommandId::Memory,
        // Two forms, one optional argument: a scope to READ, or a note
        // to RECORD. The template says so instead of leaving the shape
        // to a sentence the user has to guess.
        args: "[scope|key=value]",
        // Written to what the arm actually does. The old text ("Show
        // relevant project memory") promised RECALL — that the agent
        // remembers and hands back what it learned — and the build
        // could not do it: nothing persisted a memory and no run read
        // one back. The new text names the two operations and the three
        // scopes, and says which one belongs to the workspace.
        help: "List or record persisted memory notes; the project scope is this workspace.",
        label: "Memory",
    },
    CommandSpec {
        id: CommandId::Commit,
        args: "<message>",
        // "verified state" was the old text, and it claimed a proof the
        // command does not have: a commit records the index, not a
        // verification result. The new text names what is committed —
        // the files the agent changed — and the gate it goes through.
        help: "Commit the files the agent changed; needs the workspace-write gate.",
        label: "Commit",
    },
    CommandSpec {
        id: CommandId::Pr,
        args: "",
        help: "Prepare a pull request from the current work.",
        label: "Pr",
    },
    CommandSpec {
        id: CommandId::Handoff,
        args: "<mission>",
        help: "Transfer structured mission state to another mission.",
        label: "Handoff",
    },
    CommandSpec {
        id: CommandId::Compare,
        args: "<a> <b>",
        help: "Compare two files in the workspace (declaration level); read-only.",
        label: "Compare",
    },
    CommandSpec {
        id: CommandId::Simulate,
        args: "[path...]",
        help: "Predict affected tests for changed paths; read-only, no test runs.",
        label: "Simulate",
    },
    CommandSpec {
        id: CommandId::Replay,
        args: "[run-id]",
        help: "Replay the events a recorded run wrote; read-only, nothing re-executes.",
        label: "Replay",
    },
    CommandSpec {
        id: CommandId::Export,
        args: "",
        help: "Export the workspace's evidence bundle to a file; nothing is sent anywhere.",
        label: "Export",
    },
    CommandSpec {
        id: CommandId::Voice,
        args: "",
        help: "Toggle voice interaction.",
        label: "Voice",
    },
    CommandSpec {
        id: CommandId::Picture,
        args: "[aspect_ratio] <prompt>",
        help: "Generate a 4K image with Flux 1.1 Pro Ultra (BFL). aspect_ratio: 16:9, 4:3, 1:1, etc. (default 16:9). Requires Pro+ subscription.",
        label: "Picture",
    },
    CommandSpec {
        id: CommandId::Video,
        args: "[aspect_ratio] [duration] <prompt>",
        help: "Generate a 1080p video with Seedance 2.5 (BeatAPI). aspect_ratio: 16:9, 9:16, 4:3, etc. duration: 5-30s (default 20s). Requires Pro+ subscription.",
        label: "Video",
    },
];

// ============================================================================
// WIRE VIEW
// ============================================================================

/// One registry row as a front end receives it.
///
/// Serialised directly, with no second mapping layer in the desktop shell:
/// the shape on the wire IS the shape of the table, so the shell cannot
/// translate `ok` into "does the help string end in a particular
/// sentence".
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandEntry {
    /// Machine name, `/status`.
    pub name: &'static str,
    /// Argument template, `""` when none.
    pub args: &'static str,
    /// One-sentence description.
    pub help: &'static str,
    /// Section heading, `Session` … `Unavailable`.
    pub section: &'static str,
    /// Button caption, no slash, one word.
    pub label: &'static str,
    /// Whether this command can run. A front end that renders a control
    /// for `ok == false` MUST render it disabled and MUST surface `reason`.
    pub ok: bool,
    /// `Some` exactly when `ok == false`. Never empty, never generic.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// Whether the command *requires* an argument (`<…>`). An optional
    /// `[…]` does not set this: the button runs on the command's default
    /// instead of opening a composer for input that is not mandatory.
    pub needs_arg: bool,
    /// Position of `section` in [`Section::ORDER`], starting at 0.
    ///
    /// Shipped so a front end can render grouped command bars in the
    /// canonical order without keeping its own copy of the section list.
    /// `ide-engineering.js` did keep one (`KNOWN_SECTION_ORDER`); two lists
    /// of section names is two things to forget, and the JavaScript one
    /// could only be checked by a script that re-parsed both sides.
    pub section_order: u8,
}

impl CommandEntry {
    fn build(id: CommandId) -> Self {
        let spec = id.spec();
        let status = id.status();
        Self {
            name: id.name(),
            args: spec.args,
            help: spec.help,
            section: id.section().label(),
            label: spec.label,
            ok: status.ok(),
            reason: status.reason(),
            needs_arg: id.requires_argument(),
            section_order: id.section().rank(),
        }
    }
}

/// Every command, in [`SPECS`] order.
pub fn entries() -> Vec<CommandEntry> {
    SPECS.iter().map(|s| CommandEntry::build(s.id)).collect()
}

/// The commands of one section, in registry order.
pub fn section_entries(section: Section) -> Vec<CommandEntry> {
    SPECS
        .iter()
        .filter(|s| s.id.section() == section)
        .map(|s| CommandEntry::build(s.id))
        .collect()
}

/// The availability of a command, or `None` when the token is not a
/// command at all.
pub fn status_of(token: &str) -> Option<CommandStatus> {
    CommandId::parse(token).map(CommandId::status)
}

/// Every command that cannot run, with its reason. Used by `/help` and by
/// the CI honesty gate.
pub fn unavailable() -> Vec<(CommandId, &'static str)> {
    SPECS
        .iter()
        .filter_map(|s| s.id.status().reason().map(|r| (s.id, r)))
        .collect()
}

/// The refusal a stub answers with.
///
/// Handlers do not write their own copy of the reason: they call this, so
/// the sentence in a terminal, the sentence `/help` lists, the tooltip on
/// the disabled button and the `reason` field on the wire are all the same
/// string, produced from the same `CommandStatus`.
///
/// A command that takes an argument also gets its usage line, because a
/// refusal that only says "no" leaves the user guessing the shape. An
/// available command is refused by nothing, but calling this on one still
/// returns a true sentence rather than an empty string.
pub fn refusal(id: CommandId) -> String {
    let bare = id.bare();
    let mut out = match id.status().reason() {
        Some(reason) => format!("/{bare}: {reason}"),
        // No reason means the command is available, which means it should
        // never reach this function. Answering with the name is honest
        // rather than empty, so a mistake here is visible instead of silent.
        None => format!("/{bare}"),
    };
    let args = id.spec().args;
    if id.takes_argument() && !args.is_empty() {
        out.push_str(&format!("\nusage: {} {args}", id.name()));
    }
    out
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
    use serde_json::json;
    use std::collections::HashSet;

    #[test]
    fn registry_is_indexed_by_id() {
        // `CommandId::spec` is `&SPECS[self as usize]`. This is the test
        // that makes the indexing a contract instead of a hope.
        //
        // The bound is derived from the table, not from a named variant.
        // An earlier revision wrote `SPECS.len() == CommandId::Help + 1`,
        // which read as if `Help` were last — it is the twenty-fifth of
        // forty-one, because the table ends with the Unavailable bucket.
        // The assertion fired on a perfectly correct registry, which is
        // the worst kind of broken test: it teaches you to distrust the
        // thing it was written to protect.
        let last = SPECS
            .last()
            .map(|s| s.id as usize)
            .expect("the registry is not empty");
        assert_eq!(
            SPECS.len(),
            last + 1,
            "the table must cover the whole discriminant range with no gap"
        );
        for (i, spec) in SPECS.iter().enumerate() {
            assert_eq!(
                spec.id as usize, i,
                "SPECS[{i}] holds {:?}, which indexes SPECS[{}]",
                spec.id, spec.id as usize
            );
        }
    }

    #[test]
    fn names_and_bare_names_agree() {
        for spec in SPECS {
            let id = spec.id;
            assert_eq!(id.name(), format!("/{}", id.bare()));
        }
    }

    #[test]
    fn names_are_unique() {
        // Three sets, not one. `id` is a `CommandId`, `name()` and
        // `bare()` return borrowed `str`s, so a single `HashSet` would
        // have to pick one element type and then reject the other two.
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut bares = HashSet::new();
        for spec in SPECS {
            assert!(ids.insert(spec.id), "duplicate id: {:?}", spec.id);
            assert!(
                names.insert(spec.id.name()),
                "duplicate name: {}",
                spec.id.name()
            );
            assert!(
                bares.insert(spec.id.bare()),
                "duplicate bare: {}",
                spec.id.bare()
            );
        }
        assert_eq!(ids.len(), SPECS.len());
        assert_eq!(names.len(), SPECS.len());
        assert_eq!(bares.len(), SPECS.len());
    }

    #[test]
    fn parse_round_trips_for_every_command() {
        for spec in SPECS {
            let id = spec.id;
            assert_eq!(CommandId::parse(id.name()), Some(id), "slash form");
            assert_eq!(CommandId::parse(id.bare()), Some(id), "bare form");
        }
    }

    #[test]
    fn parse_rejects_near_misses() {
        // The four ways a user or a typo produces something that looks
        // like a command and is not one.
        assert_eq!(CommandId::parse("/STATUS"), None, "case must not fold");
        assert_eq!(CommandId::parse("/stat"), None, "no prefix matching");
        assert_eq!(CommandId::parse("status "), None, "no whitespace folding");
        assert_eq!(CommandId::parse("//status"), None, "one slash only");
        assert_eq!(CommandId::parse(""), None);
        assert_eq!(CommandId::parse("/"), None);
    }

    #[test]
    fn every_section_is_used_and_ordered() {
        let used: HashSet<Section> = SPECS.iter().map(|s| s.id.section()).collect();
        for section in Section::ORDER {
            assert!(
                used.contains(section),
                "section {} has no command",
                section.label()
            );
        }
        assert_eq!(
            used.len(),
            Section::ORDER.len(),
            "a section exists that ORDER does not list"
        );
    }

    #[test]
    fn section_rank_matches_order() {
        // The `rank()` used for sorting and `ORDER` used for rendering
        // are two spellings of the same fact. They are checked against
        // each other rather than trusted.
        for (i, section) in Section::ORDER.iter().enumerate() {
            assert_eq!(
                usize::from(section.rank()),
                i,
                "rank drift for {}",
                section.label()
            );
        }
    }

    #[test]
    fn availability_and_section_agree() {
        // The invariant the previous four-list arrangement could not
        // express: a stub is in the Unavailable bucket and a live command
        // is in none of them.
        for spec in SPECS {
            let id = spec.id;
            let ok = id.status().ok();
            let stub_bucket = id.section() == Section::Unavailable;
            assert_eq!(
                ok,
                !stub_bucket,
                "/{}: ok={ok} but section={}",
                id.bare(),
                id.section().label()
            );
        }
    }

    #[test]
    fn every_refusal_carries_a_reason() {
        for spec in SPECS {
            let id = spec.id;
            if id.status().ok() {
                assert!(id.status().reason().is_none());
                continue;
            }
            let reason = id.status().reason().expect("stub carries a reason");
            assert!(reason.len() >= 24, "/{}: reason too thin", id.bare());
            assert!(
                reason
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_lowercase()),
                "/{}: reason must read as a sentence",
                id.bare()
            );
        }
    }

    #[test]
    fn refusal_text_matches_the_table() {
        for spec in SPECS {
            let id = spec.id;
            if id.status().ok() {
                continue;
            }
            let text = refusal(id);
            let Some(reason) = id.status().reason() else {
                panic!("/{}: called refusal on an available command", id.bare());
            };
            assert!(
                text.contains(reason),
                "/{}: refusal lost the reason",
                id.bare()
            );
            assert!(text.starts_with(&format!("/{}", id.bare())));
            assert_eq!(
                text.contains("usage:"),
                id.takes_argument(),
                "/{}: usage line must follow the argument template",
                id.bare()
            );
        }
    }

    #[test]
    fn takes_argument_follows_the_template() {
        let required = CommandId::Plan;
        let optional = CommandId::Log;
        let none = CommandId::Status;
        assert!(required.takes_argument());
        assert!(optional.takes_argument());
        assert!(!none.takes_argument());
        // "takes" and "requires" are different promises, and the button
        // contract reads the second one. `/log [n]` accepts an argument
        // but runs on its default; only `<…>` forces the composer open.
        assert!(required.requires_argument());
        assert!(!optional.requires_argument());
        assert!(!none.requires_argument());
        // Derived, never re-typed: every command with a template agrees
        // with its own `args` string.
        for spec in SPECS {
            let expected = !spec.args.is_empty();
            assert_eq!(
                spec.id.takes_argument(),
                expected,
                "/{}: takes_argument disagrees with args={:?}",
                spec.id.bare(),
                spec.args
            );
            assert_eq!(
                spec.id.requires_argument(),
                spec.args.contains('<'),
                "/{}: requires_argument disagrees with args={:?}",
                spec.id.bare(),
                spec.args
            );
        }
    }

    #[test]
    fn buttons_only_prefill_required_arguments() {
        // The UI reads `needsArg` to decide between "run this button" and
        // "put the command in the composer". If an optional argument
        // reported `true`, every such button would only ever prefill a
        // slash prompt.
        let log = entries()
            .into_iter()
            .find(|e| e.name == "/log")
            .expect("/log is registered");
        assert!(!log.needs_arg, "/log runs on its default");
        let simulate = entries()
            .into_iter()
            .find(|e| e.name == "/simulate")
            .expect("/simulate is registered");
        assert!(
            !simulate.needs_arg,
            "/simulate derives the change set from the working tree when no paths are given"
        );
        let plan = entries()
            .into_iter()
            .find(|e| e.name == "/plan")
            .expect("/plan is registered");
        assert!(plan.needs_arg, "/plan has no useful default");
    }

    #[test]
    fn captions_are_single_words_without_a_slash() {
        for spec in SPECS {
            assert!(
                !spec.label.trim().is_empty(),
                "/{}: empty caption",
                spec.id.bare()
            );
            assert!(
                !spec.label.starts_with('/'),
                "/{}: caption kept the slash",
                spec.id.bare()
            );
            assert!(
                !spec.label.contains(' '),
                "/{}: caption {:?} is not one word",
                spec.id.bare(),
                spec.label
            );
            assert!(
                !spec.help.trim().is_empty(),
                "/{}: empty help",
                spec.id.bare()
            );
            assert!(
                spec.help.len() <= 160,
                "/{}: help is {} bytes",
                spec.id.bare(),
                spec.help.len()
            );
        }
    }

    #[test]
    fn captions_are_unique_within_a_section() {
        let mut seen = HashSet::new();
        for spec in SPECS {
            let key = (spec.id.section(), spec.label);
            assert!(seen.insert(key), "duplicate caption {key:?}");
        }
    }

    #[test]
    fn entries_are_well_formed() {
        let all = entries();
        assert_eq!(all.len(), SPECS.len());
        for e in &all {
            assert!(e.name.starts_with('/'));
            assert_eq!(
                e.ok,
                e.reason.is_none(),
                "/{}: ok and reason disagree",
                e.name
            );
            if !e.ok {
                assert!(!e.section.is_empty());
                assert!(!e.reason.unwrap_or_default().is_empty());
            }
        }
    }

    #[test]
    fn section_entries_partition_the_registry() {
        let mut total = 0;
        for section in Section::ORDER {
            let n = section_entries(*section).len();
            assert!(n > 0, "{} has no command", section.label());
            total += n;
        }
        assert_eq!(total, SPECS.len(), "sections must partition the registry");
    }

    #[test]
    fn unavailable_lists_exactly_the_stubs() {
        let listed: HashSet<CommandId> = unavailable().into_iter().map(|(id, _)| id).collect();
        let truth: HashSet<CommandId> = SPECS
            .iter()
            .map(|s| s.id)
            .filter(|id| !id.status().ok())
            .collect();
        assert_eq!(listed, truth);
        assert!(
            !listed.is_empty(),
            "the Unavailable bucket is documented as populated"
        );
    }

    #[test]
    fn status_of_matches_parse() {
        for spec in SPECS {
            let id = spec.id;
            assert_eq!(status_of(id.name()), Some(id.status()));
            assert_eq!(status_of(id.bare()), Some(id.status()));
        }
        assert_eq!(status_of("/nope"), None);
    }

    #[test]
    fn mutating_set_is_deliberate() {
        // A command that mutates and does not know it is a consent bug; a
        // command that does not mutate and thinks it does is a latency
        // bug. Both are design decisions, so they are pinned here.
        for spec in SPECS {
            let id = spec.id;
            // `/picture` and `/video` consume credits (so they are mutating)
            // but are deliberately unavailable stubs until an API key and a
            // Pro+ subscription are configured. Every OTHER mutating command
            // must be runnable.
            if id.mutating() && !id.status().ok() {
                assert!(
                    matches!(id, CommandId::Picture | CommandId::Video),
                    "/{} is marked mutating but cannot run",
                    id.bare()
                );
            }
        }
        assert!(CommandId::Execute.mutating());
        assert!(!CommandId::Status.mutating());
        assert!(!CommandId::Diff.mutating());
    }

    #[test]
    fn simulate_is_a_real_plan_command() {
        // `/simulate` reads `test_graph` + `test_impact`, both of which
        // are unconditional modules. The promotion is only honest while
        // that stays true: if either reader is feature-gated away, the
        // desktop arm stops compiling and this test is the second place
        // that notices. It is read-only, so it must not claim the
        // workspace-write consent boundary.
        let id = CommandId::Simulate;
        assert_eq!(
            id.section(),
            Section::Plan,
            "/simulate answers a planning question: which tests would run"
        );
        assert_eq!(id.status(), CommandStatus::Available);
        assert!(!id.mutating(), "/simulate predicts, it does not execute");
        assert!(
            id.spec().help.contains("no test runs"),
            "the help must say that nothing executes: {}",
            id.spec().help
        );
    }

    #[test]
    fn replay_is_a_real_quality_command() {
        // `/replay` reads the trajectory log the desktop opens at
        // startup and that every run records into (`TrajectoryLog` +
        // `Recorder`). It is a post-mortem, so it belongs in Quality
        // beside Audit and Reviews; it replays recorded events and must
        // not claim the workspace-write consent boundary.
        let id = CommandId::Replay;
        assert_eq!(
            id.section(),
            Section::Quality,
            "/replay is a proof surface: it reads what a run already recorded"
        );
        assert_eq!(id.status(), CommandStatus::Available);
        assert!(!id.mutating(), "/replay reads, it does not re-execute");
        assert!(
            id.spec().args.contains("run-id"),
            "the optional run id must stay in the template: {}",
            id.spec().args
        );
        assert!(
            !id.requires_argument(),
            "the run list is the useful default and the button must run it"
        );
        assert!(
            id.spec().help.contains("read-only"),
            "the help must say that nothing re-executes: {}",
            id.spec().help
        );
    }

    #[test]
    fn commit_is_a_real_changes_command() {
        // `/commit` stages the files the agent changed (its undo stack
        // knows them) and commits them. The old reason ("nothing in the
        // app stages files") described a real gap — and the command
        // closes it by staging exactly those files, not the whole
        // working tree. It WRITES (index + commit object), so it must
        // claim the workspace-write boundary.
        let id = CommandId::Commit;
        assert_eq!(id.section(), Section::Changes);
        assert_eq!(id.status(), CommandStatus::Available);
        assert!(id.mutating(), "/commit writes the index and a commit");
        assert!(
            id.spec().help.contains("workspace-write gate"),
            "the help must name the gate it goes through: {}",
            id.spec().help
        );
        assert!(
            id.requires_argument(),
            "a commit needs a message, so the button prefills the composer"
        );
    }

    #[test]
    fn compare_is_a_real_changes_command() {
        // `/compare` uses core's semantic-diff engine. The old reason
        // ("no approach-comparison engine in this build") was wrong in a
        // specific way: the engine existed, but as a STAGED module behind
        // a Cargo feature that no surface enabled. The promotion wires
        // it, and the ledger row goes with it.
        let id = CommandId::Compare;
        assert_eq!(id.section(), Section::Changes);
        assert_eq!(id.status(), CommandStatus::Available);
        assert!(
            !id.mutating(),
            "/compare reads two files, it writes nothing"
        );
        assert!(
            id.spec().help.contains("read-only"),
            "the help must say it only reads: {}",
            id.spec().help
        );
        assert!(
            id.requires_argument(),
            "two paths are needed, so the button prefills the composer"
        );
    }

    #[test]
    fn rollback_is_a_real_changes_command() {
        // `/rollback` restores the previous content of the files the
        // agent changed, from the agent's undo stack (`Agent::undo`).
        // The old reason ("no verified-state checkpoint is retained")
        // looked for a checkpoint and missed the mechanism that is
        // actually there. It belongs beside `/diff` and `/log` in
        // Changes — it is about the workspace's file changes — and it
        // WRITES, so it must claim the workspace-write boundary.
        let id = CommandId::Rollback;
        assert_eq!(id.section(), Section::Changes);
        assert_eq!(id.status(), CommandStatus::Available);
        assert!(
            id.mutating(),
            "/rollback writes files back into the workspace"
        );
        assert!(
            id.spec().help.contains("workspace-write gate"),
            "the help must name the gate it goes through: {}",
            id.spec().help
        );
        assert!(
            !id.requires_argument(),
            "the last change is the useful default and the button must run it"
        );
    }

    #[test]
    fn export_is_a_real_quality_command() {
        // `/export` writes the workspace's persisted provenance (the
        // review queue with its evidence refs) to a file in Milo's own
        // data directory. It is a Quality surface beside Audit and
        // Replay. It does not touch the workspace, so it must not
        // claim the workspace-write consent boundary.
        let id = CommandId::Export;
        assert_eq!(id.section(), Section::Quality);
        assert_eq!(id.status(), CommandStatus::Available);
        assert!(
            !id.mutating(),
            "/export writes Milo's data directory, not the workspace"
        );
        assert!(
            id.spec().help.contains("nothing is sent anywhere"),
            "the help must say that the export stays local: {}",
            id.spec().help
        );
        assert!(
            !id.requires_argument(),
            "the export needs no argument and the button must run it"
        );
    }

    #[test]
    fn memory_is_a_real_inventory_command() {
        // `/memory` reads and writes the PERSISTED memory store of the
        // core (`milo_core::memory`), which the desktop opens under
        // Milo's own data directory. It is an Inventory view for the same
        // reason `/docs` is: a view over what is persisted about the
        // workspace.
        //
        // The old reason ("no project memory index is persisted for this
        // workspace in this build") was TRUE while nothing persisted one.
        // It stopped being true the moment the store was opened and
        // written, and a stub that names a gap the build no longer has
        // is a lie in the other direction.
        let id = CommandId::Memory;
        assert_eq!(id.section(), Section::Inventory);
        assert_eq!(id.status(), CommandStatus::Available);
        assert!(
            !id.mutating(),
            "/memory records into Milo's data directory, not into the workspace"
        );
        // The two forms are in the template, not in a sentence the user
        // has to guess: a scope to read, or a note to record.
        assert!(
            id.spec().args.contains("scope") && id.spec().args.contains("value"),
            "the template must name both forms: {}",
            id.spec().args
        );
        assert!(
            !id.requires_argument(),
            "the listing is the useful default and the button must run it"
        );
        // The help must not promise recall. The build does not read a
        // memory back into a run, so a help text that says the agent
        // "remembers" would be the same overclaim the old text made.
        assert!(
            !id.spec().help.contains("relevant") && !id.spec().help.contains("recall"),
            "the help must not promise recall the build cannot do: {}",
            id.spec().help
        );
        assert!(
            id.spec().help.contains("project scope"),
            "the help must say which scope belongs to the workspace: {}",
            id.spec().help
        );
    }

    #[test]
    fn test_is_a_real_quality_command() {
        // `/test` runs the workspace's own test suite through the core's
        // runner (`ToolContext::execute` with `ToolCall::RunTest`), which
        // detects the suite from the manifests and enforces a subprocess
        // timeout. The old reason ("the desktop drives no test runner")
        // described a missing ARM, not a missing subsystem: the runner was
        // already in the default build and publicly reachable. A run
        // writes build output, fixtures and snapshots into the workspace,
        // so it claims the workspace-write boundary.
        let id = CommandId::Test;
        assert_eq!(id.section(), Section::Quality);
        assert_eq!(id.status(), CommandStatus::Available);
        assert!(
            id.mutating(),
            "/test writes build output and fixtures into the workspace"
        );
        assert!(
            id.spec().help.contains("workspace-write gate"),
            "the help must name the gate it goes through: {}",
            id.spec().help
        );
        assert!(
            id.spec().help.contains("not a path"),
            "the help must say the filter is not a path: {}",
            id.spec().help
        );
        assert!(
            !id.requires_argument(),
            "no filter means the whole suite; the button must run it"
        );
    }

    #[test]
    fn registry_serialises_to_the_wire_shape() {
        let json = serde_json::to_value(entries()).expect("registry serialises");
        let arr = json.as_array().expect("array");
        assert_eq!(arr.len(), SPECS.len());
        let first = arr
            .iter()
            .find(|v| v["name"] == json!("/status"))
            .expect("/status");
        assert_eq!(first["args"], json!(""));
        assert_eq!(first["section"], json!("Session"));
        assert_eq!(first["label"], json!("Status"));
        assert_eq!(first["ok"], json!(true));
        assert_eq!(first["needsArg"], json!(false));
        assert!(
            first.get("reason").is_none(),
            "an available command must not ship a reason key"
        );
        let stub = arr
            .iter()
            .find(|v| v["name"] == json!("/approve"))
            .expect("/approve");
        assert_eq!(stub["ok"], json!(false));
        assert_eq!(stub["section"], json!("Unavailable"));
        assert!(
            stub["reason"].as_str().is_some_and(|r| r.len() > 24),
            "a stub must ship a real reason over the wire"
        );
    }

    #[test]
    fn section_order_ships_with_every_row() {
        // A front end that renders grouped bars sorts by this and keeps no
        // list of its own. If the field were optional or defaulted, the
        // sort would silently fall back to registry order and the section
        // heads would render in the wrong sequence with no error.
        let all = entries();
        for e in &all {
            let want = Section::ORDER
                .iter()
                .position(|s| s.label() == e.section)
                .expect("every section label is declared");
            assert_eq!(
                usize::from(e.section_order),
                want,
                "/{}: sectionOrder disagrees with the label",
                e.name
            );
        }
        // And the serialised form carries it, which is the half that can
        // be forgotten silently.
        let json = serde_json::to_value(section_entries(Section::Quality)).expect("serialises");
        let first = &json[0];
        assert_eq!(first["section"], json!("Quality"));
        assert_eq!(first["sectionOrder"], json!(3));
    }
}
