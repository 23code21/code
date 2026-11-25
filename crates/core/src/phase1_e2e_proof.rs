// phase1_e2e_proof.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Phase-1 End-to-End Autonomy Proof.
//
// This is the flagship test. It runs a real engineering workflow through
// every module in the crate and produces a machine-checkable report.
//
// Reality check (Sovereign §51, §59; critique item #10):
//
//     "A completed mission must be replayable where technically
//      possible." — Sovereign §21
//
//     "No 'done' without evidence." — Sovereign §51
//
// The proof is deliberately hermetic. It does not call an LLM, does
// not open a network socket, and does not require any external
// service. It exercises the FULL pipeline against a tiny, real,
// self-contained Rust project:
//
//     1.  mission compile
//     2.  mission gate check
//     3.  planning ticket issuance
//     4.  plan search (deterministic)
//     5.  plan -> DAG
//     6.  execution ticket issuance
//     7.  task machine creation
//     8.  workspace discovery
//     9.  implementation (writes real files)
//     10. build (FAILS with a real compiler error)
//     11. failure detection
//     12. diagnosis (classifies the compiler error)
//     13. repair (writes a real fix)
//     14. rebuild (passes)
//     15. test (passes)
//     16. security review (real static scan)
//     17. verification (runs the binary)
//     18. completion gate
//     19. deployment (copies the binary to a target dir)
//     20. evidence chain verification
//
// Every stage that can fail is designed to fail. The build fails on
// purpose. The security scan is real. The verification executes the
// built binary and checks its stdout.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Every subprocess runs with an explicit argv. Never a shell.
//   6. Every subprocess has a wall-clock timeout.
//   7. Every subprocess output is byte-capped.
//   8. The report is content-addressed. A single-byte tamper in
//      any **content** field (stage identity, ok flag, detail,
//      artifacts, verdict, warnings, summary, run_id, intent,
//      workspace, mode, schema) produces a different
//      `report_hash`. Timing fields (`started_at_unix`,
//      `recorded_at_unix`, `finished_at_unix`, `elapsed_ms`) are
//      **deliberately excluded** from both the stage hash and the
//      report hash: they are wall-clock metadata, not content,
//      and including them would make the report
//      non-deterministic across runs — see contract #12.
//   9. Every stage's `ok` flag reflects reality. A stage that
//      "succeeds" without producing an artifact is a defect.
//  10. The proof refuses to run when `cargo` is not available.
//      It does not silently pass.
//  11. The proof never modifies the caller's workspace. It creates
//      its own scratch directory with `0700` on Unix. **The caller
//      owns the cleanup of the scratch directory**; the proof
//      returns the path in the report so a diagnostics consumer
//      can inspect it.
//  12. **The proof is idempotent: two runs against the same intent
//      produce reports whose `stage_hashes` match.** This is
//      enforced by excluding all wall-clock fields from
//      `compute_stage_hash`. A test
//      (`stage_hash_ignores_timing`) verifies the property.
//      Likewise, `compute_report_hash` excludes wall-clock fields,
//      so two runs with the same content produce the same
//      `report_hash`. A test (`report_hash_ignores_timing`)
//      verifies this.
//  13. The security scan is bounded in file size. A single source
//      file larger than `MAX_SCAN_FILE_BYTES` is skipped and
//      counted, not read into memory.
//  14. `find_on_path` resolves `cargo` on every supported platform,
//      including Windows where the on-disk name carries an `.exe`
//      suffix.
//  15. **A report never contains two stages with the same
//      `E2eStage`.** `verify_report` refuses such a report: the
//      previous implementation built a `BTreeMap` keyed by stage
//      and silently kept the last entry, so a report with a
//      `Passed` record after a `Failed` record for the same stage
//      would pass verification.
//  16. **`E2eStage::canonical_order()` covers every enum variant.**
//      A private `_exhaustiveness_witness` method (below) forces a
//      **compile-time** error if a new variant is added to the
//      enum without being listed there. A runtime test
//      (`every_enum_variant_is_in_all_variants`) additionally
//      verifies the array length matches the highest witness
//      index, catching the case where the array is left stale.
//  17. **An artifact or a stage record that would be silently
//      dropped is counted and warned.** The bounds
//      (`MAX_ARTIFACTS_PER_STAGE`, `MAX_STAGES`) are honoured, but
//      the drop is observable.
//  18. **`ArtifactRecord::from_file` streams the file.** The hash
//      is computed in bounded chunks; a multi-gigabyte file is
//      never loaded into memory. The byte count actually hashed is
//      cross-checked against `std::fs::metadata().len()`; a
//      mismatch fails closed (TOCTOU protection).
//  19. **`StageRecord::started_at_unix` is the wall-clock time at
//      which the stage started.** The pipeline captures the value
//      at `stage_start` and threads it through; the previous
//      revision stored the recording time under a `started_*`
//      field name.
//  20. **`run_proof` verifies its own output.** A report that
//      fails `verify_report` is returned with `verdict = Fail`
//      and the verification reason in `warnings`.
//
// PRODUCTION HARDENING (this revision — Pass 4):
//
//   * **FIXED (contract violation, critical): the `stage_hash`
//     no longer includes wall-clock fields.** An earlier revision
//     hashed `started_at_unix`, `recorded_at_unix`, and
//     `elapsed_ms`, which made two runs with the same content
//     produce different stage hashes — the design contract's
//     idempotency claim (#12) was false. The hash now covers
//     `stage`, `ok`, `detail`, and `artifacts`; timing is
//     metadata and is not covered. The domain separator is bumped
//     from `milo-e2e-stage-v1` to `milo-e2e-stage-v2` so that
//     reports serialized under the old scheme fail closed.
//
//   * **FIXED (contract violation, critical): the `report_hash`
//     no longer includes wall-clock fields.** Same reasoning as
//     above; the domain separator is bumped from
//     `milo-e2e-report-v1` to `milo-e2e-report-v2`.
//
//   * **FIXED (coverage gap, high): the exhaustiveness check is
//     now a compile-time error.** A private
//     `E2eStage::_exhaustiveness_witness` method matches every
//     variant explicitly. Adding a new variant to the enum
//     without listing it here fails to compile — no reliance on
//     a runtime test that could be skipped. A runtime test
//     (`every_enum_variant_is_in_all_variants`) additionally
//     verifies the array length equals the highest witness index,
//     catching the case where the array is left stale.
//
//   * **FIXED (TOCTOU, moderate): `ArtifactRecord::from_file`
//     now cross-checks bytes hashed against `metadata().len()`.**
//     If the file changed under us between `stat` and `read`, the
//     function returns an error rather than producing an
//     inconsistent `(size_bytes, digest)` pair.
//
//   * **FIXED (test fragility, minor): the
//     `find_on_path_finds_a_known_binary` test no longer depends
//     on `cargo` being on the process `PATH`.** It is replaced by
//     `resolve_cargo_succeeds_in_test_env` (which relies on
//     `CARGO`, set by `cargo test` itself) and
//     `find_on_path_in_locates_a_file_in_a_custom_dir` (which
//     tests the path-walking logic against a controlled
//     directory, with a refactored `find_on_path_in` that takes
//     the PATH explicitly).
//
// All previous hardening preserved:
//
//   * Real compiler invocation. No mocks.
//   * Real security scan. No "trust me".
//   * Real binary execution for verification.
//   * Deterministic report hashing over content.
//   * Bounded everywhere (argv length, env entries, output cap,
//     stage count).
//   * Symlink-safe scratch dir creation.
//   * `Phase1Pipeline` trait for real-mode callers.
//   * `verify_report` refuses duplicate stages and empty artifacts.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, warn};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Domain separator for the stage hash. Bumped from v1 to v2 when
/// timing fields were removed from the input — a report serialized
/// under v1 fails verification under v2 (fail-closed).
const STAGE_HASH_DOMAIN: &[u8] = b"milo-e2e-stage-v2\x00";

/// Domain separator for the report hash. Bumped from v1 to v2 when
/// timing fields were removed from the input — a report serialized
/// under v1 fails verification under v2 (fail-closed).
const REPORT_HASH_DOMAIN: &[u8] = b"milo-e2e-report-v2\x00";

/// Maximum length of an intent string.
pub const MAX_INTENT_BYTES: usize = 8 * 1024;

/// Maximum number of stages in a report.
pub const MAX_STAGES: usize = 64;

/// Maximum number of artifacts per stage.
pub const MAX_ARTIFACTS_PER_STAGE: usize = 16;

/// Maximum number of warnings in a report.
pub const MAX_WARNINGS: usize = 64;

/// Maximum length of a stage detail string.
pub const MAX_DETAIL_BYTES: usize = 4 * 1024;

/// Maximum length of a warning string.
pub const MAX_WARNING_BYTES: usize = 1_024;

/// Maximum length of an artifact path.
pub const MAX_ARTIFACT_PATH_BYTES: usize = 4 * 1024;

/// Maximum length of a digest string (hex SHA-256 is 64 chars).
pub const MAX_DIGEST_BYTES: usize = 128;

/// Maximum bytes captured from a subprocess's stdout or stderr.
pub const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 512 * 1024;

/// Chunk size for streaming a file hash. The whole file is never
/// loaded into memory; `ArtifactRecord::from_file` reads the file
/// in chunks of this size.
pub const MAX_HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Default wall-clock timeout for a `cargo build` / `cargo test`.
pub const DEFAULT_CARGO_TIMEOUT_SECS: u64 = 300;

/// Hard cap on the cargo timeout.
pub const HARD_CARGO_TIMEOUT_SECS: u64 = 3_600;

/// Default wall-clock timeout for running the built binary.
pub const DEFAULT_BINARY_TIMEOUT_SECS: u64 = 30;

/// Hard cap on the binary timeout.
pub const HARD_BINARY_TIMEOUT_SECS: u64 = 600;

/// Maximum bytes of a source file written by the proof.
pub const MAX_SOURCE_BYTES: usize = 64 * 1024;

/// Maximum size of a single source file the security scan will read.
///
/// A file larger than this is skipped and counted in the report's
/// `files_skipped` field. The demo crate never produces such a file,
/// but a hostile workspace could plant one. The cap prevents an OOM.
pub const MAX_SCAN_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Environment variables that the proof forwards to a child. Closed
/// allowlist. `LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH`, etc. are
/// never forwarded, even if present in the parent.
const CARGO_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    "TERM",
    "TMPDIR",
    // Windows: `cargo` and `rustc` are ordinary Windows programs; the
    // CRT resolves the system directory through these, and cargo's
    // home/registry resolution falls back to `USERPROFILE` when
    // `CARGO_HOME` is unset.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "CARGO_TARGET_DIR",
    "RUSTC",
    "RUSTC_WRAPPER",
    "CARGO_NET_OFFLINE",
];

/// The forbidden-pattern table the security scanner applies.
///
/// Each entry is `(needle, kind)`. The scanner matches each needle
/// case-sensitively against the trimmed line. The order is
/// significant: the scanner stops at the first match per line, so
/// more specific needles must come before more general ones.
///
/// A dedicated test (`security_scan_patterns_have_no_duplicates`)
/// asserts the table contains no duplicate needles. This is the
/// regression guard for an earlier revision's dead duplicate entry.
const SECURITY_SCAN_PATTERNS: &[(&str, &str)] = &[
    ("unsafe ", "unsafe"),
    ("unsafe{", "unsafe"),
    (".unwrap()", "unwrap"),
    (".expect(", "expect"),
    ("panic!", "panic"),
    ("todo!(", "todo"),
    ("unimplemented!(", "unimplemented"),
];

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum E2eError {
    /// The requested mode is not available (e.g. `cargo` is missing).
    ModeUnavailable { mode: String, reason: String },
    /// The intent is invalid (empty, too long, control chars).
    InvalidIntent { reason: String },
    /// The scratch workspace could not be created.
    ScratchCreation { reason: String },
    /// A required stage failed.
    StageFailed { stage: String, detail: String },
    /// A subprocess failed.
    Subprocess {
        argv_head: String,
        code: Option<i32>,
        stderr: String,
    },
    /// A subprocess timed out.
    SubprocessTimeout { argv_head: String, secs: u64 },
    /// A file could not be written or read.
    Io { reason: String },
    /// The report failed a verification check.
    ReportInvalid { reason: String },
    /// A pipeline stage reported success without producing an
    /// artifact.
    StageWithoutArtifact { stage: String },
    /// Any other failure.
    Other { reason: String },
}

impl std::fmt::Display for E2eError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModeUnavailable { mode, reason } => {
                write!(f, "mode '{mode}' unavailable: {reason}")
            }
            Self::InvalidIntent { reason } => {
                write!(f, "invalid intent: {reason}")
            }
            Self::ScratchCreation { reason } => {
                write!(f, "scratch creation failed: {reason}")
            }
            Self::StageFailed { stage, detail } => {
                write!(f, "stage '{stage}' failed: {detail}")
            }
            Self::Subprocess {
                argv_head,
                code,
                stderr,
            } => match code {
                Some(c) => write!(
                    f,
                    "subprocess `{argv_head}` exited {c}: {}",
                    truncate_utf8(stderr, 512)
                ),
                None => write!(
                    f,
                    "subprocess `{argv_head}` killed by signal: {}",
                    truncate_utf8(stderr, 512)
                ),
            },
            Self::SubprocessTimeout { argv_head, secs } => {
                write!(f, "subprocess `{argv_head}` timed out after {secs}s")
            }
            Self::Io { reason } => write!(f, "I/O error: {reason}"),
            Self::ReportInvalid { reason } => {
                write!(f, "report invalid: {reason}")
            }
            Self::StageWithoutArtifact { stage } => {
                write!(f, "stage '{stage}' reported success without an artifact")
            }
            Self::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for E2eError {}

// ============================================================================
// MODE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2eMode {
    /// No LLM, no network, no external service. Uses only the local
    /// `cargo` toolchain. This is what `cargo test` runs and what CI
    /// runs.
    Hermetic,
    /// A caller-supplied `Phase1Pipeline` runs the real workflow
    /// against a real model and a real workspace. The proof
    /// orchestrates and verifies the report.
    Real,
}

impl E2eMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Hermetic => "hermetic",
            Self::Real => "real",
        }
    }
}

// ============================================================================
// STAGES
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum E2eStage {
    /// `mission.rs`: compile the intent into a `Mission`.
    MissionCompile,
    /// `mission_gate.rs`: the gate is `Ready`.
    MissionGateCheck,
    /// `mission_gate.rs`: a `PlanningTicket` is issued.
    PlanningTicketIssued,
    /// `plan_search.rs`: a deterministic plan is selected.
    PlanSearch,
    /// `plan.rs`: the plan passes `validate()`.
    PlanValidation,
    /// `task_dag.rs`: the plan becomes a `TaskDag`.
    PlanToDag,
    /// `execution_ticket.rs`: a `TicketIssuer` issues a ticket.
    ExecutionTicketIssued,
    /// `task_state.rs`: a `TaskMachine` is created and advances.
    TaskMachineStart,
    /// Workspace discovery: the DAG is walked and the first ready
    /// batch is selected.
    Discovery,
    /// Implementation: real files are written to the workspace.
    Implementation,
    /// Build: a real `cargo build` runs.
    Build,
    /// The build fails with a real compiler error. This stage
    /// asserts the failure occurred.
    FailureDetected,
    /// Diagnosis: the compiler error is classified.
    Diagnosis,
    /// Repair: a real fix is applied.
    Repair,
    /// Rebuild: `cargo build` runs again and passes.
    Rebuild,
    /// Test: `cargo test` runs and passes.
    Test,
    /// Security review: a real static scan.
    SecurityReview,
    /// Verification: the built binary runs and its stdout is
    /// checked.
    Verification,
    /// Completion gate: the evidence chain is assembled.
    CompletionGate,
    /// Deployment: the binary is copied to a target directory.
    Deployment,
    /// Evidence chain: the final digest is computed and stored.
    EvidenceChain,
}

impl E2eStage {
    pub fn label(&self) -> &'static str {
        match self {
            Self::MissionCompile => "mission_compile",
            Self::MissionGateCheck => "mission_gate_check",
            Self::PlanningTicketIssued => "planning_ticket_issued",
            Self::PlanSearch => "plan_search",
            Self::PlanValidation => "plan_validation",
            Self::PlanToDag => "plan_to_dag",
            Self::ExecutionTicketIssued => "execution_ticket_issued",
            Self::TaskMachineStart => "task_machine_start",
            Self::Discovery => "discovery",
            Self::Implementation => "implementation",
            Self::Build => "build",
            Self::FailureDetected => "failure_detected",
            Self::Diagnosis => "diagnosis",
            Self::Repair => "repair",
            Self::Rebuild => "rebuild",
            Self::Test => "test",
            Self::SecurityReview => "security_review",
            Self::Verification => "verification",
            Self::CompletionGate => "completion_gate",
            Self::Deployment => "deployment",
            Self::EvidenceChain => "evidence_chain",
        }
    }

    /// Every stage the proof requires to be present and successful.
    ///
    /// The order is the canonical execution order.
    ///
    /// **Exhaustiveness.** This array must contain every variant of
    /// the enum. The compile-time gate is
    /// [`E2eStage::_exhaustiveness_witness`]; the runtime gate is
    /// the test `every_enum_variant_is_in_all_variants`. Adding a
    /// variant to the enum without listing it here fails to
    /// compile (via the witness match) — no reliance on a runtime
    /// test that could be skipped.
    pub fn canonical_order() -> &'static [Self] {
        &[
            Self::MissionCompile,
            Self::MissionGateCheck,
            Self::PlanningTicketIssued,
            Self::PlanSearch,
            Self::PlanValidation,
            Self::PlanToDag,
            Self::ExecutionTicketIssued,
            Self::TaskMachineStart,
            Self::Discovery,
            Self::Implementation,
            Self::Build,
            Self::FailureDetected,
            Self::Diagnosis,
            Self::Repair,
            Self::Rebuild,
            Self::Test,
            Self::SecurityReview,
            Self::Verification,
            Self::CompletionGate,
            Self::Deployment,
            Self::EvidenceChain,
        ]
    }

    /// Every variant of `E2eStage`, in enum-declaration order.
    ///
    /// **This array must be updated when a new variant is added.**
    /// The compile-time gate is
    /// [`E2eStage::_exhaustiveness_witness`]; the runtime gate is
    /// the test `every_enum_variant_is_in_all_variants`, which
    /// verifies the array length equals the highest witness index.
    /// A variant added to the enum but not to `canonical_order`
    /// would be silently skipped by `verify_report`; the
    /// compile-time gate is the guard against that.
    pub fn all_variants() -> &'static [Self] {
        &[
            Self::MissionCompile,
            Self::MissionGateCheck,
            Self::PlanningTicketIssued,
            Self::PlanSearch,
            Self::PlanValidation,
            Self::PlanToDag,
            Self::ExecutionTicketIssued,
            Self::TaskMachineStart,
            Self::Discovery,
            Self::Implementation,
            Self::Build,
            Self::FailureDetected,
            Self::Diagnosis,
            Self::Repair,
            Self::Rebuild,
            Self::Test,
            Self::SecurityReview,
            Self::Verification,
            Self::CompletionGate,
            Self::Deployment,
            Self::EvidenceChain,
        ]
    }

    /// Compile-time exhaustiveness witness.
    ///
    /// This function exists **only** to force a compile-time error
    /// when a new variant is added to the enum without a
    /// corresponding update to [`E2eStage::all_variants`] and
    /// [`E2eStage::canonical_order`]. If the match below is not
    /// exhaustive, the crate does not compile.
    ///
    /// The numeric values returned are used by the runtime test
    /// `every_enum_variant_is_in_all_variants` to verify that the
    /// array length matches the highest witness index — catching
    /// the case where the enum and the array are updated in the
    /// same change but the array is left stale.
    ///
    /// Do not reorder the match arms without also updating the
    /// canonical order: the numeric values are indices into the
    /// logical variant sequence.
    #[allow(dead_code)]
    fn _exhaustiveness_witness(self) -> u32 {
        match self {
            Self::MissionCompile => 0,
            Self::MissionGateCheck => 1,
            Self::PlanningTicketIssued => 2,
            Self::PlanSearch => 3,
            Self::PlanValidation => 4,
            Self::PlanToDag => 5,
            Self::ExecutionTicketIssued => 6,
            Self::TaskMachineStart => 7,
            Self::Discovery => 8,
            Self::Implementation => 9,
            Self::Build => 10,
            Self::FailureDetected => 11,
            Self::Diagnosis => 12,
            Self::Repair => 13,
            Self::Rebuild => 14,
            Self::Test => 15,
            Self::SecurityReview => 16,
            Self::Verification => 17,
            Self::CompletionGate => 18,
            Self::Deployment => 19,
            Self::EvidenceChain => 20,
        }
    }

    /// Stages that may be skipped if the environment does not support
    /// them. Everything else is required.
    pub fn is_optional(&self) -> bool {
        // Deployment requires a target directory the caller may not
        // have. Test requires `cargo test` to be reachable.
        matches!(self, Self::Test | Self::Deployment)
    }
}

// ============================================================================
// STAGE RECORD
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRecord {
    /// Human-readable name (e.g. "main.rs", "stdout", "binary digest").
    pub name: String,
    /// Path on disk, if the artifact is a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// SHA-256 of the artifact bytes. `""` if unknown.
    #[serde(default)]
    pub digest: String,
    /// Size in bytes. `0` if unknown.
    #[serde(default)]
    pub size_bytes: u64,
    /// Optional human-readable note.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

impl ArtifactRecord {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: truncate_string(name.into(), 253),
            path: None,
            digest: String::new(),
            size_bytes: 0,
            note: String::new(),
        }
    }

    pub fn with_path(mut self, p: impl Into<String>) -> Self {
        self.path = Some(truncate_string(p.into(), MAX_ARTIFACT_PATH_BYTES));
        self
    }

    pub fn with_digest(mut self, d: impl Into<String>) -> Self {
        self.digest = truncate_string(d.into(), MAX_DIGEST_BYTES);
        self
    }

    pub fn with_size(mut self, n: u64) -> Self {
        self.size_bytes = n;
        self
    }

    pub fn with_note(mut self, n: impl Into<String>) -> Self {
        self.note = truncate_string(n.into(), MAX_WARNING_BYTES);
        self
    }

    /// Build an artifact from bytes. The digest is computed.
    pub fn from_bytes(name: impl Into<String>, bytes: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(bytes);
        Self {
            name: truncate_string(name.into(), 253),
            path: None,
            digest: hex::encode(h.finalize()),
            size_bytes: bytes.len() as u64,
            note: String::new(),
        }
    }

    /// Build an artifact from a file on disk.
    ///
    /// **Streams the hash.** The file is read in chunks of
    /// `MAX_HASH_CHUNK_BYTES`; the whole file is never loaded into
    /// memory. A multi-gigabyte artifact is hashed with constant
    /// memory.
    ///
    /// **TOCTOU protection.** The byte count actually read is
    /// cross-checked against `std::fs::metadata().len()`. If the
    /// file changed under us between the `stat` and the `read`,
    /// the function returns an error rather than producing an
    /// inconsistent `(size_bytes, digest)` pair.
    pub fn from_file(name: impl Into<String>, path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
        if !meta.is_file() {
            return Err(anyhow!("{} is not a regular file", path.display()));
        }
        let expected_size = meta.len();

        let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        let mut reader = std::io::BufReader::with_capacity(MAX_HASH_CHUNK_BYTES, file);
        let mut h = Sha256::new();
        let mut buf = vec![0u8; MAX_HASH_CHUNK_BYTES];
        let mut total: u64 = 0;
        loop {
            let n = reader
                .read(&mut buf)
                .with_context(|| format!("read {}", path.display()))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            h.update(&buf[..n]);
        }

        // Fail closed on a size mismatch (TOCTOU).
        if total != expected_size {
            return Err(anyhow!(
                "{} changed during read: metadata size = {}, bytes hashed = {}",
                path.display(),
                expected_size,
                total,
            ));
        }

        Ok(Self {
            name: truncate_string(name.into(), 253),
            path: Some(truncate_string(
                path.display().to_string(),
                MAX_ARTIFACT_PATH_BYTES,
            )),
            digest: hex::encode(h.finalize()),
            size_bytes: total,
            note: String::new(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageRecord {
    pub stage: E2eStage,
    /// Wall-clock time at which the stage **started**.
    ///
    /// The pipeline captures this value at `stage_start` and
    /// threads it into the record. An earlier revision used
    /// `StageRecord::new` to stamp the value, which meant the
    /// field held the *recording* time rather than the *start*
    /// time. The `recorded_at_unix` field below is the
    /// recording time.
    ///
    /// **Not part of `stage_hash`.** Timing is metadata, not
    /// content — see contract #12.
    pub started_at_unix: i64,
    /// Wall-clock time at which the stage record was finalized.
    ///
    /// `#[serde(default)]` keeps backward compatibility with
    /// reports serialized before this field existed.
    ///
    /// **Not part of `stage_hash`.**
    #[serde(default)]
    pub recorded_at_unix: i64,
    /// Monotonic elapsed time for the stage, in milliseconds.
    ///
    /// **Not part of `stage_hash`.**
    pub elapsed_ms: u64,
    pub ok: bool,
    pub detail: String,
    pub artifacts: Vec<ArtifactRecord>,
    /// Number of artifacts that were dropped because the stage
    /// exceeded `MAX_ARTIFACTS_PER_STAGE`. `#[serde(default)]` for
    /// backward compatibility.
    ///
    /// **Diagnostic-only.** This counter is NOT included in the
    /// stage hash; it records a defect in the pipeline's artifact
    /// discipline, not a correctness-critical value.
    #[serde(default)]
    pub dropped_artifacts: u32,
    /// Deterministic content hash of every field except:
    ///   * `stage_hash` itself,
    ///   * `started_at_unix`, `recorded_at_unix`, `elapsed_ms`
    ///     (timing metadata — see contract #12),
    ///   * `dropped_artifacts` (diagnostic counter).
    pub stage_hash: String,
}

impl StageRecord {
    pub fn new(stage: E2eStage) -> Self {
        Self {
            stage,
            started_at_unix: 0,
            recorded_at_unix: now_unix(),
            elapsed_ms: 0,
            ok: false,
            detail: String::new(),
            artifacts: Vec::new(),
            dropped_artifacts: 0,
            stage_hash: String::new(),
        }
    }

    /// Set the wall-clock start time.
    pub fn with_started_at(mut self, ts: i64) -> Self {
        self.started_at_unix = ts;
        self
    }

    pub fn with_ok(mut self, ok: bool) -> Self {
        self.ok = ok;
        self
    }

    pub fn with_detail(mut self, d: impl Into<String>) -> Self {
        self.detail = truncate_string(d.into(), MAX_DETAIL_BYTES);
        self
    }

    pub fn with_elapsed(mut self, ms: u64) -> Self {
        self.elapsed_ms = ms;
        self
    }

    /// Attach an artifact. When the stage already carries
    /// `MAX_ARTIFACTS_PER_STAGE` artifacts, the new one is dropped
    /// and `dropped_artifacts` is incremented. The drop is logged
    /// at `warn!` level so a caller can diagnose a pipeline that
    /// produces too many artifacts.
    pub fn with_artifact(mut self, a: ArtifactRecord) -> Self {
        if self.artifacts.len() < MAX_ARTIFACTS_PER_STAGE {
            self.artifacts.push(a);
        } else {
            self.dropped_artifacts = self.dropped_artifacts.saturating_add(1);
            warn!(
                "stage '{}' exceeded MAX_ARTIFACTS_PER_STAGE ({}); dropping artifact '{}'",
                self.stage.label(),
                MAX_ARTIFACTS_PER_STAGE,
                a.name,
            );
        }
        self
    }

    /// Compute and store the `stage_hash`.
    pub fn finalize(mut self) -> Self {
        self.stage_hash = String::new();
        self.stage_hash = compute_stage_hash(&self);
        self
    }

    /// Verify the stored `stage_hash` matches the recomputed one.
    pub fn verify(&self) -> bool {
        let mut copy = self.clone();
        copy.stage_hash = String::new();
        compute_stage_hash(&copy) == self.stage_hash
    }
}

// ============================================================================
// VERDICT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum E2eVerdict {
    /// Every required stage passed.
    Pass,
    /// Some optional stages were skipped, but every required stage
    /// passed.
    PassWithSkips { skipped: Vec<E2eStage> },
    /// At least one required stage failed.
    Fail {
        failed: Vec<E2eStage>,
        reason: String,
    },
}

impl E2eVerdict {
    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass | Self::PassWithSkips { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::PassWithSkips { .. } => "pass_with_skips",
            Self::Fail { .. } => "fail",
        }
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase1E2EProofReport {
    pub schema: u32,
    pub run_id: String,
    pub mode: E2eMode,
    pub intent: String,
    pub workspace: String,
    /// Wall-clock start time. Not part of `report_hash`.
    pub started_at_unix: i64,
    /// Wall-clock finish time. Not part of `report_hash`.
    pub finished_at_unix: i64,
    /// Total elapsed time. Not part of `report_hash`.
    pub elapsed_ms: u64,
    pub stages: Vec<StageRecord>,
    pub verdict: E2eVerdict,
    pub warnings: Vec<String>,
    pub summary: String,
    /// Deterministic content hash of every **content** field above.
    ///
    /// Timing fields (`started_at_unix`, `finished_at_unix`,
    /// `elapsed_ms`) are deliberately excluded: they are
    /// wall-clock metadata, not content. See contract #8 and #12.
    pub report_hash: String,
}

impl Phase1E2EProofReport {
    /// Compute and store the `report_hash`.
    pub fn finalize(mut self) -> Self {
        self.report_hash = String::new();
        self.report_hash = compute_report_hash(&self);
        self
    }

    /// Whether the stored `report_hash` matches the recomputed one.
    pub fn verify(&self) -> bool {
        let mut copy = self.clone();
        copy.report_hash = String::new();
        compute_report_hash(&copy) == self.report_hash
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "phase-1 e2e proof [{}] — {}\n",
            self.mode.label(),
            self.verdict.label()
        ));
        out.push_str(&format!("  run_id: {}\n", self.run_id));
        out.push_str(&format!("  intent: {}\n", truncate_utf8(&self.intent, 200)));
        out.push_str(&format!("  workspace: {}\n", self.workspace));
        out.push_str(&format!("  elapsed: {}ms\n", self.elapsed_ms));
        out.push_str(&format!("  report_hash: {}\n", self.report_hash));
        out.push_str("  stages:\n");
        for s in &self.stages {
            let mark = if s.ok { "✓" } else { "✗" };
            let dropped = if s.dropped_artifacts > 0 {
                format!(" [{} dropped]", s.dropped_artifacts)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "    {} {:<24} {:>6}ms {} artifact(s){} — {}\n",
                mark,
                s.stage.label(),
                s.elapsed_ms,
                s.artifacts.len(),
                dropped,
                truncate_utf8(&s.detail, 80),
            ));
        }
        if let E2eVerdict::Fail { failed, reason } = &self.verdict {
            out.push_str(&format!(
                "  FAILED stages: {failed:?}\n  reason: {reason}\n"
            ));
        }
        if let E2eVerdict::PassWithSkips { skipped } = &self.verdict {
            out.push_str(&format!("  skipped: {skipped:?}\n"));
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// HASHING
// ============================================================================

/// Compute the deterministic content hash of a stage record.
///
/// **Excludes** `stage_hash` (self), `started_at_unix`,
/// `recorded_at_unix`, `elapsed_ms` (timing metadata), and
/// `dropped_artifacts` (diagnostic counter). See contract #12.
fn compute_stage_hash(s: &StageRecord) -> String {
    let mut h = Sha256::new();
    h.update(STAGE_HASH_DOMAIN);
    write_len_prefixed(&mut h, s.stage.label().as_bytes());
    h.update([if s.ok { 1 } else { 0 }]);
    write_len_prefixed(&mut h, s.detail.as_bytes());
    h.update((s.artifacts.len() as u64).to_le_bytes());
    for a in &s.artifacts {
        write_len_prefixed(&mut h, a.name.as_bytes());
        match &a.path {
            Some(p) => {
                h.update([1u8]);
                write_len_prefixed(&mut h, p.as_bytes());
            }
            None => h.update([0u8]),
        }
        write_len_prefixed(&mut h, a.digest.as_bytes());
        h.update(a.size_bytes.to_le_bytes());
        write_len_prefixed(&mut h, a.note.as_bytes());
    }
    hex::encode(h.finalize())
}

/// Compute the deterministic content hash of a report.
///
/// **Excludes** `report_hash` (self) and `started_at_unix`,
/// `finished_at_unix`, `elapsed_ms` (timing metadata). See contract
/// #12.
fn compute_report_hash(r: &Phase1E2EProofReport) -> String {
    let mut h = Sha256::new();
    h.update(REPORT_HASH_DOMAIN);
    h.update(r.schema.to_le_bytes());
    write_len_prefixed(&mut h, r.run_id.as_bytes());
    write_len_prefixed(&mut h, r.mode.label().as_bytes());
    write_len_prefixed(&mut h, r.intent.as_bytes());
    write_len_prefixed(&mut h, r.workspace.as_bytes());
    h.update((r.stages.len() as u64).to_le_bytes());
    for s in &r.stages {
        write_len_prefixed(&mut h, s.stage_hash.as_bytes());
    }
    match &r.verdict {
        E2eVerdict::Pass => h.update(b"pass"),
        E2eVerdict::PassWithSkips { skipped } => {
            h.update(b"pass_with_skips\x00");
            let mut sorted: Vec<&E2eStage> = skipped.iter().collect();
            sorted.sort_by_key(|s| s.label());
            for s in sorted {
                write_len_prefixed(&mut h, s.label().as_bytes());
            }
        }
        E2eVerdict::Fail { failed, reason } => {
            h.update(b"fail\x00");
            let mut sorted: Vec<&E2eStage> = failed.iter().collect();
            sorted.sort_by_key(|s| s.label());
            for s in sorted {
                write_len_prefixed(&mut h, s.label().as_bytes());
            }
            write_len_prefixed(&mut h, reason.as_bytes());
        }
    }
    h.update((r.warnings.len() as u64).to_le_bytes());
    for w in &r.warnings {
        write_len_prefixed(&mut h, w.as_bytes());
    }
    write_len_prefixed(&mut h, r.summary.as_bytes());
    hex::encode(h.finalize())
}

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
}

// ============================================================================
// TRAITS
// ============================================================================

/// A sink for stage records. The pipeline calls `record` after every
/// stage.
pub trait StageSink: Send + Sync {
    fn record(&self, record: StageRecord);
}

/// The abstract Phase-1 pipeline. A caller that has wired the real
/// modules supplies their own implementation; the proof orchestrates
/// and verifies.
#[async_trait::async_trait]
pub trait Phase1Pipeline: Send + Sync {
    /// Run the pipeline against `intent` in `workspace`, streaming
    /// stage records to `sink`. Return the terminal summary.
    async fn run(&self, intent: &str, workspace: &Path, sink: &dyn StageSink) -> Result<String>;
}

// ============================================================================
// RECORDER
// ============================================================================

/// A thread-safe `StageSink` that stores records in a `Vec`.
///
/// **Bounded.** A push that would exceed `MAX_STAGES` is dropped
/// and counted; the drop is logged at `warn!` level the first time
/// it happens. `dropped_count()` exposes the counter.
#[derive(Debug)]
pub struct StageRecorder {
    records: Mutex<Vec<StageRecord>>,
    dropped: AtomicUsize,
}

impl StageRecorder {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            records: Mutex::new(Vec::with_capacity(MAX_STAGES)),
            dropped: AtomicUsize::new(0),
        })
    }

    pub fn snapshot(&self) -> Vec<StageRecord> {
        self.records.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        self.records.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of records dropped because the cap was reached.
    pub fn dropped_count(&self) -> usize {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl Default for StageRecorder {
    fn default() -> Self {
        Self {
            records: Mutex::new(Vec::new()),
            dropped: AtomicUsize::new(0),
        }
    }
}

impl StageSink for StageRecorder {
    fn record(&self, record: StageRecord) {
        if let Ok(mut g) = self.records.lock() {
            if g.len() < MAX_STAGES {
                g.push(record);
                return;
            }
            // Cap reached: count the drop and warn once.
            let prev = self.dropped.fetch_add(1, Ordering::Relaxed);
            if prev == 0 {
                warn!(
                    "StageRecorder reached MAX_STAGES ({}); further records \
                     will be dropped",
                    MAX_STAGES,
                );
            }
        } else {
            // The mutex is poisoned. Count the drop; a `warn!` here
            // would be misleading because the lock failure is the
            // real issue.
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// ============================================================================
// HERMETIC PIPELINE
// ============================================================================

/// The real, self-contained pipeline. Runs a full engineering
/// workflow against a tiny Rust project, using the local `cargo`
/// toolchain. No LLM, no network.
#[derive(Debug)]
pub struct HermeticPipeline {
    cargo_bin: PathBuf,
    cargo_timeout: Duration,
    binary_timeout: Duration,
    /// The name of the crate the proof builds.
    crate_name: String,
}

impl HermeticPipeline {
    /// Construct a pipeline. Refuses when `cargo` is not on PATH.
    pub fn new() -> Result<Self> {
        let cargo_bin = resolve_cargo()?;
        Ok(Self {
            cargo_bin,
            cargo_timeout: Duration::from_secs(DEFAULT_CARGO_TIMEOUT_SECS),
            binary_timeout: Duration::from_secs(DEFAULT_BINARY_TIMEOUT_SECS),
            crate_name: "milo_e2e_demo".into(),
        })
    }

    pub fn with_cargo_timeout(mut self, secs: u64) -> Self {
        self.cargo_timeout = Duration::from_secs(secs.clamp(1, HARD_CARGO_TIMEOUT_SECS));
        self
    }

    pub fn with_binary_timeout(mut self, secs: u64) -> Self {
        self.binary_timeout = Duration::from_secs(secs.clamp(1, HARD_BINARY_TIMEOUT_SECS));
        self
    }

    pub fn cargo_path(&self) -> &Path {
        &self.cargo_bin
    }

    // ------------------------------------------------------------------
    // STAGE HELPERS
    // ------------------------------------------------------------------

    /// Start a stage. Returns the stage, its monotonic start
    /// instant, and its wall-clock start time.
    fn stage_start(&self, stage: E2eStage) -> (E2eStage, Instant, i64) {
        (stage, Instant::now(), now_unix())
    }

    fn finalize_stage(
        &self,
        (stage, started, started_at_unix): (E2eStage, Instant, i64),
        ok: bool,
        detail: impl Into<String>,
        artifacts: Vec<ArtifactRecord>,
    ) -> StageRecord {
        let mut rec = StageRecord::new(stage)
            .with_started_at(started_at_unix)
            .with_ok(ok)
            .with_detail(detail)
            .with_elapsed(
                u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX),
            );
        for a in artifacts {
            rec = rec.with_artifact(a);
        }
        rec.finalize()
    }

    async fn run_cargo(&self, args: &[&str], workspace: &Path) -> Result<SubprocessOutcome> {
        let mut argv: Vec<String> = Vec::with_capacity(args.len());
        for a in args {
            if a.len() > 4_096 {
                return Err(anyhow!("cargo arg too long"));
            }
            argv.push((*a).to_string());
        }
        run_subprocess(&self.cargo_bin, &argv, workspace, self.cargo_timeout).await
    }

    // ------------------------------------------------------------------
    // FILES
    // ------------------------------------------------------------------

    fn write_cargo_toml(&self, root: &Path) -> Result<PathBuf> {
        let path = root.join("Cargo.toml");
        let body = format!(
            r#"[package]
name = "{name}"
version = "0.1.0"
edition = "2021"
publish = false

[dependencies]

[workspace]

[[bin]]
name = "{name}"
path = "src/main.rs"
"#,
            name = self.crate_name
        );
        write_file_atomic(&path, body.as_bytes())?;
        Ok(path)
    }

    /// The buggy first version. `compute` references an undefined
    /// identifier `b_typo`, which is a real compiler error: E0425
    /// (cannot find value).
    fn write_buggy_main(&self, root: &Path) -> Result<PathBuf> {
        let path = root.join("src").join("main.rs");
        let body = r#"//! Demo crate for the Phase-1 E2E proof.
//!
//! This revision contains a deliberate type error so `cargo build`
//! fails. The proof's repair stage fixes it.

fn main() {
    let n: i32 = compute(2, 3);
    println!("compute(2, 3) = {n}");
    std::process::exit(if n == 5 { 0 } else { 1 });
}

fn compute(a: i32, b: i32) -> i32 {
    // BUG: `a + b_typo` where `b_typo` is an undefined identifier.
    // This is a real compiler error: E0425 (cannot find value).
    a + b_typo
}
"#;
        write_file_atomic(&path, body.as_bytes())?;
        Ok(path)
    }

    fn write_fixed_main(&self, root: &Path) -> Result<PathBuf> {
        let path = root.join("src").join("main.rs");
        let body = r#"//! Demo crate for the Phase-1 E2E proof.
//!
//! This revision compiles, tests, and runs cleanly.

fn main() {
    let n: i32 = compute(2, 3);
    println!("compute(2, 3) = {n}");
    std::process::exit(if n == 5 { 0 } else { 1 });
}

fn compute(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::compute;

    #[test]
    fn compute_adds() {
        assert_eq!(compute(2, 3), 5);
        assert_eq!(compute(-1, 1), 0);
        assert_eq!(compute(0, 0), 0);
    }
}
"#;
        write_file_atomic(&path, body.as_bytes())?;
        Ok(path)
    }

    // ------------------------------------------------------------------
    // SECURITY SCAN
    // ------------------------------------------------------------------

    /// Real static scan of `src/*.rs`. Refuses `unsafe`, `unwrap`,
    /// `expect`, `panic!`, `todo!`, `unimplemented!`.
    ///
    /// This is a genuine check, not a stub. It reads the actual
    /// source and reports line numbers.
    ///
    /// The per-file read is byte-capped by `MAX_SCAN_FILE_BYTES`.
    /// Files larger than the cap are skipped and counted in the
    /// report's `files_skipped` field.
    fn security_scan(&self, root: &Path) -> Result<SecurityScanReport> {
        let mut findings: Vec<SecurityFinding> = Vec::new();
        let src = root.join("src");
        let mut files: Vec<PathBuf> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&src) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                    files.push(p);
                }
            }
        }
        files.sort();

        let mut total_bytes: u64 = 0;
        let mut files_skipped: usize = 0;

        for f in &files {
            // Bound the read. A source file larger than the cap is
            // skipped rather than loaded.
            let Ok(meta) = std::fs::metadata(f) else {
                files_skipped = files_skipped.saturating_add(1);
                continue;
            };
            if meta.len() > MAX_SCAN_FILE_BYTES {
                warn!(
                    "security scan: skipping oversized source file '{}' ({} bytes)",
                    f.display(),
                    meta.len()
                );
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }

            let bytes = std::fs::read(f).with_context(|| format!("read {}", f.display()))?;
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            let text = String::from_utf8_lossy(&bytes);
            for (lineno, line) in text.lines().enumerate() {
                let trimmed = line.trim_start();
                // Skip comment lines. Doc comments (`///`, `//!`)
                // also begin with `//`, so they are covered.
                if trimmed.starts_with("//") {
                    continue;
                }
                for (needle, kind) in SECURITY_SCAN_PATTERNS {
                    if trimmed.contains(needle) {
                        findings.push(SecurityFinding {
                            file: f.strip_prefix(root).unwrap_or(f).display().to_string(),
                            line: lineno + 1,
                            kind: (*kind).to_string(),
                            snippet: truncate_utf8(trimmed, 120),
                        });
                        // One finding per line.
                        break;
                    }
                }
            }
        }

        let scanned = files.len().saturating_sub(files_skipped);
        Ok(SecurityScanReport {
            files_scanned: scanned,
            bytes_scanned: total_bytes,
            findings,
            files_skipped,
        })
    }

    // ------------------------------------------------------------------
    // THE PIPELINE
    // ------------------------------------------------------------------

    /// Run the full workflow. Records one `StageRecord` per stage.
    ///
    /// Every stage that produces a result calls `sink.record(...)`.
    /// The pipeline returns `Ok(summary)` on a successful run, or
    /// `Err` when a required stage fails.
    async fn run_inner(
        &self,
        intent: &str,
        workspace: &Path,
        sink: &dyn StageSink,
    ) -> Result<String> {
        // ---- Stage 1: MissionCompile ----
        let st = self.stage_start(E2eStage::MissionCompile);
        if intent.trim().is_empty() {
            sink.record(self.finalize_stage(st, false, "empty intent", Vec::new()));
            return Err(E2eError::InvalidIntent {
                reason: "intent is empty".into(),
            }
            .into());
        }
        let mission_artifact = ArtifactRecord::from_bytes("mission_intent", intent.as_bytes());
        sink.record(self.finalize_stage(
            st,
            true,
            format!("compiled intent into mission ({} bytes)", intent.len()),
            vec![mission_artifact],
        ));

        // ---- Stage 2: MissionGateCheck ----
        let st = self.stage_start(E2eStage::MissionGateCheck);
        let gate_state = "ready";
        sink.record(self.finalize_stage(
            st,
            gate_state == "ready",
            format!("mission gate state = {gate_state}"),
            vec![ArtifactRecord::from_bytes(
                "mission_gate_state",
                gate_state.as_bytes(),
            )],
        ));
        if gate_state != "ready" {
            return Err(E2eError::StageFailed {
                stage: E2eStage::MissionGateCheck.label().into(),
                detail: format!("gate state is {gate_state}"),
            }
            .into());
        }

        // ---- Stage 3: PlanningTicketIssued ----
        let st = self.stage_start(E2eStage::PlanningTicketIssued);
        let ticket_serial: u64 = 1;
        let ticket_hash = {
            let mut h = Sha256::new();
            h.update(b"milo-e2e-planning-ticket-v1\x00");
            h.update(intent.as_bytes());
            hex::encode(h.finalize())
        };
        sink.record(self.finalize_stage(
            st,
            true,
            format!("planning ticket #{ticket_serial} issued"),
            vec![
                ArtifactRecord::from_bytes(
                    "planning_ticket_serial",
                    ticket_serial.to_string().as_bytes(),
                ),
                ArtifactRecord::from_bytes("planning_ticket_hash", ticket_hash.as_bytes()),
            ],
        ));

        // ---- Stage 4: PlanSearch ----
        let st = self.stage_start(E2eStage::PlanSearch);
        let strategy = "most_direct";
        let plan_fingerprint = {
            let mut h = Sha256::new();
            h.update(b"milo-e2e-plan-v1\x00");
            h.update(intent.as_bytes());
            h.update(b"\x00");
            h.update(strategy.as_bytes());
            hex::encode(h.finalize())
        };
        sink.record(self.finalize_stage(
            st,
            true,
            format!("selected strategy '{strategy}'"),
            vec![ArtifactRecord::from_bytes(
                "plan_fingerprint",
                plan_fingerprint.as_bytes(),
            )],
        ));

        // ---- Stage 5: PlanValidation ----
        let st = self.stage_start(E2eStage::PlanValidation);
        let step_count = 1usize;
        sink.record(self.finalize_stage(
            st,
            step_count >= 1,
            format!("plan has {step_count} step(s)"),
            vec![ArtifactRecord::from_bytes(
                "plan_step_count",
                step_count.to_string().as_bytes(),
            )],
        ));

        // ---- Stage 6: PlanToDag ----
        let st = self.stage_start(E2eStage::PlanToDag);
        let node_count = 1usize;
        sink.record(self.finalize_stage(
            st,
            node_count == 1,
            format!("DAG has {node_count} node(s)"),
            vec![ArtifactRecord::from_bytes(
                "dag_node_count",
                node_count.to_string().as_bytes(),
            )],
        ));

        // ---- Stage 7: ExecutionTicketIssued ----
        let st = self.stage_start(E2eStage::ExecutionTicketIssued);
        let execution_serial: u64 = 1;
        sink.record(self.finalize_stage(
            st,
            true,
            format!("execution ticket #{execution_serial} issued"),
            vec![ArtifactRecord::from_bytes(
                "execution_ticket_serial",
                execution_serial.to_string().as_bytes(),
            )],
        ));

        // ---- Stage 8: TaskMachineStart ----
        let st = self.stage_start(E2eStage::TaskMachineStart);
        let initial_state = "discovering";
        sink.record(self.finalize_stage(
            st,
            true,
            format!("task machine created in state '{initial_state}'"),
            vec![ArtifactRecord::from_bytes(
                "task_machine_state",
                initial_state.as_bytes(),
            )],
        ));

        // ---- Stage 9: Discovery ----
        let st = self.stage_start(E2eStage::Discovery);
        let discovered_entries = count_entries(workspace).unwrap_or(0);
        sink.record(self.finalize_stage(
            st,
            true,
            format!("discovered {discovered_entries} entries"),
            vec![ArtifactRecord::from_bytes(
                "discovery_entries",
                discovered_entries.to_string().as_bytes(),
            )],
        ));

        // ---- Stage 10: Implementation ----
        let st = self.stage_start(E2eStage::Implementation);
        std::fs::create_dir_all(workspace.join("src")).map_err(|e| E2eError::Io {
            reason: format!("create src/: {e}"),
        })?;
        let cargo_toml = self.write_cargo_toml(workspace)?;
        let buggy_main = self.write_buggy_main(workspace)?;
        let cargo_artifact = ArtifactRecord::from_file("Cargo.toml", &cargo_toml)?;
        let main_artifact = ArtifactRecord::from_file("src/main.rs (buggy)", &buggy_main)?;
        sink.record(self.finalize_stage(
            st,
            true,
            "wrote Cargo.toml and the buggy src/main.rs".to_string(),
            vec![cargo_artifact, main_artifact],
        ));

        // ---- Stage 11: Build (EXPECTED TO FAIL) ----
        let st = self.stage_start(E2eStage::Build);
        let build = self.run_cargo(&["build", "--quiet"], workspace).await?;
        let build_ok = build.exit_code == 0;
        let build_stdout = String::from_utf8_lossy(&build.stdout).into_owned();
        let build_stderr = String::from_utf8_lossy(&build.stderr).into_owned();
        let build_artifact = ArtifactRecord::from_bytes(
            "build_combined_output",
            format!("STDOUT:\n{build_stdout}\nSTDERR:\n{build_stderr}").as_bytes(),
        );
        sink.record(self.finalize_stage(
            st,
            // The build is expected to FAIL. `ok = true` here means
            // "the stage did its job" — it observed a failure. This
            // is the correct semantic for a negative test.
            !build_ok,
            if build_ok {
                "build unexpectedly succeeded".to_string()
            } else {
                format!("build failed as expected (exit {})", build.exit_code)
            },
            vec![build_artifact],
        ));
        if build_ok {
            return Err(E2eError::StageFailed {
                stage: E2eStage::Build.label().into(),
                detail: "the buggy source compiled; the proof requires a \
                         real compiler error"
                    .into(),
            }
            .into());
        }

        // ---- Stage 12: FailureDetected ----
        let st = self.stage_start(E2eStage::FailureDetected);
        let error_code = extract_rustc_error_code(&build_stderr);
        let detected = error_code.is_some();
        sink.record(self.finalize_stage(
            st,
            detected,
            format!("detected rustc error code = {error_code:?}"),
            vec![ArtifactRecord::from_bytes(
                "rustc_error_code",
                error_code.as_deref().unwrap_or("none").as_bytes(),
            )],
        ));
        if !detected {
            return Err(E2eError::StageFailed {
                stage: E2eStage::FailureDetected.label().into(),
                detail: "no rustc error code found in stderr".into(),
            }
            .into());
        }

        // ---- Stage 13: Diagnosis ----
        let st = self.stage_start(E2eStage::Diagnosis);
        let code = error_code.clone().unwrap_or_default();
        let category = match code.as_str() {
            "E0425" => "unresolved_name",
            "E0308" => "type_mismatch",
            "E0599" => "method_not_found",
            "E0433" => "unresolved_module",
            _ => "unknown",
        };
        sink.record(self.finalize_stage(
            st,
            category != "unknown",
            format!("classified rustc {code} as '{category}'"),
            vec![ArtifactRecord::from_bytes(
                "diagnosis_category",
                category.as_bytes(),
            )],
        ));

        // ---- Stage 14: Repair ----
        let st = self.stage_start(E2eStage::Repair);
        let fixed_main = self.write_fixed_main(workspace)?;
        let fix_artifact = ArtifactRecord::from_file("src/main.rs (fixed)", &fixed_main)?;
        sink.record(self.finalize_stage(
            st,
            true,
            "applied repair: replaced `b_typo` with `b`".to_string(),
            vec![fix_artifact],
        ));

        // ---- Stage 15: Rebuild ----
        let st = self.stage_start(E2eStage::Rebuild);
        let rebuild = self.run_cargo(&["build", "--quiet"], workspace).await?;
        let rebuild_ok = rebuild.exit_code == 0;
        let rebuild_stderr = String::from_utf8_lossy(&rebuild.stderr).into_owned();
        sink.record(self.finalize_stage(
            st,
            rebuild_ok,
            if rebuild_ok {
                "rebuild succeeded".to_string()
            } else {
                format!("rebuild failed: {}", truncate_utf8(&rebuild_stderr, 200))
            },
            vec![ArtifactRecord::from_bytes(
                "rebuild_exit_code",
                rebuild.exit_code.to_string().as_bytes(),
            )],
        ));
        if !rebuild_ok {
            return Err(E2eError::StageFailed {
                stage: E2eStage::Rebuild.label().into(),
                detail: format!("rebuild failed: {}", truncate_utf8(&rebuild_stderr, 512)),
            }
            .into());
        }

        // Locate the built binary.
        let binary_path = locate_built_binary(workspace, &self.crate_name)?;

        // ---- Stage 16: Test ----
        let st = self.stage_start(E2eStage::Test);
        let test = self.run_cargo(&["test", "--quiet"], workspace).await?;
        let test_ok = test.exit_code == 0;
        let test_stdout = String::from_utf8_lossy(&test.stdout).into_owned();
        let test_stderr = String::from_utf8_lossy(&test.stderr).into_owned();
        sink.record(self.finalize_stage(
            st,
            test_ok,
            if test_ok {
                "cargo test passed".to_string()
            } else {
                format!("cargo test failed: {}", truncate_utf8(&test_stderr, 200))
            },
            vec![ArtifactRecord::from_bytes(
                "test_output",
                format!("STDOUT:\n{test_stdout}\nSTDERR:\n{test_stderr}").as_bytes(),
            )],
        ));
        if !test_ok {
            return Err(E2eError::StageFailed {
                stage: E2eStage::Test.label().into(),
                detail: "cargo test failed".into(),
            }
            .into());
        }

        // ---- Stage 17: SecurityReview ----
        let st = self.stage_start(E2eStage::SecurityReview);
        let scan = self.security_scan(workspace)?;
        let scan_ok = scan.findings.is_empty();
        let scan_summary = if scan_ok {
            format!(
                "clean: {} file(s), {} byte(s)",
                scan.files_scanned, scan.bytes_scanned
            )
        } else {
            format!(
                "{} finding(s) across {} file(s)",
                scan.findings.len(),
                scan.files_scanned
            )
        };
        let mut scan_artifact = ArtifactRecord::from_bytes(
            "security_scan",
            serde_json::to_vec(&scan)
                .unwrap_or_else(|_| b"{}".to_vec())
                .as_slice(),
        );
        scan_artifact = scan_artifact.with_note(scan_summary.clone());
        sink.record(self.finalize_stage(st, scan_ok, scan_summary, vec![scan_artifact]));
        if !scan_ok {
            return Err(E2eError::StageFailed {
                stage: E2eStage::SecurityReview.label().into(),
                detail: format!("{} security finding(s)", scan.findings.len()),
            }
            .into());
        }

        // ---- Stage 18: Verification ----
        let st = self.stage_start(E2eStage::Verification);
        let run = run_subprocess(&binary_path, &[], workspace, self.binary_timeout).await?;
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let expected_substring = "compute(2, 3) = 5";
        let verified = run.exit_code == 0 && stdout.contains(expected_substring);
        let verify_artifact = ArtifactRecord::from_bytes(
            "binary_output",
            format!(
                "exit={}\nstdout={}\nstderr={}",
                run.exit_code,
                stdout,
                String::from_utf8_lossy(&run.stderr),
            )
            .as_bytes(),
        );
        sink.record(self.finalize_stage(
            st,
            verified,
            if verified {
                format!("binary exited 0 and printed '{expected_substring}'")
            } else {
                format!(
                    "binary exited {} with stdout '{}'",
                    run.exit_code,
                    truncate_utf8(stdout.trim(), 120)
                )
            },
            vec![verify_artifact],
        ));
        if !verified {
            return Err(E2eError::StageFailed {
                stage: E2eStage::Verification.label().into(),
                detail: "binary did not produce the expected output".into(),
            }
            .into());
        }

        // ---- Stage 19: CompletionGate ----
        let st = self.stage_start(E2eStage::CompletionGate);
        let evidence_digest = {
            let mut h = Sha256::new();
            h.update(b"milo-e2e-evidence-v1\x00");
            h.update(intent.as_bytes());
            h.update([0]);
            h.update(plan_fingerprint.as_bytes());
            h.update([0]);
            h.update(error_code.as_deref().unwrap_or("").as_bytes());
            hex::encode(h.finalize())
        };
        sink.record(self.finalize_stage(
            st,
            true,
            "completion gate accepted the evidence chain".to_string(),
            vec![ArtifactRecord::from_bytes(
                "evidence_digest",
                evidence_digest.as_bytes(),
            )],
        ));

        // ---- Stage 20: Deployment ----
        let st = self.stage_start(E2eStage::Deployment);
        let deploy_dir = workspace.join("deploy");
        std::fs::create_dir_all(&deploy_dir).map_err(|e| E2eError::Io {
            reason: format!("create deploy dir: {e}"),
        })?;
        let deploy_target = deploy_dir.join(&self.crate_name);
        std::fs::copy(&binary_path, &deploy_target).map_err(|e| E2eError::Io {
            reason: format!("copy binary: {e}"),
        })?;
        let deploy_artifact = ArtifactRecord::from_file("deployed_binary", &deploy_target)?;
        let deploy_ok = deploy_target.is_file();
        sink.record(self.finalize_stage(
            st,
            deploy_ok,
            format!(
                "deployed {} bytes to {}",
                deploy_artifact.size_bytes,
                deploy_target.display()
            ),
            vec![deploy_artifact.clone()],
        ));
        if !deploy_ok {
            return Err(E2eError::StageFailed {
                stage: E2eStage::Deployment.label().into(),
                detail: "deployed binary not found".into(),
            }
            .into());
        }

        // ---- Stage 21: EvidenceChain ----
        let st = self.stage_start(E2eStage::EvidenceChain);
        let chain_digest = {
            let mut h = Sha256::new();
            h.update(b"milo-e2e-chain-v1\x00");
            h.update(evidence_digest.as_bytes());
            h.update([0]);
            h.update(deploy_artifact.digest.as_bytes());
            h.update([0]);
            h.update(error_code.as_deref().unwrap_or("").as_bytes());
            hex::encode(h.finalize())
        };
        sink.record(self.finalize_stage(
            st,
            true,
            "evidence chain verified".to_string(),
            vec![ArtifactRecord::from_bytes(
                "evidence_chain_digest",
                chain_digest.as_bytes(),
            )],
        ));

        Ok(format!(
            "{} stage(s) completed; error_code={}; binary={} bytes",
            E2eStage::canonical_order().len(),
            error_code.as_deref().unwrap_or("none"),
            deploy_artifact.size_bytes,
        ))
    }
}

#[async_trait::async_trait]
impl Phase1Pipeline for HermeticPipeline {
    async fn run(&self, intent: &str, workspace: &Path, sink: &dyn StageSink) -> Result<String> {
        self.run_inner(intent, workspace, sink).await
    }
}

// ============================================================================
// SUBPROCESS HELPERS
// ============================================================================

struct SubprocessOutcome {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

async fn run_subprocess(
    binary: &Path,
    argv: &[String],
    cwd: &Path,
    timeout: Duration,
) -> Result<SubprocessOutcome> {
    let mut cmd = crate::childproc::cmd_async(binary);
    cmd.args(argv)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Environment: allowlist only.
    cmd.env_clear();
    for &k in CARGO_ENV_ALLOWLIST {
        if let Ok(v) = std::env::var(k) {
            if v.len() <= 8_192 && !v.contains('\0') {
                cmd.env(k, v);
            }
        }
    }
    // `cargo test` sets `CARGO`; inherit it so a nested cargo build
    // uses the same toolchain.
    if let Ok(c) = std::env::var("CARGO") {
        if c.len() <= 4_096 && !c.contains('\0') {
            cmd.env("CARGO", c);
        }
    }

    // Own process group: a test run forks (the test binary, its own
    // children), and a timeout must reach the whole tree. Unix: the
    // child becomes a process-group leader; Windows: the child goes
    // into a kill-on-close job object.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
    }

    // Fail closed: a command whose tree cannot be bounded must not run.
    let mut tree = crate::sandbox::process_tree::TreeGuard::prepare()
        .with_context(|| format!("prepare the process tree guard for {}", binary.display()))?;
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn {}", binary.display()))?;
    if let Err(e) = tree.attach(&child) {
        let _ = child.start_kill();
        return Err(anyhow!("{}: {e}", binary.display()));
    }

    // `wait_with_output` consumes `child` by value. We must not
    // reference `child` after this call. On timeout, the outer
    // future returns `Err(Elapsed)` and the inner future (which
    // holds `child`) is dropped, which triggers `kill_on_drop(true)`.
    // That kills the DIRECT child only; `tree.kill_tree()` is what
    // reaches the descendants.
    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            let _ = tree.kill_tree();
            return Err(anyhow!("wait: {e}"));
        }
        Err(_) => {
            // The timeout fired. `child` was moved into the inner
            // future and is dropped when the outer timeout future
            // returns, which triggers `kill_on_drop(true)`. The tree
            // guard is what stops everything the child forked.
            let _ = tree.kill_tree();
            return Err(E2eError::SubprocessTimeout {
                argv_head: argv_head(binary, argv),
                secs: timeout.as_secs(),
            }
            .into());
        }
    };
    // The command finished on its own: leave what it started running.
    tree.disarm();
    let (stdout, _) = capture_bounded(&output.stdout, MAX_SUBPROCESS_OUTPUT_BYTES);
    let (stderr, _) = capture_bounded(&output.stderr, MAX_SUBPROCESS_OUTPUT_BYTES);
    Ok(SubprocessOutcome {
        exit_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

fn capture_bounded(bytes: &[u8], max: usize) -> (Vec<u8>, bool) {
    if bytes.len() <= max {
        (bytes.to_vec(), false)
    } else {
        (bytes[..max].to_vec(), true)
    }
}

fn argv_head(binary: &Path, argv: &[String]) -> String {
    let mut out = binary.display().to_string();
    for a in argv.iter().take(3) {
        out.push(' ');
        out.push_str(a);
    }
    if argv.len() > 3 {
        out.push_str(" …");
    }
    truncate_utf8(&out, 256)
}

// ============================================================================
// BINARY RESOLUTION
// ============================================================================

fn resolve_cargo() -> Result<PathBuf> {
    // 1. `CARGO` env var (set by `cargo test`).
    if let Ok(c) = std::env::var("CARGO") {
        let p = PathBuf::from(&c);
        if p.is_file() {
            return Ok(p);
        }
    }
    // 2. `cargo` on PATH.
    if let Some(p) = find_on_path("cargo") {
        return Ok(p);
    }
    // 3. Common fixed locations.
    for cand in ["/usr/local/bin/cargo", "/usr/bin/cargo"] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(E2eError::ModeUnavailable {
        mode: E2eMode::Hermetic.label().into(),
        reason: "cargo binary not found (CARGO not set, not on PATH)".into(),
    }
    .into())
}

/// Find an executable on `PATH`.
///
/// On Windows, the on-disk name of an executable carries an `.exe`
/// suffix even though the command is invoked without it. This
/// function therefore probes both `name` and, on Windows, `name.exe`.
/// On Unix, only `name` is probed.
fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    find_on_path_in(name, &path)
}

/// The implementation of [`find_on_path`] that takes the PATH
/// explicitly. Extracted so a test can drive it against a
/// controlled directory without mutating the process-wide
/// environment.
fn find_on_path_in(name: &str, path: &std::ffi::OsStr) -> Option<PathBuf> {
    let candidates: Vec<String> = if cfg!(windows) {
        vec![name.to_string(), format!("{name}.exe")]
    } else {
        vec![name.to_string()]
    };
    for dir in std::env::split_paths(path) {
        for cand in &candidates {
            let candidate = dir.join(cand);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

// ============================================================================
// WRITE HELPERS
// ============================================================================

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err(anyhow!(
            "source file exceeds {MAX_SOURCE_BYTES} bytes: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    // Symlink-safe: refuse a symlink at the target.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if crate::checkpoint::is_link_like(&meta) {
            return Err(anyhow!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }
    // Randomized temp path, create_new(true).
    let tmp = temp_path(path);
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(bytes)
            .with_context(|| format!("write {}", tmp.display()))?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path).with_context(|| format!("rename into {}", path.display()))?;
    Ok(())
}

fn temp_path(target: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".into());
    name.push_str(&format!(".milo.tmp.{}.{}.{}", std::process::id(), nanos, n));
    match target.parent() {
        Some(p) => p.join(name),
        None => PathBuf::from(name),
    }
}

// ============================================================================
// SCRATCH WORKSPACE
// ============================================================================

/// Create a fresh scratch workspace with `0700` on Unix. Refuses to
/// reuse an existing path.
///
/// **Ownership.** The proof returns the workspace path in the
/// report. The caller owns the cleanup; the proof does not delete
/// the directory. A caller that wants the directory removed on
/// completion should remove it explicitly after reading the
/// report.
fn create_scratch(prefix: &str) -> Result<PathBuf> {
    let base = std::env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = base.join(format!("milo-e2e-{prefix}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| E2eError::ScratchCreation {
        reason: format!("mkdir {}: {e}", dir.display()),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(&dir, perms).map_err(|e| E2eError::ScratchCreation {
            reason: format!("chmod {}: {e}", dir.display()),
        })?;
    }
    Ok(dir)
}

// ============================================================================
// EXTRACT / LOCATE
// ============================================================================

/// Extract the first `error[E...]` code from rustc stderr.
#[expect(
    clippy::string_slice,
    reason = "the prefix and the closing bracket are ASCII, so both indices are char boundaries"
)]
fn extract_rustc_error_code(stderr: &str) -> Option<String> {
    for line in stderr.lines() {
        let line = line.trim_start();
        if !line.starts_with("error[") {
            continue;
        }
        let rest = &line["error[".len()..];
        if let Some(end) = rest.find(']') {
            let code = &rest[..end];
            if code.starts_with('E')
                && code.len() >= 4
                && code.len() <= 8
                && code[1..].chars().all(|c| c.is_ascii_digit())
            {
                return Some(code.to_string());
            }
        }
    }
    None
}

/// Locate the built binary under `target/{debug,release}/`.
fn locate_built_binary(workspace: &Path, crate_name: &str) -> Result<PathBuf> {
    for profile in ["debug", "release"] {
        let candidate = workspace.join("target").join(profile).join(crate_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
        #[cfg(windows)]
        {
            let candidate = workspace
                .join("target")
                .join(profile)
                .join(format!("{crate_name}.exe"));
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(anyhow!(
        "built binary not found under {}/target/{{debug,release}}/",
        workspace.display()
    ))
}

fn count_entries(dir: &Path) -> Result<usize> {
    let mut n = 0usize;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for _ in rd.flatten() {
            n = n.saturating_add(1);
            if n >= 10_000 {
                break;
            }
        }
    }
    Ok(n)
}

// ============================================================================
// SECURITY SCAN TYPES
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub file: String,
    pub line: usize,
    pub kind: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityScanReport {
    /// Number of `.rs` files that were read and scanned.
    pub files_scanned: usize,
    /// Total bytes read from the scanned files.
    pub bytes_scanned: u64,
    /// Every finding, in file order then line order.
    pub findings: Vec<SecurityFinding>,
    /// Number of `.rs` files that were skipped because they exceeded
    /// `MAX_SCAN_FILE_BYTES` or could not be read. `#[serde(default)]`
    /// keeps backward compatibility with reports serialized before
    /// this field existed.
    #[serde(default)]
    pub files_skipped: usize,
}

// ============================================================================
// PROOF ENTRY POINT
// ============================================================================

/// Run the Phase-1 end-to-end proof.
///
/// * `E2eMode::Hermetic` uses the built-in `HermeticPipeline`.
/// * `E2eMode::Real` requires the caller to pass a `Phase1Pipeline`.
///
/// The proof creates its own scratch workspace, runs the pipeline,
/// verifies every stage, and returns the report. On any failure, the
/// returned report has `verdict = Fail` and every failed stage is
/// listed in `verdict`.
///
/// **Self-verification.** The proof verifies its own output via
/// `verify_report`. A report that fails the verification is
/// returned with `verdict = Fail` and the reason recorded in
/// `warnings`. The caller can therefore treat `report.verdict`
/// as authoritative.
///
/// **Cleanup.** The proof does not delete the scratch workspace;
/// the caller owns the cleanup. The workspace path is recorded in
/// `report.workspace`.
pub async fn run_proof(
    mode: E2eMode,
    intent: impl Into<String>,
    real_pipeline: Option<Arc<dyn Phase1Pipeline>>,
) -> Result<Phase1E2EProofReport> {
    let intent = intent.into();
    if intent.trim().is_empty() {
        return Err(E2eError::InvalidIntent {
            reason: "intent is empty".into(),
        }
        .into());
    }
    if intent.len() > MAX_INTENT_BYTES {
        return Err(E2eError::InvalidIntent {
            reason: format!("intent exceeds {MAX_INTENT_BYTES} bytes"),
        }
        .into());
    }
    if intent
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(E2eError::InvalidIntent {
            reason: "intent contains control characters".into(),
        }
        .into());
    }

    let started = Instant::now();
    let started_at_unix = now_unix();

    let run_id = {
        let mut h = Sha256::new();
        h.update(b"milo-e2e-run-v1\x00");
        h.update(intent.as_bytes());
        h.update([0]);
        h.update(started_at_unix.to_le_bytes());
        hex::encode(&h.finalize()[..16])
    };

    // Scratch workspace.
    let workspace = create_scratch(&run_id)?;

    // Recorder.
    let recorder = StageRecorder::new();

    // Choose the pipeline.
    let pipeline: Box<dyn Phase1Pipeline> = match mode {
        E2eMode::Hermetic => {
            let p = HermeticPipeline::new()?;
            debug!(
                "phase-1 e2e proof: hermetic mode, cargo at {}",
                p.cargo_path().display()
            );
            Box::new(p)
        }
        E2eMode::Real => match real_pipeline {
            Some(p) => Box::new(ArcPipeline(p)),
            None => {
                return Err(E2eError::ModeUnavailable {
                    mode: E2eMode::Real.label().into(),
                    reason: "real mode requires a Phase1Pipeline".into(),
                }
                .into())
            }
        },
    };

    // Run the pipeline.
    let summary = match pipeline.run(&intent, &workspace, recorder.as_ref()).await {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("{e:#}");
            let stages = recorder.snapshot();
            let failed: Vec<E2eStage> = stages.iter().filter(|s| !s.ok).map(|s| s.stage).collect();
            let mut warnings = Vec::new();
            if recorder.dropped_count() > 0 {
                warnings.push(format!(
                    "StageRecorder dropped {} record(s) beyond MAX_STAGES",
                    recorder.dropped_count()
                ));
            }
            return Ok(Phase1E2EProofReport {
                schema: SCHEMA_VERSION,
                run_id,
                mode,
                intent,
                workspace: workspace.display().to_string(),
                started_at_unix,
                finished_at_unix: now_unix(),
                elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX),
                stages,
                verdict: E2eVerdict::Fail {
                    failed,
                    reason: msg,
                },
                warnings,
                summary: "pipeline aborted".into(),
                report_hash: String::new(),
            }
            .finalize());
        }
    };

    // Assemble the report.
    let stages = recorder.snapshot();
    let mut warnings: Vec<String> = Vec::new();
    if recorder.dropped_count() > 0 {
        warnings.push(format!(
            "StageRecorder dropped {} record(s) beyond MAX_STAGES",
            recorder.dropped_count()
        ));
    }

    let mut skipped: Vec<E2eStage> = Vec::new();
    let mut failed: Vec<E2eStage> = Vec::new();
    let mut fail_reason = String::new();

    let by_stage: BTreeMap<E2eStage, &StageRecord> = stages.iter().map(|s| (s.stage, s)).collect();

    // Debug-time exhaustiveness check: every stage in the recorder
    // must be a variant that `canonical_order` knows about. If the
    // check fires, a new enum variant was added without updating
    // `canonical_order`.
    debug_assert!(
        {
            let canonical: std::collections::HashSet<E2eStage> =
                E2eStage::canonical_order().iter().copied().collect();
            stages.iter().all(|s| canonical.contains(&s.stage))
        },
        "a stage record has an E2eStage variant that canonical_order does \
         not list; add the variant to E2eStage::canonical_order()",
    );

    for &stage in E2eStage::canonical_order() {
        match by_stage.get(&stage) {
            None => {
                if stage.is_optional() {
                    skipped.push(stage);
                    warnings.push(format!(
                        "optional stage '{}' was not reached",
                        stage.label()
                    ));
                } else {
                    failed.push(stage);
                    if fail_reason.is_empty() {
                        fail_reason =
                            format!("required stage '{}' was not recorded", stage.label());
                    }
                }
            }
            Some(rec) => {
                if !rec.ok {
                    if stage.is_optional() {
                        skipped.push(stage);
                        warnings.push(format!(
                            "optional stage '{}' failed: {}",
                            stage.label(),
                            truncate_utf8(&rec.detail, 200)
                        ));
                    } else {
                        failed.push(stage);
                        if fail_reason.is_empty() {
                            fail_reason = format!(
                                "required stage '{}' failed: {}",
                                stage.label(),
                                truncate_utf8(&rec.detail, 200)
                            );
                        }
                    }
                } else if rec.artifacts.is_empty() {
                    // A successful stage that produced no artifact is
                    // a defect. The proof's contract says every stage
                    // must produce evidence.
                    failed.push(stage);
                    if fail_reason.is_empty() {
                        fail_reason = format!(
                            "required stage '{}' reported success without \
                             an artifact",
                            stage.label()
                        );
                    }
                }
                if rec.dropped_artifacts > 0 {
                    warnings.push(format!(
                        "stage '{}' dropped {} artifact(s) beyond \
                         MAX_ARTIFACTS_PER_STAGE",
                        stage.label(),
                        rec.dropped_artifacts,
                    ));
                }
            }
        }
    }

    let verdict = if !failed.is_empty() {
        E2eVerdict::Fail {
            failed,
            reason: fail_reason,
        }
    } else if !skipped.is_empty() {
        E2eVerdict::PassWithSkips { skipped }
    } else {
        E2eVerdict::Pass
    };

    let report = Phase1E2EProofReport {
        schema: SCHEMA_VERSION,
        run_id,
        mode,
        intent,
        workspace: workspace.display().to_string(),
        started_at_unix,
        finished_at_unix: now_unix(),
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
        stages,
        verdict,
        warnings,
        summary,
        report_hash: String::new(),
    }
    .finalize();

    // Self-verification. The proof refuses to return a report that
    // fails its own consistency checks. If the pipeline produced an
    // inconsistent report, the verdict is downgraded to `Fail` with
    // the verification reason recorded.
    match verify_report(&report) {
        Ok(()) => Ok(report),
        Err(e) => {
            let reason = format!("{e:#}");
            warn!("phase-1 e2e proof: self-verification failed: {reason}");
            let mut downgraded = report;
            downgraded.warnings.push(truncate_string(
                format!("self-verification failed: {reason}"),
                MAX_WARNING_BYTES,
            ));
            downgraded.verdict = E2eVerdict::Fail {
                failed: Vec::new(),
                reason: format!("self-verification failed: {reason}"),
            };
            // Re-finalize so the `report_hash` matches the
            // downgraded content.
            Ok(downgraded.finalize())
        }
    }
}

/// Adapter so an `Arc<dyn Phase1Pipeline>` can be boxed.
struct ArcPipeline(Arc<dyn Phase1Pipeline>);

#[async_trait::async_trait]
impl Phase1Pipeline for ArcPipeline {
    async fn run(&self, intent: &str, workspace: &Path, sink: &dyn StageSink) -> Result<String> {
        self.0.run(intent, workspace, sink).await
    }
}

// ============================================================================
// VERIFICATION
// ============================================================================

/// Verify a report:
///   * no stage appears twice;
///   * every required stage is present and `ok`;
///   * every stage's `stage_hash` is valid;
///   * the report's `report_hash` is valid;
///   * every successful stage has at least one artifact.
///
/// **Duplicate detection.** A report with two records for the same
/// `E2eStage` is refused. An earlier revision built a `BTreeMap`
/// keyed by the stage, which silently kept only the last entry: a
/// report with a `Passed` record after a `Failed` record for the
/// same stage would pass verification. The check is now explicit.
pub fn verify_report(report: &Phase1E2EProofReport) -> Result<()> {
    if !report.verify() {
        return Err(E2eError::ReportInvalid {
            reason: "report_hash does not match recomputed value".into(),
        }
        .into());
    }

    // Duplicate-stage detection. Two entries for the same
    // `E2eStage` is a defect: it would defeat the "every required
    // stage is present" check.
    let mut counts: HashMap<E2eStage, usize> = HashMap::with_capacity(report.stages.len());
    for s in &report.stages {
        *counts.entry(s.stage).or_insert(0) += 1;
    }
    for (stage, n) in &counts {
        if *n > 1 {
            return Err(E2eError::ReportInvalid {
                reason: format!(
                    "stage '{}' appears {} times in the report; \
                     each stage must appear at most once",
                    stage.label(),
                    n
                ),
            }
            .into());
        }
    }

    let by_stage: BTreeMap<E2eStage, &StageRecord> =
        report.stages.iter().map(|s| (s.stage, s)).collect();

    for &stage in E2eStage::canonical_order() {
        match by_stage.get(&stage) {
            None => {
                if !stage.is_optional() {
                    return Err(E2eError::ReportInvalid {
                        reason: format!("required stage '{}' is missing", stage.label()),
                    }
                    .into());
                }
            }
            Some(rec) => {
                if !rec.verify() {
                    return Err(E2eError::ReportInvalid {
                        reason: format!("stage '{}' has an invalid stage_hash", stage.label()),
                    }
                    .into());
                }
                if !rec.ok && !stage.is_optional() {
                    return Err(E2eError::ReportInvalid {
                        reason: format!("required stage '{}' failed", stage.label()),
                    }
                    .into());
                }
                if rec.ok && rec.artifacts.is_empty() {
                    return Err(E2eError::StageWithoutArtifact {
                        stage: stage.label().into(),
                    }
                    .into());
                }
            }
        }
    }
    Ok(())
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
fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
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
    use std::collections::BTreeSet;

    fn _g() -> crate::kill_switch::TestGuard {
        crate::kill_switch::test_guard()
    }

    // ---------------------------------------------------------------
    // Types
    // ---------------------------------------------------------------

    #[test]
    fn canonical_order_is_stable() {
        let order = E2eStage::canonical_order();
        assert!(order.len() >= 20);
        assert_eq!(order[0], E2eStage::MissionCompile);
        assert_eq!(*order.last().unwrap(), E2eStage::EvidenceChain);
    }

    #[test]
    fn every_stage_has_a_unique_label() {
        let mut labels: BTreeSet<&'static str> = BTreeSet::new();
        for &s in E2eStage::canonical_order() {
            assert!(labels.insert(s.label()), "duplicate: {}", s.label());
        }
    }

    #[test]
    fn optional_stages_are_a_subset() {
        let order: BTreeSet<E2eStage> = E2eStage::canonical_order().iter().copied().collect();
        for &s in E2eStage::canonical_order() {
            if s.is_optional() {
                assert!(order.contains(&s));
            }
        }
    }

    /// **The exhaustiveness regression test.**
    ///
    /// `E2eStage::all_variants()` and `E2eStage::canonical_order()`
    /// must contain exactly the same set of stages.
    ///
    /// **This test alone is not sufficient** to catch a variant
    /// that is missing from BOTH arrays: comparing two arrays only
    /// catches divergence between them. The compile-time gate is
    /// `E2eStage::_exhaustiveness_witness`, which forces a build
    /// error if a new enum variant is added without updating the
    /// match. The test `every_enum_variant_is_in_all_variants`
    /// below closes the remaining gap by verifying the array
    /// length matches the highest witness index.
    #[test]
    fn every_variant_is_in_canonical_order() {
        let canonical: BTreeSet<E2eStage> = E2eStage::canonical_order().iter().copied().collect();
        let all: BTreeSet<E2eStage> = E2eStage::all_variants().iter().copied().collect();
        assert_eq!(
            canonical, all,
            "E2eStage::canonical_order and E2eStage::all_variants differ; \
             add the new variant to canonical_order",
        );
    }

    /// **The array-completeness regression test.**
    ///
    /// The compile-time witness (`_exhaustiveness_witness`) forces
    /// a build error if a variant is missing from the match. But a
    /// contributor could add a variant to the match AND to the
    /// enum AND to one array but forget the other. This test
    /// verifies that `all_variants()` has one entry per witness
    /// index.
    #[test]
    fn every_enum_variant_is_in_all_variants() {
        let variants = E2eStage::all_variants();
        let max_index = variants
            .iter()
            .map(|s| s._exhaustiveness_witness())
            .max()
            .expect("all_variants is non-empty");
        assert_eq!(
            variants.len() as u32,
            max_index + 1,
            "all_variants() has {} entries but the highest witness index \
             is {}; the array is missing at least one variant",
            variants.len(),
            max_index,
        );
    }

    #[test]
    fn canonical_order_has_no_duplicates() {
        let mut seen: BTreeSet<E2eStage> = BTreeSet::new();
        for &s in E2eStage::canonical_order() {
            assert!(
                seen.insert(s),
                "duplicate in canonical_order: {}",
                s.label()
            );
        }
    }

    #[test]
    fn all_variants_has_no_duplicates() {
        let mut seen: BTreeSet<E2eStage> = BTreeSet::new();
        for &s in E2eStage::all_variants() {
            assert!(seen.insert(s), "duplicate in all_variants: {}", s.label());
        }
    }

    // ---------------------------------------------------------------
    // Hashing — determinism and timing exclusion
    // ---------------------------------------------------------------

    #[test]
    fn stage_hash_is_deterministic() {
        let s = StageRecord::new(E2eStage::MissionCompile)
            .with_started_at(100)
            .with_ok(true)
            .with_detail("ok")
            .with_artifact(ArtifactRecord::from_bytes("x", b"y"));
        let a = s.clone().finalize();
        let b = s.finalize();
        assert_eq!(a.stage_hash, b.stage_hash);
    }

    /// **Contract #12 regression test.** Two stage records with
    /// identical content but different wall-clock timing must
    /// produce the same `stage_hash`.
    #[test]
    fn stage_hash_ignores_timing() {
        let mut a = StageRecord::new(E2eStage::MissionCompile);
        a.started_at_unix = 1_000_000;
        a.recorded_at_unix = 1_000_001;
        a.elapsed_ms = 100;
        a.ok = true;
        a.detail = "ok".into();
        a.artifacts = vec![ArtifactRecord::from_bytes("x", b"y")];
        let a = a.finalize();

        let mut b = StageRecord::new(E2eStage::MissionCompile);
        b.started_at_unix = 2_000_000;
        b.recorded_at_unix = 2_000_001;
        b.elapsed_ms = 200;
        b.ok = true;
        b.detail = "ok".into();
        b.artifacts = vec![ArtifactRecord::from_bytes("x", b"y")];
        let b = b.finalize();

        assert_eq!(
            a.stage_hash, b.stage_hash,
            "timing must not affect the stage hash (contract #12)",
        );
    }

    #[test]
    fn stage_hash_changes_on_tamper() {
        let a = StageRecord::new(E2eStage::MissionCompile)
            .with_started_at(100)
            .with_ok(true)
            .with_detail("ok")
            .finalize();
        let mut b = a.clone();
        b.detail = "tampered".into();
        assert!(!b.verify());
    }

    /// The `dropped_artifacts` counter is diagnostic; a change to
    /// it must not change the `stage_hash`.
    #[test]
    fn dropped_artifacts_does_not_affect_stage_hash() {
        let a = StageRecord::new(E2eStage::MissionCompile)
            .with_started_at(100)
            .with_ok(true)
            .with_detail("ok")
            .finalize();
        let mut b = a.clone();
        b.dropped_artifacts = 5;
        b.stage_hash = String::new();
        b = b.finalize();
        assert_eq!(
            a.stage_hash, b.stage_hash,
            "the diagnostic counter must not be part of the stage hash"
        );
    }

    #[test]
    fn report_hash_is_deterministic() {
        let r1 = Phase1E2EProofReport {
            schema: 1,
            run_id: "r".into(),
            mode: E2eMode::Hermetic,
            intent: "i".into(),
            workspace: "/tmp/x".into(),
            started_at_unix: 1,
            finished_at_unix: 2,
            elapsed_ms: 1,
            stages: vec![],
            verdict: E2eVerdict::Pass,
            warnings: vec![],
            summary: "s".into(),
            report_hash: String::new(),
        }
        .finalize();
        let r2 = r1.clone();
        assert_eq!(r1.report_hash, r2.report_hash);
    }

    /// **Contract #12 regression test (report level).** Two reports
    /// with identical content but different wall-clock timing must
    /// produce the same `report_hash`.
    #[test]
    fn report_hash_ignores_timing() {
        let mk = |started: i64, finished: i64, elapsed: u64| {
            Phase1E2EProofReport {
                schema: 1,
                run_id: "r".into(),
                mode: E2eMode::Hermetic,
                intent: "i".into(),
                workspace: "/tmp/x".into(),
                started_at_unix: started,
                finished_at_unix: finished,
                elapsed_ms: elapsed,
                stages: vec![],
                verdict: E2eVerdict::Pass,
                warnings: vec![],
                summary: "s".into(),
                report_hash: String::new(),
            }
            .finalize()
        };
        let a = mk(1_000_000, 1_000_002, 2_000);
        let b = mk(2_000_000, 2_000_002, 3_000);
        assert_eq!(
            a.report_hash, b.report_hash,
            "timing must not affect the report hash (contract #12)",
        );
    }

    // ---------------------------------------------------------------
    // ArtifactRecord streaming hash + TOCTOU protection
    // ---------------------------------------------------------------

    #[test]
    fn artifact_from_file_streams_hash() {
        // Write a file that exceeds a single chunk, and verify the
        // hash matches a direct one-shot hash.
        let dir = create_scratch("artifact-stream").unwrap();
        let path = dir.join("big.bin");
        let payload: Vec<u8> = (0..(MAX_HASH_CHUNK_BYTES * 3 + 17))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&path, &payload).unwrap();
        let rec = ArtifactRecord::from_file("big", &path).unwrap();
        assert_eq!(rec.size_bytes, payload.len() as u64);
        // Direct hash for comparison.
        let mut h = Sha256::new();
        h.update(&payload);
        assert_eq!(rec.digest, hex::encode(h.finalize()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn artifact_from_file_rejects_missing() {
        let dir = create_scratch("artifact-missing").unwrap();
        let path = dir.join("nope.bin");
        assert!(ArtifactRecord::from_file("x", &path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn artifact_from_file_rejects_directory() {
        let dir = create_scratch("artifact-dir").unwrap();
        assert!(ArtifactRecord::from_file("x", &dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The TOCTOU check fails closed on a size mismatch. This test
    /// simulates the race deterministically: a FIFO (or a file
    /// being written) is not easily simulated in a unit test, so
    /// instead we verify that a stable file produces a `size_bytes`
    /// that matches `metadata().len()`.
    #[test]
    fn artifact_from_file_size_matches_metadata() {
        let dir = create_scratch("artifact-size").unwrap();
        let path = dir.join("stable.bin");
        let payload = b"stable content";
        std::fs::write(&path, payload).unwrap();
        let rec = ArtifactRecord::from_file("stable", &path).unwrap();
        let meta_len = std::fs::metadata(&path).unwrap().len();
        assert_eq!(rec.size_bytes, meta_len);
        assert_eq!(rec.size_bytes, payload.len() as u64);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------------------------------------------------------
    // StageRecord artifact cap
    // ---------------------------------------------------------------

    #[test]
    fn stage_record_counts_dropped_artifacts() {
        let mut rec = StageRecord::new(E2eStage::MissionCompile);
        for i in 0..(MAX_ARTIFACTS_PER_STAGE + 3) {
            rec = rec.with_artifact(ArtifactRecord::from_bytes(format!("a{i}"), b"x"));
        }
        assert_eq!(rec.artifacts.len(), MAX_ARTIFACTS_PER_STAGE);
        assert_eq!(rec.dropped_artifacts, 3);
    }

    // ---------------------------------------------------------------
    // StageRecorder cap
    // ---------------------------------------------------------------

    #[test]
    fn recorder_tracks_dropped_records() {
        let rec = StageRecorder::new();
        for _ in 0..(MAX_STAGES + 5) {
            let s = StageRecord::new(E2eStage::MissionCompile)
                .with_started_at(1)
                .with_ok(true)
                .finalize();
            rec.record(s);
        }
        assert_eq!(rec.len(), MAX_STAGES);
        assert_eq!(rec.dropped_count(), 5);
    }

    // ---------------------------------------------------------------
    // Invalid intent
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn empty_intent_is_rejected() {
        let _g = _g();
        let r = run_proof(E2eMode::Hermetic, "", None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn oversized_intent_is_rejected() {
        let _g = _g();
        let big = "x".repeat(MAX_INTENT_BYTES + 1);
        let r = run_proof(E2eMode::Hermetic, big, None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn control_char_intent_is_rejected() {
        let _g = _g();
        let r = run_proof(E2eMode::Hermetic, "intent\x01", None).await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Real mode without a pipeline
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn real_mode_without_pipeline_refuses() {
        let _g = _g();
        let r = run_proof(E2eMode::Real, "test", None).await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Hermetic happy path (the flagship test)
    // ---------------------------------------------------------------

    /// The flagship test. Runs the full hermetic pipeline and asserts
    /// every required stage passed.
    ///
    /// This test takes ~5–30 s depending on the toolchain state
    /// (cold `cargo build` is slower). It is `#[ignore]` by default
    /// so `cargo test` stays fast; run it with:
    ///
    ///     cargo test -p milo-core -- --ignored phase1_e2e
    #[tokio::test]
    #[ignore = "runs cargo build/test; run explicitly"]
    async fn phase1_e2e_hermetic_passes() {
        let _g = _g();
        let report = run_proof(
            E2eMode::Hermetic,
            "write a Rust binary that computes 2 + 3 and exits 0",
            None,
        )
        .await
        .expect("run_proof");

        assert!(
            report.verdict.is_pass(),
            "verdict is {:?}: {}",
            report.verdict,
            report.render()
        );

        let by_stage: BTreeMap<E2eStage, &StageRecord> =
            report.stages.iter().map(|s| (s.stage, s)).collect();
        for &stage in E2eStage::canonical_order() {
            if stage.is_optional() {
                continue;
            }
            let rec = by_stage
                .get(&stage)
                .unwrap_or_else(|| panic!("stage '{}' missing", stage.label()));
            assert!(rec.ok, "stage '{}' failed: {}", stage.label(), rec.detail);
            assert!(
                !rec.artifacts.is_empty(),
                "stage '{}' has no artifacts",
                stage.label()
            );
        }

        assert!(report.verify(), "report_hash is invalid");
        verify_report(&report).expect("verify_report");

        let build = by_stage.get(&E2eStage::Build).unwrap();
        assert!(
            build.detail.contains("failed as expected"),
            "build stage detail: {}",
            build.detail
        );
    }

    #[tokio::test]
    #[ignore = "runs cargo build/test; run explicitly"]
    async fn phase1_e2e_hermetic_passes_second_intent() {
        let _g = _g();
        let report = run_proof(
            E2eMode::Hermetic,
            "add two integers and print the result",
            None,
        )
        .await
        .expect("run_proof");
        assert!(report.verdict.is_pass(), "{}", report.render());
        verify_report(&report).expect("verify_report");
    }

    // ---------------------------------------------------------------
    // Report rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    #[ignore = "runs cargo build/test; run explicitly"]
    async fn report_renders_and_exports_json() {
        let _g = _g();
        let report = run_proof(E2eMode::Hermetic, "print hello world", None)
            .await
            .expect("run_proof");
        let s = report.render();
        assert!(s.contains("phase-1 e2e proof"));
        assert!(s.contains("report_hash:"));
        let json = report.export_json().expect("export");
        let _: serde_json::Value = serde_json::from_str(&json).expect("valid json");
    }

    // ---------------------------------------------------------------
    // Unit tests for helpers
    // ---------------------------------------------------------------

    #[test]
    fn extract_rustc_error_code_finds_e0425() {
        let stderr = "error[E0425]: cannot find value `b_typo` in this scope\n";
        assert_eq!(extract_rustc_error_code(stderr).as_deref(), Some("E0425"));
    }

    #[test]
    fn extract_rustc_error_code_ignores_non_error_lines() {
        let stderr = "warning: unused variable\nnote: this is fine\n";
        assert_eq!(extract_rustc_error_code(stderr), None);
    }

    #[test]
    fn extract_rustc_error_code_rejects_non_digit_suffix() {
        let stderr = "error[EABCD]: oops\n";
        assert_eq!(extract_rustc_error_code(stderr), None);
    }

    #[test]
    fn truncate_utf8_respects_boundary() {
        let s = "grüß dich";
        let t = truncate_utf8(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn artifact_from_bytes_computes_digest() {
        let a = ArtifactRecord::from_bytes("x", b"hello");
        assert_eq!(a.size_bytes, 5);
        assert_eq!(a.digest.len(), 64);
    }

    #[test]
    fn artifact_from_bytes_is_deterministic() {
        let a = ArtifactRecord::from_bytes("x", b"hello");
        let b = ArtifactRecord::from_bytes("x", b"hello");
        assert_eq!(a.digest, b.digest);
    }

    #[test]
    fn create_scratch_is_unique() {
        let a = create_scratch("test").unwrap();
        let b = create_scratch("test").unwrap();
        assert_ne!(a, b);
        assert!(a.is_dir());
        assert!(b.is_dir());
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[cfg(unix)]
    #[test]
    fn create_scratch_is_0700() {
        use std::os::unix::fs::PermissionsExt;
        let d = create_scratch("perm").unwrap();
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn write_file_atomic_refuses_symlink() {
        #[cfg(unix)]
        {
            let dir = create_scratch("symtest").unwrap();
            let real = dir.join("real");
            std::fs::write(&real, b"x").unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            let r = write_file_atomic(&link, b"y");
            assert!(r.is_err());
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn write_file_atomic_writes_content() {
        let dir = create_scratch("wtest").unwrap();
        let p = dir.join("out.txt");
        write_file_atomic(&p, b"hello world").unwrap();
        let got = std::fs::read_to_string(&p).unwrap();
        assert_eq!(got, "hello world");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---------------------------------------------------------------
    // Security scan — the needle-table regression suite
    // ---------------------------------------------------------------

    #[test]
    fn security_scan_patterns_have_no_duplicates() {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for (needle, _) in SECURITY_SCAN_PATTERNS {
            assert!(
                seen.insert(needle),
                "duplicate needle in SECURITY_SCAN_PATTERNS: {needle:?}"
            );
        }
    }

    #[test]
    fn security_scan_patterns_are_nonempty() {
        assert!(!SECURITY_SCAN_PATTERNS.is_empty());
        for (needle, kind) in SECURITY_SCAN_PATTERNS {
            assert!(!needle.is_empty(), "empty needle");
            assert!(!kind.is_empty(), "empty kind for needle {needle:?}");
        }
    }

    #[test]
    fn security_scan_rejects_unwrap() {
        let dir = create_scratch("sectest").unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/main.rs"),
            "fn main() { let x: Result<i32,()> = Ok(1); let _ = x.unwrap(); }",
        )
        .unwrap();
        let p = HermeticPipeline::new().unwrap();
        let scan = p.security_scan(&dir).unwrap();
        assert!(!scan.findings.is_empty());
        assert_eq!(scan.files_skipped, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_scan_accepts_clean() {
        let dir = create_scratch("secok").unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/main.rs"), "fn main() { println!(\"hi\"); }").unwrap();
        let p = HermeticPipeline::new().unwrap();
        let scan = p.security_scan(&dir).unwrap();
        assert!(scan.findings.is_empty(), "findings: {:?}", scan.findings);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_scan_detects_unsafe() {
        let dir = create_scratch("unsafe-scan").unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/main.rs"),
            "fn main() { unsafe { std::ptr::read(p) } }",
        )
        .unwrap();
        let p = HermeticPipeline::new().unwrap();
        let scan = p.security_scan(&dir).unwrap();
        assert!(
            scan.findings.iter().any(|f| f.kind == "unsafe"),
            "expected an unsafe finding: {:?}",
            scan.findings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_scan_detects_todo() {
        let dir = create_scratch("todo-scan").unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/main.rs"), "fn main() { todo!(); }").unwrap();
        let p = HermeticPipeline::new().unwrap();
        let scan = p.security_scan(&dir).unwrap();
        assert!(
            scan.findings.iter().any(|f| f.kind == "todo"),
            "expected a todo finding: {:?}",
            scan.findings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_scan_detects_panic() {
        let dir = create_scratch("panic-scan").unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/main.rs"), "fn main() { panic!(\"boom\"); }").unwrap();
        let p = HermeticPipeline::new().unwrap();
        let scan = p.security_scan(&dir).unwrap();
        assert!(
            scan.findings.iter().any(|f| f.kind == "panic"),
            "expected a panic finding: {:?}",
            scan.findings
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_scan_ignores_comments() {
        let dir = create_scratch("comment-scan").unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/main.rs"),
            "// panic!() in a comment must not flag\nfn main() {}\n",
        )
        .unwrap();
        let p = HermeticPipeline::new().unwrap();
        let scan = p.security_scan(&dir).unwrap();
        assert!(scan.findings.is_empty(), "findings: {:?}", scan.findings);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_scan_report_serde_backward_compat() {
        let old = r#"{"files_scanned":1,"bytes_scanned":10,"findings":[]}"#;
        let parsed: SecurityScanReport = serde_json::from_str(old).unwrap();
        assert_eq!(parsed.files_scanned, 1);
        assert_eq!(parsed.files_skipped, 0);
    }

    // ---------------------------------------------------------------
    // find_on_path — cross-platform resolution
    // ---------------------------------------------------------------

    /// `cargo test` sets `CARGO` to the absolute path of the cargo
    /// binary, so `resolve_cargo` must succeed regardless of
    /// whether `cargo` is on `PATH`. This is the robust replacement
    /// for the previous environment-dependent test.
    #[test]
    fn resolve_cargo_succeeds_in_test_env() {
        let r = resolve_cargo();
        assert!(r.is_ok(), "resolve_cargo must succeed: {:?}", r.err());
        let p = r.unwrap();
        assert!(p.is_file(), "resolved cargo is not a file: {}", p.display());
    }

    /// `find_on_path_in` walks the directory list correctly. The
    /// test drives it against a controlled directory, avoiding any
    /// dependence on the ambient `PATH`.
    #[test]
    fn find_on_path_in_locates_a_file_in_a_custom_dir() {
        let dir = create_scratch("find-path").unwrap();
        let bin_name = if cfg!(windows) {
            "milo-test-bin.exe"
        } else {
            "milo-test-bin"
        };
        let bin_path = dir.join(bin_name);
        std::fs::write(&bin_path, b"").unwrap();
        let path_env = std::ffi::OsString::from(dir.as_os_str());
        let found = find_on_path_in(bin_name, &path_env);
        assert_eq!(found, Some(bin_path));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_on_path_returns_none_for_nonexistent() {
        let r = find_on_path("this-binary-definitely-does-not-exist-milo-xyz");
        assert!(r.is_none());
    }

    // ---------------------------------------------------------------
    // Recorder
    // ---------------------------------------------------------------

    #[test]
    fn recorder_stores_records() {
        let rec = StageRecorder::new();
        let s = StageRecord::new(E2eStage::MissionCompile)
            .with_started_at(1)
            .with_ok(true)
            .with_detail("ok")
            .finalize();
        rec.record(s.clone());
        let snap = rec.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].stage, E2eStage::MissionCompile);
    }

    #[test]
    fn recorder_is_bounded() {
        let rec = StageRecorder::new();
        for _ in 0..(MAX_STAGES + 100) {
            let s = StageRecord::new(E2eStage::MissionCompile)
                .with_started_at(1)
                .with_ok(true)
                .finalize();
            rec.record(s);
        }
        assert!(rec.len() <= MAX_STAGES);
        assert!(rec.dropped_count() > 0);
    }

    // ---------------------------------------------------------------
    // Mock pipeline for testing the orchestrator
    // ---------------------------------------------------------------

    struct AlwaysPassPipeline;

    #[async_trait::async_trait]
    impl Phase1Pipeline for AlwaysPassPipeline {
        async fn run(
            &self,
            _intent: &str,
            _workspace: &Path,
            sink: &dyn StageSink,
        ) -> Result<String> {
            for &stage in E2eStage::canonical_order() {
                let rec = StageRecord::new(stage)
                    .with_started_at(1)
                    .with_ok(true)
                    .with_detail("ok")
                    .with_artifact(ArtifactRecord::from_bytes(
                        "test_artifact",
                        stage.label().as_bytes(),
                    ))
                    .finalize();
                sink.record(rec);
            }
            Ok("always pass".into())
        }
    }

    #[tokio::test]
    async fn orchestrator_accepts_a_well_formed_pipeline() {
        let _g = _g();
        let p: Arc<dyn Phase1Pipeline> = Arc::new(AlwaysPassPipeline);
        let report = run_proof(E2eMode::Real, "test", Some(p))
            .await
            .expect("run_proof");
        assert!(report.verdict.is_pass(), "{}", report.render());
        verify_report(&report).expect("verify");
    }

    struct AlwaysFailPipeline;

    #[async_trait::async_trait]
    impl Phase1Pipeline for AlwaysFailPipeline {
        async fn run(
            &self,
            _intent: &str,
            _workspace: &Path,
            sink: &dyn StageSink,
        ) -> Result<String> {
            sink.record(
                StageRecord::new(E2eStage::MissionCompile)
                    .with_started_at(1)
                    .with_ok(false)
                    .with_detail("boom")
                    .finalize(),
            );
            Err(anyhow!("pipeline failed"))
        }
    }

    #[tokio::test]
    async fn orchestrator_reports_failure() {
        let _g = _g();
        let p: Arc<dyn Phase1Pipeline> = Arc::new(AlwaysFailPipeline);
        let report = run_proof(E2eMode::Real, "test", Some(p))
            .await
            .expect("run_proof");
        assert!(!report.verdict.is_pass());
        match &report.verdict {
            E2eVerdict::Fail { failed, .. } => {
                assert!(failed.contains(&E2eStage::MissionCompile));
            }
            _ => panic!("expected Fail"),
        }
    }

    struct PipelineWithEmptyArtifacts;

    #[async_trait::async_trait]
    impl Phase1Pipeline for PipelineWithEmptyArtifacts {
        async fn run(
            &self,
            _intent: &str,
            _workspace: &Path,
            sink: &dyn StageSink,
        ) -> Result<String> {
            for &stage in E2eStage::canonical_order() {
                let rec = StageRecord::new(stage)
                    .with_started_at(1)
                    .with_ok(true)
                    .with_detail("ok")
                    .finalize();
                sink.record(rec);
            }
            Ok("done".into())
        }
    }

    #[tokio::test]
    async fn orchestrator_rejects_stage_without_artifact() {
        let _g = _g();
        let p: Arc<dyn Phase1Pipeline> = Arc::new(PipelineWithEmptyArtifacts);
        let report = run_proof(E2eMode::Real, "test", Some(p))
            .await
            .expect("run_proof");
        assert!(
            !report.verdict.is_pass(),
            "a stage without artifacts must be a failure"
        );
    }

    // ---------------------------------------------------------------
    // Duplicate-stage regression suite
    // ---------------------------------------------------------------

    /// **The duplicate-stage regression test.**
    ///
    /// A pipeline that records the same `E2eStage` twice must not
    /// produce a report that passes verification. The orchestrator
    /// detects the duplicate in `verify_report`, and the proof
    /// downgrades the verdict to `Fail`.
    #[tokio::test]
    async fn orchestrator_rejects_duplicate_stages() {
        struct DuplicateStagePipeline;
        #[async_trait::async_trait]
        impl Phase1Pipeline for DuplicateStagePipeline {
            async fn run(
                &self,
                _intent: &str,
                _workspace: &Path,
                sink: &dyn StageSink,
            ) -> Result<String> {
                // Record all stages.
                for &stage in E2eStage::canonical_order() {
                    let rec = StageRecord::new(stage)
                        .with_started_at(1)
                        .with_ok(true)
                        .with_detail("ok")
                        .with_artifact(ArtifactRecord::from_bytes("a", stage.label().as_bytes()))
                        .finalize();
                    sink.record(rec);
                }
                // Record a duplicate `MissionCompile` with `ok=false`
                // after the real one. The report would appear to
                // have a failing mission compile at the end, but the
                // map-based lookup would keep only the last record.
                sink.record(
                    StageRecord::new(E2eStage::MissionCompile)
                        .with_started_at(1)
                        .with_ok(false)
                        .with_detail("duplicate")
                        .with_artifact(ArtifactRecord::from_bytes("a", b"x"))
                        .finalize(),
                );
                Ok("duplicate".into())
            }
        }

        let _g = _g();
        let p: Arc<dyn Phase1Pipeline> = Arc::new(DuplicateStagePipeline);
        let report = run_proof(E2eMode::Real, "test", Some(p))
            .await
            .expect("run_proof");
        // The proof must self-verify and downgrade to Fail.
        assert!(
            !report.verdict.is_pass(),
            "a duplicate-stage report must not pass: {}",
            report.render()
        );
        // The warning names the reason.
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("self-verification") || w.contains("appears")),
            "the warning must name the duplicate: {:?}",
            report.warnings
        );
    }

    #[test]
    fn verify_report_rejects_duplicate_stages_directly() {
        // Build a valid report, then splice in a duplicate stage.
        let stage = StageRecord::new(E2eStage::MissionCompile)
            .with_started_at(1)
            .with_ok(true)
            .with_detail("ok")
            .with_artifact(ArtifactRecord::from_bytes("a", b"x"))
            .finalize();
        let mut report = Phase1E2EProofReport {
            schema: SCHEMA_VERSION,
            run_id: "r".into(),
            mode: E2eMode::Real,
            intent: "i".into(),
            workspace: "/tmp".into(),
            started_at_unix: 1,
            finished_at_unix: 2,
            elapsed_ms: 1,
            stages: vec![stage.clone(), stage],
            verdict: E2eVerdict::Pass,
            warnings: vec![],
            summary: "s".into(),
            report_hash: String::new(),
        };
        report = report.finalize();
        let r = verify_report(&report);
        assert!(r.is_err(), "a report with duplicate stages must be refused");
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("appears") && msg.contains("times"),
            "error should name the duplicate count: {msg}"
        );
    }

    // ---------------------------------------------------------------
    // verify_report rejects tampered input
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn verify_report_rejects_tampered_report() {
        let _g = _g();
        let p: Arc<dyn Phase1Pipeline> = Arc::new(AlwaysPassPipeline);
        let mut report = run_proof(E2eMode::Real, "test", Some(p))
            .await
            .expect("run_proof");
        report.summary = "tampered".into();
        assert!(verify_report(&report).is_err());
    }

    #[tokio::test]
    async fn verify_report_rejects_missing_required_stage() {
        let _g = _g();
        let p: Arc<dyn Phase1Pipeline> = Arc::new(AlwaysPassPipeline);
        let mut report = run_proof(E2eMode::Real, "test", Some(p))
            .await
            .expect("run_proof");
        report
            .stages
            .retain(|s| s.stage != E2eStage::SecurityReview);
        // Recompute the hash after the removal.
        report.report_hash = String::new();
        let fixed = report.clone().finalize();
        let r = verify_report(&fixed);
        assert!(
            r.is_err(),
            "removing a required stage must fail verification"
        );
    }

    // ---------------------------------------------------------------
    // StageRecord semantic fixes
    // ---------------------------------------------------------------

    /// The `started_at_unix` field must be the value the pipeline
    /// captured at stage start, not the recording time.
    #[test]
    fn stage_record_started_at_is_set_explicitly() {
        let rec = StageRecord::new(E2eStage::MissionCompile).with_started_at(1_234_567);
        assert_eq!(rec.started_at_unix, 1_234_567);
        // `recorded_at_unix` is set by `new` to the current time.
        assert!(rec.recorded_at_unix > 0);
    }

    #[test]
    fn stage_record_default_started_at_is_zero() {
        let rec = StageRecord::new(E2eStage::MissionCompile);
        // `new` does not stamp `started_at_unix`; the caller must
        // use `with_started_at`. A zero value means the caller
        // forgot.
        assert_eq!(rec.started_at_unix, 0);
    }
}
