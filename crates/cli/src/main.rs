// code â€” the code command-line interface.
// Copyright (c) code. All rights reserved.
//
#![allow(clippy::print_stderr, clippy::print_stdout)]
// A thin shell over `code_core::commands`.
//
// Every subcommand is a translation from CLI args to
// `code_core::commands::Command`, followed by a call to
// `run_command(&ctx, cmd)` and a rendering of the result. The CLI
// contains no business logic. All of it lives in `code-core`.
//
// Why the delegation matters:
//
//   * The CLI and the programmatic API (`commands::run_command`)
//     cannot drift. There is one implementation of every command.
//   * The Tauri shell, the IDE bridge, and any embedded caller use
//     the exact same code path as the CLI.
//   * A test can call `run_command` directly without spawning a
//     subprocess.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Logs go to stderr. Structured output goes to stdout.
//   3. `--json` switches stdout to machine-readable JSON.
//   4. Every mutating subcommand honors `--dry-run`.
//   5. Exit codes:
//
//          0  â€” success (the command's output reports `is_success()`)
//          1  â€” runtime failure (the command ran but reported failure)
//          2  â€” usage error (bad flags, missing arguments)
//          3  â€” security gate refusal (kill switch, kernel shutdown,
//               or a subsystem the command could not reach)
//
//   6. The kernel is booted lazily. Only the commands that need it
//      pay the cost of booting it. `doctor` and `run --hermetic`
//      do not.
//   7. A shut-down kernel is visible in `code status` and refused by
//      every mutating command, via `CommandError::KernelShutdown`.
//   8. Ctrl-C is caught. On interrupt, the kernel is shut down and
//      the process exits with code 1.
//
// Subcommands:
//
//     code version                       print the version
//     code commands                      list the product's slash commands from
//                                        the canonical registry the desktop's
//                                        palette reads: grouped by section,
//                                        with the argument template, the
//                                        availability of every command and the
//                                        reason for every command that cannot
//                                        run. `--json` emits the registry's
//                                        own wire form.
//     code doctor                        run the Phase-1 exit gate
//     code status                        boot the kernel and print a snapshot
//     code run <intent>                  run the Phase-1 E2E proof (hermetic)
//     code run --real <intent>           run the Phase-1 E2E proof (real;
//                                        RealPipeline + --provider)
//     code vm start <name>               start a VM in the pool
//     code deploy <service> <revision>   deploy an artifact
//     code sre tick                      advance the SRE engine by one tick
//     code bench [--provider P]          run the mock-component benchmark suite
//     code bench-real [--provider P]     run the builtin corpus through the
//                                        real agent (writes docs/verification/)
//     code sbom                          export a CycloneDX SBOM for the
//                                        workspace lockfiles (writes
//                                        docs/verification/)
//     code iac [--file P]â€¦              validate IaC files (Dockerfile,
//                                        Compose, K8s, Terraform)
//     code migration --spec S            run a DB migration spec against an
//                                        isolated temp SQLite DB (writes
//                                        docs/verification/)
//     code exec <prompt>                 run the agent on a prompt
//     code orchestrate <prompt>          run the multi-role pipeline
//     code index <rebuild|clear>         manage the repository index
//     code find <query>                  search the repository index
//     code tests <build|verify|show|stale>
//                                        manage the test graph (D04)
//     code impact <file>...              select the tests a change can
//                                        affect and print the commands
//                                        that run them (F03); fails
//                                        closed on an unbounded change
//     code critic <diff|->               review a diff with the critic
//     code replay <run_id>               replay a recorded trajectory run
//     code skills [--show <name>]        list skill packs or render one
//     code review [--show <id>|--decide <id>|--execute <id> --yes|...]
//                                        list, show, submit, decide, or execute reviews
//     code prune [--keep N]             drop oldest decided reviews
//                                        (pending never touched)
//     code sched <list|add|remove|run-once>
//                                        local-first time triggers for the review queue
//     code docs                          export a Markdown governance
//                                        bundle (writes docs/verification/)
//     code coverage --mission M --evidence E
//                                        requirements-to-evidence matrix
//                                        (writes docs/verification/)
//     code regress                       run cargo test and analyze for
//                                        regressions (exit 1 on regression)
//     code tx <status|show|journal|leases|recover|rollback|rebase|gc>
//                                        the edit-transaction layer
//                                        (leases, base hashes, crash
//                                        recovery, undo). `recover` and
//                                        `rollback` mutate the workspace
//                                        and honour --dry-run.
//     code shutdown                      drain and shut down the kernel
//
// Global flags:
//
//     --root <path>       workspace root for kernel-booted commands
//                           (status/deploy/vm/sre/shutdown; default: cwd).
//                           Other commands use their own --workspace or
//                           run kernel-less (warns on stderr if set).
//     --json              emit machine-readable output on stdout
//     --log <level>       error | warn | info | debug | trace
//     --dry-run           print what would happen; do not do it

#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]
#![warn(unused_must_use)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use code_cli::ProviderChoice as LibProviderChoice;
use code_cli::{
    BenchArgs as LibBenchArgs, BenchRealArgs as LibBenchRealArgs, CoverageArgs as LibCoverageArgs,
    IacArgs as LibIacArgs, MigrationArgs as LibMigrationArgs, SbomArgs as LibSbomArgs,
    ThresholdArgs as LibThresholdArgs,
};
use code_core::commands::{
    run_command, BackendArg, Command as CoreCommand, CommandContext, CommandError, CommandOutput,
    EnvironmentArg, ProviderArg, StrategyArg,
};
use code_core::deployment::{DeploymentConfig, DeploymentEngine};
use code_core::kernel::{KernelConfig, MiloKernel};
use code_core::microvm_orchestrator::VmPool;
use code_core::real_pipeline::RealPipeline;
use tracing::{debug, error};
use tracing_subscriber::EnvFilter;

// ============================================================================
// EXIT CODES
// ============================================================================

const EXIT_OK: u8 = 0;
const EXIT_RUNTIME: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_GATE: u8 = 3;

// ============================================================================
// TOP-LEVEL CLI
// ============================================================================

#[derive(Debug, Parser)]
#[command(
    name = "code",
    version,
    about = "code — Local-first autonomous engineering OS.",
    long_about = None,
    disable_help_subcommand = false,
    propagate_version = true,
    arg_required_else_help = true
)]
struct Cli {
    /// Workspace root for kernel-booted commands
    /// (status/deploy/vm/sre/shutdown). Other commands resolve their
    /// own `--workspace` or run kernel-less; setting `--root` with
    /// them warns on stderr. Defaults to the current working directory.
    #[arg(long, global = true, value_name = "PATH")]
    root: Option<PathBuf>,

    /// Emit machine-readable JSON on stdout. Logs continue to go to
    /// stderr.
    #[arg(long, global = true)]
    json: bool,

    /// Log level: error | warn | info | debug | trace.
    /// `RUST_LOG` takes precedence if set.
    #[arg(long, global = true, value_name = "LEVEL", default_value = "info")]
    log: String,

    /// Print what would happen and exit 0 without touching the
    /// system. Honored by every mutating subcommand.
    #[arg(long, global = true)]
    dry_run: bool,

    #[command(subcommand)]
    command: Sub,
}

#[derive(Debug, Subcommand)]
enum Sub {
    /// Print the binary version and the workspace schema version.
    Version,

    /// List the product's slash commands, from the canonical command
    /// registry â€” the same table the desktop's command palette reads.
    ///
    /// The listing is grouped by the registry's section order, shows
    /// the argument template of every command that takes one, and
    /// states the availability of every command: a command that cannot
    /// run is printed WITH the registry's own reason for it.
    ///
    /// `--json` emits the registry's wire form verbatim â€” the same
    /// array the desktop's palette receives, `ok` and `reason`
    /// included.
    Commands,

    /// Run the Phase-1 exit gate. Returns 0 if every suite passed,
    /// 3 otherwise.
    Doctor {
        /// Machine-readable output on stdout.
        #[arg(long)]
        json: bool,
        /// Print the verdict and nothing else.
        #[arg(long)]
        quiet: bool,
        /// The repository to check. Defaults to the current directory.
        #[arg(long, value_name = "PATH")]
        workspace: Option<PathBuf>,
    },

    /// Report which isolation tiers this host can establish, and which
    /// tier this process is actually under. Read-only: applies nothing.
    Isolation,

    /// Boot the kernel and print a status snapshot.
    Status,

    /// Run the Phase-1 end-to-end autonomy proof.
    Run {
        /// Use the real pipeline (`RealPipeline`: real
        /// `MissionCompiler` â†’ `MissionGate` â†’ `TaskRunner` â†’
        /// `cargo build` â†’ `cargo test` â†’ security scan â†’ evidence
        /// chain). The provider comes from `--provider` (default
        /// `local` = Ollama; `turbo`/`spark`/`moonshot`/`free` read
        /// their `code_*_KEY` env vars).
        #[arg(long)]
        real: bool,

        /// Model provider for `--real`. Ignored for hermetic runs.
        /// `local` needs no key; every cloud choice fails with a
        /// precise error when its `code_*_KEY` is unset or empty
        /// (free gateways additionally require loopback for an
        /// empty key).
        #[arg(long, value_enum, default_value_t = ModelChoice::Local)]
        provider: ModelChoice,

        /// The intent. Everything after the subcommand name.
        #[arg(required = true, num_args = 1..)]
        intent: Vec<String>,
    },

    /// Virtual-machine operations.
    #[command(subcommand)]
    Vm(VmSub),

    /// Deploy an artifact.
    Deploy {
        /// Service name.
        service: String,

        /// Revision to deploy.
        revision: String,

        /// Target environment.
        #[arg(long, value_enum, default_value_t = EnvCli::Dev)]
        environment: EnvCli,

        /// Deployment provider.
        #[arg(long, value_enum, default_value_t = ProviderCli::Local)]
        provider: ProviderCli,

        /// Rollout strategy.
        #[arg(long, value_enum, default_value_t = StrategyCli::Rolling)]
        strategy: StrategyCli,

        /// Artifact name (human-readable).
        #[arg(long, default_value = "app")]
        artifact_name: String,

        /// Artifact reference. `{revision}` and `{service}` are
        /// substituted.
        #[arg(
            long,
            value_name = "REF",
            default_value = "registry.local/{service}:{revision}"
        )]
        artifact_reference: String,

        /// Previous revision, for rollback.
        #[arg(long, value_name = "REVISION")]
        previous_revision: Option<String>,

        /// Namespace (Kubernetes namespace, CloudVm host, Docker
        /// project).
        #[arg(long)]
        namespace: Option<String>,
    },

    /// Production SRE operations.
    #[command(subcommand)]
    Sre(SreSub),

    /// Run the mock-component benchmark suite (`benchmarks::BenchRunner`).
    /// Reachable again since R2: `cmd_bench` was orphaned (no `Sub`
    /// variant). Writes `.code/bench_last.json`, optionally compares
    /// against `--baseline`.
    Bench(BenchCliArgs),

    /// Run the compiled-in corpus (`BenchCorpus::builtin`) through the
    /// REAL agent stack and store the JSON report under
    /// `docs/verification/`. R2 eval-lab slice: measures the agent, not
    /// components. Costs real model calls â€” see `cmd_bench_real`.
    BenchReal(BenchRealCliArgs),

    /// Export a CycloneDX SBOM for the workspace's lockfiles and store
    /// it under `docs/verification/`. Inventory only â€” exit 0 on
    /// success regardless of dependency health.
    Sbom(SbomCliArgs),

    /// Sign and verify shipped release artifacts
    /// (`sign`, `verify`, `keygen`, `public-key`). Offline: the
    /// manifest commits to the exact set of files in the release
    /// directory, and `verify` fails on a modified file, a missing
    /// file, an added file, or a signature from an untrusted key.
    Release(ReleaseCliArgs),

    /// Inspect the evidence a run produced: `verify` re-checks the
    /// attestation chain, its signatures, and every artifact's digest
    /// against the bytes on disk. Exit 0 only when all of it holds; exit
    /// 1 on any failure; refuse to run without trusted keys, because a
    /// bundle whose signatures were not checked is not verified.
    Evidence(code_cli::EvidenceCliArgs),

    /// Run the production-hardening audits over this checkout:
    /// the `unsafe` allowlist, the kill-switch execution gate, and a
    /// live secret-registry round-trip. Exit 1 if any fails.
    /// `--write` stores a JSON report under `docs/verification/`,
    /// signed when a key is available.
    Hardening(HardeningAuditCliArgs),

    /// Validate IaC files (Dockerfile, Compose, K8s, Terraform).
    /// Exit 1 when any file has errors; warnings never fail.
    Iac(IacCliArgs),

    /// Run a DB migration spec against an isolated temporary SQLite
    /// database (up â†’ seed â†’ invariants â†’ down â†’ schema-equality
    /// proof). Offline, never touches a production database. Exit 1
    /// when the spec runs but fails; usage errors are exit 2.
    Migration(MigrationCliArgs),

    /// Run the agent on a prompt (single-task WiredAgentV2 pipeline).
    /// Needs a provider: `local` = Ollama, cloud choices need their
    /// `code_*_KEY`.
    Exec(code_cli::ExecArgs),

    /// Run the multi-role orchestrator pipeline on a prompt.
    Orchestrate(code_cli::OrchestrateArgs),

    /// Rebuild or clear the repository index.
    Index(code_cli::IndexArgs),

    /// Search the repository index.
    Find(code_cli::FindArgs),

    /// Manage the test graph: `build` indexes the workspace's tests and
    /// writes the graph, `verify` re-checks the stored content hash,
    /// `show` reports what the graph knows, `stale` compares the stored
    /// digests against the tree. Exit 1 when `stale` finds drift.
    Tests(code_cli::TestsArgs),

    /// Select the tests a change can affect and print the commands that
    /// run them. Fails closed: a change whose blast radius cannot be
    /// bounded produces a full-suite plan and exit 1, never a quietly
    /// smaller one. `--fail-open` downgrades that to a warning, and is
    /// named for what it does.
    Impact(code_cli::ImpactArgs),

    /// Review a diff with the critic (optionally model-backed).
    Critic(code_cli::CriticArgs),

    /// Replay a recorded trajectory run.
    Replay(code_cli::ReplayArgs),

    /// List skill packs, or render one skill (`--show <name>`).
    /// Exit 0 in all non-error cases (inventory, not verdict).
    Skills(code_cli::SkillsArgs),

    /// Review queue over parallel workstreams: list, show, submit,
    /// decide (`--decide <id> --accept|--modify|--discard`), or
    /// execute a recorded decision (`--execute <id> --yes`: merge,
    /// worktree removal, or requeue â€” ticketed + hash-evidenced).
    /// Decisions are records, not merges (see `cmd_review`).
    Review(code_cli::ReviewArgs),

    /// Drop the oldest decided review items (GC for the 256-item cap).
    /// Pending items are never touched. Inventory maintenance.
    Prune(code_cli::PruneArgs),

    /// Local-first time triggers feeding the review queue
    /// (`list`, `add --cron C --task T`, `remove <id>`,
    /// `run-once`). Time triggers only â€” no webhooks, no cloud.
    Sched(code_cli::SchedArgs),

    /// Export a Markdown governance bundle (threat model + review
    /// queue, plus `--evidence E` for one evidence snapshot) and
    /// store it under `docs/verification/`. Inventory only â€”
    /// exit 0 on success.
    Docs(code_cli::DocsArgs),

    /// Join a Mission file with an evidence snapshot into a
    /// requirements-to-evidence coverage matrix
    /// (`--mission M --evidence E`). Offline, no model calls.
    /// Inventory only â€” exit 0 on success.
    Coverage(code_cli::CoverageArgs),

    /// Score an evidence snapshot against an explicit proof threshold
    /// (`--evidence E [--policy standard|advisory|severity]`).
    /// Exits non-zero when the bar is not met â€” unlike `coverage`,
    /// which is an inventory and always exits 0.
    Threshold(code_cli::ThresholdArgs),

    /// Inspect and operate the credit ledger that meters paid runs
    /// (`status`, `verify`, `quote`, `grant`, `reap`).
    ///
    /// `verify` recomputes the hash chain and the balance
    /// reconciliation and exits non-zero when they disagree, so a CI
    /// integrity job can gate on it. `quote` prices a hypothetical run
    /// at the same policy the run paths enforce, so "can I afford
    /// this" can be asked before a run is refused for it.
    Credits(code_cli::CreditsArgs),

    /// Inspect and drive the edit-transaction layer
    /// (`code_core::edit_tx`: leases, base hashes, crash recovery,
    /// rollback).
    ///
    /// `status` and `leases` are read-only. `recover` is the action to
    /// run after a crash â€” it reclaims expired leases and rolls back
    /// interrupted transactions. `rollback` undoes a committed
    /// transaction from its own before-image. `gc` reclaims storage.
    Tx(code_cli::TxArgs),

    /// Operator surface for the Video Studio: provider health, the
    /// verified capability table, the provider rate card, the financial
    /// report and the crash reconciler. `status`, `prices` and `reap`
    /// need no secret; `report` and `reconcile` read encrypted job data
    /// and take a master password.
    Video(code_cli::VideoArgs),

    /// Run the local test suite and analyze it for regressions
    /// (`cargo test`, deterministic detector). Exit 1 on
    /// regression. The `--provider` flag is accepted but unused
    /// (model-free path; see `cmd_regress`).
    Regress(code_cli::RegressArgs),

    /// Drain and shut down the kernel.
    Shutdown {
        /// Reason. Recorded in the kernel's shutdown reason.
        #[arg(long, default_value = "code shutdown")]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
enum VmSub {
    /// Start a VM in the pool.
    Start {
        /// VM name.
        name: String,

        /// Isolation backend.
        #[arg(long, value_enum, default_value_t = BackendCli::Container)]
        backend: BackendCli,

        /// vCPU count.
        #[arg(long, default_value_t = 2)]
        vcpus: u32,

        /// Memory in MiB.
        #[arg(long, default_value_t = 2048)]
        memory_mib: u32,

        /// Disk in MiB.
        #[arg(long, default_value_t = 4096)]
        disk_mib: u32,

        /// TTL in seconds.
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,

        /// Container image. Required for the `container` backend.
        #[arg(long, value_name = "IMAGE")]
        container_image: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum SreSub {
    /// Advance the SRE engine by one tick.
    Tick,
}

#[derive(Debug, clap::Args)]
struct BenchCliArgs {
    /// Workspace root for the run.
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    /// Model provider for the mock-component suite.
    #[arg(long, value_enum, default_value_t = ModelChoice::Local)]
    provider: ModelChoice,
    /// Baseline report path for regression comparison ("": none).
    #[arg(long, default_value = "")]
    baseline: String,
}

#[derive(Debug, clap::Args)]
struct BenchRealCliArgs {
    /// Workspace root for the run.
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    /// Model provider driving the real agent.
    #[arg(long, value_enum, default_value_t = ModelChoice::Local)]
    provider: ModelChoice,
    /// Output directory for the JSON report (default:
    /// `<workspace>/docs/verification`).
    #[arg(long, default_value = "")]
    out: String,
    /// Run at most this many tasks (0 = all, deterministic by task id).
    #[arg(long, default_value_t = 0)]
    limit: usize,
    /// Per-task timeout in seconds (clamped to the runner's hard caps).
    #[arg(long, default_value_t = 180)]
    task_timeout_secs: u64,
    /// Retries per task (clamped to the runner's hard cap).
    #[arg(long, default_value_t = 0)]
    retries: u32,
    /// Capture full transcripts into the report (larger JSON).
    #[arg(long, default_value_t = false)]
    transcripts: bool,
    /// Whole-suite timeout in seconds (clamped to the hard cap).
    #[arg(long, default_value_t = 1800)]
    suite_timeout_secs: u64,
}

#[derive(Debug, clap::Args)]
struct SbomCliArgs {
    /// Workspace root for the run.
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    /// Output directory for the CycloneDX report (default:
    /// `<workspace>/docs/verification`).
    #[arg(long, default_value = "")]
    out: String,
}

/// `code release <sub>` â€” sign and verify shipped release artifacts.
///
/// The user-facing surface of `code_core::hardening::release_signing`.
/// It exists so a download can be checked with the shipped binary
/// itself, offline, without trusting the host that served it.
#[derive(Debug, clap::Args)]
struct ReleaseCliArgs {
    #[command(subcommand)]
    sub: ReleaseSub,
}

/// `code hardening` â€” the production-gate audits.
#[derive(Debug, clap::Args)]
struct HardeningAuditCliArgs {
    /// Repository root to audit.
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    /// Write the JSON report to
    /// `<workspace>/docs/verification/hardening-audit.json`.
    #[arg(long, default_value_t = false)]
    write: bool,
    /// Sign the report with this key (64 hex chars) or
    /// `code_SIGNING_KEY`. An unsigned report is still written; the
    /// signature is what proves the verdict was not edited by hand.
    #[arg(long, default_value = "")]
    key: String,
    /// Machine-readable output.
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, clap::Subcommand)]
enum ReleaseSub {
    /// Sign every file under `--dir` and write
    /// `<dir>/release.manifest.json`.
    ///
    /// The manifest commits to the exact SET of files present, so a
    /// later verification detects an ADDED file as well as a modified
    /// one. Requires `--key` (64 hex chars) unless `code_SIGNING_KEY` is
    /// set; with `--generate` and no key, a fresh key is minted.
    ///
    /// `disable_version_flag` is not cosmetic: the top-level command
    /// propagates its version flag into every subcommand, and this
    /// variant has its OWN `--version` (the version stamped into the
    /// manifest). Two arguments with the same id are a clap panic in a
    /// debug build and an ambiguous flag in a release build.
    #[command(disable_version_flag = true)]
    Sign {
        /// Directory holding the release artifacts.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Signing key as 64 hex characters. Falls back to
        /// `code_SIGNING_KEY`.
        #[arg(long, default_value = "")]
        key: String,
        /// Mint a key when none is supplied. The secret half goes to
        /// stderr once; losing it means nobody else can verify the
        /// release.
        #[arg(long, default_value_t = false)]
        generate: bool,
        /// Product name recorded in the manifest.
        #[arg(long, default_value = "code")]
        product: String,
        /// Version recorded in the manifest.
        #[arg(long, default_value = "0.0.0-dev")]
        version: String,
        /// Git commit recorded in the manifest.
        #[arg(long, default_value = "")]
        commit: String,
        /// Cargo build profile recorded in the manifest.
        #[arg(long, default_value = "release")]
        profile: String,
        /// Rust toolchain channel recorded in the manifest.
        #[arg(long, default_value = "stable")]
        toolchain: String,
    },

    /// Verify a signed release directory against trusted public keys.
    ///
    /// Checks the signature, every artifact's digest and size, AND that
    /// no file in the directory is absent from the manifest â€” the last
    /// is what catches a planted binary sitting next to a legitimately
    /// signed one. Exit 1 on any mismatch, 2 on usage error.
    Verify {
        /// Directory holding the release artifacts.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Manifest path (default `<dir>/release.manifest.json`).
        #[arg(long, default_value = "")]
        manifest: String,
        /// Trusted public key, 64 hex characters. Repeatable. Falls
        /// back to `code_TRUSTED_KEYS` (comma-separated).
        #[arg(long, value_name = "HEX", default_value = "")]
        trust: Vec<String>,
    },

    /// Generate a fresh Ed25519 signing key.
    ///
    /// The secret key goes to stderr and the public key to stdout, so a
    /// pipeline can capture the public half into a trust store while the
    /// secret half stays out of the log stream.
    Keygen,

    /// Print the public key derived from a signing key.
    PublicKey {
        /// Signing key as 64 hex characters. Falls back to
        /// `code_SIGNING_KEY`.
        #[arg(long, default_value = "")]
        key: String,
    },
}

#[derive(Debug, clap::Args)]
struct IacCliArgs {
    /// Workspace root for the run.
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    /// Explicit files to validate (repeatable). Without files, the
    /// workspace is walked for Dockerfile*, *compose*, *.tf.
    #[arg(long, value_name = "PATH")]
    file: Vec<PathBuf>,
    /// Force this kind for explicit `--file` entries
    /// (`dockerfile|compose|k8s|terraform`).
    #[arg(long, default_value = "")]
    kind: String,
}

#[derive(Debug, clap::Args)]
struct MigrationCliArgs {
    /// Workspace root for the run.
    #[arg(long, default_value = ".")]
    workspace: PathBuf,
    /// Path to the migration spec JSON document (`MigrationSpec`).
    #[arg(long, value_name = "PATH")]
    spec: String,
    /// Optional scope label attached to the outcome summary.
    #[arg(long, default_value = "")]
    scope: String,
    /// Output directory for the JSON report (default:
    /// `<workspace>/docs/verification`).
    #[arg(long, default_value = "")]
    out: String,
}

/// Map the binary's provider choice onto the library's identical choice.
/// Kept explicit (no `as` casts): both enums gain variants independently,
/// and a silent mis-map would point a benchmark at the wrong provider.
fn map_provider_choice(c: ModelChoice) -> LibProviderChoice {
    match c {
        ModelChoice::Local => LibProviderChoice::Local,
        ModelChoice::Turbo => LibProviderChoice::Turbo,
        ModelChoice::Moonshot => LibProviderChoice::Moonshot,
        ModelChoice::Spark => LibProviderChoice::Spark,
        ModelChoice::Free => LibProviderChoice::Free,
    }
}

// ============================================================================
// CLI-LOCAL VALUE ENUMS (clap needs ValueEnum; core enums do not
// depend on clap, so the CLI defines thin wrappers)
// ============================================================================

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EnvCli {
    Dev,
    Staging,
    Production,
}

impl From<EnvCli> for EnvironmentArg {
    fn from(e: EnvCli) -> Self {
        match e {
            EnvCli::Dev => Self::Dev,
            EnvCli::Staging => Self::Staging,
            EnvCli::Production => Self::Production,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProviderCli {
    Local,
    Docker,
    Kubernetes,
    #[value(name = "cloud-vm", alias = "cloud_vm", alias = "cloudvm")]
    CloudVm,
}

/// LLM provider for `run --real`. Separate from the deployment
/// `ProviderCli` above: this one selects the model behind
/// `RealPipeline`'s `MissionCompiler`.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModelChoice {
    Local,
    Turbo,
    Moonshot,
    Spark,
    Free,
}

fn build_llm_provider(choice: ModelChoice) -> anyhow::Result<code_core::llm::Provider> {
    // P0 â€” single canonical provider path: reuse the existing explicit
    // `map_provider_choice` (no second mapping table) and delegate to
    // `code_cli::build_provider`. No provider-building logic lives here;
    // drift warnings + provenance stay in one definition.
    code_cli::build_provider(map_provider_choice(choice)).map_err(|e| anyhow::anyhow!("{e:#}"))
}

impl From<ProviderCli> for ProviderArg {
    fn from(p: ProviderCli) -> Self {
        match p {
            ProviderCli::Local => Self::Local,
            ProviderCli::Docker => Self::Docker,
            ProviderCli::Kubernetes => Self::Kubernetes,
            ProviderCli::CloudVm => Self::CloudVm,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum StrategyCli {
    Recreate,
    Rolling,
    #[value(name = "blue-green", alias = "blue_green", alias = "bluegreen")]
    BlueGreen,
    Canary,
}

impl From<StrategyCli> for StrategyArg {
    fn from(s: StrategyCli) -> Self {
        match s {
            StrategyCli::Recreate => Self::Recreate,
            StrategyCli::Rolling => Self::Rolling,
            StrategyCli::BlueGreen => Self::BlueGreen,
            StrategyCli::Canary => Self::Canary,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum BackendCli {
    Firecracker,
    Qemu,
    Container,
    Mock,
}

impl From<BackendCli> for BackendArg {
    fn from(b: BackendCli) -> Self {
        match b {
            BackendCli::Firecracker => Self::Firecracker,
            BackendCli::Qemu => Self::Qemu,
            BackendCli::Container => Self::Container,
            BackendCli::Mock => Self::Mock,
        }
    }
}

// ============================================================================
// MAIN
// ============================================================================

/// The CLI's command, with the product's slash commands attached to
/// its help.
///
/// `code help`, `code --help` and `code -h` all answer "what can I
/// type?" from the canonical registry â€” the same table the desktop's
/// palette reads â€” so the terminal and the app cannot disagree about
/// which commands exist and which of them work.
///
/// Clap's own subcommand list stays above it: that is this binary's
/// control plane (`code_core::commands::Command`), and the registry is
/// the product's slash commands. Two surfaces, one help.
///
/// The helper exists so a test can check the wiring without spawning
/// a process.
fn cli_command() -> clap::Command {
    let listing = code_cli::help_listing();
    Cli::command()
        .after_help(listing.clone())
        .after_long_help(listing)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::print_stderr)]
async fn main() -> ExitCode {
    // The `.env` the setup tells the user to copy. Loaded before anything
    // reads a setting, because a file nobody reads is a file that does not
    // exist. The process environment still wins over it.
    let _ = code_core::env_file::load();

    // 0. Crash reporting first: a later panic must leave a record.
    //    Best effort â€” never breaks the boot it observes.
    code_cli::install_crash_hook();

    // 1. Parse. Clap handles `--help` and `--version` internally.
    //
    //    The help carries the product's slash commands, so the
    //    registry is read BEFORE the parse: `code help`, `code --help`
    //    and `code -h` all answer "what can I type?" from the same
    //    table the desktop's palette reads â€” the same rows, the same
    //    availability, the same reasons. Clap's own subcommand list
    //    stays above it: that is this binary's control plane, and the
    //    registry is the product's.
    //
    //    `Cli::parse()` is `command().get_matches()` plus the
    //    `from_arg_matches` step, spelled out here because the
    //    command is built first: the listing has to be attached to the
    //    command before clap renders anything.
    let cli = match Cli::from_arg_matches(&cli_command().get_matches()) {
        Ok(cli) => cli,
        Err(e) => e.exit(),
    };
    // 2. Install the tracing subscriber. Logs to stderr.
    if let Err(e) = install_tracing(&cli.log) {
        eprintln!("code: failed to install tracing subscriber: {e}");
        return ExitCode::from(EXIT_USAGE);
    }

    // 3. Dispatch. The only path to the crate's command surface.
    match dispatch(cli).await {
        Ok(code) => code,
        Err(e) => {
            // Dispatch errors chain library failures whose messages may
            // quote tool outputs â€” redact like every display surface.
            let msg = code_cli::redact(&format!("{e:#}"));
            error!("{msg}");
            eprintln!("code: {msg}");
            ExitCode::from(classify_exit(&e))
        }
    }
}

fn install_tracing(level: &str) -> anyhow::Result<()> {
    let filter = if std::env::var("RUST_LOG").is_ok() {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level))
    } else {
        EnvFilter::try_new(level)
            .map_err(|e| anyhow::anyhow!("invalid log level '{level}': {e}"))?
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .with_level(true)
        .try_init()
        .map_err(|e| anyhow::anyhow!("tracing subscriber already installed: {e}"))?;
    Ok(())
}

// ============================================================================
// DISPATCH â€” two-tier routing contract (P1, honest record)
//
// Tier 1 â€” kernel-routed (`CoreCommand` â†’ `run_command`): Doctor, Run
// (non-real), Status, Deploy, VmStart, SreTick, Shutdown. Status/
// Deploy/Vm/Sre/Shutdown boot the kernel from `--root`; Doctor/Run
// run kernel-less (`CommandContext::empty()`). All share the command
// surface and its typed errors (see `uses_global_root` for the exact
// `--root` semantics).
//
// Tier 2 â€” library-direct (`code_cli::cmd_*`, no kernel): Bench,
// BenchReal, Sbom, Iac, Migration, Exec, Orchestrate, Index, Find, Critic,
// Replay, Skills, Review, Prune, Sched, Docs, Coverage, Regress.
// Offline inventory/analysis tools (bench/sbom/iac/migration/index/find/...)
// intentionally need no kernel. The agent entry points
// (Exec/Orchestrate) build their own `TaskMachine` + agent pipeline
// instead of going through Mission/MissionGate â€” a known
// consolidation gap (see STATUS.md): unifying them under the
// canonical Mission â†’ Gate â†’ Ticket â†’ Executor chain is an open
// R-item requiring proof, not a blind reroute in this pass.
// ============================================================================

// Whether a subcommand boots the kernel from the global `--root`.
// `Doctor`/`Run` run kernel-less (`CommandContext::empty()` on CWD/a
// temp project); Tier-2 library commands resolve their own
// `--workspace`. Written WITHOUT a wildcard arm: adding a `Sub`
// variant breaks compilation here until its tier is decided â€” a new
// command must never silently inherit (or lose) `--root`.
fn uses_global_root(cmd: &Sub) -> bool {
    match cmd {
        Sub::Status | Sub::Deploy { .. } | Sub::Vm(_) | Sub::Sre(_) | Sub::Shutdown { .. } => true,
        Sub::Version
        | Sub::Commands
        | Sub::Doctor { .. }
        | Sub::Isolation
        | Sub::Run { .. }
        | Sub::Bench(_)
        | Sub::BenchReal(_)
        | Sub::Sbom(_)
        | Sub::Iac(_)
        | Sub::Migration(_)
        | Sub::Exec(_)
        | Sub::Orchestrate(_)
        | Sub::Index(_)
        | Sub::Find(_)
        | Sub::Tests(_)
        | Sub::Impact(_)
        | Sub::Critic(_)
        | Sub::Replay(_)
        | Sub::Skills(_)
        | Sub::Review(_)
        | Sub::Prune(_)
        | Sub::Sched(_)
        | Sub::Docs(_)
        | Sub::Coverage(_)
        | Sub::Credits(_)
        | Sub::Tx(_)
        | Sub::Video(_)
        | Sub::Threshold(_)
        | Sub::Release(_)
        | Sub::Evidence(_)
        | Sub::Hardening(_)
        | Sub::Regress(_) => false,
    }
}

async fn dispatch(cli: Cli) -> anyhow::Result<ExitCode> {
    // `version` is handled entirely by the CLI â€” no kernel, no
    // command surface. It is the fastest possible path.
    if let Sub::Version = cli.command {
        return print_version(cli.json);
    }

    // The doctor's own flags, the same shape: a CLI-only surface that
    // boots no kernel and has no `CoreCommand` variant.
    //
    // The core's CLI documents `code doctor [--json] [--quiet]
    // [--workspace PATH]` and implements all three, but clap's variant
    // had NO FLAGS AT ALL â€” so they were rejected before the core was ever
    // asked. With none of them the typed command surface runs, exactly as
    // before; with any of them the core's own doctor runs, because that
    // is the implementation that honours them.
    if let Sub::Doctor {
        json,
        quiet,
        workspace,
    } = &cli.command
{
        if *json || *quiet || workspace.is_some() {
            return code_core::cli::run_doctor(*json, *quiet, workspace.clone())
                .await
                // The core returns an i32 exit code; `ExitCode` is built
                // from a u8.
                .map(|code| ExitCode::from(u8::try_from(code).unwrap_or(255)));
        }
    }

    // Honest-flag rule (same pattern as the inert `--no-capabilities`
    // warns): `--root` only roots kernel-booted commands. Everywhere
    // else it would be silently ignored â€” say so once on stderr, so
    // `--json` on stdout stays machine-clean. Warn BEFORE resolving:
    // a bad `--root` must not fail commands that never use it.
    if cli.root.is_some() && !uses_global_root(&cli.command) {
        eprintln!(
            "warning: --root applies to kernel-booted commands only (status/deploy/vm/sre/shutdown); this command does not boot from it"
        );
    }

    // Dry-run interception. A dry run never boots the kernel and
    // never calls the command surface. It resolves the root for
    // display (a bad `--root` still fails loudly â€” the dry run
    // claims that root).
    if cli.dry_run {
        let root = resolve_root(&cli)?;
        return Ok(dry_run(&cli, &root));
    }

    // The product's slash commands, read from the canonical registry.
    //
    // This is the CLI's second command surface and it is NOT the one
    // clap lists: `code --help` shows this binary's subcommands (the
    // kernel control plane), while the registry holds the PRODUCT's
    // slash commands â€” the ones a user types into a chat. Both are
    // needed and neither replaces the other.
    //
    // The rows come from `code_core::command_registry`, the same
    // table the desktop's palette reads, so the terminal and the app
    // cannot answer "can this run?" differently. No kernel, no
    // workspace, no provider: the registry is a pure table.
    if let Sub::Commands = &cli.command {
        return Ok(ExitCode::from(code_cli::cmd_commands(cli.json)?));
    }

    // Benchmarks run on the `code-cli` library paths directly â€” they
    // need no kernel and no `CoreCommand` variant. (R2: `cmd_bench`
    // was orphaned; both stacks are reachable again from here.)
    if let Sub::Bench(a) = &cli.command {
        let args = LibBenchArgs {
            workspace: a.workspace.clone(),
            provider: map_provider_choice(a.provider),
            baseline: a.baseline.clone(),
        };
        return match code_cli::cmd_bench(args, cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("bench: {e:#}")),
        };
    }
    if let Sub::BenchReal(a) = &cli.command {
        let args = LibBenchRealArgs {
            workspace: a.workspace.clone(),
            provider: map_provider_choice(a.provider),
            out: a.out.clone(),
            limit: a.limit,
            task_timeout_secs: a.task_timeout_secs,
            retries: a.retries,
            transcripts: a.transcripts,
            suite_timeout_secs: a.suite_timeout_secs,
        };
        return match code_cli::cmd_bench_real(args, cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("bench-real: {e:#}")),
        };
    }
    if let Sub::Sbom(a) = &cli.command {
        let args = LibSbomArgs {
            workspace: a.workspace.clone(),
            out: a.out.clone(),
        };
        return match code_cli::cmd_sbom(args, cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("sbom: {e:#}")),
        };
    }
    if let Sub::Evidence(a) = &cli.command {
        let code = match &a.sub {
            code_cli::EvidenceSub::Verify(v) => {
                let lib = code_cli::EvidenceVerifyArgs {
                    dir: v.dir.clone(),
                    trust: v.trust.clone(),
                    json: v.json,
                };
                code_cli::cmd_evidence_verify(lib).await?
            }
        };
        return Ok(ExitCode::from(code));
    }
    if let Sub::Release(a) = &cli.command {
        let json = cli.json;
        return match &a.sub {
            ReleaseSub::Sign {
                dir,
                key,
                generate,
                product,
                version,
                commit,
                profile,
                toolchain,
            } => {
                let lib = code_cli::ReleaseSignArgs {
                    dir: dir.clone(),
                    key: key.clone(),
                    generate: *generate,
                    product: product.clone(),
                    version: version.clone(),
                    commit: commit.clone(),
                    profile: profile.clone(),
                    toolchain: toolchain.clone(),
                    json,
                };
                match code_cli::cmd_release_sign(lib).await {
                    Ok(code) => Ok(ExitCode::from(code)),
                    Err(e) => Err(anyhow::anyhow!("release sign: {e:#}")),
                }
            }
            ReleaseSub::Verify {
                dir,
                manifest,
                trust,
                ..
            } => {
                let lib = code_cli::ReleaseVerifyArgs {
                    dir: dir.clone(),
                    manifest: manifest.clone(),
                    trust: trust.clone(),
                    json,
                };
                match code_cli::cmd_release_verify(lib).await {
                    Ok(code) => Ok(ExitCode::from(code)),
                    Err(e) => Err(anyhow::anyhow!("release verify: {e:#}")),
                }
            }
            ReleaseSub::Keygen => match code_cli::cmd_release_keygen(json) {
                Ok(code) => Ok(ExitCode::from(code)),
                Err(e) => Err(anyhow::anyhow!("release keygen: {e:#}")),
            },
            ReleaseSub::PublicKey { key } => match code_cli::cmd_release_public_key(key, json) {
                Ok(code) => Ok(ExitCode::from(code)),
                Err(e) => Err(anyhow::anyhow!("release public-key: {e:#}")),
            },
        };
    }
    if let Sub::Hardening(a) = &cli.command {
        let lib = code_cli::HardeningAuditArgs {
            workspace: a.workspace.clone(),
            write: a.write,
            key: a.key.clone(),
            json: cli.json || a.json,
        };
        return match code_cli::cmd_hardening_audit(lib).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("hardening audit: {e:#}")),
        };
    }
    if let Sub::Iac(a) = &cli.command {
        let args = LibIacArgs {
            workspace: a.workspace.clone(),
            file: a.file.clone(),
            kind: a.kind.clone(),
        };
        return match code_cli::cmd_iac(args, cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("iac: {e:#}")),
        };
    }
    if let Sub::Migration(a) = &cli.command {
        let args = LibMigrationArgs {
            workspace: a.workspace.clone(),
            spec: a.spec.clone(),
            scope: a.scope.clone(),
            out: a.out.clone(),
        };
        return match code_cli::cmd_migration(args, cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("migration: {e:#}")),
        };
    }
    // Agent + repo surfaces from the `code-cli` library. They run
    // their own pipelines (no kernel, no `CoreCommand` variant);
    // provider/consent/sandbox failures are precise errors, never
    // silent fallbacks.
    if let Sub::Exec(a) = &cli.command {
        return match code_cli::cmd_exec(a.clone(), cli.json, false).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("exec: {e:#}")),
        };
    }
    if let Sub::Orchestrate(a) = &cli.command {
        return match code_cli::cmd_orchestrate(a.clone(), cli.json, false).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("orchestrate: {e:#}")),
        };
    }
    if let Sub::Index(a) = &cli.command {
        return match code_cli::cmd_index(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("index: {e:#}")),
        };
    }
    if let Sub::Find(a) = &cli.command {
        return match code_cli::cmd_find(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("find: {e:#}")),
        };
    }
    if let Sub::Tests(a) = &cli.command {
        return match code_cli::cmd_tests(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("tests: {e:#}")),
        };
    }
    if let Sub::Impact(a) = &cli.command {
        return match code_cli::cmd_impact(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("impact: {e:#}")),
        };
    }
    if let Sub::Critic(a) = &cli.command {
        return match code_cli::cmd_critic(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("critic: {e:#}")),
        };
    }
    if let Sub::Replay(a) = &cli.command {
        return match code_cli::cmd_replay(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("replay: {e:#}")),
        };
    }
    if let Sub::Skills(a) = &cli.command {
        return match code_cli::cmd_skills(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("skills: {e:#}")),
        };
    }
    if let Sub::Review(a) = &cli.command {
        return match code_cli::cmd_review(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("review: {e:#}")),
        };
    }
    if let Sub::Prune(a) = &cli.command {
        return match code_cli::cmd_prune(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("prune: {e:#}")),
        };
    }
    if let Sub::Sched(a) = &cli.command {
        return match code_cli::cmd_sched(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("sched: {e:#}")),
        };
    }
    if let Sub::Docs(a) = &cli.command {
        return match code_cli::cmd_docs(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("docs: {e:#}")),
        };
    }
    if let Sub::Coverage(a) = &cli.command {
        let args = LibCoverageArgs {
            workspace: a.workspace.clone(),
            mission: a.mission.clone(),
            evidence: a.evidence.clone(),
            out: a.out.clone(),
        };
        return match code_cli::cmd_coverage(args, cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("coverage: {e:#}")),
        };
    }
    if let Sub::Threshold(a) = &cli.command {
        let args = LibThresholdArgs {
            workspace: a.workspace.clone(),
            evidence: a.evidence.clone(),
            out: a.out.clone(),
            policy: a.policy.clone(),
        };
        return match code_cli::cmd_threshold(args, cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("threshold: {e:#}")),
        };
    }
    if let Sub::Credits(a) = &cli.command {
        // Tier-2: no kernel, no model calls, no workspace. Purely a
        // ledger operation. `grant` is the only mutating action here
        // and it is deliberately reachable from the terminal â€” a
        // support engineer who can see a balance needs a way to issue
        // a credit that is recorded with a reason, and both are
        // enforced in `code_core::billing::grant`.
        return match code_cli::cmd_credits(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("credits: {e:#}")),
        };
    }
    if let Sub::Video(a) = &cli.command {
        // Tier-2, like `credits`: no kernel, no run slot, no workspace.
        // `set-price` writes the provider rate card, which is the one
        // operator action here that mutates money-adjacent state â€” and it
        // is deliberate, because a price table that only the code can
        // change is a price table nobody can correct when the provider
        // changes its rates. Every row carries a source and an effective
        // date, so a correction is auditable rather than silent.
        return match code_cli::cmd_video(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("video: {e:#}")),
        };
    }
    if let Sub::Tx(a) = &cli.command {
        // Tier-2: workspace bookkeeping only. No kernel, no provider,
        // no credit spend. `recover` and `rollback` mutate the
        // transaction store and therefore honour `--dry-run`.
        return match code_cli::cmd_tx(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("tx: {e:#}")),
        };
    }
    if let Sub::Regress(a) = &cli.command {
        return match code_cli::cmd_regress(a.clone(), cli.json).await {
            Ok(code) => Ok(ExitCode::from(code)),
            Err(e) => Err(anyhow::anyhow!("regress: {e:#}")),
        };
    }

    // Build the command and the context, then delegate. The root
    // resolves lazily here (not at dispatch top): Tier-2 and
    // kernel-less commands never touch `--root`, so a bad value
    // must not fail them.
    let (cmd, needs_kernel) = build_command(&cli)?;
    let mut ctx = if needs_kernel {
        let root = resolve_root(&cli)?;
        build_context_with_kernel(&root).await?
    } else {
        CommandContext::empty()
    };

    // `run --real` wires the canonical `RealPipeline` here, so the
    // command surface never sees a missing pipeline. The provider
    // comes from `--provider` (default `local` = Ollama; cloud
    // choices read their `code_*_KEY` env vars and fail with a
    // precise error when unset).
    if let CoreCommand::Run { real: true, .. } = &cmd {
        if let Sub::Run { provider, .. } = &cli.command {
            let llm_provider = build_llm_provider(*provider).map_err(|e| {
                anyhow::anyhow!("cannot wire real pipeline with provider {provider:?}: {e:#}")
            })?;
            let pipeline = RealPipeline::new(llm_provider)
                .map_err(|e| anyhow::anyhow!("cannot construct RealPipeline: {e:#}"))?;
            ctx = ctx.with_real_pipeline(Arc::new(pipeline));
        }
    }

    match run_command(&ctx, cmd).await {
        Ok(output) => {
            render_output(&output, cli.json)?;
            let code = if output.is_success() {
                EXIT_OK
            } else {
                EXIT_RUNTIME
            };
            Ok(ExitCode::from(code))
        }
        Err(e) => {
            // The command surface refused. Render the error
            // structurally so a machine consumer can act on it.
            render_error(&e, cli.json);
            Ok(ExitCode::from(classify_exit(&anyhow::Error::new(e))))
        }
    }
}

// ============================================================================
// VERSION (fast path)
// ============================================================================

fn print_version(json: bool) -> anyhow::Result<ExitCode> {
    let version = env!("CARGO_PKG_VERSION");
    let schema = code_core::commands::COMMAND_SCHEMA_VERSION;
    if json {
        let v = serde_json::json!({
            "binary": "code",
            "version": version,
            "command_schema_version": schema,
        });
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        println!("code {version}");
        println!("  command_schema_version: {schema}");
    }
    Ok(ExitCode::from(EXIT_OK))
}

// ============================================================================
// BUILD COMMAND
// ============================================================================

/// Translate CLI args to a `CoreCommand`.
///
/// Returns `(command, needs_kernel)`. `needs_kernel` is `false` for
/// `doctor` and `run`, which do not require a booted kernel.
fn build_command(cli: &Cli) -> anyhow::Result<(CoreCommand, bool)> {
    let needs_kernel = true;
    let cmd = match &cli.command {
        Sub::Version => {
            // Handled before this function is called.
            return Err(anyhow::anyhow!("version is handled separately"));
        }
        Sub::Doctor { .. } => {
            // `doctor` does not need a booted kernel. It uses the
            // current directory if no kernel is present.
            return Ok((CoreCommand::Doctor, false));
        }
        Sub::Isolation => {
            // Read-only. Like `doctor`, it runs without a kernel and
            // falls back to the current directory.
            return Ok((CoreCommand::Isolation, false));
        }
        Sub::Run {
            real,
            provider: _,
            intent,
        } => {
            let joined = intent.join(" ");
            if joined.trim().is_empty() {
                return Err(anyhow::anyhow!("`code run` requires a non-empty intent"));
            }
            // `run` does not need a booted kernel. `--real` is wired
            // in `dispatch` (RealPipeline + provider); the surface
            // keeps its fail-closed refusal only for embedded
            // callers that pass no pipeline.
            return Ok((
                CoreCommand::Run {
                    intent: joined,
                    real: *real,
                },
                false,
            ));
        }
        Sub::Status => CoreCommand::Status,
        Sub::Deploy {
            service,
            revision,
            environment,
            provider,
            strategy,
            artifact_name,
            artifact_reference,
            previous_revision,
            namespace,
        } => CoreCommand::Deploy {
            service: service.clone(),
            revision: revision.clone(),
            environment: EnvironmentArg::from(*environment),
            provider: ProviderArg::from(*provider),
            strategy: StrategyArg::from(*strategy),
            artifact_name: artifact_name.clone(),
            artifact_reference: artifact_reference.clone(),
            previous_revision: previous_revision.clone(),
            namespace: namespace.clone(),
        },
        Sub::Vm(VmSub::Start {
            name,
            backend,
            vcpus,
            memory_mib,
            disk_mib,
            ttl_secs,
            container_image,
        }) => CoreCommand::VmStart {
            name: name.clone(),
            backend: BackendArg::from(*backend),
            vcpus: *vcpus,
            memory_mib: *memory_mib,
            disk_mib: *disk_mib,
            ttl_secs: *ttl_secs,
            container_image: container_image.clone(),
        },
        Sub::Sre(SreSub::Tick) => CoreCommand::SreTick,
        Sub::Commands
        | Sub::Bench(_)
        | Sub::BenchReal(_)
        | Sub::Sbom(_)
        | Sub::Iac(_)
        | Sub::Migration(_)
        | Sub::Exec(_)
        | Sub::Orchestrate(_)
        | Sub::Index(_)
        | Sub::Find(_)
        | Sub::Tests(_)
        | Sub::Impact(_)
        | Sub::Replay(_)
        | Sub::Skills(_)
        | Sub::Review(_)
        | Sub::Prune(_)
        | Sub::Sched(_)
        | Sub::Docs(_)
        | Sub::Coverage(_)
        | Sub::Threshold(_)
        | Sub::Credits(_)
        | Sub::Video(_)
        | Sub::Tx(_)
        | Sub::Release(_)
        | Sub::Evidence(_)
        | Sub::Hardening(_)
        | Sub::Regress(_)
        | Sub::Critic(_) => {
            // Handled in `dispatch` before this function is called
            // (library paths, no kernel, no `CoreCommand` variant).
            return Err(anyhow::anyhow!("library path handled in dispatch"));
        }
        Sub::Shutdown { reason } => CoreCommand::Shutdown {
            reason: reason.clone(),
        },
    };
    Ok((cmd, needs_kernel))
}

// ============================================================================
// DRY-RUN
// ============================================================================

/// Print what would happen. Return an exit code. Never boots a
/// kernel and never calls the command surface.
#[allow(clippy::wildcard_enum_match_arm)]
fn dry_run(cli: &Cli, root: &std::path::Path) -> ExitCode {
    println!("dry-run: no changes will be made");
    println!("  root: {}", root.display());
    match &cli.command {
        Sub::Version => println!("  would print version"),
        Sub::Commands => {
            // Read-only inventory: the registry is a pure table, so
            // there is nothing to dry-run and nothing to change.
            println!("  would list the product's slash commands (read-only)");
        }
        Sub::Doctor { .. } => println!("  would run the Phase-1 exit gate"),
        Sub::Isolation => println!("  would report the isolation tier ladder (read-only)"),
        Sub::Status => println!("  would boot the kernel and print a snapshot"),
        Sub::Run {
            real,
            provider,
            intent,
        } => {
            println!(
                "  would run the Phase-1 E2E proof (mode: {})",
                if *real { "real" } else { "hermetic" }
            );
            if *real {
                println!("  provider: {provider:?}");
            }
            println!("  intent: {}", intent.join(" "));
        }
        Sub::Vm(VmSub::Start {
            name,
            backend,
            vcpus,
            memory_mib,
            disk_mib,
            ttl_secs,
            container_image,
            ..
        }) => {
            println!("  would start VM '{name}'");
            println!("    backend: {backend:?}");
            println!("    vcpus: {vcpus} memory: {memory_mib}MiB disk: {disk_mib}MiB");
            println!("    ttl: {ttl_secs}s");
            println!(
                "    image: {}",
                container_image.as_deref().unwrap_or("(backend default)")
            );
        }
        Sub::Deploy {
            service,
            revision,
            environment,
            provider,
            strategy,
            previous_revision,
            namespace,
            ..
        } => {
            println!("  would deploy {service}@{revision}");
            println!("    environment: {environment:?}");
            println!("    provider: {provider:?}");
            println!("    strategy: {strategy:?}");
            println!(
                "    previous revision: {}",
                previous_revision
                    .as_deref()
                    .unwrap_or("(none â€” rollback unavailable)")
            );
            println!(
                "    namespace: {}",
                namespace.as_deref().unwrap_or("(default)")
            );
        }
        Sub::Sre(SreSub::Tick) => println!("  would advance the SRE engine by one tick"),
        Sub::Bench(a) => {
            println!("  would run the mock-component benchmark suite");
            println!("    provider: {:?}", a.provider);
        }
        Sub::BenchReal(a) => {
            println!("  would run the builtin corpus through the real agent");
            println!("    provider: {:?}", a.provider);
            println!("    limit: {}", a.limit);
            println!("    task_timeout_secs: {}", a.task_timeout_secs);
            println!("    retries: {}", a.retries);
            println!("    transcripts: {}", a.transcripts);
            println!("    suite_timeout_secs: {}", a.suite_timeout_secs);
        }
        Sub::Sbom(a) => {
            println!("  would export a CycloneDX SBOM for the workspace");
            println!("    workspace: {}", a.workspace.display());
        }
        Sub::Release(_) => {
            println!("  would sign or verify release artifacts");
            println!("    (release signing reads and writes the artifact directory only)");
        }
        Sub::Evidence(_) => {
            println!("  would verify a run's evidence bundle");
            println!("    (evidence verify re-hashes every artifact the attestation names)");
        }
        Sub::Hardening(a) => {
            println!("  would run the production-hardening audits");
            println!("    workspace: {}", a.workspace.display());
            println!("    checks: unsafe allowlist, kill-switch gate, secret registry");
        }
        Sub::Iac(a) => {
            println!("  would validate IaC files in the workspace");
            println!("    workspace: {}", a.workspace.display());
            println!("    explicit files: {}", a.file.len());
        }
        Sub::Migration(a) => {
            println!("  would run a migration spec against an isolated temp DB");
            println!("    workspace: {}", a.workspace.display());
            println!("    spec: {}", a.spec);
        }
        Sub::Exec(a) => {
            println!("  would run the agent pipeline");
            println!("    provider: {:?}", a.provider);
            println!("    prompt: {}", a.prompt);
        }
        Sub::Orchestrate(a) => {
            println!("  would run the orchestrator pipeline");
            println!("    provider: {:?}", a.provider);
            println!("    prompt: {}", a.prompt);
        }
        Sub::Index(a) => {
            println!("  would {:?} the repository index", a.action);
        }
        Sub::Find(a) => {
            println!("  would search the index for {:?}", a.query);
        }
        Sub::Tests(a) => {
            println!("  would {:?} the test graph", a.action);
            println!("    workspace: {}", a.workspace.display());
        }
        Sub::Impact(a) => {
            println!(
                "  would select the tests affected by {} file(s)",
                a.files.len()
            );
            for f in a.files.iter().take(10) {
                println!("    {f}");
            }
            if a.fail_open {
                println!("    NOTE: --fail-open narrows on an unbounded blast radius");
            }
        }
        Sub::Critic(a) => {
            println!("  would review the diff {:?}", a.diff);
        }
        Sub::Replay(a) => {
            println!("  would replay trajectory run {:?}", a.run_id);
        }
        Sub::Skills(a) => {
            println!("  would list skills in {:?}", a.workspace);
        }
        Sub::Review(a) => {
            println!("  would run the review queue in {:?}", a.workspace);
            if !a.execute.trim().is_empty() {
                println!(
                    "    --execute '{}' would require --yes (explicit consent); decisions stay records without it",
                    a.execute.trim()
                );
            }
        }
        Sub::Prune(a) => {
            println!("  would prune decided reviews in {:?}", a.workspace);
            println!("    keep newest: {}; pending untouched", a.keep);
        }
        Sub::Sched(a) => {
            println!("  would run the scheduler in {:?}", a.workspace);
            println!("    op: {:?}", a.op);
        }
        Sub::Docs(a) => {
            println!("  would export a governance bundle for {:?}", a.workspace);
        }
        Sub::Coverage(a) => {
            println!("  would join coverage for {:?}", a.workspace);
            println!("    mission: {}", a.mission);
            println!("    evidence: {}", a.evidence);
        }
        Sub::Threshold(a) => {
            println!("  would score evidence against a proof threshold");
            println!("    evidence: {}", a.evidence);
            println!("    policy: {}", a.policy);
        }
        Sub::Credits(a) => {
            // `--dry-run` on a ledger action must never touch money.
            // The only mutating action is `grant`, so it is the only
            // one with anything to print; the rest print nothing and
            // exit 0, exactly like the other read-only inventory
            // commands above.
            match &a.action {
                code_cli::CreditsAction::Grant { micros, reason } => {
                    println!("  would grant {micros} micro-EUR");
                    println!("    reason: {reason}");
                }
                code_cli::CreditsAction::Reap { older_than_secs } => {
                    println!("  would release holds older than {older_than_secs}s");
                }
                _ => println!("  would read the credit ledger (no mutation)"),
            }
        }
        Sub::Tx(a) => {
            // `--dry-run` must be able to describe the mutating actions,
            // because `recover` and `rollback` change the workspace. The
            // read-only actions say so, exactly like the credits arm.
            use code_cli::TxAction;
            println!("  workspace: {}", a.workspace.display());
            match &a.action {
                TxAction::Status { open_only } => {
                    println!("  would list transactions (no mutation)");
                    println!("    open only: {open_only}");
                }
                TxAction::Show { id } => println!("  would show transaction {id} (no mutation)"),
                TxAction::Journal { id } => {
                    println!("  would verify and print the journal of {id} (no mutation)");
                }
                TxAction::Leases { all } => {
                    println!("  would list file leases (no mutation)");
                    println!("    include expired: {all}");
                }
                TxAction::Recover { force } => {
                    if *force {
                        println!(
                            "  would reclaim expired leases and roll back interrupted \
                             transactions (FORCED: transactions with a still-valid lease \
                             are rolled back too)"
                        );
                    } else {
                        println!(
                            "  would reclaim expired leases and roll back interrupted \
                             transactions (transactions with a still-valid lease are skipped)"
                        );
                    }
                }
                TxAction::Rollback { id } => {
                    println!("  would roll back transaction {id} from its before-image");
                }
                TxAction::Rebase { id } => {
                    println!(
                        "  would merge transaction {id} onto the current file \
                         (symbol-level 3-way; refuses anything it cannot decide)"
                    );
                }
                TxAction::Commit { id } => {
                    println!("  would write the staged content of transaction {id} and commit it");
                }
                TxAction::Gc { keep } => {
                    println!("  would drop old transactions and unreferenced blobs");
                    println!("    keep newest: {keep}");
                }
            }
        }
        Sub::Video(a) => {
            // Same rule as `credits`: `--dry-run` on the one mutating
            // action must not change the rate card, and the read-only
            // actions print nothing at all.
            match &a.action {
                code_cli::VideoAction::SetPrice {
                    variant,
                    usd_per_second_micros,
                    source,
                    supersede,
                    ..
                } => {
                    println!("  would set {variant} = {usd_per_second_micros} micro-USD/s");
                    println!("    source: {source}");
                    if *supersede {
                        println!("    would close the currently open row for this variant");
                    }
                }
                code_cli::VideoAction::Reap { older_than_secs } => {
                    println!("  would release video holds older than {older_than_secs}s");
                }
                code_cli::VideoAction::Report { .. } => {
                    println!("  would read the video financial report (no mutation)");
                }
                code_cli::VideoAction::Reconcile => {
                    println!("  would resume interrupted video jobs (no mutation)");
                }
                _ => println!("  would read the video provider status (no mutation)"),
            }
        }
        Sub::Regress(a) => {
            println!(
                "  would run cargo test for regressions in {:?}",
                a.workspace
            );
            println!(
                "    provider flag: {:?} (accepted but unused â€” model-free path)",
                a.provider
            );
        }
        Sub::Shutdown { reason } => println!("  would shut down the kernel: {reason}"),
    }
    ExitCode::from(EXIT_OK)
}

// ============================================================================
// CONTEXT BUILDER
// ============================================================================

/// Build a `CommandContext` with a booted kernel.
///
/// The kernel is booted with the mock VM pool and the default
/// deployment provider set. That is the correct local posture; a
/// caller that needs a real backend wires it into the `KernelConfig`
/// before booting.
async fn build_context_with_kernel(root: &std::path::Path) -> anyhow::Result<CommandContext> {
    let kernel = boot_kernel(root).await?;
    Ok(CommandContext::empty().with_kernel(kernel))
}

async fn boot_kernel(root: &std::path::Path) -> anyhow::Result<Arc<MiloKernel>> {
    let cfg = KernelConfig::local(root);
    cfg.validate()
        .map_err(|e| anyhow::anyhow!("kernel config: {e:#}"))?;

    // The mock pool is the correct local default. A production
    // deployment replaces this with `VmPool::new(production_config)`.
    let pool = VmPool::with_mock().map_err(|e| anyhow::anyhow!("vm pool construction: {e:#}"))?;

    let dep_cfg = DeploymentConfig {
        scratch_dir: root.join("runtime").join("deployments"),
        ..Default::default()
    };
    let dep = DeploymentEngine::with_default_providers(dep_cfg)
        .map_err(|e| anyhow::anyhow!("deployment engine construction: {e:#}"))?;

    MiloKernel::boot_with_components(cfg, pool, dep)
        .map_err(|e| anyhow::anyhow!("kernel boot: {e:#}"))
}

// ============================================================================
// ROOT RESOLUTION
// ============================================================================

fn resolve_root(cli: &Cli) -> anyhow::Result<PathBuf> {
    let raw = match &cli.root {
        Some(p) => p.clone(),
        None => {
            std::env::current_dir().map_err(|e| anyhow::anyhow!("cannot determine cwd: {e}"))?
        }
    };
    // Canonicalize. A symlinked root is a security hazard; the
    // engine assumes a plain directory.
    let canonical = raw
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("canonicalize {}: {e}", raw.display()))?;
    if canonical.parent().is_none() {
        return Err(anyhow::anyhow!(
            "refusing to use a filesystem root as the workspace: {}",
            canonical.display()
        ));
    }
    debug!(root = %canonical.display(), "workspace root resolved");
    Ok(canonical)
}

// ============================================================================
// OUTPUT / ERROR RENDERING
// ============================================================================

fn render_output(output: &CommandOutput, json: bool) -> anyhow::Result<()> {
    if json {
        let body = output
            .to_json()
            .map_err(|e| anyhow::anyhow!("serialize output: {e}"))?;
        println!("{body}");
    } else {
        print!("{}", output.render());
    }
    Ok(())
}

fn render_error(err: &CommandError, json: bool) {
    // Error reasons chain subsystem failures whose messages may quote
    // tool outputs â€” same union redaction as every display surface.
    if json {
        match serde_json::to_string_pretty(err) {
            Ok(s) => eprintln!("{}", code_cli::redact(&s)),
            Err(_) => eprintln!("{{\"kind\":\"other\",\"reason\":\"unrenderable error\"}}"),
        }
    } else {
        eprintln!("code: {}", code_cli::redact(&format!("{err}")));
    }
}

// ============================================================================
// EXIT CODE CLASSIFICATION
// ============================================================================

/// Map a `CommandError` to an exit code.
///
/// `KillSwitch`, `KernelShutdown`, and `SubsystemUnavailable` are
/// security-gate refusals: exit 3, distinguishable from a runtime
/// failure (exit 1) and a usage error (exit 2).
fn classify_exit(err: &anyhow::Error) -> u8 {
    if let Some(cmd_err) = err.downcast_ref::<CommandError>() {
        return match cmd_err {
            CommandError::KillSwitch { .. }
            | CommandError::KernelShutdown { .. }
            | CommandError::SubsystemUnavailable { .. } => EXIT_GATE,

            CommandError::InvalidInput { .. } => EXIT_USAGE,

            CommandError::Timeout { .. }
            | CommandError::SubsystemFailed { .. }
            | CommandError::Other { .. } => EXIT_RUNTIME,
        };
    }

    EXIT_RUNTIME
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

    // ---------------------------------------------------------------
    // Exit code stability
    // ---------------------------------------------------------------

    #[test]
    fn exit_codes_are_distinct() {
        let mut seen = std::collections::BTreeSet::new();
        for c in [EXIT_OK, EXIT_RUNTIME, EXIT_USAGE, EXIT_GATE] {
            assert!(seen.insert(c), "duplicate exit code: {c}");
        }
    }

    // ---------------------------------------------------------------
    // Classification
    // ---------------------------------------------------------------

    #[test]
    fn classify_kill_switch_is_gate() {
        let e: anyhow::Error = CommandError::KillSwitch {
            reason: "test".into(),
        }
        .into();
        assert_eq!(classify_exit(&e), EXIT_GATE);
    }

    #[test]
    fn classify_kernel_shutdown_is_gate() {
        let e: anyhow::Error = CommandError::KernelShutdown {
            reason: "test".into(),
        }
        .into();
        assert_eq!(classify_exit(&e), EXIT_GATE);
    }

    #[test]
    fn classify_subsystem_unavailable_is_gate() {
        let e: anyhow::Error = CommandError::SubsystemUnavailable {
            subsystem: "kernel",
        }
        .into();
        assert_eq!(classify_exit(&e), EXIT_GATE);
    }

    #[test]
    fn classify_invalid_input_is_usage() {
        let e: anyhow::Error = CommandError::InvalidInput {
            reason: "empty".into(),
        }
        .into();
        assert_eq!(classify_exit(&e), EXIT_USAGE);
    }

    #[test]
    fn classify_timeout_is_runtime() {
        let e: anyhow::Error = CommandError::Timeout {
            command: "doctor",
            secs: 600,
        }
        .into();
        assert_eq!(classify_exit(&e), EXIT_RUNTIME);
    }

    #[test]
    fn classify_subsystem_failed_is_runtime() {
        let e: anyhow::Error = CommandError::SubsystemFailed {
            subsystem: "deployment",
            reason: "boom".into(),
        }
        .into();
        assert_eq!(classify_exit(&e), EXIT_RUNTIME);
    }

    #[test]
    fn classify_generic_error_is_runtime() {
        let e = anyhow::anyhow!("something went wrong");
        assert_eq!(classify_exit(&e), EXIT_RUNTIME);
    }

    // ---------------------------------------------------------------
    // Command translation
    // ---------------------------------------------------------------

    #[test]
    fn cli_parses_doctor() {
        let cli = Cli::try_parse_from(["code", "doctor"]).unwrap();
        assert!(matches!(cli.command, Sub::Doctor { .. }));
    }

    #[test]
    fn cli_parses_status() {
        let cli = Cli::try_parse_from(["code", "status"]).unwrap();
        assert!(matches!(cli.command, Sub::Status));
    }

    #[test]
    fn cli_parses_version() {
        let cli = Cli::try_parse_from(["code", "version"]).unwrap();
        assert!(matches!(cli.command, Sub::Version));
    }

    #[test]
    fn cli_parses_run_with_multiword_intent() {
        let cli = Cli::try_parse_from(["code", "run", "build", "a", "saas"]).unwrap();
        match cli.command {
            Sub::Run {
                real,
                provider,
                intent,
            } => {
                assert!(!real);
                assert!(matches!(provider, ModelChoice::Local));
                assert_eq!(intent, vec!["build", "a", "saas"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn cli_parses_run_real() {
        let cli = Cli::try_parse_from(["code", "run", "--real", "test"]).unwrap();
        match cli.command {
            Sub::Run {
                real,
                provider,
                intent,
            } => {
                assert!(real);
                assert!(matches!(provider, ModelChoice::Local));
                assert_eq!(intent, vec!["test"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn cli_parses_run_real_with_provider() {
        let cli =
            Cli::try_parse_from(["code", "run", "--real", "--provider", "spark", "test"]).unwrap();
        match cli.command {
            Sub::Run {
                real,
                provider,
                intent,
            } => {
                assert!(real);
                assert!(matches!(provider, ModelChoice::Spark));
                assert_eq!(intent, vec!["test"]);
            }
            _ => panic!("expected Run"),
        }
    }

    #[test]
    fn cli_rejects_run_without_intent() {
        assert!(Cli::try_parse_from(["code", "run"]).is_err());
    }

    #[test]
    fn cli_parses_vm_start() {
        let cli =
            Cli::try_parse_from(["code", "vm", "start", "my-vm", "--backend", "mock"]).unwrap();
        match cli.command {
            Sub::Vm(VmSub::Start { name, backend, .. }) => {
                assert_eq!(name, "my-vm");
                assert!(matches!(backend, BackendCli::Mock));
            }
            _ => panic!("expected Vm Start"),
        }
    }

    #[test]
    fn cli_parses_deploy_with_defaults() {
        let cli = Cli::try_parse_from(["code", "deploy", "svc", "v1"]).unwrap();
        match cli.command {
            Sub::Deploy {
                service,
                revision,
                environment,
                provider,
                strategy,
                ..
            } => {
                assert_eq!(service, "svc");
                assert_eq!(revision, "v1");
                assert!(matches!(environment, EnvCli::Dev));
                assert!(matches!(provider, ProviderCli::Local));
                assert!(matches!(strategy, StrategyCli::Rolling));
            }
            _ => panic!("expected Deploy"),
        }
    }

    #[test]
    fn cli_parses_deploy_cloud_vm_alias() {
        let cli =
            Cli::try_parse_from(["code", "deploy", "svc", "v1", "--provider", "cloud-vm"]).unwrap();
        match cli.command {
            Sub::Deploy { provider, .. } => {
                assert!(matches!(provider, ProviderCli::CloudVm));
            }
            _ => panic!("expected Deploy"),
        }
    }

    #[test]
    fn cli_parses_deploy_blue_green_alias() {
        let cli = Cli::try_parse_from(["code", "deploy", "svc", "v1", "--strategy", "blue-green"])
            .unwrap();
        match cli.command {
            Sub::Deploy { strategy, .. } => {
                assert!(matches!(strategy, StrategyCli::BlueGreen));
            }
            _ => panic!("expected Deploy"),
        }
    }

    #[test]
    fn cli_parses_sre_tick() {
        let cli = Cli::try_parse_from(["code", "sre", "tick"]).unwrap();
        assert!(matches!(cli.command, Sub::Sre(SreSub::Tick)));
    }

    #[test]
    fn cli_parses_bench_with_defaults() {
        let cli = Cli::try_parse_from(["code", "bench"]).unwrap();
        match cli.command {
            Sub::Bench(a) => {
                assert!(matches!(a.provider, ModelChoice::Local));
                assert!(a.baseline.is_empty());
            }
            _ => panic!("expected Bench"),
        }
    }

    #[test]
    fn cli_parses_bench_real_with_limit() {
        let cli =
            Cli::try_parse_from(["code", "bench-real", "--provider", "turbo", "--limit", "3"])
                .unwrap();
        match cli.command {
            Sub::BenchReal(a) => {
                assert!(matches!(a.provider, ModelChoice::Turbo));
                assert_eq!(a.limit, 3);
                // Long-run knobs default to the historic tight values.
                assert_eq!(a.task_timeout_secs, 180);
                assert_eq!(a.retries, 0);
                assert!(!a.transcripts);
                assert_eq!(a.suite_timeout_secs, 1800);
            }
            _ => panic!("expected BenchReal"),
        }
    }

    #[test]
    fn cli_parses_bench_real_long_run_flags() {
        let cli = Cli::try_parse_from([
            "code",
            "bench-real",
            "--task-timeout-secs",
            "600",
            "--retries",
            "2",
            "--transcripts",
            "--suite-timeout-secs",
            "7200",
        ])
        .unwrap();
        match cli.command {
            Sub::BenchReal(a) => {
                assert_eq!(a.task_timeout_secs, 600);
                assert_eq!(a.retries, 2);
                assert!(a.transcripts);
                assert_eq!(a.suite_timeout_secs, 7200);
            }
            _ => panic!("expected BenchReal"),
        }
    }

    #[test]
    fn cli_parses_sbom_with_defaults() {
        let cli = Cli::try_parse_from(["code", "sbom"]).unwrap();
        match cli.command {
            Sub::Sbom(a) => {
                assert!(a.out.is_empty());
            }
            _ => panic!("expected Sbom"),
        }
    }

    #[test]
    fn cli_parses_iac_with_files_and_kind() {
        let cli = Cli::try_parse_from([
            "code",
            "iac",
            "--file",
            "Dockerfile",
            "--file",
            "k8s/app.yaml",
            "--kind",
            "k8s",
        ])
        .unwrap();
        match cli.command {
            Sub::Iac(a) => {
                assert_eq!(a.file.len(), 2);
                assert_eq!(a.kind, "k8s");
            }
            _ => panic!("expected Iac"),
        }
    }

    #[test]
    fn cli_parses_migration_with_spec() {
        let cli = Cli::try_parse_from(["code", "migration", "--spec", "spec.json"]).unwrap();
        match cli.command {
            Sub::Migration(a) => {
                assert_eq!(a.spec, "spec.json");
                assert!(a.scope.is_empty());
                assert!(a.out.is_empty());
            }
            _ => panic!("expected Migration"),
        }
    }

    #[test]
    fn cli_parses_exec_with_prompt() {
        let cli = Cli::try_parse_from(["code", "exec", "fix the bug"]).unwrap();
        match cli.command {
            Sub::Exec(a) => assert_eq!(a.prompt, "fix the bug"),
            _ => panic!("expected Exec"),
        }
    }

    #[test]
    fn cli_parses_orchestrate_with_prompt() {
        let cli = Cli::try_parse_from(["code", "orchestrate", "ship it"]).unwrap();
        match cli.command {
            Sub::Orchestrate(a) => assert_eq!(a.prompt, "ship it"),
            _ => panic!("expected Orchestrate"),
        }
    }

    #[test]
    fn cli_parses_index_rebuild() {
        let cli = Cli::try_parse_from(["code", "index", "rebuild"]).unwrap();
        assert!(matches!(cli.command, Sub::Index(_)));
    }

    #[test]
    fn cli_parses_find_with_query() {
        let cli = Cli::try_parse_from(["code", "find", "symbol"]).unwrap();
        match cli.command {
            Sub::Find(a) => assert_eq!(a.query, "symbol"),
            _ => panic!("expected Find"),
        }
    }

    #[test]
    fn cli_parses_critic_with_diff() {
        let cli = Cli::try_parse_from(["code", "critic", "-"]).unwrap();
        match cli.command {
            Sub::Critic(a) => assert_eq!(a.diff, "-"),
            _ => panic!("expected Critic"),
        }
    }

    #[test]
    fn cli_parses_replay_with_run_id() {
        let cli = Cli::try_parse_from(["code", "replay", "run-1"]).unwrap();
        match cli.command {
            Sub::Replay(a) => assert_eq!(a.run_id, "run-1"),
            _ => panic!("expected Replay"),
        }
    }

    #[test]
    fn cli_parses_skills_with_show() {
        let cli = Cli::try_parse_from(["code", "skills", "--show", "review-queue"]).unwrap();
        match cli.command {
            Sub::Skills(a) => assert_eq!(a.show, "review-queue"),
            _ => panic!("expected Skills"),
        }
    }

    #[test]
    fn cli_parses_review_with_defaults() {
        let cli = Cli::try_parse_from(["code", "review"]).unwrap();
        match cli.command {
            Sub::Review(a) => {
                assert!(a.show.is_empty());
                assert!(a.decide.is_empty());
            }
            _ => panic!("expected Review"),
        }
    }

    #[test]
    fn cli_parses_review_decide() {
        let cli = Cli::try_parse_from(["code", "review", "--decide", "rv-1", "--accept"]).unwrap();
        match cli.command {
            Sub::Review(a) => {
                assert_eq!(a.decide, "rv-1");
                assert!(a.accept);
            }
            _ => panic!("expected Review"),
        }
    }

    #[test]
    fn cli_parses_review_execute_needs_explicit_consent() {
        let cli = Cli::try_parse_from(["code", "review", "--execute", "rv-1", "--yes"]).unwrap();
        match cli.command {
            Sub::Review(a) => {
                assert_eq!(a.execute, "rv-1");
                assert!(a.yes);
                // Consent defaults to off: parsing without --yes must
                // not imply consent.
                let cli2 = Cli::try_parse_from(["code", "review"]).unwrap();
                match cli2.command {
                    Sub::Review(b) => assert!(!b.yes),
                    _ => panic!("expected Review"),
                }
            }
            _ => panic!("expected Review"),
        }
    }

    #[test]
    fn cli_parses_prune_with_defaults() {
        let cli = Cli::try_parse_from(["code", "prune"]).unwrap();
        match cli.command {
            Sub::Prune(a) => {
                assert_eq!(a.keep, 128);
            }
            _ => panic!("expected Prune"),
        }
    }

    #[test]
    fn cli_parses_docs_with_defaults() {
        let cli = Cli::try_parse_from(["code", "docs"]).unwrap();
        match cli.command {
            Sub::Docs(a) => {
                assert!(a.out.is_empty());
            }
            _ => panic!("expected Docs"),
        }
    }

    #[test]
    fn cli_parses_docs_with_evidence() {
        let cli = Cli::try_parse_from(["code", "docs", "--evidence", "evidence.json"]).unwrap();
        match cli.command {
            Sub::Docs(a) => {
                assert_eq!(a.evidence, "evidence.json");
                assert!(a.out.is_empty());
            }
            _ => panic!("expected Docs"),
        }
    }

    #[test]
    fn cli_parses_coverage_with_files() {
        let cli = Cli::try_parse_from([
            "code",
            "coverage",
            "--mission",
            "mission.json",
            "--evidence",
            "evidence.json",
        ])
        .unwrap();
        match cli.command {
            Sub::Coverage(a) => {
                assert_eq!(a.mission, "mission.json");
                assert_eq!(a.evidence, "evidence.json");
                assert!(a.out.is_empty());
            }
            _ => panic!("expected Coverage"),
        }
    }

    #[test]
    fn cli_parses_threshold_with_evidence_and_policy() {
        let cli = Cli::try_parse_from([
            "code",
            "threshold",
            "--evidence",
            "evidence.json",
            "--policy",
            "severity",
        ])
        .unwrap();
        match cli.command {
            Sub::Threshold(a) => {
                assert_eq!(a.evidence, "evidence.json");
                assert_eq!(a.policy, "severity");
                assert!(a.out.is_empty());
            }
            _ => panic!("expected Threshold"),
        }
    }

    #[test]
    fn threshold_defaults_to_the_standard_policy() {
        let cli = Cli::try_parse_from(["code", "threshold"]).unwrap();
        match cli.command {
            Sub::Threshold(a) => assert_eq!(a.policy, "standard"),
            _ => panic!("expected Threshold"),
        }
    }

    #[test]
    fn cli_parses_regress_with_provider() {
        // Mirrors the continuous-eval workflow invocation.
        let cli = Cli::try_parse_from(["code", "regress", "--provider", "turbo"]).unwrap();
        match cli.command {
            Sub::Regress(a) => {
                assert!(matches!(a.provider, code_cli::ProviderChoice::Turbo));
            }
            _ => panic!("expected Regress"),
        }
    }

    #[test]
    fn cli_parses_sched_subcommands() {
        let cli = Cli::try_parse_from(["code", "sched", "list"]).unwrap();
        match cli.command {
            Sub::Sched(a) => assert!(matches!(a.op, code_cli::SchedOp::List)),
            _ => panic!("expected Sched"),
        }
        let cli = Cli::try_parse_from([
            "code",
            "sched",
            "add",
            "--cron",
            "0 2 * * *",
            "--task",
            "nightly",
        ])
        .unwrap();
        match cli.command {
            Sub::Sched(a) => match a.op {
                code_cli::SchedOp::Add { cron, task, .. } => {
                    assert_eq!(cron, "0 2 * * *");
                    assert_eq!(task, "nightly");
                }
                _ => panic!("expected Sched::Add"),
            },
            _ => panic!("expected Sched"),
        }
        let cli = Cli::try_parse_from(["code", "sched", "remove", "sch-1"]).unwrap();
        match cli.command {
            Sub::Sched(a) => assert!(matches!(a.op, code_cli::SchedOp::Remove { .. })),
            _ => panic!("expected Sched"),
        }
        let cli = Cli::try_parse_from(["code", "sched", "run-once"]).unwrap();
        match cli.command {
            Sub::Sched(a) => assert!(matches!(a.op, code_cli::SchedOp::RunOnce)),
            _ => panic!("expected Sched"),
        }
    }

    #[test]
    fn provider_choice_maps_one_to_one() {
        assert!(matches!(
            map_provider_choice(ModelChoice::Local),
            LibProviderChoice::Local
        ));
        assert!(matches!(
            map_provider_choice(ModelChoice::Turbo),
            LibProviderChoice::Turbo
        ));
        assert!(matches!(
            map_provider_choice(ModelChoice::Moonshot),
            LibProviderChoice::Moonshot
        ));
        assert!(matches!(
            map_provider_choice(ModelChoice::Spark),
            LibProviderChoice::Spark
        ));
        assert!(matches!(
            map_provider_choice(ModelChoice::Free),
            LibProviderChoice::Free
        ));
    }

    #[test]
    fn cli_parses_shutdown() {
        let cli = Cli::try_parse_from(["code", "shutdown"]).unwrap();
        match cli.command {
            Sub::Shutdown { reason } => {
                assert!(!reason.is_empty());
            }
            _ => panic!("expected Shutdown"),
        }
    }

    #[test]
    fn cli_parses_shutdown_with_reason() {
        let cli = Cli::try_parse_from(["code", "shutdown", "--reason", "maintenance"]).unwrap();
        match cli.command {
            Sub::Shutdown { reason } => assert_eq!(reason, "maintenance"),
            _ => panic!("expected Shutdown"),
        }
    }

    #[test]
    fn cli_rejects_no_subcommand() {
        assert!(Cli::try_parse_from(["code"]).is_err());
    }

    // ---------------------------------------------------------------
    // Value enum conversions
    // ---------------------------------------------------------------

    #[test]
    fn env_converts_to_core() {
        assert_eq!(EnvironmentArg::from(EnvCli::Dev), EnvironmentArg::Dev);
        assert_eq!(
            EnvironmentArg::from(EnvCli::Staging),
            EnvironmentArg::Staging
        );
        assert_eq!(
            EnvironmentArg::from(EnvCli::Production),
            EnvironmentArg::Production
        );
    }

    #[test]
    fn provider_converts_to_core() {
        assert_eq!(ProviderArg::from(ProviderCli::Local), ProviderArg::Local);
        assert_eq!(ProviderArg::from(ProviderCli::Docker), ProviderArg::Docker);
        assert_eq!(
            ProviderArg::from(ProviderCli::Kubernetes),
            ProviderArg::Kubernetes
        );
        assert_eq!(
            ProviderArg::from(ProviderCli::CloudVm),
            ProviderArg::CloudVm
        );
    }

    #[test]
    fn strategy_converts_to_core() {
        assert_eq!(
            StrategyArg::from(StrategyCli::Recreate),
            StrategyArg::Recreate
        );
        assert_eq!(
            StrategyArg::from(StrategyCli::Rolling),
            StrategyArg::Rolling
        );
        assert_eq!(
            StrategyArg::from(StrategyCli::BlueGreen),
            StrategyArg::BlueGreen
        );
        assert_eq!(StrategyArg::from(StrategyCli::Canary), StrategyArg::Canary);
    }

    #[test]
    fn backend_converts_to_core() {
        assert_eq!(
            BackendArg::from(BackendCli::Firecracker),
            BackendArg::Firecracker
        );
        assert_eq!(BackendArg::from(BackendCli::Qemu), BackendArg::Qemu);
        assert_eq!(
            BackendArg::from(BackendCli::Container),
            BackendArg::Container
        );
        assert_eq!(BackendArg::from(BackendCli::Mock), BackendArg::Mock);
    }

    // ---------------------------------------------------------------
    // Command building
    // ---------------------------------------------------------------

    #[test]
    fn build_command_doctor_does_not_need_kernel() {
        let cli = Cli::try_parse_from(["code", "doctor"]).unwrap();
        let (cmd, needs_kernel) = build_command(&cli).unwrap();
        assert!(matches!(cmd, CoreCommand::Doctor));
        assert!(!needs_kernel);
    }

    #[test]
    fn build_command_run_does_not_need_kernel() {
        let cli = Cli::try_parse_from(["code", "run", "test"]).unwrap();
        let (cmd, needs_kernel) = build_command(&cli).unwrap();
        assert!(matches!(cmd, CoreCommand::Run { .. }));
        assert!(!needs_kernel);
    }

    #[test]
    fn build_command_status_needs_kernel() {
        let cli = Cli::try_parse_from(["code", "status"]).unwrap();
        let (cmd, needs_kernel) = build_command(&cli).unwrap();
        assert!(matches!(cmd, CoreCommand::Status));
        assert!(needs_kernel);
    }

    #[test]
    fn build_command_deploy_needs_kernel() {
        let cli = Cli::try_parse_from(["code", "deploy", "svc", "v1"]).unwrap();
        let (cmd, needs_kernel) = build_command(&cli).unwrap();
        assert!(matches!(cmd, CoreCommand::Deploy { .. }));
        assert!(needs_kernel);
    }

    #[test]
    fn build_command_vm_start() {
        let cli = Cli::try_parse_from(["code", "vm", "start", "vm1", "--backend", "mock"]).unwrap();
        let (cmd, needs_kernel) = build_command(&cli).unwrap();
        match cmd {
            CoreCommand::VmStart { name, .. } => assert_eq!(name, "vm1"),
            _ => panic!("expected VmStart"),
        }
        assert!(needs_kernel);
    }

    #[test]
    fn build_command_sre_tick_needs_kernel() {
        let cli = Cli::try_parse_from(["code", "sre", "tick"]).unwrap();
        let (cmd, needs_kernel) = build_command(&cli).unwrap();
        assert!(matches!(cmd, CoreCommand::SreTick));
        assert!(needs_kernel);
    }

    #[test]
    fn build_command_shutdown_needs_kernel() {
        let cli = Cli::try_parse_from(["code", "shutdown"]).unwrap();
        let (cmd, needs_kernel) = build_command(&cli).unwrap();
        assert!(matches!(cmd, CoreCommand::Shutdown { .. }));
        assert!(needs_kernel);
    }

    // ---------------------------------------------------------------
    // `--root` tier contract (`uses_global_root`)
    // ---------------------------------------------------------------

    #[test]
    fn root_tier_kernel_booted_commands() {
        // UNVERIFIED (no build/test in this pass): pins which
        // commands boot the kernel from `--root`. Every argv form
        // below is copied from an existing passing parse test.
        for argv in [
            vec!["code", "status"],
            vec!["code", "deploy", "svc", "v1"],
            vec!["code", "vm", "start", "vm1", "--backend", "mock"],
            vec!["code", "sre", "tick"],
            vec!["code", "shutdown"],
        ] {
            let cli = Cli::try_parse_from(argv.clone()).unwrap();
            assert!(uses_global_root(&cli.command), "{argv:?}");
        }
    }

    #[test]
    fn root_tier_library_and_kernelless_commands() {
        // Same proof status as above. `--root` is inert (warns) for
        // all of these; they resolve their own `--workspace` or run
        // kernel-less. Argv forms copied from existing parse tests
        // (plus all-defaulted bare forms).
        for argv in [
            vec!["code", "doctor"],
            vec!["code", "run", "test"],
            vec!["code", "bench"],
            vec!["code", "bench-real"],
            vec!["code", "sbom"],
            vec!["code", "iac"],
            vec!["code", "migration", "--spec", "spec.json"],
            vec!["code", "exec", "fix the bug"],
            vec!["code", "orchestrate", "ship it"],
            vec!["code", "index", "rebuild"],
            vec!["code", "find", "symbol"],
            vec!["code", "critic", "-"],
            vec!["code", "replay", "run-1"],
            vec!["code", "skills", "--show", "review-queue"],
            vec!["code", "review"],
            vec!["code", "prune"],
            vec!["code", "docs"],
            vec!["code", "coverage"],
            vec!["code", "threshold"],
            vec!["code", "regress", "--provider", "turbo"],
            vec!["code", "sched", "list"],
            vec!["code", "hardening"],
            vec!["code", "release", "verify"],
            vec!["code", "release", "sign", "--dir", "dist"],
            vec!["code", "release", "keygen"],
        ] {
            let cli = Cli::try_parse_from(argv.clone()).unwrap();
            assert!(!uses_global_root(&cli.command), "{argv:?}");
        }
    }

    #[test]
    fn cli_parses_release_sign_flags() {
        let cli = Cli::try_parse_from([
            "code",
            "release",
            "sign",
            "--dir",
            "target/dist",
            "--version",
            "0.1.0",
            "--commit",
            "deadbeef",
            "--profile",
            "dist",
            "--toolchain",
            "1.99.0",
        ])
        .unwrap();
        match cli.command {
            Sub::Release(a) => match a.sub {
                ReleaseSub::Sign {
                    dir,
                    version,
                    commit,
                    profile,
                    toolchain,
                    generate,
                    ..
                } => {
                    assert_eq!(dir, PathBuf::from("target/dist"));
                    assert_eq!(version, "0.1.0");
                    assert_eq!(commit, "deadbeef");
                    assert_eq!(profile, "dist");
                    assert_eq!(toolchain, "1.99.0");
                    assert!(!generate);
                }
                other => panic!("expected ReleaseSub::Sign, got {other:?}"),
            },
            other => panic!("expected Sub::Release, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_release_verify_with_repeated_trust_flags() {
        let cli = Cli::try_parse_from([
            "code", "release", "verify", "--dir", "dist", "--trust", "aa", "--trust", "bb",
        ])
        .unwrap();
        match cli.command {
            Sub::Release(a) => match a.sub {
                ReleaseSub::Verify {
                    trust,
                    dir,
                    manifest,
                    ..
                } => {
                    assert_eq!(trust, vec!["aa".to_string(), "bb".to_string()]);
                    assert_eq!(dir, PathBuf::from("dist"));
                    assert!(
                        manifest.is_empty(),
                        "manifest defaults to <dir>/release.manifest.json"
                    );
                }
                other => panic!("expected ReleaseSub::Verify, got {other:?}"),
            },
            other => panic!("expected Sub::Release, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_release_subcommands_keygen_and_public_key() {
        let cli = Cli::try_parse_from(["code", "release", "keygen"]).unwrap();
        assert!(matches!(
            cli.command,
            Sub::Release(a) if matches!(a.sub, ReleaseSub::Keygen)
        ));

        let cli = Cli::try_parse_from(["code", "release", "public-key", "--key", "abcd"]).unwrap();
        match cli.command {
            Sub::Release(a) => match a.sub {
                ReleaseSub::PublicKey { key } => assert_eq!(key, "abcd"),
                other => panic!("expected ReleaseSub::PublicKey, got {other:?}"),
            },
            other => panic!("expected Sub::Release, got {other:?}"),
        }
    }

    #[test]
    fn cli_parses_hardening_flags() {
        let cli =
            Cli::try_parse_from(["code", "hardening", "--workspace", ".", "--write"]).unwrap();
        match cli.command {
            Sub::Hardening(a) => {
                assert_eq!(a.workspace, PathBuf::from("."));
                assert!(a.write);
                assert!(a.key.is_empty());
                assert!(!a.json);
            }
            other => panic!("expected Sub::Hardening, got {other:?}"),
        }
    }

    // ---------------------------------------------------------------
    // Global flags
    // ---------------------------------------------------------------

    #[test]
    fn global_json_flag() {
        let cli = Cli::try_parse_from(["code", "--json", "status"]).unwrap();
        assert!(cli.json);
    }

    #[test]
    fn global_dry_run_flag() {
        let cli = Cli::try_parse_from(["code", "--dry-run", "status"]).unwrap();
        assert!(cli.dry_run);
    }

    #[test]
    fn global_root_flag() {
        let cli = Cli::try_parse_from(["code", "--root", "/tmp", "status"]).unwrap();
        assert_eq!(cli.root, Some(PathBuf::from("/tmp")));
    }

    #[test]
    fn global_log_flag() {
        let cli = Cli::try_parse_from(["code", "--log", "debug", "status"]).unwrap();
        assert_eq!(cli.log, "debug");
    }

    // ---------------------------------------------------------------
    // Root resolution
    // ---------------------------------------------------------------

    #[test]
    fn resolve_root_rejects_filesystem_root() {
        let cli = Cli::try_parse_from(["code", "--root", "/", "status"]).unwrap();
        assert!(resolve_root(&cli).is_err());
    }

    #[test]
    fn resolve_root_accepts_cwd() {
        let cli = Cli::try_parse_from(["code", "status"]).unwrap();
        assert!(resolve_root(&cli).is_ok());
    }

    // ---------------------------------------------------------------
    // Sub-eum coverage
    // ---------------------------------------------------------------

    #[test]
    fn all_top_level_subcommands_parse() {
        // If any subcommand fails to parse with an empty arg list
        // where allowed, that is a bug in the CLI definition.
        for args in [
            vec!["code", "version"],
            vec!["code", "commands"],
            vec!["code", "doctor"],
            vec!["code", "isolation"],
            vec!["code", "status"],
            vec!["code", "run", "x"],
            vec!["code", "sre", "tick"],
            vec!["code", "shutdown"],
        ] {
            let cli = Cli::try_parse_from(&args)
                .unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
            assert!(matches!(
                cli.command,
                Sub::Version
                    | Sub::Commands
                    | Sub::Doctor { .. }
                    | Sub::Isolation
                    | Sub::Status
                    | Sub::Run { .. }
                    | Sub::Sre(_)
                    | Sub::Shutdown { .. }
            ));
        }
    }

    // ---------------------------------------------------------------
    // The registry-backed command surface
    // ---------------------------------------------------------------

    #[test]
    fn the_help_carries_the_registry_listing() {
        // `code help`, `code --help` and `code -h` answer "what can I
        // type?" from the canonical registry. The listing is read, not
        // written: every command the registry registers is named in the
        // help, and a command the registry does not register is not.
        let help = cli_command().render_help().to_string();
        assert!(
            help.contains("code slash commands"),
            "the help must carry the registry listing:\n{help}"
        );
        for entry in code_core::command_registry::entries() {
            assert!(
                help.contains(entry.name),
                "{} is missing from the help",
                entry.name
            );
        }
    }

    #[test]
    fn the_commands_subcommand_needs_no_root() {
        // The registry is a pure table: no kernel, no workspace, no
        // provider. A `--root` on this command would be ignored, and
        // the CLI says so rather than pretending to boot.
        let cli = Cli::try_parse_from(["code", "--root", "/tmp", "commands"]).unwrap();
        assert!(!uses_global_root(&cli.command));
        assert!(matches!(cli.command, Sub::Commands));
    }
}




