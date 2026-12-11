// code — Local-first coding agent.
// Copyright (c) code. All rights reserved.
//
#![allow(clippy::print_stderr, clippy::print_stdout, clippy::field_reassign_with_default)]

use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use code_core::agent::{Agent, AgentEvent, ConsentLevel, ConsentPolicy, ConsentResponse};
use code_core::agent_wiring_v2::{
    WiredAgentV2, WiringConfigV2, DEFAULT_CONSENT_APPROVAL_DEADLINE_SECS,
};
use code_core::bench_corpus::BenchCorpus;
use code_core::bench_real_world::{BenchConfig, BenchRunner as RealBenchRunner};
use code_core::benchmarks::{self, BenchRunner};
use code_core::bootstrap::{self, BootstrapConfig};
use code_core::critic::Critic;
use code_core::index::RepoIndex;
use code_core::isolation::{
    IsolationEnforcer, IsolationPolicy, IsolationProof, IsolationRequest, IsolationTier,
};
use code_core::llm::Provider;
use code_core::observability::MetricsRecorder;
use code_core::orchestrator::Orchestrator;
use code_core::regression::{
    RegressionConfig, RegressionDetector, TestResult, TestStatus, TestSuiteRun,
};
use code_core::tools::ToolContext;

use code_core::task_state::{AutonomyBudget, TaskMachine};
use code_core::test_graph::{TestGraph, TestGraphConfig};
use code_core::test_impact::{
    cochange_from_git, ChangeSet, ImpactAnalyzer, ImpactConfig, DEFAULT_MAX_COCHANGE_COMMITS,
    MAX_COCHANGE_PAIRS,
};
use regex::Regex;
use serde_json::json;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::mpsc;

// ============================================================================
// CREDITS OPERATOR SURFACE
// ============================================================================
//
// `credits` is the terminal half of the metering subsystem. It lives in
// its own file because it is a self-contained operator tool: no run
// path calls it, and it calls no run path. The split keeps argv
// parsing out of `lib.rs` and keeps the ledger rules in
// `code_core::billing` / `code_core::metering`, where they are proven.
pub mod credits;
// The Video Studio operator surface. Same split and same reason: the
// pricing, job and media rules live in `code_core::video_studio`, and
// this file only owns argv, exit codes and formatting. It reads the same
// database and the same ledger the desktop charges from, so the terminal
// and the app cannot answer "how much did we make" differently.
pub mod video;
// The product's slash commands, as the terminal shows them. The FACTS
// live in `code_core::command_registry` — the one table the desktop's
// palette reads too — and this module owns only the layout. It holds no
// command name and no section order of its own.
pub mod registry;

pub use credits::{cmd_credits, CreditsAction, CreditsArgs, EXIT_CREDITS_INTEGRITY};
pub use registry::{cmd_commands, help_listing, registry_entries, render_listing};
pub use video::{cmd_video, VideoAction, VideoArgs, EXIT_VIDEO_BLOCKED};

pub const EXIT_OK: u8 = 0;
pub const EXIT_TASK_FAILED: u8 = 1;
pub const EXIT_USAGE: u8 = 2;
pub const EXIT_PROVIDER: u8 = 3;
pub const EXIT_TOOL: u8 = 4;
pub const EXIT_TIMEOUT: u8 = 5;
pub const EXIT_SANDBOX: u8 = 6;
/// The run was refused by the credit ledger: insufficient balance, an
/// unpriced model, or an unusable metering policy.
///
/// Distinct from `EXIT_TASK_FAILED` on purpose. "The task failed" and
/// "the task was never allowed to start because it could not be paid
/// for" are different events for a CI job, a support ticket, and a
/// user's bank statement, and collapsing them into one code makes the
/// first metric lie about the second.
pub const EXIT_CREDITS: u8 = 7;
pub const EXIT_INTERRUPTED: u8 = 130;

// ============================================================================
// CREDIT METERING — the one place the CLI decides whether a run may run
// ============================================================================
//
// `billing::consume` had zero call sites: credits could be bought and
// never spent. `metering` is now the single enforcement path, and the
// CLI is one of the two run surfaces that goes through it.
//
// The helpers below are deliberately thin. Policy resolution,
// locality, pricing, and the reserve/settle cycle all live in
// `code_core::metering`; the CLI only translates argv and prints. If a
// second copy of the pricing rule appeared here, the CLI and the
// desktop could charge two different prices for the same model, which
// is the one bug this work exists to make impossible.

/// Directory holding the credit ledger (`billing.json`).
///
/// Resolves to the same path the desktop uses, so a balance bought in
/// the app is the balance spent from the terminal. `CODE_DATA_DIR`
/// wins for a self-hosted deployment.
/// `CODE_CREDITS_DIR` is honoured here, not only in `code credits`.
///
/// It was previously read by the `credits` command alone, which made
/// `code credits status` answer about one ledger while `code exec` spent
/// from another — the exact "the number is not the number" failure a
/// money surface must not have. An operator who points the ledger
/// somewhere must point every reader and writer at the same place.
///
/// Public because the operator surface (`credits`, `doctor`) and the run
/// paths must resolve it the SAME way. One name, one rule.
pub fn ledger_dir() -> Result<PathBuf> {
    ledger_dir_from("", std::env::var("CODE_CREDITS_DIR").ok().as_deref())
}

/// Where the credit ledger lives.
///
/// ONE function decides this, and both the run paths and the `credits`
/// commands go through it. A `status` that reports one balance while
/// the run spends another is the exact failure this subsystem exists
/// to make impossible, and two copies of this precedence rule are two
/// chances to drift apart.
///
/// Precedence: the explicit flag, then `CODE_CREDITS_DIR`, then the
/// platform data directory.
///
/// The pure part is separated out (`ledger_dir_from`) so the precedence
/// can be TESTED. A test that set `CODE_CREDITS_DIR` would mutate the
/// process environment, and every other test in the crate would race
/// it — so the variable is passed in, not read.
pub fn ledger_dir_from(explicit: &str, env_value: Option<&str>) -> Result<PathBuf> {
    if !explicit.trim().is_empty() {
        return Ok(PathBuf::from(explicit.trim()));
    }
    if let Some(v) = env_value {
        let t = v.trim();
        if !t.is_empty() {
            return Ok(PathBuf::from(t));
        }
    }
    // The fallback is the CORE's rule, not a second copy of it. The
    // core owns where the money lives, because the kernel's `doctor`
    // reads the same ledger from the same place.
    code_core::metering::ledger_dir()
        .map_err(|e| anyhow!("cannot resolve the credit ledger directory: {e}"))
}

/// Resolve the metering policy for this invocation, applying the
/// per-run cap from `--max-cost-micros`.
///
/// A cap that is out of range is an ERROR, not a clamp. Clamping a
/// user's `--max-cost-micros 1000000000000` down to the ceiling would
/// silently make a run more expensive than the number they typed,
/// which is the exact failure mode a billing surface must not have.
pub fn meter_policy_for(max_cost_micros: u64) -> Result<code_core::metering::MeterPolicy> {
    let mut policy = code_core::metering::MeterPolicy::from_env().map_err(|e| anyhow!("{e}"))?;
    if max_cost_micros > 0 {
        if max_cost_micros > code_core::metering::MAX_RUN_CAP_MICROS_USD {
            return Err(anyhow!(
                "--max-cost-micros {} exceeds the {} micro-USD ceiling",
                max_cost_micros,
                code_core::metering::MAX_RUN_CAP_MICROS_USD
            ));
        }
        policy.run_cap_micros_usd = max_cost_micros;
    }
    policy.validate().map_err(|e| anyhow!("{e}"))?;
    Ok(policy)
}

/// Open the credit meter for a run, or refuse the run.
///
/// Returns `Ok(None)` when the run is not billed at all (local
/// inference, or `CODE_METERING=off`) — in that case the caller has no
/// settlement to attach, which is itself the honest outcome.
///
/// The policy line goes to stderr, never stdout, so `--json` stays
/// machine-clean for a consumer parsing the event stream.
#[allow(clippy::print_stderr)]
pub async fn open_meter(
    dir: &std::path::Path,
    policy: &code_core::metering::MeterPolicy,
    run_id: &str,
provider: &Provider,
) -> Result<Option<code_core::metering::MeterLease>> {
    let meter =
        code_core::metering::MeteringGate::open(dir, policy, run_id, provider.meter_target())
            .await?;
    eprintln!("{}", meter.render());
    match meter {
        code_core::metering::Meter::NotBilled { .. } => Ok(None),
        code_core::metering::Meter::Tracked(lease) => Ok(Some(lease)),
    }
}

/// Settle a metered run and print the settlement to stderr.
///
/// A settlement failure does NOT change the run's exit code: the work
/// was done, and reporting a failed task because the ledger write
/// failed would be a second lie on top of the first. It does print,
/// loudly, because an unsettled hold is money that stays frozen.
#[allow(clippy::print_stderr)]
pub async fn settle_meter(
    lease: &mut code_core::metering::MeterLease,
    cost_micros_usd: u64,
) -> Result<code_core::metering::Settlement> {
    let settlement = lease
        .settle(cost_micros_usd)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    eprintln!("{}", redact_display(settlement.render()));
    Ok(settlement)
}

// ============================================================================
// THE CREDIT RECORD, EVIDENCED
// ============================================================================
//
// The gap this closes: `settle_meter` returned a `Settlement` that a
// caller printed and dropped. The numbers a customer disputes therefore
// existed only in terminal scrollback, while `metering.rs` documents —
// correctly — that "every settlement carries the policy fingerprint,
// the quote inputs, and the ledger read-back, so it is independently
// checkable from the evidence bundle". No bundle contained one.
//
// `record_credit_evidence` writes the settlement as a file and appends
// a second attestation to the run's own hash chain that references it.
// Two properties make that worth doing rather than writing a side-file:
//
//   * it is CHAINED, not adjacent. The settlement attestation's
//     `prev_attestation_hash` is the run attestation's own hash, so a
//     verifier holding the run's head cannot be handed a chain with the
//     charge removed and be told nothing is owed. Precisely stated: a
//     truncated chain is still INTERNALLY consistent — `validate_links`
//     returns `None` for it — so what the chaining buys is head-hash
//     divergence, not infallible truncation detection. A side-file
//     would buy neither, because nothing would reference it at all.
//   * it is recorded even when nothing was charged. An uncharged run
//     gets the same file and the same attestation, with `no_charge`
//     naming the reason, so "we did not charge you" is a claim with a
//     signature under it rather than an absence.
//
// It is deliberately NOT folded into the run attestation. That
// attestation is hashed inside `WiredAgentV2::run`, before the meter
// settles — the charge does not exist yet at that point. Appending
// afterwards is the only ordering that is both truthful and
// backward-compatible with the run attestation's hash.

use code_core::credit_evidence::CreditContext;

/// Record a run that the meter REFUSED, so the credit history has no
/// holes at exactly the point a customer argues about.
///
/// Best-effort by design: this runs on a path that is already failing,
/// so an evidence write must never change the outcome or replace the
/// real error with a worse one. A failure here is reported and
/// swallowed — the run is still refused, which is the part that
/// matters.
pub async fn record_refused_run(
    run_id: &str,
    goal: &str,
    provider: &Provider,
err: &code_core::metering::MeterError,
) {
    use code_core::credit_evidence as ce;

    let reason = ce::RefusalReason::from_meter_error(err);
    #[allow(clippy::wildcard_enum_match_arm)]
    let (available, required) = match err {
        code_core::metering::MeterError::Insufficient { have, need, .. } => {
            (Some(*have), Some(*need))
        }
        _ => (None, None),
    };

    // `name()` is already `&'static str`; `model_label()` allocates, so
    // it is bound before the context rather than borrowed from inside
    // the struct literal.
    let provider_name = provider.name();
    let model_label = provider.model_label();
    let task_id = format!("run-{run_id}");
    let ctx = CreditContext {
        run_id,
        task_id: &task_id,
        goal,
        provider: provider_name,
        model: &model_label,
        builder: "milo",
        builder_version: env!("CARGO_PKG_VERSION"),
    };

    // The existing chain is loaded before appending, so a refusal joins
    // the history rather than replacing it. This is an async function,
    // not a nested runtime: the call sites are already inside one.
    let dir = match evidence_dir() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("evidence: cannot resolve the evidence directory: {e}");
            return;
        }
    };
    // Best-effort, like everything else on this path: a configured but
    // invalid key is reported and the refusal is recorded unsigned
    // rather than not recorded at all.
    let signing_key = match resolve_signing_key("") {
        Ok(k) => k,
        Err(e) => {
            eprintln!("evidence: not signing the refusal: {e}");
            None
        }
    };

    // The BUNDLE's own chain, extended under the bundle lock, so this
    // refusal joins the credit history rather than replacing it.
    //
    // A chain file that cannot be read is an ERROR here, not an empty
    // chain: silently starting a fresh chain would drop every charge
    // recorded before this refusal from the history, and the refusal
    // itself would be the thing that erased them.
    match ce::record_refusal_in_bundle(
        &dir,
        &ctx,
        reason,
        err.to_string(),
        available,
        required,
        signing_key.as_ref(),
    )
    .await
    {
        Ok(path) => {
            tracing::info!("credits: refusal recorded at {}", path.display());
        }
        Err(e) => {
            eprintln!("evidence: credit refusal not recorded: {e}");
        }
    }
}

/// Where a run's evidence bundle lives.
///
/// A subdirectory of the data dir rather than the data dir itself: the
/// bundle is two files per run, and flattening them into the directory
/// that already holds `billing.json` would make "the evidence" and "the
/// state" indistinguishable to anyone reading the folder later.
fn evidence_dir() -> Result<PathBuf> {
// Beside the ledger it evidences, not beside a fixed data dir: if
    // `CODE_CREDITS_DIR` moved the ledger, the bundles must follow, or
    // `credits history` reads an empty directory while charges exist.
    Ok(ledger_dir()?.join("evidence"))
}

/// Record one run's credit evidence and return the bundle path.
///
/// The bundle layout, the digest linking, the chaining and the
/// filename guard all live in [`code_core::credit_evidence`]. This is a
/// thin adapter: the CLI's job is to decide *where* a CLI run's bundle
/// goes and to say who built the run, not to reimplement the storage
/// contract. The desktop shell uses the same function, so the two
/// surfaces cannot write divergent bundles.
#[allow(clippy::string_slice)]
pub async fn record_credit_evidence(
    dir: &std::path::Path,
    task_id: &str,
    goal: &str,
    provider: &str,
    model: &str,
    settlement: &code_core::metering::Settlement,
) -> Result<PathBuf> {
    let ctx = CreditContext {
        run_id: &settlement.run_id,
        task_id,
        goal,
        provider,
        model,
        builder: "milo",
        builder_version: env!("CARGO_PKG_VERSION"),
    };
    // The BUNDLE's own chain, extended under the bundle lock.
    //
    // It used to be the RUN's chain, and that was a real defect: the
    // writer saves the chain it is given over
    // `evidence/attestation-chain.json`, so a run's own chain replaced
    // the credit history. The second charge of a session therefore
    // overwrote the first, and the first charge became a file on disk
    // that no chain covered — invisible to `credits history` and to
    // `milo evidence verify`. The first charge of a session is the one
    // that disappears, which is the worst possible way to lose one.
    let chain_path = {
        // Sign when the operator configured a key. Without one the
        // attestation is honestly unsigned, and `milo evidence verify`
        // will (correctly) refuse to call it verified.
        let signing_key = resolve_signing_key("")?;
        code_core::credit_evidence::record_settlement_in_bundle(
            dir,
            &ctx,
            settlement,
            signing_key.as_ref(),
        )
        .await?
    };

    // The head of the bundle chain, read back from the file the write
    // produced: the recording function returns the PATH, and the head is
    // what a reader can check the bundle against.
    let head = code_core::credit_evidence::load_bundle_chain(dir)
        .await
        .map(|c| c.head_hash().to_string())
        .unwrap_or_else(|_| "unavailable".to_string());
    eprintln!(
        "{}",
        redact_display(format!(
            "evidence: credit record written to {} (chain head {})",
            chain_path.display(),
            &head[..16.min(head.len())]
        ))
    );
    Ok(chain_path)
}

// ============================================================================
// CLI SCHEMA
// ============================================================================

#[derive(Args, Debug, Clone)]
pub struct ExecArgs {
    pub prompt: String,
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[arg(long, value_enum, default_value_t = ProviderChoice::Local)]
    pub provider: ProviderChoice,
    #[arg(long, value_enum, default_value_t = ConsentChoice::Write)]
    pub consent: ConsentChoice,
    #[arg(long, default_value_t = 40)]
    pub max_iterations: usize,
    #[arg(long, default_value_t = 600)]
    pub timeout_secs: u64,
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub auto_test: bool,
    #[arg(long, default_value_t = false)]
    pub plan: bool,
    #[arg(long, value_enum, default_value_t = SandboxChoice::Auto)]
    pub sandbox: SandboxChoice,
    /// The isolation tier this run must actually get. Unset takes the
    /// tier from `--sandbox`. Set makes the run fail-closed: if that
    /// tier cannot be established on this host, the run does not start.
    #[arg(long, value_enum)]
    pub isolation: Option<IsolationChoice>,
    #[arg(long, default_value_t = false)]
    pub print_sandbox_report: bool,
    #[arg(long, default_value_t = 2048)]
    pub sandbox_memory_mb: u64,
    #[arg(long, default_value_t = 128)]
    pub sandbox_max_pids: u32,
    #[arg(long, value_enum, default_value_t = PipelineChoice::Single)]
    pub pipeline: PipelineChoice,
    /// Accepted but currently INERT (STATUS Block MQ): parsed and
    /// plumbed, never read. Ignoring it keeps default capability
    /// gating (fail-closed), so the safe direction holds — but it
    /// must not pretend to restrict anything. Wiring needs a product
    /// decision on scope plus proof; until then this comment is the
    /// honesty marker, not a silent no-op.
    #[arg(long, default_value_t = false)]
    pub no_capabilities: bool,
    /// Hard cost ceiling for this run, in micro-USD.
    ///
    /// This is the run's worst case, and it is what metering RESERVES
    /// from the credit balance before the first model call. Two things
    /// depend on it being real: the agent's `AutonomyBudget` stops the
    /// run when it is reached, and `metering` holds that many credits
    /// so a metered run can never spend past the balance mid-flight.
    ///
/// `0` means "use the policy default"
    /// (`CODE_MAX_COST_MICROS_PER_RUN`, otherwise
    /// `metering::DEFAULT_RUN_CAP_MICROS_USD`). `u64::MAX` is NOT
    /// accepted as "no cap": an uncapped metered run would reserve the
    /// entire balance and block every other run.
    #[arg(long, default_value_t = 0)]
    pub max_cost_micros: u64,
}

#[derive(Args, Debug, Clone)]
pub struct OrchestrateArgs {
    pub prompt: String,
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[arg(long, value_enum, default_value_t = ProviderChoice::Local)]
    pub provider: ProviderChoice,
    #[arg(long, value_enum, default_value_t = ConsentChoice::Write)]
    pub consent: ConsentChoice,
    #[arg(long, default_value_t = 600)]
    pub timeout_secs: u64,
    #[arg(long, value_enum, default_value_t = PipelineChoice::Canonical)]
    pub pipeline: PipelineChoice,
    #[arg(long, value_enum, default_value_t = SandboxChoice::Auto)]
    pub sandbox: SandboxChoice,
    /// The isolation tier this run must actually get. See
    /// `ExecArgs::isolation`.
    #[arg(long, value_enum)]
    pub isolation: Option<IsolationChoice>,
    #[arg(long, default_value_t = false)]
    pub print_sandbox_report: bool,
    #[arg(long, default_value_t = 2048)]
    pub sandbox_memory_mb: u64,
    #[arg(long, default_value_t = 128)]
    pub sandbox_max_pids: u32,
    /// Accepted but currently INERT (STATUS Block MQ): parsed and
    /// plumbed, never read. Ignoring it keeps default capability
    /// gating (fail-closed). See `ExecArgs` note — same marker.
    #[arg(long, default_value_t = false)]
    pub no_capabilities: bool,
    /// Hard cost ceiling for this run, in micro-USD. Same contract as
    /// `ExecArgs::max_cost_micros`: it caps the run AND is the amount
    /// metering reserves up front. `0` = policy default.
    #[arg(long, default_value_t = 0)]
    pub max_cost_micros: u64,
}

#[derive(Args, Debug, Clone)]
pub struct IndexArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[command(subcommand)]
    pub action: IndexAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum IndexAction {
    Rebuild,
    Clear,
}

#[derive(Args, Debug, Clone)]
pub struct FindArgs {
    pub query: String,
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[arg(long, default_value_t = 8)]
    pub limit: usize,
}

/// Lifecycle of the persisted test graph.
#[derive(Args, Debug, Clone)]
pub struct TestsArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[arg(long, value_enum, default_value_t = RunnerChoice::Cargo)]
    pub runner: RunnerChoice,
    #[command(subcommand)]
    pub action: TestsAction,
}

/// Which runner a `tests build` should think in. The graph itself is
/// runner-agnostic; this only narrows what is reported first.
#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum RunnerChoice {
    All,
    Cargo,
    Pytest,
    Js,
    Go,
}

#[derive(Subcommand, Debug, Clone)]
pub enum TestsAction {
    /// Index the workspace's tests and write the graph.
    Build,
    /// Load the written graph and verify its content hash.
    Verify,
    /// Report what the graph knows, without rebuilding.
    Show,
    /// Compare the written graph against the tree.
    Stale,
}

/// Turn a change set into a test plan.
#[derive(Args, Debug, Clone)]
pub struct ImpactArgs {
    /// Repository-relative paths that changed. At least one is required.
    #[arg(required = true)]
    pub files: Vec<String>,
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Symbols that changed, when the caller knows them.
    #[arg(long = "symbol")]
    pub symbols: Vec<String>,
    /// How many hops to walk the file dependency graph.
    #[arg(long, default_value_t = 3)]
    pub depth: usize,
    /// Drop selections below this confidence, in hundredths of a percent.
    #[arg(long, default_value_t = 5_000)]
    pub min_confidence: u16,
    /// Ceiling on selected tests before the plan falls back to a full run.
    #[arg(long, default_value_t = 5_000)]
    pub max_selected: usize,
    #[arg(long, default_value_t = false)]
    pub include_ignored: bool,
    #[arg(long, default_value_t = false)]
    pub include_benchmarks: bool,
    #[arg(long, default_value_t = false)]
    pub no_doctests: bool,
    /// Always run tests whose name or path matches this glob. Repeatable.
    #[arg(long = "always-run")]
    pub always_run: Vec<String>,
    /// Read co-change pairs from git history.
    #[arg(long, default_value_t = false)]
    pub history: bool,
    /// Verify that the graph still matches the tree before analyzing.
    /// Re-reads every file; worth it before a release, not before a save.
    #[arg(long, default_value_t = false)]
    pub check_stale: bool,
    /// Downgrade an unbounded blast radius to a warning instead of a full
    /// run. Off by default, and named `fail-open` because that is what it
    /// does.
    #[arg(long, default_value_t = false)]
    pub fail_open: bool,
    /// Rebuild the graph instead of reusing the written one.
    #[arg(long, default_value_t = false)]
    pub rebuild: bool,
}

#[derive(Args, Debug, Clone)]
pub struct StatusArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
}

#[derive(Args, Debug, Clone)]
pub struct BenchArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[arg(long, value_enum, default_value_t = ProviderChoice::Local)]
    pub provider: ProviderChoice,
    #[arg(long, default_value = "")]
    pub baseline: String,
}

#[derive(Args, Debug, Clone)]
pub struct ReplayArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    pub run_id: String,
    #[arg(long, default_value_t = 20)]
    pub limit: usize,
}

#[derive(Args, Debug, Clone)]
pub struct RegressArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[arg(long, value_enum, default_value_t = ProviderChoice::Local)]
    pub provider: ProviderChoice,
}

#[derive(Args, Debug, Clone)]
pub struct DoctorArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

#[derive(Args, Debug, Clone)]
pub struct CriticArgs {
    pub diff: String,
    #[arg(long, value_enum, default_value_t = ProviderChoice::Local)]
    pub provider: ProviderChoice,
    #[arg(long, default_value_t = false)]
    pub use_llm: bool,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum ProviderChoice {
    Local,
    Turbo,
    Moonshot,
    Spark,
    Free,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum ConsentChoice {
    None,
    Write,
    All,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum SandboxChoice {
    Auto,
    Strict,
    Off,
}

/// The isolation tier ladder, exposed on the command line.
///
/// `--sandbox` names a *strictness*; `--isolation` names a *tier*.
/// They are not redundant: `--sandbox auto` widens the writable set so
/// `cargo` keeps working, while `--isolation os_sandbox` states what
/// must be in force. When both are given, `--isolation` decides the
/// tier (and the policy becomes fail-closed at that tier) while
/// `--sandbox auto`'s toolchain widening still applies.
#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum IsolationChoice {
    /// No kernel confinement. Explicit, attested, never silent.
    InProcess,
    /// Landlock + seccomp (Linux), sandbox_init (macOS), Job Object
    /// (Windows).
    OsSandbox,
    /// Linux container namespaces + cgroups.
    Container,
    /// QEMU microVM.
    Microvm,
    /// Firecracker microVM (Linux + KVM).
    Firecracker,
}

impl IsolationChoice {
    pub fn tier(self) -> IsolationTier {
        match self {
            Self::InProcess => IsolationTier::InProcess,
            Self::OsSandbox => IsolationTier::OsSandbox,
            Self::Container => IsolationTier::Container,
            Self::Microvm => IsolationTier::MicroVm,
            Self::Firecracker => IsolationTier::Firecracker,
        }
    }

    /// Parse the canonical label, for callers that read the tier from a
    /// config file or environment variable rather than from argv.
    pub fn parse(s: &str) -> Option<Self> {
        match IsolationTier::parse(s)? {
            IsolationTier::InProcess => Some(Self::InProcess),
            IsolationTier::OsSandbox => Some(Self::OsSandbox),
            IsolationTier::Container => Some(Self::Container),
            IsolationTier::MicroVm => Some(Self::Microvm),
            IsolationTier::Firecracker => Some(Self::Firecracker),
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
pub enum PipelineChoice {
    Single,
    Canonical,
    Fast,
    PlanOnly,
}

// ============================================================================
// HELPERS
// ============================================================================

/// Build the provider for `choice` through the canonical model fabric.
///
/// ## R1 — this is a THIN DELEGATE, and that is the point
///
/// The implementation moved to [`code_core::provider_build`] because
/// the desktop shell needs the identical logic and does not depend on
/// this crate. Keeping a copy here would recreate exactly the
/// twin-builder drift R1 exists to remove: two definitions of "read
/// the environment, build a provider", each correct alone, free to
/// disagree.
///
/// The mapping between clap's `ProviderChoice` and the canonical one
/// is the only thing this function still owns.
pub fn build_provider(choice: ProviderChoice) -> Result<Provider> {
    code_core::provider_build::build_provider(canonical_choice(choice))
}

/// The one place clap's provider enum maps onto the canonical one.
///
/// `ProviderChoice` stays a clap type because clap derives need it and
/// core must not depend on clap; the translation is a single
/// `match`, and it is exhaustive without a wildcard so a new variant
/// cannot silently inherit a wrong mapping.
fn canonical_choice(choice: ProviderChoice) -> code_core::provider_build::ProviderChoice {
    use code_core::provider_build::ProviderChoice as Canonical;
    match choice {
        ProviderChoice::Local => Canonical::Local,
        ProviderChoice::Turbo => Canonical::Turbo,
        ProviderChoice::Spark => Canonical::Spark,
        ProviderChoice::Moonshot => Canonical::Moonshot,
        ProviderChoice::Free => Canonical::Free,
    }
}

/// Parse an optional timeout override (`CODE_DEEPSEEK_TIMEOUT_SECS`).
/// Pure (no env access) so it is unit-testable; the single env read
/// stays in `code_core::provider_build`. Absent → `None` (caller
/// defaults silently); present + numeric → the raw value (clamped
/// later by `with_request_timeout`); present + garbage/empty → `None`
/// (caller warns + defaults).
pub fn parse_timeout_override(raw: Option<&str>) -> Option<u64> {
    match raw {
        None => None,
        Some(v) => {
            let t = v.trim();
            if t.is_empty() {
                None
            } else {
                t.parse::<u64>().ok()
            }
        }
    }
}

pub fn policy_for(choice: ConsentChoice) -> ConsentPolicy {
    match choice {
        ConsentChoice::None => ConsentPolicy {
            read: ConsentLevel::Never,
            write: ConsentLevel::Never,
            exec: ConsentLevel::Never,
            escalate_destructive: true,
        },
        ConsentChoice::Write => ConsentPolicy {
            read: ConsentLevel::Always,
            write: ConsentLevel::Always,
            exec: ConsentLevel::Never,
            escalate_destructive: true,
        },
        ConsentChoice::All => ConsentPolicy {
            read: ConsentLevel::Always,
            write: ConsentLevel::Always,
            exec: ConsentLevel::Always,
            escalate_destructive: true,
        },
    }
}

/// The one place a `ResultCache` is constructed for a CLI run.
///
/// Three commands build an `Agent` (`run`, the single-pipeline path, and
/// `bench-real`). They used to install no cache at all, which is why
/// `Agent::with_result_cache` had zero call sites and the whole subsystem was
/// documented as unreachable. One call to all three means there is one
/// policy: if the fence is tightened it is tightened everywhere, and a
/// fourth command cannot silently opt out by forgetting a line.
///
/// Roadmap D11. The POLICY — including the `CODE_CACHE_VERIFY` override —
/// lives in `code_core::cache::ResultCache::for_workspace_from_env`, not
/// here, because the desktop builds the same kind of cache and a policy that
/// lives in one front-end is a policy the other one will not honour.
fn result_cache_for(workspace: &std::path::Path) -> Arc<code_core::cache::ResultCache> {
    Arc::new(code_core::cache::ResultCache::for_workspace_from_env(
        workspace.to_path_buf(),
    ))
}

fn data_dir() -> Result<PathBuf> {
    let base = std::env::var("CODE_DATA_DIR")
        .ok()
        .map(PathBuf::from)
        .or_else(dirs_data_dir)
        .ok_or_else(|| anyhow!("cannot resolve data dir"))?;
    Ok(base.join("code"))
}

/// Install crash reporting for this process. Best effort by
/// design: resolving the data dir can fail (no HOME, no APPDATA)
/// and a diagnostics layer must never break the boot it
/// observes — failures resolve to "no hook", never to an error.
pub fn install_crash_hook() {
    if let Ok(dir) = data_dir() {
        code_core::crash_report::install_hook(dir, env!("CARGO_PKG_VERSION"));
    }
}

fn dirs_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA").ok().map(PathBuf::from)
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join("Library/Application Support"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(x) = std::env::var("XDG_DATA_HOME") {
            if !x.is_empty() {
                return Some(PathBuf::from(x));
            }
        }
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join(".local/share"))
    }
}

// ============================================================================
// ISOLATION  (WP1)
// ============================================================================
//
// This block used to call `sandbox::apply` directly and decide
// fail-closed-ness itself from the `--sandbox` flag. That gave the CLI
// a second, parallel enforcement path while the desktop shell had none
// — two surfaces, one of them silent, neither able to say what the run
// actually got.
//
// There is now one call — `IsolationEnforcer::enforce_once` — and one
// policy. The flags decide the *request*; the policy decides whether a
// short answer is acceptable; `crate::isolation` decides. The proof
// comes back from that single call, is memoised process-wide, and is
// handed to `WiredAgentV2`, which binds it into the evidence store and
// the signed attestation.
//
// `--sandbox off` maps to `IsolationTier::InProcess`: an explicit
// request for "no kernel confinement". It is not a bypass. The run
// still produces a hashed proof saying exactly that, the attestation
// still carries `verified: false` for the filesystem and network
// mechanisms, and the chain still caps at SLSA L2.

/// The process-wide proof, established once by [`enforce_isolation`].
static ISOLATION_PROOF: OnceLock<std::sync::Mutex<Option<IsolationProof>>> = OnceLock::new();

fn isolation_slot() -> &'static std::sync::Mutex<Option<IsolationProof>> {
    ISOLATION_PROOF.get_or_init(|| std::sync::Mutex::new(None))
}

/// The proof this process established, if any.
pub fn isolation_proof() -> Option<IsolationProof> {
    isolation_slot().lock().ok().and_then(|g| g.clone())
}

/// Build the isolation request the flags describe.
///
/// An explicit `--isolation` wins over `--sandbox`: it names a tier on
/// the ladder, while `--sandbox` only names a strictness. They are
/// orthogonal — `--sandbox auto` widens the writable set so `cargo`
/// keeps working, `--isolation os_sandbox` states what must be in
/// force — so `--sandbox auto`'s toolchain widening still applies even
/// when `--isolation` names the tier.
fn build_isolation_request(
    sandbox: SandboxChoice,
    tier: Option<IsolationChoice>,
    memory_mb: u64,
    max_pids: u32,
    workspace: &std::path::Path,
) -> IsolationRequest {
    let tier = match (tier, sandbox) {
        (Some(t), _) => t.tier(),
        (None, SandboxChoice::Off) => IsolationTier::InProcess,
        (None, _) => IsolationTier::OsSandbox,
    };

    IsolationRequest::new(tier, workspace.to_path_buf())
        .with_limits(
            if memory_mb == 0 {
                None
            } else {
                Some(memory_mb.saturating_mul(1024 * 1024))
            },
            if max_pids == 0 { None } else { Some(max_pids) },
        )
        .with_toolchain(matches!(sandbox, SandboxChoice::Auto))
        // `--sandbox strict` is the operator saying "enforce these
        // limits or refuse the run". Without it the limits are
        // defaults, and a host without delegated cgroup v2 records
        // them as unenforced rather than refusing every invocation —
        // which is how a hard gate gets switched off wholesale.
        .requiring_limits(matches!(sandbox, SandboxChoice::Strict))
}

/// Build the policy the flags describe.
///
/// `--sandbox strict` is the production posture: no degradation, ever.
/// `--sandbox auto` permits a documented degradation down to
/// `InProcess` — a laptop without Landlock still runs, but the
/// attestation records the gap and the chain drops to L2.
/// `--sandbox off` permits anything, because the operator said so
/// explicitly and the proof says so in the signature.
fn build_isolation_policy(
    sandbox: SandboxChoice,
    tier: Option<IsolationChoice>,
) -> IsolationPolicy {
    if let Some(t) = tier {
        return IsolationPolicy::fail_closed(t.tier());
    }
    match sandbox {
        SandboxChoice::Strict => IsolationPolicy::fail_closed(IsolationTier::OsSandbox),
        SandboxChoice::Auto | SandboxChoice::Off => {
            IsolationPolicy::degraded_allowed(IsolationTier::InProcess)
        }
    }
}

/// Establish process isolation. `Err` means the run must not start.
pub async fn enforce_isolation(
    sandbox: SandboxChoice,
    tier: Option<IsolationChoice>,
    memory_mb: u64,
    max_pids: u32,
    print_report: bool,
    json: bool,
    quiet: bool,
    workspace: &std::path::Path,
) -> Result<IsolationProof> {
    let request = build_isolation_request(sandbox, tier, memory_mb, max_pids, workspace);
    let enforcer = IsolationEnforcer::new(build_isolation_policy(sandbox, tier));

    match enforcer.enforce_once(&request).await {
        Ok(proof) => {
            if let Ok(mut g) = isolation_slot().lock() {
                *g = Some(proof.clone());
            }
            if print_report {
                emit_isolation_report(&proof, json);
            }
            if proof.degraded && !quiet {
                eprintln!("[isolation] DEGRADED: {}", proof.summary());
            }
            Ok(proof)
        }
        Err(e) => {
            if print_report || json {
                emit_isolation_failure(&e.to_string(), json);
            }
            Err(e)
        }
    }
}

/// Enforce isolation for a run and map the outcome to an exit code.
///
/// Fail-closed at the CLI boundary: a refusal returns `EXIT_SANDBOX`
/// before the provider is built, before the credit meter is opened and
/// before the agent exists. That ordering is why a refused run costs
/// zero model calls and zero tool calls.
pub async fn enforce_isolation_for_args(
    sandbox: SandboxChoice,
    tier: Option<IsolationChoice>,
    memory_mb: u64,
    max_pids: u32,
    print_report: bool,
    json: bool,
    quiet: bool,
    workspace: &std::path::Path,
) -> Result<u8> {
    match enforce_isolation(
        sandbox,
        tier,
        memory_mb,
        max_pids,
        print_report,
        json,
        quiet,
        workspace,
    )
    .await
    {
        Ok(_) => Ok(EXIT_OK),
        Err(e) => {
            eprintln!("[isolation] refused: {e:#}");
            Ok(EXIT_SANDBOX)
        }
    }
}

fn emit_isolation_report(proof: &IsolationProof, json: bool) {
    if json {
        println!(
            "{}",
            json!({
                "type": "isolation_report",
                "requested_tier": proof.requested_tier.label(),
                "applied_tier": proof.applied_tier.label(),
                "platform": proof.platform,
                "verified": proof.is_verified(),
                "degraded": proof.degraded,
                "degradation_reason": proof.degradation_reason,
                "confines_filesystem": proof.confines_filesystem(),
                "confines_network": proof.confines_network(),
                "mechanisms": proof.mechanisms,
                "vm": proof.vm,
                "proof_hash": proof.proof_hash,
            })
        );
        return;
    }
    eprint!("{}", proof.render());
}

fn emit_isolation_failure(err: &str, json: bool) {
    if json {
        println!(
            "{}",
            json!({
                "type": "isolation_report",
                "verified": false,
                "degraded": true,
                "error": err,
            })
        );
    } else {
        eprintln!("[isolation] refused: {err}");
    }
}

// ============================================================================
// EXEC — WiredAgentV2 integrated path
// ============================================================================

pub async fn cmd_exec(args: ExecArgs, json: bool, quiet: bool) -> Result<u8> {
    cmd_exec_inner(args, json, quiet, None).await
}

#[doc(hidden)]
pub async fn cmd_exec_with_provider(
    args: ExecArgs,
    provider: Provider,
    json: bool,
    quiet: bool,
) -> Result<u8> {
    cmd_exec_inner(args, json, quiet, Some(provider)).await
}

async fn cmd_exec_inner(
    args: ExecArgs,
    json: bool,
    quiet: bool,
provider_override: Option<Provider>,
) -> Result<u8> {
    // Inert-flag honesty (same pattern as `regress --provider`):
    // stderr only, so `--json` on stdout stays machine-clean. Said
    // here (single-pipeline path); the delegated path warns in
    // `cmd_orchestrate`, so exactly one warning per invocation.
    if args.no_capabilities && matches!(args.pipeline, PipelineChoice::Single) {
        eprintln!(
            "exec: --no-capabilities is accepted but currently inert — default capability gating applies (fail-closed); see STATUS Block MQ"
        );
    }
    // Non-single pipelines route to the orchestrator.
    if !matches!(args.pipeline, PipelineChoice::Single) {
        let orch_args = OrchestrateArgs {
            prompt: args.prompt.clone(),
            workspace: args.workspace.clone(),
            provider: args.provider,
            consent: args.consent,
            timeout_secs: args.timeout_secs,
            pipeline: args.pipeline,
            sandbox: args.sandbox,
            isolation: args.isolation,
            print_sandbox_report: args.print_sandbox_report,
            sandbox_memory_mb: args.sandbox_memory_mb,
            sandbox_max_pids: args.sandbox_max_pids,
            no_capabilities: args.no_capabilities,
            max_cost_micros: args.max_cost_micros,
        };
        return cmd_orchestrate(orch_args, json, quiet).await;
    }

    let provider = match provider_override {
        Some(provider) => provider,
        None => build_provider(args.provider)?,
    };
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "workspace is not a directory: {}",
            workspace.display()
        ));
    }
    if enforce_isolation_for_args(
        args.sandbox,
        args.isolation,
        args.sandbox_memory_mb,
        args.sandbox_max_pids,
        args.print_sandbox_report,
        json,
        quiet,
        &workspace,
    )
    .await?
        != EXIT_OK
    {
        return Ok(EXIT_SANDBOX);
    }

    let bootstrap_outcome =
        bootstrap::boot(&BootstrapConfig::new()).map_err(|e| anyhow!("bootstrap failed: {e}"))?;
    for w in &bootstrap_outcome.warnings {
        tracing::warn!("bootstrap: {}", w.render());
    }

    let metrics = Arc::new(MetricsRecorder::new());

    // ----------------------------------------------------------------
    // CREDIT METER — opened BEFORE the agent exists, so an unpayable
    // run costs zero model calls and zero tool calls.
    //
    // Position matters in two ways. It is after `apply_sandbox` (the
    // sandbox is the security boundary and must not depend on the
    // balance), and it is before `bootstrap::boot`'s agent is wired,
    // because a refused run must not have touched the provider at all.
    // ----------------------------------------------------------------
    let run_id = format!("cli-{}-{}", std::process::id(), now_secs());
    let policy = meter_policy_for(args.max_cost_micros)?;
    let mut lease = match open_meter(&ledger_dir()?, &policy, &run_id, &provider).await {
        Ok(l) => l,
        Err(e) => {
            // A refusal is a credit event, and the ledger of credit
            // events has to contain the ones where nothing was charged
            // too. Without this, the answer to "why was I blocked?" lives
            // only in terminal scrollback that has already gone.
            //
            // `open_meter` keeps the MeterError as the anyhow cause, so the
            // evidence row can name the actual refusal (insufficient balance,
            // unpriced model) instead of a rendered string. A failure that is
            // not a meter refusal has no credit event to record.
            if let Some(refusal) = e.downcast_ref::<code_core::metering::MeterError>() {
                record_refused_run(&run_id, &args.prompt, &provider, refusal).await;
            }
            eprintln!("credits: {e}");
            return Ok(EXIT_CREDITS);
        }
    };

    let mut agent = Agent::new(provider, transactional_tools(&workspace, "milo exec").await?)
        .with_workspace_root(workspace.clone())
        // P2 §5.3: install the canonical price source so the run's
        // `cost_micros` is a real number instead of "unknown".
        // Without it the counters stay 0 and the CLI says so.
        .with_cost_source(code_core::model_cost::descriptor_cost_fn())
        // The per-model history (`cost_per_success_micros`,
        // token totals). Without this the tracker never saw a
        // single call: `record_success` had zero production callers.
        .with_cost_tracker(Arc::new(code_core::model_cost::ModelCost::new()))
        // Roadmap D11/D12: the epoch-fenced, content-addressed result cache.
        // Unwired before this line, which is why `Agent::result_cache` was
        // permanently `None` and the cache's put/invalidate blocks were dead.
        .with_result_cache(result_cache_for(&workspace));

    agent.policy = policy_for(args.consent);

    // The budget cap and the reserved hold are the SAME number. The
    // agent stops the run at the cap and the meter holds the cap, so
    // the reserved worst case and the enforced worst case can never
// drift — which is what makes `capped` in the settlement an
    // unreachable state in a correctly configured deployment rather
    // than a silent overcharge path.
    #[allow(clippy::cast_possible_truncation)]
    let budget = AutonomyBudget {
        max_wall_secs: args.timeout_secs,
        max_tool_calls: (args.max_iterations as u64).saturating_mul(8).max(64),
        max_cost_micros: policy.run_cap_micros_usd,
        max_tokens: u64::MAX,
        max_iterations: args.max_iterations as u32,
    };
    let machine = TaskMachine::new(run_id.clone(), args.prompt.clone()).with_budget(budget);

    // Build wiring v2 config.
    let wiring_cfg = WiringConfigV2 {
        use_context_compiler: true,
        use_env_discovery: false,
        run_bootstrap: false,
        // --plan maps to plan search (generates + selects a plan
        // upfront). Interactive plan approval is not supported in
        // the V2 pipeline because there is no TTY to answer it.
        use_plan_search: args.plan,
        use_timeline: true,
        use_trust_graph: true,
        verify_claims: true,
        use_attestation: true,
use_team_policy: std::env::var("CODE_TEAM_POLICY").is_ok(),
        use_approval_engine: std::env::var("CODE_APPROVAL_ENGINE").is_ok(),
        use_dependency_audit: std::env::var("CODE_DEPENDENCY_AUDIT").is_ok(),
        fail_on_dependency_audit: false,
        use_continuous_scan: false,
        require_clean_tree: false,
        run_timeout_secs: args.timeout_secs,
        consent_approval_deadline_secs: DEFAULT_CONSENT_APPROVAL_DEADLINE_SECS,
        emit_summary: !quiet && !json,
        ..WiringConfigV2::default()
    };

    // Disable the agent's internal plan_mode (V2 handles planning
    // via plan search). Without this, the agent would stall waiting
    // for a plan-approval consent that V2 does not route.
    let mut agent = agent;
    agent.max_iterations = args.max_iterations;
    agent.auto_test = args.auto_test;
    agent.plan_mode = false;

    let mut wired = WiredAgentV2::new(agent, machine, wiring_cfg)?;

    // Hand the run the same enforcer and the same request the CLI
    // enforced with above. The enforcer memoises per process, so
    // `run()` re-reads the proof established here instead of applying a
    // second, potentially different, isolation to the same process — and
    // the proof that lands in the attestation is byte-identical to the
    // one the operator was shown.
    wired = wired
        .with_isolation_enforcer(Arc::new(IsolationEnforcer::new(build_isolation_policy(
            args.sandbox,
            args.isolation,
        ))))
        .with_isolation_request(build_isolation_request(
            args.sandbox,
            args.isolation,
            args.sandbox_memory_mb,
            args.sandbox_max_pids,
            &workspace,
        ));

    let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);

    let metrics_pump = metrics.clone();

    let pump = tokio::spawn(async move {
        let mut exit: i32 = EXIT_OK as i32;
        while let Some(ev) = event_rx.recv().await {
            metrics_pump.record(&ev).await;

            if let AgentEvent::Error { message } = &ev {
                exit = classify_error(message);
            }
            emit_event(&ev, json, quiet);
        }
        exit
    });

    let run = tokio::select! {
        outcome = wired.run(args.prompt.clone(), event_tx.clone()) => outcome,
        _ = tokio::signal::ctrl_c() => {
            drop(event_tx);
            let _ = pump.await;
            // A cancelled run still consumed model calls, so it is
            // SETTLED at what it actually spent, not released. The
            // `usage` lock is taken after the pump has drained, so the
            // counters are the run's final totals.
            let spent = *wired.agent.usage.lock().await;
            if let Some(l) = lease.as_mut() {
                match settle_meter(l, spent.cost_micros).await {
                    Ok(settlement) => {
                        // An interrupted run spent real money, so its
                        // charge gets the same evidence as a completed
                        // one. Leaving this path unrecorded would make
                        // "I cancelled it" the cheapest way to consume a
                        // balance without an audit trail.
                        if let Err(e) = record_credit_evidence(
                            &evidence_dir()?,
                            &run_id,
                            &args.prompt,
                            wired.agent.provider.name(),
                            &wired.agent.provider.model_label(),
                            &settlement,
                        )
                        .await
                        {
                            eprintln!("credits: settlement not evidenced: {e}");
                        }
                    }
                    Err(e) => eprintln!("credits: settlement failed: {e}"),
                }
            }
            return Ok(EXIT_INTERRUPTED);
        }
    };

    // If the agent produced a task graph during the run, execute it.
    if let Some(graph) = wired.agent.pending_graph.take() {
        // BUGFIX: a graph-stage failure must not be silently discarded
        // (previous `let _ =` hid it from the exit path). Report it;
        // the exit code below already reflects the run outcome.
        // (UNVERIFIED.)
        if let Err(e) = wired.agent.run_graph(graph, event_tx.clone()).await {
            // Error chains may quote tool outputs — redact like every
            // other display surface.
            eprintln!("task graph error: {}", redact(&format!("{e:#}")));
        }
    }

    drop(event_tx);
    // BUGFIX: a pump panic/cancel previously collapsed into a generic
    // exit code with no trace. Keep the code, but report the cause.
    // (UNVERIFIED.)
    let exit_from_pump = match pump.await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("event pump failed: {}", redact(&format!("{e}")));
            EXIT_TASK_FAILED as i32
        }
    };
    let mut exit = exit_from_pump;

    if !run.succeeded() {
        if let Some(err) = &run.error {
            eprintln!("agent error: {}", redact(&err.to_string()));
            exit = classify_error(&err.to_string());
        } else {
            exit = EXIT_TASK_FAILED as i32;
        }
    }

    // The run's FINAL cost, read from the agent's own counters — the
    // same source the text summary and the JSON event stream use, so
    // the charge can never disagree with the reported spend.
    //
    // Settled for every outcome, including a failed run: a run that
    // burned tokens and then failed still spent the provider's money,
    // and refusing to charge for it would make failure the cheapest
    // way to consume a balance.
    let usage = *wired.agent.usage.lock().await;
    if let Some(l) = lease.as_mut() {
        match settle_meter(l, usage.cost_micros).await {
            Ok(settlement) => {
                // Evidence, not just a log line. Without this the charge
                // exists only in terminal scrollback, and the metering
                // module's own promise — that a settlement is checkable
                // from the evidence bundle — is false.
                if let Err(e) = record_credit_evidence(
                    &evidence_dir()?,
                    &run_id,
                    &args.prompt,
                    wired.agent.provider.name(),
                    &wired.agent.provider.model_label(),
                    &settlement,
                )
                .await
                {
                    eprintln!("credits: settlement not evidenced: {e}");
                }
            }
            Err(e) => {
                // The hold stays live and will be reaped by TTL, so the
                // credits come back — but the operator must see this.
                eprintln!("credits: settlement failed: {e}");
            }
        }
    }

    if !quiet && !json {
        let snap = metrics.snapshot().await;
        eprintln!("\n{}", redact_display(snap.render()));
        eprintln!("\n{}", redact_display(run.render()));
        // P2 §5.3 — the run's real spend, read from the agent's own
        // counters (identical source as `AgentEvent::Usage`, so the
        // text summary and the JSON event stream can never disagree).
        //
        // Three different things can make `cost_micros` zero, and they
        // must not be reported as one:
        //
        //   * nothing was consumed — no tokens, so there is nothing to
        //     price. This is the normal case for a run that failed
        //     before the provider answered, and it is NOT a pricing
        //     failure;
        //   * tokens were consumed but the model has no price — the
        //     charge is genuinely unknown, and the operator must know
        //     that rather than assume the run was free;
        //   * the price is zero — a genuinely free model, which is a
        //     different fact again.
        //
        // Printing "no price table installed" for the first case sends
        // the operator hunting for a price table that is installed and
        // working, and it makes a zero charge look like a pricing
        // bug. A money surface must not say a reason it does not know.
        let mut spend = format!(
            "\nusage: {} tool call(s), {} iteration(s), {} token(s) ({} in / {} out)",
            usage.tool_calls,
            usage.iterations,
            usage.tokens,
            usage.input_tokens,
            usage.output_tokens
        );
        if usage.cost_micros > 0 {
            spend.push_str(&format!(", {} micro-USD", usage.cost_micros));
        } else if usage.tokens == 0 {
            spend.push_str(", nothing consumed (no tokens to price)");
        } else {
            spend.push_str(", cost unknown (no price table for this model)");
        }
        eprintln!("{}", redact_display(spend));

        // Roadmap D11: the result-cache fence, as a number instead of a
        // promise. Printed only when a cache actually did something, so an
        // agent that was never cached stays silent instead of printing a
        // confident "0% hit rate" for a cache that never held anything.
        //
        // `dep-rejected` is the number that earns this line: it counts stale
        // reads the fence REFUSED rather than served. A high hit rate with a
        // high dep-rejected count is a cache working correctly.
        //
        // Read from `wired.agent`, not from the local `agent`: the local
        // binding was MOVED into `WiredAgentV2` above, so naming it here
        // is a borrow-after-move and the crate does not compile. Every
        // other read of the same agent in this function already goes
        // through `wired.agent` (usage, pending_graph, run_graph), so
// this is the same source and not a second one.
        if let Some(cs) = wired.agent.cache_stats().await {
            if cs.total_lookups() > 0 {
                eprintln!("{}", redact_display(format!("\n{}", cs.render_detail())));
            }
        }
    }

    #[allow(clippy::cast_sign_loss)]
    Ok(exit.clamp(0, 255) as u8)
}

/// Run the multi-role agent pipeline directly (library-direct Tier-2).
///
/// Honest scope (P0, open R-item): this does NOT route through
/// `mission` / `mission_gate` — it builds the provider, boots the
/// sandbox and drives `Agent` over `ToolContext`. Consolidating
/// Tier-2 under the canonical Mission path needs ticket wiring +
/// proof and is deliberately left open, not silently claimed.
pub async fn cmd_orchestrate(args: OrchestrateArgs, json: bool, quiet: bool) -> Result<u8> {
    // Inert-flag honesty (see `cmd_exec_inner`): exactly one warning
    // per invocation — delegated exec calls warn there, direct
    // orchestrate calls warn here.
    if args.no_capabilities {
        eprintln!(
            "orchestrate: --no-capabilities is accepted but currently inert — default capability gating applies (fail-closed); see STATUS Block MQ"
        );
    }
    let provider = build_provider(args.provider)?;
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "workspace is not a directory: {}",
            workspace.display()
        ));
    }
    if enforce_isolation_for_args(
        args.sandbox,
        args.isolation,
        args.sandbox_memory_mb,
        args.sandbox_max_pids,
        args.print_sandbox_report,
        json,
        quiet,
        &workspace,
    )
    .await?
        != EXIT_OK
    {
        return Ok(EXIT_SANDBOX);
    }

    let bootstrap_outcome =
        bootstrap::boot(&BootstrapConfig::new()).map_err(|e| anyhow!("bootstrap failed: {e}"))?;
    for w in &bootstrap_outcome.warnings {
        tracing::warn!("bootstrap: {}", w.render());
    }

    // ----------------------------------------------------------------
    // CREDIT METER — same gate as `cmd_exec_inner`, same order:
    // after the sandbox, before the agent is built.
    // ----------------------------------------------------------------
    let run_id = format!("orch-{}", std::process::id());
    let policy = meter_policy_for(args.max_cost_micros)?;
    let mut lease = match open_meter(&ledger_dir()?, &policy, &run_id, &provider).await {
        Ok(l) => l,
        Err(e) => {
            // A refusal is a credit event, and the ledger of credit
            // events has to contain the ones where nothing was charged
            // too. Without this, the answer to "why was I blocked?" lives
            // only in terminal scrollback that has already gone.
            //
            // `open_meter` keeps the MeterError as the anyhow cause, so the
            // evidence row can name the actual refusal (insufficient balance,
            // unpriced model) instead of a rendered string. A failure that is
            // not a meter refusal has no credit event to record.
            if let Some(refusal) = e.downcast_ref::<code_core::metering::MeterError>() {
                record_refused_run(&run_id, &args.prompt, &provider, refusal).await;
            }
            eprintln!("credits: {e}");
            return Ok(EXIT_CREDITS);
        }
    };

    // The price source is installed here too. It was missing, so this
    // path's `cost_micros` was structurally 0 — and a settlement of 0
    // is indistinguishable from a free run. Wiring the same canonical
    // price function the single-pipeline path uses is what makes the
    // charge on this surface a measurement rather than a constant.
    let mut agent = Agent::new(provider.clone(), transactional_tools(&workspace, "milo orchestrate").await?)
        .with_workspace_root(workspace.clone())
        // Same cache, same policy as the canonical path — see
        // `result_cache_for`. A second construction site with a second set
        // of defaults is how two front-ends drift apart.
        .with_result_cache(result_cache_for(&workspace))
        .with_cost_source(code_core::model_cost::descriptor_cost_fn());

    agent.policy = policy_for(args.consent);

    let orchestrator = match args.pipeline {
        PipelineChoice::Canonical => Orchestrator::canonical(provider),
        PipelineChoice::Fast => Orchestrator::plan_and_implement(provider),
        PipelineChoice::PlanOnly => {
            let mut orchestrator =
                Orchestrator::plan_and_implement(provider).with_strict_veto(false);
            orchestrator.steps.truncate(1);
            if let Some(shared) = agent.extra_system.clone() {
                orchestrator = orchestrator.with_shared_context(shared);
            }
            orchestrator
        }
        PipelineChoice::Single => Orchestrator::canonical(provider),
    };

    let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
    let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(16);

    let pump = tokio::spawn(async move {
        while let Some(ev) = event_rx.recv().await {
            emit_event(&ev, json, quiet);
        }
    });

    let run = tokio::select! {
        res = tokio::time::timeout(
            Duration::from_secs(args.timeout_secs),
            orchestrator.run(&agent, &args.prompt, event_tx.clone(), &mut consent_rx),
        ) => res,
        _ = tokio::signal::ctrl_c() => {
            drop(event_tx);
            let _ = pump.await;
            // A cancelled run spent what it spent: settle, do not
            // release.
            let spent = *agent.usage.lock().await;
            if let Some(l) = lease.as_mut() {
                if let Err(e) = settle_meter(l, spent.cost_micros).await {
                    eprintln!("credits: settlement failed: {e}");
                }
            }
            return Ok(EXIT_INTERRUPTED);
        }
    };

    drop(event_tx);
    let _ = pump.await;

    // Settle on every outcome, including a timeout and an abort. The
    // model calls already happened; the credits were already earned by
    // whoever is on the other end of the provider's bill.
    let spent = *agent.usage.lock().await;
    if let Some(l) = lease.as_mut() {
        if let Err(e) = settle_meter(l, spent.cost_micros).await {
            eprintln!("credits: settlement failed: {e}");
        }
    }

    match run {
        Ok(Ok(outcome)) => {
            if json {
                // Outcome carries prompts and summaries.
                println!("{}", redact(&serde_json::to_string(&outcome)?));
            } else if !quiet {
                eprintln!("\n{}", redact_display(outcome.render()));
            }
            if outcome.aborted {
                Ok(EXIT_TASK_FAILED)
            } else {
                Ok(EXIT_OK)
            }
        }
        Ok(Err(e)) => {
            eprintln!("orchestrator error: {}", redact(&format!("{e:#}")));
            Ok(EXIT_TASK_FAILED)
        }
        Err(_) => {
            eprintln!("timeout after {}s", args.timeout_secs);
            Ok(EXIT_TIMEOUT)
        }
    }
}

fn classify_error(message: &str) -> i32 {
    let m = message.to_lowercase();
    if m.contains("timeout") || m.contains("timed out") {
        EXIT_TIMEOUT as i32
    } else if m.contains("http") || m.contains("request failed") {
        EXIT_PROVIDER as i32
    } else if m.contains("tool") || m.contains("blocked") {
        EXIT_TOOL as i32
    } else {
        EXIT_TASK_FAILED as i32
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ============================================================================
// EVENT OUTPUT
// ============================================================================

pub fn emit_event(ev: &AgentEvent, json: bool, quiet: bool) {
    if json {
        if let Ok(line) = serde_json::to_string(ev) {
            println!("{}", redact(&line));
        }
        return;
    }
    if quiet {
        return;
    }
    // `AgentEvent::Usage` is a budget/telemetry record, not a user-facing
    // progress line: one budget line per iteration would drown the run
    // output. JSON mode above still serializes it, so `--json` consumers
    // keep the data. The `return` arm is required for exhaustiveness.
    let text = match ev {
        AgentEvent::Usage { .. } => return,
        AgentEvent::Provider { name, model } => format!("[provider] {name} · {model}"),
        AgentEvent::Action { preview, .. } => format!("→ {preview}"),
        AgentEvent::Result { ok, output } => format!(
            "  {}: {}",
            if *ok { "ok" } else { "fail" },
            first_line(output)
        ),
        AgentEvent::Diff { path, .. } => format!("[diff] {path}"),
        AgentEvent::TestRun { ok, summary } => {
            format!("{} tests: {summary}", if *ok { "✔" } else { "✖" })
        }
        AgentEvent::Diagnostics { file, count, .. } => format!("[lsp] {file}: {count} issue(s)"),
        AgentEvent::ContextCompacted {
            tokens_before,
            tokens_after,
            ..
        } => format!("[context] {tokens_before} → {tokens_after} tokens"),
        AgentEvent::CacheStats {
            hit, miss, ratio, ..
        } => format!("[cache] {hit} hit / {miss} miss ({:.1}%)", ratio * 100.0),
        // NOTE: the RESULT cache (roadmap D11) is NOT reported here. Its
        // `AgentEvent::CacheHit` arm lives further down this match, tagged
        // `[cache-hit]`, and deliberately carries no percentage: a rate
        // computed from one event is a number with no sample behind it.
        //
        // Do not add a second `CacheHit` arm next to this one. The match is
        // exhaustive with no catch-all, so a duplicate is not a fallback, it
        // is an unreachable pattern and a compile error.
        AgentEvent::PlanProposed { .. } => "[plan] proposed".into(),
        AgentEvent::PlanAccepted => "[plan] accepted".into(),
        AgentEvent::PlanRejected => "[plan] rejected".into(),
        AgentEvent::GraphAccepted { .. } => "[graph] accepted".into(),
        AgentEvent::GraphTaskStarted {
            index,
            total,
            title,
            ..
        } => format!("[graph {}/{}] {}", index + 1, total, title),
        AgentEvent::GraphTaskDone { id, result } => format!("[graph] done: {id} — {result}"),
        AgentEvent::GraphComplete { summary } => format!("[graph] {summary}"),
        AgentEvent::TasksUpdated { tasks } => {
            let done = tasks
                .iter()
                .filter(|t| t.status == code_core::tools::TaskStatus::Done)
                .count();
            format!("[tasks] {done}/{} done", tasks.len())
        }
        AgentEvent::ScopeBlocked { tool, reason } => format!("[blocked] {tool}: {reason}"),
        AgentEvent::CapabilityDenied {
            tool,
            requirement,
            reason,
        } => format!("[capability] {tool} denied: {requirement} ({reason})"),
        AgentEvent::McpServers { count, names } => {
            format!("[mcp] {count} server(s): {}", names.join(", "))
        }
        AgentEvent::Done { summary } => format!("[done] {summary}"),
        AgentEvent::Error { message } => format!("[error] {message}"),
        AgentEvent::Message { delta } => delta.clone(),
        AgentEvent::Thinking { delta } => delta.clone(),
        AgentEvent::IndexBuilt { files, chunks } => {
            format!("[index] {files} files, {chunks} chunks")
        }
        AgentEvent::ConsentRequired { .. } => "[consent] required".into(),
        AgentEvent::ConsentAutoDenied { tool, .. } => format!("[consent] auto-denied {tool}"),
        AgentEvent::ModelRouted { tier, provider, .. } => format!("[route] {tier} → {provider}"),
        AgentEvent::MemoryInjected {
            user,
            project,
            session,
        } => format!("[memory] user={user} project={project} session={session}"),
        AgentEvent::ImpactAnalysis { path, affected } => {
            format!("[impact] {path}: {} affected", affected.len())
        }
        AgentEvent::Audited { seq, kind } => format!("[audit #{seq}] {kind}"),
        AgentEvent::Prefetch { cached } => format!("[prefetch] {cached} files cached"),
        AgentEvent::CriticBlocked { summary, findings } => {
            format!("[critic] blocked ({findings} finding(s)): {summary}")
        }
        AgentEvent::SymbolGraphRebuilt { files, symbols } => {
            format!("[symbols] rebuilt: {files} files, {symbols} symbols")
        }
        AgentEvent::ProvenanceRecorded { seq, path } => format!("[prov #{seq}] {path}"),
        AgentEvent::InvariantsChecked {
            checked,
            violations,
        } => format!("[invariants] {checked} checked, {violations} violation(s)"),
        AgentEvent::InvariantsViolated {
            violations,
            rolled_back,
            ..
        } => {
            if *rolled_back > 0 {
                format!(
                    "[invariants] violated (rolled back {} change(s)): {}",
                    rolled_back,
                    violations.join("; ")
                )
            } else {
                format!("[invariants] violated: {}", violations.join("; "))
            }
        }
        AgentEvent::GraphTaskRolledBack { id, restored } => {
            format!("[graph] rolled back: {id} (restored {restored})")
        }
        AgentEvent::AuthorizationRefused { .. } => "[authorization] refused".into(),
        AgentEvent::Authorized { .. } => "[authorization] granted".into(),
        AgentEvent::CacheHit {
            tool,
            output_preview,
        } => format!("[cache-hit] {tool}: {output_preview}"),
        AgentEvent::RoleStarted { role, index, total } => {
            format!("[{}/{}] {role} starting", index + 1, total)
        }
        AgentEvent::RoleFinished {
            role,
            index,
            total,
            text_len,
        } => format!("[{}/{}] {role} done ({text_len} bytes)", index + 1, total),
        AgentEvent::RoleRejected { role, reason } => format!("[{role}] REJECTED: {reason}"),
    };
    println!("{}", redact(&text));
}

#[allow(clippy::string_slice)]
fn first_line(s: &str) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    if line.len() > 160 {
        let mut cut = 160;
        while cut > 0 && !line.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}…", &line[..cut])
    } else {
        line.to_string()
    }
}

// ============================================================================
// REDACTION
// ============================================================================

/// Redact secrets from a string destined for any output sink.
///
/// Three layers, applied in order, cheapest first:
///
/// 1. **Shape fast path** — the regex set below, only when a marker
///    substring is present. Catches the common vendor prefixes without
///    paying for a regex sweep on every line.
/// 2. **Exact-value registry** —
///    [`code_core::hardening::redaction::redact`], which masks any
///    provider key the process actually loaded, regardless of its
///    format. This is the layer that covers self-hosted gateways and
///    enterprise proxies, whose bearer tokens have no recognizable
///    prefix and therefore pass layer 1 and the fabric pass untouched.
/// 3. **Assignment shapes** — the canonical fabric redactor, which
///    catches `password=`, `secret=`, `token=` and the remaining
///    prefixes.
///
/// The registry layer is deliberately in the middle: it is exact and
/// cannot produce a false positive, so running it before the
/// format-based layers can only help.
#[allow(clippy::unwrap_used)]
pub fn redact(s: &str) -> String {
    let mut out = s.to_string();
    // Fast layer (test-pinned): only run the regexes when a shape
    // marker is present. NOTE: no early return here — the registry and
    // fabric passes below must always run (a `password=` secret without
    // any key shape, or an opaque self-hosted token with no prefix,
    // would otherwise pass through unredacted).
    if s.contains("sk-")
        || s.contains("ghp_")
        || s.contains("github_pat_")
        || s.contains("AKIA")
        || s.contains("xoxb-")
        || s.contains("-----BEGIN")
    {
        static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
        let patterns = PATTERNS.get_or_init(|| {
            vec![
                Regex::new(r"sk-[A-Za-z0-9_\-]{20,}").unwrap(),
                Regex::new(r"ghp_[A-Za-z0-9]{30,}").unwrap(),
                Regex::new(r"github_pat_[A-Za-z0-9_]{30,}").unwrap(),
                Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
                Regex::new(r"xox[baprs]-[A-Za-z0-9\-]{10,}").unwrap(),
                Regex::new(
                    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
                )
                .unwrap(),
            ]
        });
        for re in patterns {
            out = re.replace_all(&out, "[REDACTED]").into_owned();
        }
    }
    // Exact-value registry: masks every provider key this process has
    // loaded, whatever its shape. See the function doc for why this
    // layer exists — it is what turns "we scrub known formats" into
    // "the key this process holds cannot reach a sink".
    out = code_core::hardening::redaction::redact(&out);
    // Union with the canonical fabric redactor (P0 §2.2 — one
    // redaction truth, two layers): the fabric pass adds the
    // assignment shapes (`password=`, `secret=`, further prefixes)
    // the fast layer never covered. Replacement tokens differ
    // (`[REDACTED]` vs `[redacted]`) — both mean redacted, and
    // unifying the token would break the pinned test, so the
    // tokens stay while the coverage merges.
    code_core::model_fabric::error::redact_secrets(&out)
}

// ============================================================================
// INDEX / FIND / STATUS / BENCH / REPLAY / REGRESS / DOCTOR / CRITIC
// ============================================================================

pub async fn cmd_index(args: IndexArgs, json: bool) -> Result<u8> {
    let workspace = args
        .workspace
        .canonicalize()
        .context("workspace does not exist")?;

    if !workspace.is_dir() {
        return Err(anyhow!(
            "workspace is not a directory: {}",
            workspace.display()
        ));
    }

    let index_path = data_dir()?.join("repo-index.json");

    match args.action {
        IndexAction::Rebuild => {
            let idx = RepoIndex::build(workspace.clone(), code_core::index::IndexConfig::default())
                .await?;

            idx.save(&index_path).await?;

            let files = idx.file_count();
            let chunks = idx.chunk_count();

            if json {
                println!(
                    "{}",
                    json!({
                        "type": "index_rebuilt",
                        "files": files,
                        "chunks": chunks,
                        "path": index_path.display().to_string()
                    })
                );
            } else {
                println!("indexed {files} files, {chunks} chunks");
                println!("saved index: {}", index_path.display());
            }
        }

        IndexAction::Clear => match tokio::fs::remove_file(&index_path).await {
            Ok(()) => {
                if json {
                    println!("{}", json!({"type": "index_cleared"}));
                } else {
                    println!("index cleared");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if json {
                    println!("{}", json!({"type": "index_cleared"}));
                } else {
                    println!("index already clear");
                }
            }
            Err(e) => {
                return Err(anyhow!("remove index {}: {e}", index_path.display()));
            }
        },
    }

    Ok(EXIT_OK)
}

// ============================================================================
// TEST GRAPH / TEST IMPACT
// ============================================================================
//
// Roadmap D04 and F03. The graph is the artifact; the impact analysis is
// the question asked of it. Both are exposed here rather than buried in
// the agent because the answer to "which tests cover this change" is
// something a human needs to read before trusting it.

/// Where the graph lives between runs. Shared by every test-graph
/// command so `milo tests build` and `milo impact` cannot disagree
/// about which file they mean.
fn test_graph_path() -> Result<PathBuf> {
    Ok(data_dir()?.join("test-graph.json"))
}

fn test_graph_config() -> TestGraphConfig {
    TestGraphConfig::default()
}

/// Load the written graph, or build one if there is none.
///
/// A graph that fails to load is NOT silently rebuilt: a schema bump, a
/// truncated write or a tampered file should say so, because the rebuild
/// is slower than the load and hiding the failure teaches the operator
/// that the graph is not verified.
async fn load_or_build_graph(workspace: &std::path::Path, rebuild: bool) -> Result<TestGraph> {
    let path = test_graph_path()?;
    if !rebuild {
        if let Some(graph) = TestGraph::load(&path).await? {
            let same_root = graph
                .root()
                .canonicalize()
                .map(|c| c == workspace)
                .unwrap_or(false);
            if same_root {
                return Ok(graph);
            }
            eprintln!("note: the written test graph describes a different workspace; rebuilding");
        }
    }
    TestGraph::build(workspace.to_path_buf(), test_graph_config()).await
}

fn runner_matches(choice: RunnerChoice, harness: &str) -> bool {
    match choice {
        RunnerChoice::All => true,
        RunnerChoice::Cargo => harness == "cargo",
        RunnerChoice::Pytest => harness == "pytest",
        RunnerChoice::Js => harness == "jest" || harness == "vitest",
        RunnerChoice::Go => harness == "go",
    }
}

pub async fn cmd_tests(args: TestsArgs, json: bool) -> Result<u8> {
    let workspace = args
        .workspace
        .canonicalize()
        .context("workspace does not exist")?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "workspace is not a directory: {}",
            workspace.display()
        ));
    }
    #[allow(clippy::string_slice)]
    let path = test_graph_path()?;

    match args.action {
        TestsAction::Build => {
            // Reuse the previous scan wherever the bytes did not change.
            // The reuse decision is keyed on content digests, never on
            // mtime: a same-second edit is the case a timestamp cache
            // gets wrong, and a test graph that silently misses an edit
            // is a test graph that silently skips a test.
            let existing = TestGraph::load(&path).await?;
            let graph = match existing {
                Some(previous) if previous.root() == workspace.as_path() => {
                    TestGraph::refresh(Arc::new(previous), test_graph_config()).await?
                }
                _ => TestGraph::build(workspace.clone(), test_graph_config()).await?,
            };
            graph.save(&path).await?;
            let stats = graph.stats();
            if json {
                println!(
                    "{}",
                    json!({
                        "type": "test_graph_built",
                        "files": graph.file_count(),
                        "tests": graph.test_count(),
                        "edges": graph.edge_count(),
                        "targets": graph.targets().count(),
                        "scanned": stats.files_scanned,
                        "reused": stats.files_reused,
                        "content_hash": graph.content_hash(),
                        "path": path.display().to_string(),
                    })
                );
            } else {
                print!("{}", graph.render());
                println!("saved test graph: {}", path.display());
            }
        }
        TestsAction::Verify => {
            let Some(graph) = TestGraph::load(&path).await? else {
                return Err(anyhow!(
                    "no test graph at {}; run `milo tests build` first",
                    path.display()
                ));
            };
            graph.verify()?;
            if json {
                println!(
                    "{}",
                    json!({
                        "type": "test_graph_verified",
                        "content_hash": graph.content_hash(),
                        "files": graph.file_count(),
                        "tests": graph.test_count(),
                    })
                );
} else {
                #[allow(clippy::string_slice)]
                let hash = &graph.content_hash()[..16.min(graph.content_hash().len())];
                println!(
                    "test graph verified: {} files, {} tests, hash {}",
                    graph.file_count(),
                    graph.test_count(),
                    hash,
                );
            }
        }
        TestsAction::Show => {
            let graph = load_or_build_graph(&workspace, false).await?;
            let choice = args.runner;
            if json {
                println!("{}", graph.export_json().await?);
            } else {
                print!("{}", graph.render());
                println!("targets:");
                for t in graph.targets() {
                    if !runner_matches(choice, t.harness.label()) {
                        continue;
                    }
                    let count = graph.tests_in_target(&t.key()).len();
                    println!("  {}  ({count} test(s))", t.render());
                }
                println!("files with tests:");
                for f in graph.files().filter(|f| !f.tests.is_empty()) {
                    if !runner_matches(choice, f.target.harness.label()) {
                        continue;
                    }
                    println!(
                        "  {}  [{}]  {} test(s)",
                        f.path,
                        f.target.render(),
                        f.tests.len()
                    );
                }
                if choice != RunnerChoice::All {
                    println!("(filtered to the {choice:?} runner; --runner all shows everything)");
                }
            }
        }
        TestsAction::Stale => {
            let graph = load_or_build_graph(&workspace, false).await?;
            let report = graph.staleness().await?;
            if json {
                println!(
                    "{}",
                    json!({
                        "type": "test_graph_staleness",
                        "stale": report.is_stale(),
                        "added": report.added,
                        "modified": report.modified,
                        "deleted": report.deleted,
                        "unchanged": report.unchanged,
                        "truncated": report.truncated,
                    })
                );
            } else {
                print!("{}", report.render());
            }
            if report.is_stale() {
                return Ok(EXIT_TASK_FAILED);
            }
        }
    }

    Ok(EXIT_OK)
}

pub async fn cmd_impact(args: ImpactArgs, json: bool) -> Result<u8> {
    let workspace = args
        .workspace
        .canonicalize()
        .context("workspace does not exist")?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "workspace is not a directory: {}",
            workspace.display()
        ));
    }

    let change =
        ChangeSet::new(args.files.iter().cloned())?.with_symbols(args.symbols.iter().cloned())?;
    if change.is_empty() {
        return Err(anyhow!("no changed files given"));
    }

    let graph = load_or_build_graph(&workspace, args.rebuild).await?;
    graph.verify()?;

    let mut config = ImpactConfig::default()
        .with_depth(args.depth)
        .with_min_confidence(args.min_confidence)
        .with_max_selected(args.max_selected)
        .with_ignored(args.include_ignored)
        .with_benchmarks(args.include_benchmarks)
        .with_doctests(!args.no_doctests)
        .with_cochange(args.history)
        .with_fail_closed(!args.fail_open)
        .with_always_run(args.always_run.iter().cloned());

    // A caller-supplied ceiling must not silently exceed the module's
    // own hard limit; `validate` is the single place that decides.
    config = config.clamped();

    let analyzer = ImpactAnalyzer::new(&graph, config);
    let analyzer = if args.history {
        let pairs = cochange_from_git(&workspace, DEFAULT_MAX_COCHANGE_COMMITS)?;
        if pairs.len() >= MAX_COCHANGE_PAIRS {
            eprintln!(
                "warning: co-change pairs hit the ceiling of {MAX_COCHANGE_PAIRS}; the most \
                 common pairs may be missing"
            );
        }
        analyzer.with_cochange(pairs)
    } else {
        analyzer
    };

    let report = if args.check_stale {
        analyzer.analyze_checked(&change).await?
    } else {
        analyzer.analyze(&change)?
    };
    report.verify()?;

    if json {
        println!("{}", report.to_json()?);
    } else {
        print!("{}", report.render());
    }

    if report.full_run {
        Ok(EXIT_TASK_FAILED)
    } else {
        Ok(EXIT_OK)
    }
}

pub async fn cmd_find(args: FindArgs, json: bool) -> Result<u8> {
    let workspace = args
        .workspace
        .canonicalize()
        .context("workspace does not exist")?;

    if !workspace.is_dir() {
        return Err(anyhow!(
            "workspace is not a directory: {}",
            workspace.display()
        ));
    }

    let index_path = data_dir()?.join("repo-index.json");

    let idx = RepoIndex::load(&index_path).await?.ok_or_else(|| {
        anyhow!(
            "no repository index at {}; run `milo index --action rebuild` first",
            index_path.display()
        )
    })?;

    if idx.root() != workspace {
        return Err(anyhow!(
            "repository index belongs to {}, not {}",
            idx.root().display(),
            workspace.display()
        ));
    }

    idx.verify()?;

    let results = idx.search(&args.query, args.limit).await?;

    if json {
        for r in &results {
            println!(
                "{}",
                json!({
                    "type": "match",
                    "file": r.file_path,
                    "start_line": r.start_line,
                    "end_line": r.end_line,
                    "score": r.score
                })
            );
        }
    } else if results.is_empty() {
        println!("no matches");
    } else {
        for r in &results {
            println!(
                "[{:.3}] {}:{}-{}",
                r.score, r.file_path, r.start_line, r.end_line
            );
        }
    }

    Ok(EXIT_OK)
}

/// Git-only workspace status for embedding (branch/clean/counts).
/// NOT what the `milo status` binary runs: that boots the kernel
/// and prints a snapshot (`CoreCommand::Status`). This stays as the
/// library surface (same `branch:`/`clean` vocabulary the desktop
/// `/status` arm emits, so one UI parser serves both shapes).
#[allow(clippy::manual_let_else)]
pub async fn cmd_status(args: StatusArgs, json: bool) -> Result<u8> {
    let workspace = args
        .workspace
        .canonicalize()
        .context("workspace does not exist")?;
    let repo = match code_core::git::GitRepo::open(&workspace)? {
        Some(r) => r,
        None => {
            if json {
                println!("{}", json!({"type":"not_a_repo"}));
            } else {
                println!("not a git repository");
            }
            return Ok(EXIT_USAGE);
        }
    };
    let status = repo.status()?;
    if json {
        let payload = serde_json::to_value(&status)?;
        println!(
            "{}",
            serde_json::to_string(&json!({"type":"git_status","status": payload}))?
        );
    } else {
        println!("branch: {}", status.branch);
        if status.clean {
            println!("clean");
        } else {
            println!(
                "{} staged, {} unstaged, {} untracked",
                status.staged.len(),
                status.unstaged.len(),
                status.untracked.len()
            );
        }
    }
    Ok(EXIT_OK)
}

pub async fn cmd_bench(args: BenchArgs, json: bool) -> Result<u8> {
    let provider = build_provider(args.provider)?;
    let runner = BenchRunner::new(provider);
    let tasks = benchmarks::standard_suite();
    let report = runner.run(tasks).await?;

    let out_path = args.workspace.join(".milo").join("bench_last.json");
    if let Some(parent) = out_path.parent() {
        tokio::fs::create_dir_all(parent).await.ok();
    }
    report.save(&out_path).await.ok();

    if json {
        // Bench reports carry prompts and model outputs — same union
        // redaction as every other secret-capable CLI surface.
        println!("{}", redact(&serde_json::to_string(&report)?));
    } else {
        println!("{}", redact_display(report.render()));
    }

    if !args.baseline.is_empty() {
        let base_path = PathBuf::from(&args.baseline);
        if let Ok(baseline) = benchmarks::BenchReport::load(&base_path).await {
            let regressions = report.regressions_vs(&baseline);
            if !regressions.is_empty() {
                eprintln!("\n{} regression(s):", regressions.len());
                for r in regressions {
                    eprintln!("  {}", redact(&r.to_string()));
                }
                return Ok(EXIT_TASK_FAILED);
            }
        }
    }
    Ok(if report.failed == 0 {
        EXIT_OK
    } else {
        EXIT_TASK_FAILED
    })
}

#[derive(Args, Debug, Clone)]
pub struct BenchRealArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[arg(long, value_enum, default_value_t = ProviderChoice::Local)]
    pub provider: ProviderChoice,
    /// Output directory for the JSON report. Default:
    /// `<workspace>/docs/verification`.
    #[arg(long, default_value = "")]
    pub out: String,
    /// Run at most this many tasks (0 = all, deterministic by task id).
    #[arg(long, default_value_t = 0)]
    pub limit: usize,
    /// Per-task timeout in seconds (clamped to the runner's hard caps).
    #[arg(long, default_value_t = 180)]
    pub task_timeout_secs: u64,
    /// Retries per task (clamped to the runner's hard cap).
    #[arg(long, default_value_t = 0)]
    pub retries: u32,
    /// Capture full transcripts into the report (larger JSON).
    #[arg(long, default_value_t = false)]
    pub transcripts: bool,
    /// Whole-suite timeout in seconds (clamped to the hard cap).
    #[arg(long, default_value_t = 1800)]
    pub suite_timeout_secs: u64,
}

/// Run the compiled-in corpus (`BenchCorpus::builtin`) through the real
/// agent stack (`bench_real_world::BenchRunner`) and store the JSON report
/// under `docs/verification/`.
///
/// This is the R2 eval-lab slice (docs/COMPETITIVE_EVAL.md): the mock stack
/// behind `cmd_bench` measures components; this stack measures the real
/// agent. The two are not duplicates.
///
/// Cost honesty: every task drives real model calls through the chosen
/// provider. `Local` needs an Ollama endpoint, cloud choices need their
/// `CODE_*_KEY`. Tight defaults (`max_parallel = 1`, 180 s/task, no
/// retries) bound a run; a 20-task cloud run still costs real money.
pub async fn cmd_bench_real(args: BenchRealArgs, json: bool) -> Result<u8> {
    let provider = build_provider(args.provider)?;
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize bench workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "bench workspace is not a directory: {}",
            workspace.display()
        ));
    }

    let corpus = BenchCorpus::builtin();
    // Deterministic truncation by task id (sorted), so `--limit N` always
    // selects the same subset regardless of builtin order.
    let mut tasks = corpus.tasks.clone();
    tasks.sort_by(|a, b| a.id.cmp(&b.id));
    if args.limit > 0 && tasks.len() > args.limit {
        tasks.truncate(args.limit);
    }
    let suite = {
        let mut s = code_core::bench_real_world::BenchSuite::new(
            corpus.name.clone(),
            corpus.version.clone(),
        )
        .with_description(corpus.description.clone());
        for t in tasks {
            s = s.add_task(t);
        }
        s
    };

    let mut agent = Agent::new(
        provider,
        transactional_tools(&workspace, "milo exec").await?,
    )
    .with_workspace_root(workspace.clone())
    .with_result_cache(result_cache_for(&workspace));
    // Bound per-task cost: the runner clones this agent per task. 12
    // iterations are enough to separate "solves small tasks" from
    // "loops forever", without funding an unbounded cloud bill.
    agent.max_iterations = 12;

    let config = BenchConfig {
        max_parallel: 1,
        task_timeout_secs: args.task_timeout_secs,
        suite_timeout_secs: args.suite_timeout_secs,
        task_retries: args.retries,
        fail_fast: false,
        workspace_root: Some(workspace.clone()),
        keep_workspaces: false,
        capture_transcripts: args.transcripts,
    }
    .clamped();
    let runner = RealBenchRunner::new(agent, config)?;
    let report = runner.run(&suite, None).await?;

    let out_dir = if args.out.trim().is_empty() {
        workspace.join("docs").join("verification")
    } else {
        PathBuf::from(&args.out)
    };
    tokio::fs::create_dir_all(&out_dir)
        .await
        .with_context(|| format!("create report dir {}", out_dir.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_path = out_dir.join(format!("bench-real-{stamp}.json"));
    let payload = serde_json::to_string_pretty(&report)?;
    tokio::fs::write(&out_path, payload)
        .await
        .with_context(|| format!("write {}", out_path.display()))?;

    if json {
        // Real-agent reports carry transcripts/prompts/model outputs.
        println!("{}", redact(&serde_json::to_string(&report)?));
    } else {
        println!("{}", redact_display(report.render()));
    }
    eprintln!("report: {}", out_path.display());

    Ok(if report.failed() == 0 {
        EXIT_OK
    } else {
        EXIT_TASK_FAILED
    })
}

#[derive(Args, Debug, Clone)]
pub struct SbomArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Output directory for the CycloneDX JSON report. Default:
    /// `<workspace>/docs/verification`.
    #[arg(long, default_value = "")]
    pub out: String,
}

#[derive(Args, Debug, Clone)]
pub struct IacArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Explicit files to validate (workspace-relative or absolute).
    /// Without files, the workspace is walked for Dockerfile*,
    /// *compose*, and *.tf names. Plain `.yaml`/`.yml` are never
    /// auto-walked (extension cannot prove K8s): pass them here.
    #[arg(long, value_name = "PATH")]
    pub file: Vec<PathBuf>,
    /// Force this kind for explicit `--file` entries:
    /// `dockerfile|compose|k8s|terraform`. Default: detect from name.
    #[arg(long, default_value = "")]
    pub kind: String,
}

#[derive(Args, Debug, Clone)]
pub struct MigrationArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Path to the migration spec JSON document (`MigrationSpec`:
    /// `up`/`down`/`seed`/`invariants`). Required.
    #[arg(long, value_name = "PATH", default_value = "")]
    pub spec: String,
    /// Optional scope label attached to the outcome summary (capped).
    #[arg(long, default_value = "")]
    pub scope: String,
    /// Output directory for the JSON report. Default:
    /// `<workspace>/docs/verification`.
    #[arg(long, default_value = "")]
    pub out: String,
}

#[derive(Args, Debug, Clone)]
pub struct SkillsArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Skills root directory. Default:
    /// `<workspace>/.milo/skills`.
    #[arg(long, default_value = "")]
    pub dir: String,
    /// Show one skill's rendered instructions instead of listing.
    #[arg(long, default_value = "")]
    pub show: String,
}

#[derive(Args, Debug, Clone)]
pub struct DocsArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Output directory for the Markdown bundle. Default:
    /// `<workspace>/docs/verification`.
    #[arg(long, default_value = "")]
    pub out: String,
    /// Optional path to an evidence snapshot JSON document (as
    /// written by `EvidenceStore::save`). When present, its
    /// redacted Markdown render is appended to the bundle.
    #[arg(long, value_name = "PATH", default_value = "")]
    pub evidence: String,
}

/// Join a Mission file with an evidence snapshot into a
/// requirements-to-evidence coverage matrix (P1 §4.1).
///
/// Both inputs are explicit files: a `Mission` JSON document and an
/// `EvidenceSnapshot` JSON document (as written by
/// `EvidenceStore::save`). The command joins them through
/// `Mission::coverage_subjects` →
/// `EvidenceStore::requirement_coverage` — the same derived view the
/// UI describes, with no schema change and no new persistence path.
/// A requirement with no matching claim row reads `unsupported`
/// (UNVERIFIED), never green.
#[derive(Args, Debug, Clone)]
pub struct CoverageArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Path to the Mission JSON document.
    #[arg(long, value_name = "PATH", default_value = "")]
    pub mission: String,
    /// Path to the evidence snapshot JSON document.
    #[arg(long, value_name = "PATH", default_value = "")]
    pub evidence: String,
    /// Output directory for the JSON report. Default:
    /// `<workspace>/docs/verification`.
    #[arg(long, default_value = "")]
    pub out: String,
}

#[derive(Args, Debug, Clone)]
/// Thin CLI shim over the canonical review queue
/// (`code_core::review::ReviewQueue`, see `review_api_contract()`).
/// Parses arguments and dispatches to `review` / `review_exec`;
/// queue semantics MUST NOT be re-implemented here.
pub struct ReviewArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Show one review item instead of listing the queue.
    #[arg(long, default_value = "")]
    pub show: String,
    /// Submit a workstream for review. Requires `--branch` and
    /// `--title`; `--worktree` defaults to the workspace name.
    #[arg(long, default_value = "")]
    pub worktree: String,
    #[arg(long, default_value = "")]
    pub branch: String,
    #[arg(long, default_value = "")]
    pub title: String,
    #[arg(long, default_value = "")]
    pub summary: String,
    /// Diff scope summary (e.g. `git diff --stat` output, capped).
    /// Shown in review cards so reviewers see blast radius.
    #[arg(long, default_value = "")]
    pub diff_stat: String,
    /// Repeatable evidence references (run ids, report hashes).
    #[arg(long, value_name = "REF")]
    pub evidence: Vec<String>,
    /// Record a decision on this review id. Requires exactly one of
    /// `--accept`, `--modify`, `--discard`.
    #[arg(long, default_value = "")]
    pub decide: String,
    #[arg(long, default_value_t = false)]
    pub accept: bool,
    #[arg(long, default_value_t = false)]
    pub modify: bool,
    #[arg(long, default_value_t = false)]
    pub discard: bool,
    /// Decision note (capped at 2 KiB).
    #[arg(long, default_value = "")]
    pub note: String,
    /// Execute the recorded decision on this review id (merge, worktree
    /// removal, or requeue — ticketed, hash-evidenced). Requires `--yes`;
    /// global `--dry-run` intercepts before dispatch.
    #[arg(long, default_value = "")]
    pub execute: String,
    /// Explicit consent for `--execute`. Execution refuses without it.
    #[arg(long, default_value_t = false)]
    pub yes: bool,
}

/// Export a CycloneDX SBOM for the workspace's lockfiles and store it
/// under `docs/verification/`.
///
/// Exit code is ALWAYS 0 on success: an SBOM is an inventory, not a
/// verdict. `milo bench`-style failure semantics do not apply; run
/// the auditor (`audit()`) to judge the dependencies.
pub async fn cmd_sbom(args: SbomArgs, json: bool) -> Result<u8> {
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize sbom workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "sbom workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let report = code_core::dependency_audit::export_sbom(&workspace, None).await?;
    let out_dir = if args.out.trim().is_empty() {
        workspace.join("docs").join("verification")
    } else {
        PathBuf::from(&args.out)
    };
    tokio::fs::create_dir_all(&out_dir)
        .await
        .with_context(|| format!("create report dir {}", out_dir.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_path = out_dir.join(format!("sbom-{stamp}.cyclonedx.json"));
    tokio::fs::write(&out_path, report.to_cyclonedx_json()?)
        .await
        .with_context(|| format!("write {}", out_path.display()))?;

    if json {
        println!("{}", redact(&serde_json::to_string(&report)?));
    } else {
        println!("{}", redact_display(report.render()));
    }
    eprintln!("sbom: {}", out_path.display());
    Ok(EXIT_OK)
}

// ============================================================================
// RELEASE SIGNING
// ============================================================================
//
// The user-facing surface of `code_core::hardening::release_signing`.
//
// Two rules govern everything below:
//
//   1. **A signature key never reaches stdout.** `milo release keygen`
//      and `sign --generate` print the SECRET half to stderr only. A CI
//      log captures stderr into the same place it captures stdout, so
//      this is a mitigation rather than a guarantee — which is exactly
//      why the public half is what `verify` consumes. Losing the secret
//      is recoverable; leaking it is not.
//
//   2. **`verify` is fail-closed.** Every one of its three checks — the
//      signature, each artifact's digest and size, and the "no extra
//      files" walk — produces a non-zero exit. There is no partial pass
//      and no warning tier, because a release either is what was signed
//      or it is not.

/// Arguments for `milo release sign`.
#[derive(Debug, Clone, clap::Args)]
pub struct ReleaseSignArgs {
    /// Directory holding the release artifacts.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
/// Signing key as 64 hex characters. Falls back to
    /// `CODE_SIGNING_KEY`.
    #[arg(long, default_value = "")]
    pub key: String,
    /// Mint a key when none is available.
    #[arg(long, default_value_t = false)]
    pub generate: bool,
    /// Product name recorded in the manifest.
    #[arg(long, default_value = "milo")]
    pub product: String,
    /// Version recorded in the manifest.
    #[arg(long, default_value = "0.0.0-dev")]
    pub version: String,
    /// Git commit recorded in the manifest.
    #[arg(long, default_value = "")]
    pub commit: String,
    /// Cargo build profile recorded in the manifest.
    #[arg(long, default_value = "release")]
    pub profile: String,
    /// Rust toolchain channel recorded in the manifest.
    #[arg(long, default_value = "stable")]
    pub toolchain: String,
    /// Machine-readable output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Arguments for `code evidence verify`.
#[derive(Debug, Clone, clap::Args)]
pub struct EvidenceVerifyArgs {
    /// Bundle directory (the one holding `attestation-chain.json`).
    /// Defaults to `<CODE_DATA_DIR>/code/evidence`.
    #[arg(long, default_value = "")]
    pub dir: String,
    /// Trusted public key, 64 hex characters. Repeatable. Falls back to
    /// `CODE_TRUSTED_KEYS`, comma-separated.
    #[arg(long, value_name = "HEX", default_value = "")]
    pub trust: Vec<String>,
    /// Machine-readable output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// `milo evidence …`
#[derive(Args, Debug, Clone)]
pub struct EvidenceCliArgs {
    #[command(subcommand)]
    pub sub: EvidenceSub,
}

/// Evidence operations.
#[derive(Subcommand, Debug, Clone)]
pub enum EvidenceSub {
    /// Verify a run's evidence bundle: chain links, signatures, and
    /// every artifact's digest re-derived from disk.
    Verify(EvidenceVerifyArgs),
}

/// Verify a run's evidence bundle.
///
/// This is the half that makes the bundle worth writing. `evidence
/// record` (implicitly, at the end of every metered run) produces a
/// signed chain plus a settlement file it references by digest; without
/// a verifier, "signed" is a claim.
///
/// The gate is fail-closed in the same way `release verify` is:
/// **no trusted keys is an error, not a pass.** A bundle whose
/// signatures were never checked has not been verified, and reporting it
/// as OK because the links happened to line up would be the exact
/// over-claim this command exists to prevent.
///
/// Exit codes: 0 verified, 1 not verified, 2 bad invocation.
pub async fn cmd_evidence_verify(args: EvidenceVerifyArgs) -> Result<u8> {
    use code_core::credit_evidence as ce;

    let dir = if args.dir.trim().is_empty() {
        evidence_dir()?
    } else {
        PathBuf::from(args.dir.trim())
    };
    if !dir.is_dir() {
        return Err(anyhow!(
            "evidence path is not a directory: {}",
            dir.display()
        ));
    }

let trusted = resolve_trusted_keys(&args.trust)?;
    if trusted.is_empty() {
        return Err(anyhow!(
            "no trusted public keys: pass --trust <64 hex chars> or set CODE_TRUSTED_KEYS. \
             A bundle whose signatures were not checked is NOT verified."
        ));
    }

    let report = ce::verify_bundle(&dir, &trusted).await?;

    if args.json {
        let doc = serde_json::json!({
            "verified": report.ok(),
            "attestations": report.chain.total,
            "chain_ok": report.chain.chain_ok,
            "artifacts_checked": report.artifacts_checked,
            "settlements": report.settlements.len(),
            "refusals": report.refusals.len(),
            "charged_micros": report.total_charged_micros(),
            "released_micros": report.total_released_micros(),
            "artifact_failures": report.artifact_failures.iter().map(|f| serde_json::json!({
                "run_id": f.run_id,
                "name": f.name,
                "path": f.path,
                "reason": f.reason,
            })).collect::<Vec<_>>(),
            "settlement_failures": report.settlement_failures.iter().map(|f| serde_json::json!({
                "run_id": f.run_id,
                "path": f.path,
                "reason": f.reason,
            })).collect::<Vec<_>>(),
            "chain_reason": report.chain.reason,
        });
        println!("{}", redact(&serde_json::to_string(&doc)?));
    } else {
        eprint!("{}", redact_display(report.render()));
    }

    Ok(if report.ok() { EXIT_OK } else { 1 })
}

/// Arguments for `milo release verify`.
#[derive(Debug, Clone, clap::Args)]
pub struct ReleaseVerifyArgs {
    /// Directory holding the release artifacts.
    #[arg(long, default_value = ".")]
    pub dir: PathBuf,
    /// Manifest path (default `<dir>/release.manifest.json`).
    #[arg(long, default_value = "")]
    pub manifest: String,
/// Trusted public key, 64 hex characters. Repeatable. Falls back
    /// to `CODE_TRUSTED_KEYS`, comma-separated.
    #[arg(long, value_name = "HEX", default_value = "")]
    pub trust: Vec<String>,
    /// Machine-readable output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// The default manifest filename inside a release directory.
///
/// Re-exported from [`code_core::hardening::release_signing`] rather than
/// restated: the artifact walk skips exactly that name, so a second copy
/// here could drift from the one the skip rule uses and every signed
/// release would fail to verify.
pub use code_core::hardening::release_signing::RELEASE_MANIFEST_NAME;

/// Resolve a signing key from the flag, then the environment.
///
/// Returns `None` when neither supplies one and `generate` is false, so
/// the caller can produce a single, specific error rather than a chain
/// of confusing ones.
fn resolve_signing_key(flag: &str) -> Result<Option<code_core::reproducibility_v2::SigningKey>> {
    use code_core::reproducibility_v2::SigningKey;

    let hex_str = if !flag.trim().is_empty() {
        flag.trim().to_string()
    } else {
        std::env::var(bootstrap::env_keys::SIGNING_KEY).unwrap_or_default()
    };

    if hex_str.trim().is_empty() {
        return Ok(None);
    }
    // Accept either 64 hex chars (32 bytes) or a `0x`-prefixed form,
    // and reject anything else with a message that names the expected
    // length rather than the parser's internal complaint.
    let cleaned = hex_str.trim().trim_start_matches("0x");
    if cleaned.len() != 64 {
        return Err(anyhow!(
            "signing key must be 64 hex characters (32 bytes), got {} characters",
            cleaned.len()
        ));
    }
    let key =
        SigningKey::from_hex(cleaned).map_err(|e| anyhow!("signing key is not valid hex: {e}"))?;
    // Register the key so it can never reach a log via a later error
    // message that happens to embed it.
    let _ = code_core::hardening::redaction::register(key.to_hex().as_ref());
    Ok(Some(key))
}

/// Collect trusted public keys from repeated `--trust` flags and the
/// `CODE_TRUSTED_KEYS` environment variable.
fn resolve_trusted_keys(
    flags: &[String],
) -> Result<Vec<code_core::reproducibility_v2::VerifyingKey>> {
    use code_core::reproducibility_v2::VerifyingKey;

    let mut raw: Vec<String> = flags
        .iter()
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .collect();
    if let Ok(env) = std::env::var("CODE_TRUSTED_KEYS") {
        for part in env.split(',') {
            let p = part.trim();
            if !p.is_empty() {
                raw.push(p.to_string());
            }
        }
    }

    let mut out = Vec::with_capacity(raw.len());
    for (i, r) in raw.iter().enumerate() {
        let cleaned = r.trim().trim_start_matches("0x");
        let vk = VerifyingKey::from_hex(cleaned).map_err(|e| {
            anyhow!("trusted key #{i} is not valid hex: {e} (expected 64 hex characters)")
        })?;
        out.push(vk);
    }
    Ok(out)
}

/// Current wall-clock seconds, saturating at 0 for a pre-epoch clock.
fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// `milo release sign` — hash every file under `--dir` and write a
/// signed manifest.
pub async fn cmd_release_sign(args: ReleaseSignArgs) -> Result<u8> {
    use code_core::hardening::release_signing as rs;
    use code_core::reproducibility_v2::SigningKey;

    let dir = args.dir.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize release directory: {}",
            args.dir.display()
        )
    })?;
    if !dir.is_dir() {
        return Err(anyhow!(
            "release path is not a directory: {}",
            dir.display()
        ));
    }

    let key = match resolve_signing_key(&args.key)? {
        Some(k) => k,
        None if args.generate => {
            let k = SigningKey::generate();
            // stderr only: see rule 1 above.
            // `to_hex` returns a `Zeroizing<String>`, which is not `Display`.
            // Deref to a `&str` so the secret is printed and then wiped.
            let secret = k.to_hex();
            eprintln!(
                "generated signing key (secret, keep it): {}",
                secret.as_str()
            );
            eprintln!("public key: {}", k.verifying_key().to_hex());
            k
        }
        None => {
return Err(anyhow!(
                "no signing key: pass --key <64 hex chars>, set CODE_SIGNING_KEY, \
                 or pass --generate to mint one"
            ))
        }
    };

    let mut manifest = rs::ReleaseManifest::new(&args.product, &args.version)
        .with_build_profile(&args.profile)
        .with_toolchain(&args.toolchain);
    if !args.commit.trim().is_empty() {
        manifest = manifest.with_git_commit(args.commit.trim());
    }

    // Record the lockfile digest when it is available. A release built
    // against one lockfile and published with another is a real supply
    // chain failure and the manifest is where it becomes visible.
    let lock = dir.join("Cargo.lock");
    if lock.is_file() {
        manifest = manifest.with_lockfile_digest(rs::hash_file(&lock)?);
    }
    // Same for an SBOM shipped alongside the artifacts.
    for entry in std::fs::read_dir(&dir)
        .map_err(|e| anyhow!("read release dir {}: {e}", dir.display()))?
        .flatten()
    {
        let p = entry.path();
        let is_sbom = p
            .extension()
            .map(|e| e.eq_ignore_ascii_case("json"))
            .unwrap_or(false)
            && p.file_name()
                .map(|n| n.to_string_lossy().to_lowercase().contains("sbom"))
                .unwrap_or(false);
        if is_sbom && p.is_file() {
            manifest = manifest.with_sbom_digest(rs::hash_file(&p)?);
            break;
        }
    }

    rs::build_manifest(&dir, &mut manifest)?;
    manifest.sign(&key, "builder:local", now_unix())?;

    let out_path = dir.join(RELEASE_MANIFEST_NAME);
    let json = manifest.to_json()?;
    tokio::fs::write(&out_path, format!("{json}\n"))
        .await
        .with_context(|| format!("write {}", out_path.display()))?;

    if args.json {
        let doc = serde_json::json!({
            "signed": true,
            "manifest": out_path.display().to_string(),
            "product": manifest.product,
            "version": manifest.version,
            "artifacts": manifest.artifacts.len(),
            "manifest_digest": manifest.digest(),
            "signer": manifest.signatures.first().map(|s| s.key_fingerprint.clone()),
        });
        println!("{}", redact(&doc.to_string()));
    } else {
        println!(
            "signed {} artifact(s) in {}",
            manifest.artifacts.len(),
            dir.display()
        );
        for a in &manifest.artifacts {
            println!("  {}  {} bytes", a.digest, a.path);
        }
        println!("manifest: {}", out_path.display());
        println!("digest:   {}", manifest.digest());
    }
    Ok(EXIT_OK)
}

/// `milo release verify` — check a signed release directory.
///
/// Exit 1 for any integrity failure, 0 only when the signature verifies
/// against a trusted key, every artifact matches, and the directory
/// contains nothing the manifest does not list.
pub async fn cmd_release_verify(args: ReleaseVerifyArgs) -> Result<u8> {
    use code_core::hardening::release_signing as rs;

    let dir = args.dir.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize release directory: {}",
            args.dir.display()
        )
    })?;
    if !dir.is_dir() {
        return Err(anyhow!(
            "release path is not a directory: {}",
            dir.display()
        ));
    }

    let manifest_path = if args.manifest.trim().is_empty() {
        dir.join(RELEASE_MANIFEST_NAME)
    } else {
        PathBuf::from(args.manifest.trim())
    };
    let raw = tokio::fs::read_to_string(&manifest_path)
        .await
        .with_context(|| format!("read {}", manifest_path.display()))?;
    let manifest = rs::ReleaseManifest::from_json(&raw)
        .with_context(|| format!("parse {}", manifest_path.display()))?;

let trusted = resolve_trusted_keys(&args.trust)?;
    if trusted.is_empty() {
        return Err(anyhow!(
            "no trusted public keys: pass --trust <64 hex chars> or set CODE_TRUSTED_KEYS"
        ));
    }

    match rs::verify_directory(&dir, &manifest, &trusted) {
        Ok(v) => {
            if args.json {
                let doc = serde_json::json!({
                    "verified": true,
                    "product": manifest.product,
                    "version": manifest.version,
                    "artifacts": v.verified.len(),
                    "signers": v.signer_fingerprints,
                    "manifest_digest": manifest.digest(),
                });
                println!("{}", redact(&doc.to_string()));
            } else {
                println!("{}", v.render());
                for (path, digest) in &v.verified {
                    println!("  ok  {digest}  {path}");
                }
                for s in &v.signer_fingerprints {
                    println!("  signed by {s}");
                }
            }
            Ok(EXIT_OK)
        }
        Err(e) => {
            if args.json {
                let doc = serde_json::json!({
                    "verified": false,
                    "error": e.to_string(),
                });
                println!("{}", redact(&doc.to_string()));
            } else {
                eprintln!("release verification FAILED: {e}");
            }
            // Fail-closed: a verification failure is a distinct,
            // machine-readable exit code, not an anyhow error that a
            // caller might treat as a usage problem.
            Ok(EXIT_TASK_FAILED)
        }
    }
}

/// `milo release keygen` — mint an Ed25519 signing key.
pub fn cmd_release_keygen(json: bool) -> Result<u8> {
    use code_core::reproducibility_v2::SigningKey;

    let key = SigningKey::generate();
    let public = key.verifying_key().to_hex();
    // Secret to stderr only. See rule 1 above.
    // `to_hex` returns a `Zeroizing<String>`, which is not `Display`.
    let secret = key.to_hex();
    eprintln!("signing key (secret): {}", secret.as_str());
    if json {
        let doc = serde_json::json!({ "public_key": public });
        println!("{}", redact(&doc.to_string()));
    } else {
        println!("{public}");
    }
    Ok(EXIT_OK)
}

/// `code release public-key` — derive the public half of a signing key.
pub fn cmd_release_public_key(key_flag: &str, json: bool) -> Result<u8> {
    let key = resolve_signing_key(key_flag)?.ok_or_else(|| {
        anyhow!("no signing key: pass --key <64 hex chars> or set CODE_SIGNING_KEY")
    })?;
    let public = key.verifying_key().to_hex();
    if json {
        let doc = serde_json::json!({ "public_key": public });
        println!("{}", redact(&doc.to_string()));
    } else {
        println!("{public}");
    }
    Ok(EXIT_OK)
}

// ============================================================================
// HARDENING AUDIT
// ============================================================================

/// Arguments for `milo hardening audit`.
#[derive(Debug, Clone, clap::Args)]
pub struct HardeningAuditArgs {
    /// Repository root to audit. Defaults to the current directory.
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Write the JSON report under `<workspace>/docs/verification`.
    #[arg(long, default_value_t = false)]
    pub write: bool,
    /// Sign the report with `--key` / `CODE_SIGNING_KEY` when available.
    #[arg(long, default_value = "")]
    pub key: String,
    /// Machine-readable output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// The name of the hardening audit report inside `docs/verification`.
pub const HARDENING_REPORT_NAME: &str = "hardening-audit.json";

/// `milo hardening audit` — run every production-gate audit and report.
///
/// This is the operator-facing surface of `code_core::hardening`. It runs
/// the same three audits the crate's own tests run, so a green
/// `milo hardening audit` and a green test suite are the same claim
/// expressed twice:
///
///   * **unsafe allowlist** — every `unsafe` in the tree has a declared,
///     annotated justification, and every declaration still has code.
///   * **kill-switch gate** — every registered execution path checks the
///     switch before its first effect.
///   * **secret registry** — the exact-value redaction layer is live and
///     masks a value it was given, on this build, right now.
///
/// The third is the one that cannot be proven by reading source. The
/// other two are static properties; redaction is a runtime behaviour, so
/// the audit performs a live round-trip rather than asserting that the
/// module exists.
///
/// Exit 0 only when all three pass.
pub async fn cmd_hardening_audit(args: HardeningAuditArgs) -> Result<u8> {
    use code_core::hardening::gate::{self, GateInput};
    use code_core::hardening::redaction;
    use code_core::hardening::{audit, AuditInput};

    let root = args
        .workspace
        .canonicalize()
        .with_context(|| format!("workspace does not exist: {}", args.workspace.display()))?;

    // ---- 1. unsafe allowlist ------------------------------------------
    let mut unsafe_inputs: Vec<AuditInput> = Vec::new();
    for prefix in code_core::hardening::UNSAFE_FILE_PREFIXES {
        let p = root.join(prefix.trim_end_matches('/'));
        let Ok(src) = std::fs::read_to_string(&p) else {
            continue;
        };
        unsafe_inputs.push(AuditInput {
            path: (*prefix).to_string(),
            source: src,
        });
    }
    let unsafe_report = audit(&unsafe_inputs);

    // ---- 2. kill-switch gate ------------------------------------------
    let mut wanted: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for e in gate::EXECUTION_PATHS {
        wanted.insert(e.path);
    }
    let mut gate_inputs: Vec<GateInput> = Vec::new();
    for rel in wanted {
        let Ok(src) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        gate_inputs.push(GateInput {
            path: rel.to_string(),
            source: src,
        });
    }
    let gate_report = gate::audit_execution_paths(&gate_inputs);

    // ---- 3. secret registry, live -------------------------------------
    let probe = "milo-hardening-probe-4f2a9c-secret-value";
    let registry_ok = match redaction::register(probe) {
        Ok(()) => {
            let leaked = redaction::redact(&format!("bearer {probe}")).contains(probe);
            let _ = redaction::unregister(probe);
            !leaked
        }
        Err(_) => false,
    };

    let passed = unsafe_report.passed && gate_report.passed && registry_ok;

    let doc = serde_json::json!({
        "schema": 1,
        "passed": passed,
        "unsafe_allowlist": {
            "passed": unsafe_report.passed,
            "declared_sites": code_core::hardening::UNSAFE_SITE_IDS.len(),
            "scanned_sites": unsafe_report.scanned_sites.len(),
            "sites": unsafe_report.scanned_sites,
            "findings": unsafe_report
                .findings
                .iter()
                .map(|f| serde_json::json!({
                    "kind": f.kind.label(),
                    "path": f.path,
                    "detail": f.detail,
                }))
                .collect::<Vec<_>>(),
        },
        "kill_switch_gate": {
            "passed": gate_report.passed,
            "registered_paths": gate::EXECUTION_PATHS.len(),
            "gated_paths": gate_report.gated,
            "findings": gate_report
                .findings
                .iter()
                .map(|f| serde_json::json!({
                    "kind": f.kind.label(),
                    "path": f.path,
                    "function": f.function,
                    "detail": f.detail,
                }))
                .collect::<Vec<_>>(),
        },
        "secret_registry": {
            "passed": registry_ok,
            "registered": redaction::registered_count(),
        },
    });

    let mut body = serde_json::to_string_pretty(&doc)?;

    // Sign the report when a key is available. The signature covers the
    // exact bytes written to disk, so a reviewer can diff the file and
    // know the verdict was not edited by hand.
    if let Ok(Some(key)) = resolve_signing_key(&args.key) {
        let digest = hex_sha256(body.as_bytes());
        let sig = key.sign(body.as_bytes());
        let vk = key.verifying_key();
        body = serde_json::to_string_pretty(&serde_json::json!({
            "schema": 1,
            "passed": passed,
            "report_sha256": digest,
            "signer": vk.fingerprint(),
            "public_key_hex": vk.to_hex(),
            "signature_hex": sig.to_hex(),
        }))?;
    }

    if args.write {
        let out_dir = root.join("docs").join("verification");
        tokio::fs::create_dir_all(&out_dir)
            .await
            .with_context(|| format!("create {}", out_dir.display()))?;
        let out_path = out_dir.join(HARDENING_REPORT_NAME);
        tokio::fs::write(&out_path, format!("{body}\n"))
            .await
            .with_context(|| format!("write {}", out_path.display()))?;
        eprintln!("hardening: report written to {}", out_path.display());
    }

    if args.json {
        println!("{}", redact(&body));
    } else {
        println!("{}", unsafe_report.summary());
        println!("{}", gate_report.summary());
        println!(
            "secret registry: {}",
            if registry_ok {
                "PASS (live round-trip masks a registered value)"
            } else {
                "FAIL (a registered value was not masked)"
            }
        );
        println!("hardening audit: {}", if passed { "PASS" } else { "FAIL" });
        for f in &unsafe_report.findings {
            eprintln!("  unsafe: {}", f.render());
        }
        for f in &gate_report.findings {
            eprintln!("  gate:   {}", f.render());
        }
    }

    Ok(if passed { EXIT_OK } else { EXIT_TASK_FAILED })
}

/// Lowercase hex SHA-256 of `bytes`.
fn hex_sha256(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}
///
/// Exit 0 when no file has errors (warnings never fail); 1 when any
/// file does. Offline, deterministic, no model calls.
pub async fn cmd_iac(args: IacArgs, json: bool) -> Result<u8> {
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize iac workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "iac workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let kind = if args.kind.trim().is_empty() {
        None
    } else {
        Some(code_core::deployment::parse_iac_kind(&args.kind)?)
    };
    let results = code_core::deployment::scan_iac_workspace(&workspace, &args.file, kind);
    let errors: usize = results
        .iter()
        .map(|(_, r)| r.error_count())
        .fold(0usize, usize::saturating_add);
    if json {
        let items: Vec<serde_json::Value> = results
            .iter()
            .map(|(path, report)| serde_json::json!({ "path": path, "report": report }))
            .collect();
        // Finding excerpts may quote leaked secrets (that is what
        // secret-hygiene rules report) — redact the JSON surface.
        println!("{}", redact(&serde_json::to_string(&items)?));
    } else if results.is_empty() {
        println!("iac: no IaC files found");
    } else {
        for (path, report) in &results {
            println!("== {path} ==");
            print!("{}", redact_display(report.render()));
        }
    }
    Ok(if errors == 0 {
        EXIT_OK
    } else {
        EXIT_TASK_FAILED
    })
}

/// Run a DB migration spec against an isolated temporary SQLite
/// database: up → seed → invariants → down → schema-equality proof.
///
/// P4 §7.1 — the canonical isolated migration check, now reachable
/// from the CLI (`MigrationRunner` was orphaned: no `Sub` variant).
/// Offline, deterministic, no model calls. Never touches a real
/// user/production database: the runner opens a fresh temp DB,
/// closes the pool first so Windows file locking releases, and
/// removes the temp dir afterwards.
///
/// Fail-closed: a spec with no `down` statements is rejected by
/// `MigrationSpec::validate` (rollback is unverifiable) — use an
/// explicit documented non-reversible statement instead of a green
/// badge. Product-database versions 1–4 have no `DOWN` in-tree
/// (`db::ReversibilityStatement`) and always report non-reversible.
///
/// Exit 0 when the spec passes (invariants hold, rollback restores
/// the schema fingerprint); 1 when it runs but fails; `Err` on
/// unreadable/oversize/unparseable/invalid specs (usage error).
pub async fn cmd_migration(args: MigrationArgs, json: bool) -> Result<u8> {
    use code_core::verification::{MigrationRunner, MigrationSpec, VerificationRunner};
    const MAX_SPEC_BYTES: usize = 1024 * 1024;
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize migration workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "migration workspace is not a directory: {}",
            workspace.display()
        ));
    }
    if args.spec.trim().is_empty() {
        return Err(anyhow!("migration requires --spec <spec.json>"));
    }
    let spec_bytes = tokio::fs::read(&args.spec)
        .await
        .with_context(|| format!("read spec file {}", args.spec))?;
    if spec_bytes.len() > MAX_SPEC_BYTES {
        return Err(anyhow!(
            "spec file exceeds {} bytes: {}",
            MAX_SPEC_BYTES,
            args.spec
        ));
    }
    let spec: MigrationSpec = serde_json::from_slice(&spec_bytes)
        .with_context(|| format!("parse spec file {}", args.spec))?;
    let mut runner =
        MigrationRunner::new(spec).with_context(|| format!("invalid spec file {}", args.spec))?;
    let scope = if args.scope.trim().is_empty() {
        None
    } else {
        Some(args.scope.trim())
    };
    // Isolated temp-DB run. `Err` here is a runner error (SQL failure,
    // invariant query shape); a semantic mismatch is `Ok(Failed)`.
    let outcome = runner.run_migration(scope).await?;
    let out_dir = if args.out.trim().is_empty() {
        workspace.join("docs").join("verification")
    } else {
        PathBuf::from(&args.out)
    };
    tokio::fs::create_dir_all(&out_dir)
        .await
        .with_context(|| format!("create report dir {}", out_dir.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_path = out_dir.join(format!("migration-{stamp}.json"));
    let payload = serde_json::to_string_pretty(
        &serde_json::json!({ "spec": args.spec, "scope": args.scope, "outcome": outcome }),
    )?;
    tokio::fs::write(&out_path, payload)
        .await
        .with_context(|| format!("write {}", out_path.display()))?;
    if json {
        print_redacted_json(&serde_json::json!({ "spec": args.spec, "outcome": outcome }))?;
    } else {
        // `summary`/`excerpt` are runner-generated (counts +
        // fingerprint), never raw spec SQL; scope is operator text:
        // redact before display.
        let summary = redact_display(outcome.summary.clone());
        let excerpt = redact_display(outcome.excerpt.clone());
        println!("migration: {}", outcome.status.label());
        println!("  {summary}");
        if !excerpt.is_empty() {
            println!("  {excerpt}");
        }
        if let Some(hash) = outcome.content_hash.as_deref() {
            println!("  content_hash: {hash}");
        }
    }
    eprintln!("migration: {}", out_path.display());
    Ok(if outcome.status.is_success() {
        EXIT_OK
    } else {
        EXIT_TASK_FAILED
    })
}

/// List skill packs, or render one skill's instructions.
///
/// Exit 0 in all non-error cases (inventory, not verdict). Skills
/// live in `<workspace>/.milo/skills/<pack>/SKILL.md`.
pub async fn cmd_skills(args: SkillsArgs, json: bool) -> Result<u8> {
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize skills workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "skills workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let root = if args.dir.trim().is_empty() {
        workspace.join(".milo").join("skills")
    } else {
        PathBuf::from(&args.dir)
    };
    let reg = code_core::skills::SkillRegistry::load(&root);
    if !args.show.trim().is_empty() {
        match reg.get(args.show.trim()) {
            None => {
                return Err(anyhow!(
                    "no skill named '{}' ({} known)",
                    args.show.trim(),
                    reg.len()
                ));
            }
            Some(pack) => {
                if json {
                    println!("{}", serde_json::to_string(pack)?);
                } else {
                    print!("{}", pack.render_prompt());
                }
            }
        }
    } else if json {
        println!("{}", serde_json::to_string(&reg)?);
    } else {
        println!("{}", redact_display(reg.render()));
    }
    for w in reg.warnings.iter().take(5) {
        eprintln!("warning: {w}");
    }
    Ok(EXIT_OK)
}

/// Export a Markdown governance bundle for the workspace.
///
/// Offline, deterministic, no model calls: the canonical threat
/// model plus the workspace's persisted review queue, rendered to
/// `<workspace>/docs/verification/docs-<stamp>.md`. Exit code is
/// ALWAYS 0 on success (inventory, not verdict — same contract
/// as `cmd_sbom`).
///
/// P4 §7.3 (second slice): `--evidence <snapshot.json>` appends
/// one persisted evidence snapshot through the store's own
/// redacted Markdown (`render_markdown`: escaping + secret
/// redaction + 128 KiB cap, bundle total still capped at 32 KiB).
/// Fail-closed on oversize/unparseable/schema-mismatch, like
/// `cmd_coverage`. Without the flag the bundle is exactly the
/// persisted-governance slice (threat model + review queue).
pub async fn cmd_docs(args: DocsArgs, json: bool) -> Result<u8> {
    use code_core::review::{canonical_queue_path, ReviewQueue};
    const MAX_EVIDENCE_INPUT_BYTES: usize = 8 * 1024 * 1024;
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize docs workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "docs workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let model = code_core::threat_model::canonical_threat_model();
    let queue_path = canonical_queue_path(&workspace);
    let queue = ReviewQueue::load(&queue_path)?;

    // Optional evidence snapshot (bounded, validated, redacted at
    // render; counts only on stdout JSON — never the full claim
    // inventory).
    let mut evidence_summary: Option<serde_json::Value> = None;
    let mut evidence_section = String::new();
    if !args.evidence.trim().is_empty() {
        let evidence_bytes = tokio::fs::read(&args.evidence)
            .await
            .with_context(|| format!("read evidence file {}", args.evidence))?;
        if evidence_bytes.len() > MAX_EVIDENCE_INPUT_BYTES {
            return Err(anyhow!(
                "evidence file exceeds {} bytes: {}",
                MAX_EVIDENCE_INPUT_BYTES,
                args.evidence
            ));
        }
        let snapshot: code_core::evidence::EvidenceSnapshot =
            serde_json::from_slice(&evidence_bytes)
                .with_context(|| format!("parse evidence file {}", args.evidence))?;
        let total = snapshot.claims.len();
        let supported = snapshot
            .claims
            .iter()
            .filter(|c| c.status.is_true())
            .count();
        let refuted = snapshot
            .claims
            .iter()
            .filter(|c| c.status == code_core::evidence::ClaimStatus::Refuted)
            .count();
        let store = code_core::evidence::EvidenceStore::from_snapshot(snapshot)
            .with_context(|| format!("invalid evidence snapshot {}", args.evidence))?;
        evidence_section.push_str("\n\n## Evidence\n\n");
        evidence_section.push_str(&store.render_markdown("Evidence"));
        evidence_summary = Some(serde_json::json!({
            "claims": total,
            "supported_or_probable": supported,
            "refuted": refuted,
        }));
    }

    let mut bundle = String::new();
    bundle.push_str("# Milo workspace docs\n\n");
    bundle.push_str("Generated offline from persisted governance state; ");
    if evidence_section.is_empty() {
        bundle.push_str("per-run evidence stores are not included.\n\n");
    } else {
        bundle.push_str("one passed evidence snapshot is included below.\n\n");
    }
    bundle.push_str("## Security posture\n\n");
    bundle.push_str(&model.render());
    bundle.push_str("\n\n## Review queue\n\n");
    bundle.push_str(&queue.render());
    bundle.push_str(&evidence_section);
    if bundle.len() > 32 * 1024 {
        let mut cut = 32 * 1024;
        while cut > 0 && !bundle.is_char_boundary(cut) {
            cut -= 1;
        }
        bundle.truncate(cut);
    }

    let out_dir = if args.out.trim().is_empty() {
        workspace.join("docs").join("verification")
    } else {
        PathBuf::from(&args.out)
    };
    tokio::fs::create_dir_all(&out_dir)
        .await
        .with_context(|| format!("create report dir {}", out_dir.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_path = out_dir.join(format!("docs-{stamp}.md"));
    tokio::fs::write(&out_path, &bundle)
        .await
        .with_context(|| format!("write {}", out_path.display()))?;

    if json {
        // Default shape is unchanged (two keys); the summary key
        // appears only when `--evidence` was passed — additive,
        // never a breaking removal.
        let mut body = serde_json::json!({ "threat_model": model, "review_queue": queue });
        if let Some(summary) = evidence_summary {
            body["evidence_summary"] = summary;
        }
        print_redacted_json(&body)?;
    } else {
        println!("{}", redact_display(bundle));
    }
    eprintln!("docs: {}", out_path.display());
    Ok(EXIT_OK)
}

/// Requirements-to-evidence coverage over two explicit files.
///
/// Offline join only: reads a `Mission` JSON file and an
/// `EvidenceSnapshot` JSON file (each capped at 8 MiB, fail-closed
/// on oversize/unparseable/schema-mismatch), validates the mission,
/// rebuilds the store via `EvidenceStore::from_snapshot`, and
/// renders the derived coverage matrix.
///
/// Exit code is ALWAYS 0 on success: coverage is an inventory, not
/// a verdict — like `cmd_sbom` and `cmd_docs`, a run with zero
/// supported requirements still exits 0 and reports honestly.
/// Load/parse/schema failures are `Err` (classified exit).
pub async fn cmd_coverage(args: CoverageArgs, json: bool) -> Result<u8> {
    use code_core::evidence::{EvidenceSnapshot, EvidenceStore};
    use code_core::mission::Mission;
    const MAX_COVERAGE_INPUT_BYTES: usize = 8 * 1024 * 1024;
    const MAX_TABLE_ID_CHARS: usize = 64;
    if args.mission.trim().is_empty() {
        return Err(anyhow!("coverage requires --mission <mission.json>"));
    }
    if args.evidence.trim().is_empty() {
        return Err(anyhow!(
            "coverage requires --evidence <evidence-snapshot.json>"
        ));
    }
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize coverage workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "coverage workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let mission_bytes = tokio::fs::read(&args.mission)
        .await
        .with_context(|| format!("read mission file {}", args.mission))?;
    if mission_bytes.len() > MAX_COVERAGE_INPUT_BYTES {
        return Err(anyhow!(
            "mission file exceeds {} bytes: {}",
            MAX_COVERAGE_INPUT_BYTES,
            args.mission
        ));
    }
    let evidence_bytes = tokio::fs::read(&args.evidence)
        .await
        .with_context(|| format!("read evidence file {}", args.evidence))?;
    if evidence_bytes.len() > MAX_COVERAGE_INPUT_BYTES {
        return Err(anyhow!(
            "evidence file exceeds {} bytes: {}",
            MAX_COVERAGE_INPUT_BYTES,
            args.evidence
        ));
    }
    let mission: Mission = serde_json::from_slice(&mission_bytes)
        .with_context(|| format!("parse mission file {}", args.mission))?;
    mission
        .validate()
        .with_context(|| format!("invalid mission file {}", args.mission))?;
    let snapshot: EvidenceSnapshot = serde_json::from_slice(&evidence_bytes)
        .with_context(|| format!("parse evidence file {}", args.evidence))?;
    let store = EvidenceStore::from_snapshot(snapshot)
        .with_context(|| format!("invalid evidence snapshot {}", args.evidence))?;
    let subjects = mission.coverage_subjects();
    let rows = store.requirement_coverage(&subjects);
    let supported = rows.iter().filter(|r| r.status.is_true()).count();
    let refuted = rows
        .iter()
        .filter(|r| r.status == code_core::evidence::ClaimStatus::Refuted)
        .count();
    // Text table: sanitize ids so one hostile id cannot break rows.
    // Bound the table by the matrix cap (the store already bounds
    // rows; the render is additionally byte-capped below).
    let mut table = String::new();
    table.push_str(&format!(
        "coverage: {} requirement(s), {} supported-or-probable, {} refuted\n",
        rows.len(),
        supported,
        refuted
    ));
    table.push_str("| requirement | status | claims | evidence |\n");
    table.push_str("|---|---|---:|---:|\n");
    for r in &rows {
        // P5 — redact BEFORE truncating (canonical order): truncation
        // must never preserve a secret by cutting around it.
        // Union redactor (same truth as all CLI renders).
        let mut id: String = redact(&r.requirement_subject)
            .chars()
            .take(MAX_TABLE_ID_CHARS)
            .collect();
        id = id.replace('|', "/").replace(['\n', '\r'], " ");
        table.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            id,
            r.status.label(),
            r.claim_count,
            r.evidence_count
        ));
        if table.len() > 64 * 1024 {
            table.push_str("| … | truncated | | |\n");
            break;
        }
    }
    // P1 — review surface (additive, bounded): non-committed requirement
    // ids + unknowns the operator should eyeball. Conservative assumptions
    // proceed recorded; safety-critical items block at the gate.
    let needs_review = mission.needs_review_summary();
    if !needs_review.is_empty() {
        table.push_str("needs review (non-committed, max 64):\n");
        for id in &needs_review {
            let safe = redact(id).replace('|', "/").replace(['\n', '\r'], " ");
            table.push_str(&format!("  - {safe}\n"));
            if table.len() > 80 * 1024 {
                table.push_str("  - … truncated\n");
                break;
            }
        }
    }
    let out_dir = if args.out.trim().is_empty() {
        workspace.join("docs").join("verification")
    } else {
        PathBuf::from(&args.out)
    };
    tokio::fs::create_dir_all(&out_dir)
        .await
        .with_context(|| format!("create report dir {}", out_dir.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_path = out_dir.join(format!("coverage-{stamp}.json"));
    let report = serde_json::json!({
        "mission_content_hash": mission.content_hash,
        "requirements": rows.len(),
        "supported_or_probable": supported,
        "refuted": refuted,
        "needs_review": needs_review,
        "rows": rows,
    });
    // P5 — display redaction (same rule as review/docs reports): the
    // report is a derived display artifact; requirement subjects are
    // operator/model free text. The store stays raw; this rendering
    // is redacted. Union redactor; output stays parseable.
    let report_json = redact(&serde_json::to_string_pretty(&report)?);
    tokio::fs::write(&out_path, &report_json)
        .await
        .with_context(|| format!("write {}", out_path.display()))?;
    if json {
        // Same union redaction as the table cells above (operator ids).
        println!("{}", redact(&report_json));
    } else {
        print!("{table}");
    }
    eprintln!("coverage: {}", out_path.display());
    Ok(EXIT_OK)
}

/// Arguments for `milo threshold`.
#[derive(Args, Debug, Clone)]
pub struct ThresholdArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Path to the evidence snapshot JSON document.
    #[arg(long, value_name = "PATH", default_value = "")]
    pub evidence: String,
    /// Output directory for the JSON report. Default:
    /// `<workspace>/docs/verification`.
    #[arg(long, default_value = "")]
    pub out: String,
    /// The bar to apply: `standard` (default), `advisory`, or
    /// `severity` (scale the bar per claim severity).
    #[arg(long, default_value = "standard")]
    pub policy: String,
}

/// Score an evidence snapshot against an explicit proof threshold
/// (Epic F13).
///
/// Unlike `cmd_coverage`, which is an inventory and always exits 0,
/// this one exits **non-zero when the bar is not met** — that is the
/// whole reason it exists: a CI job needs a verdict, not a table. The
/// distinction is deliberate and is the reason the two commands do not
/// share an exit convention.
///
/// The bar is printed and digested into the report, because "met the
/// threshold" is not interpretable without knowing which threshold.
pub async fn cmd_threshold(args: ThresholdArgs, json: bool) -> Result<u8> {
    use code_core::evidence::EvidenceSnapshot;
    use code_core::proof_threshold::{evaluate, evaluate_store, ThresholdPolicy, MAX_REPORT_ROWS};

    const MAX_THRESHOLD_INPUT_BYTES: usize = 8 * 1024 * 1024;
    const MAX_TABLE_ID_CHARS: usize = 64;

    if args.evidence.trim().is_empty() {
        return Err(anyhow!(
            "threshold requires --evidence <evidence-snapshot.json>"
        ));
    }
    // The policy is resolved BEFORE any file is read: an argument the
    // command cannot honour is refused on its own, not behind an I/O
    // error about a file the caller may not even have meant to pass.
    let severity_mode = args.policy.trim().eq_ignore_ascii_case("severity");
    let base = match args.policy.trim().to_ascii_lowercase().as_str() {
        "standard" | "" => ThresholdPolicy::standard(),
        "advisory" => ThresholdPolicy::advisory(),
        "severity" => ThresholdPolicy::standard(),
        other => {
            return Err(anyhow!(
                "unknown --policy '{other}': expected standard, advisory, or severity"
            ))
        }
    };
    base.validate()?;
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize threshold workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "threshold workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let bytes = tokio::fs::read(&args.evidence)
        .await
        .with_context(|| format!("read evidence file {}", args.evidence))?;
    if bytes.len() > MAX_THRESHOLD_INPUT_BYTES {
        return Err(anyhow!(
            "evidence file exceeds {} bytes: {}",
            MAX_THRESHOLD_INPUT_BYTES,
            args.evidence
        ));
    }
    let snapshot: EvidenceSnapshot = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse evidence file {}", args.evidence))?;
    let store = code_core::evidence::EvidenceStore::from_snapshot(snapshot)
        .with_context(|| format!("invalid evidence snapshot {}", args.evidence))?;

    // `severity` needs per-claim policies, which the aggregate report
    // cannot express (it carries one policy). It is therefore evaluated
    // per claim and assembled here rather than being bolted into
    // `evaluate_store`.
    let mut rows: Vec<code_core::proof_threshold::ThresholdVerdict> = Vec::new();
    let mut policies: Vec<ThresholdPolicy> = Vec::new();
    for claim in store.all_claims().into_iter().take(MAX_REPORT_ROWS) {
        let (policy, verdict) = if severity_mode {
            code_core::proof_threshold::evaluate_with_severity(claim)
        } else {
            let policy = base.clone();
            let verdict = evaluate(claim, &policy);
            (policy, verdict)
        };
        policies.push(policy);
        rows.push(verdict);
    }
    let met = rows.iter().filter(|r| r.met).count();
    let report_json = if severity_mode {
        // In severity mode there is no single bar, so the report states
        // that instead of pretending one digest covers it.
        //
        // Written as a string, not a Value: the reader below is `redact(&str)`
        // and the file writer expects one text document either way.
        serde_json::to_string_pretty(&serde_json::json!({
            "schema": 1,
            "policy": "severity",
            "policy_digest": null,
            "claims_evaluated": rows.len(),
            "claims_met": met,
            "claims_not_met": rows.len().saturating_sub(met),
            "rows": rows,
        }))?
    } else {
        serde_json::to_string_pretty(&evaluate_store(&store, &base))?
    };
    let ok = !rows.is_empty() && rows.len() == met;

    let mut table = String::new();
    table.push_str(&format!(
        "threshold: {} — {}/{} claim(s) met the bar\n",
        if ok { "PASS" } else { "FAIL" },
        met,
        rows.len()
    ));
    table.push_str("| claim | severity | derived | independent | correlated | verdict |\n");
    table.push_str("|---|---|---|---:|---:|---|\n");
    for r in &rows {
        // Same rule as `cmd_coverage`: redact BEFORE truncating, so a
        // truncation can never preserve a secret around the cut.
        let mut id: String = redact(r.claim_kind.label())
            .chars()
            .take(MAX_TABLE_ID_CHARS)
            .collect();
        id = id.replace('|', "/").replace(['\n', '\r'], " ");
        table.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} |\n",
            id,
            r.severity.label(),
            r.derived_status.label(),
            r.independent,
            r.correlated,
            if r.met { "MET" } else { "NOT MET" }
        ));
        if table.len() > 64 * 1024 {
            table.push_str("| … | | | | | truncated |\n");
            break;
        }
    }
    let _ = &policies;

    let out_dir = if args.out.trim().is_empty() {
        workspace.join("docs").join("verification")
    } else {
        PathBuf::from(&args.out)
    };
    tokio::fs::create_dir_all(&out_dir)
        .await
        .with_context(|| format!("create report dir {}", out_dir.display()))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let out_path = out_dir.join(format!("threshold-{stamp}.json"));
    let redacted = redact(&report_json);
    tokio::fs::write(&out_path, &redacted)
        .await
        .with_context(|| format!("write {}", out_path.display()))?;
    if json {
        println!("{redacted}");
    } else {
        print!("{table}");
    }
    eprintln!("threshold: {}", out_path.display());
    // A threshold command that always exits 0 is an inventory, and
    // `cmd_coverage` already is one.
    Ok(if ok { EXIT_OK } else { EXIT_TASK_FAILED })
}

/// Local-first time triggers feeding the review queue (I2, MVP).
///
/// * `list` — show all schedules.
/// * `add --cron C --task T [--ws W]` — validate and store a trigger.
/// * `remove <id>` — delete a schedule (unknown id is an error).
/// * `run-once` — evaluate due schedules NOW and submit one
///   run-record per due schedule into the review queue (branch =
///   schedule id, evidence = scheduler fingerprint). No waiting,
///   no model calls; task execution stays behind consent.
#[derive(Args, Debug, Clone)]
pub struct SchedArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[command(subcommand)]
    pub op: SchedOp,
}

/// Scheduler operations. Subcommand shape mirrors `VmSub`/`SreSub`.
#[derive(Subcommand, Debug, Clone)]
pub enum SchedOp {
    /// List all schedules.
    List,
    /// Add a validated 5-field trigger (`minute hour dom month dow`).
    Add {
        /// Cron expression, e.g. `0 2 * * *`.
        #[arg(long)]
        cron: String,
        /// Opaque task reference handed to the agent path.
        #[arg(long)]
        task: String,
        /// Workspace the run-record belongs to (default: CLI workspace).
        #[arg(long, default_value = "")]
        ws: String,
    },
    /// Remove a schedule (unknown id is an error).
    Remove {
        /// Schedule id (`sch-N`).
        id: String,
    },
    /// Evaluate due schedules now and feed the review queue.
    RunOnce,
}

pub async fn cmd_sched(args: SchedArgs, json: bool) -> Result<u8> {
    use code_core::scheduler::{sched_path_for, Scheduler};
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize sched workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "sched workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let path = sched_path_for(&workspace);
    match args.op {
        SchedOp::List => {
            let sched = Scheduler::load(&path)?;
            if json {
                print_redacted_json(&sched)?;
            } else {
                print!("{}", redact_display(sched.render()));
            }
            Ok(EXIT_OK)
        }
        SchedOp::Add { cron, task, ws } => {
            let ws = if ws.trim().is_empty() {
                workspace
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "workspace".to_string())
            } else {
                ws
            };
            let mut sched = Scheduler::load(&path)?;
            let id = sched.add(cron, task, ws)?;
            sched.save(&path)?;
            if json {
                println!("{}", serde_json::json!({ "id": id }));
            } else {
                println!("schedule added: {id}");
            }
            Ok(EXIT_OK)
        }
        SchedOp::Remove { id } => {
            let mut sched = Scheduler::load(&path)?;
            let removed = sched.remove(id.trim())?;
            sched.save(&path)?;
            if json {
                println!("{}", serde_json::json!({ "removed": removed.id }));
            } else {
                println!("schedule removed: {}", removed.id);
            }
            Ok(EXIT_OK)
        }
SchedOp::RunOnce => {
            use code_core::review::{canonical_queue_path, ReviewQueue};
            let mut sched = Scheduler::load(&path)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let fingerprint = sched.fingerprint();
            let due: Vec<(String, String, String, String)> = sched
                .due(now)
                .iter()
                .map(|s| {
                    (
                        s.id.clone(),
                        s.workspace.clone(),
                        s.task_ref.clone(),
                        s.cron.clone(),
                    )
                })
                .collect();
            let queue_path = canonical_queue_path(&workspace);
            let mut queue = ReviewQueue::load(&queue_path)?;
            let mut fired: Vec<String> = Vec::new();
            for (sid, ws, task, cron) in &due {
                let run_id = queue.submit(
                    ws.clone(),
                    sid.clone(),
                    format!(
                        "Scheduled: {}",
                        code_core::bounded::safe_truncate_string(task.clone(), 120)
                    ),
                    format!("Scheduler fired '{sid}' at {now} (cron '{cron}')."),
                    String::new(),
                    vec![format!("sched-fingerprint:{fingerprint}")],
                )?;
                sched.mark_fired(sid, now)?;
                fired.push(format!("{run_id}<={sid}"));
            }
            sched.save(&path)?;
            queue.save(&queue_path)?;
            if json {
                println!("{}", serde_json::json!({ "fired": fired }));
            } else if fired.is_empty() {
                println!("run-once: nothing due at {now}");
            } else {
                for f in &fired {
                    println!("run-once: {f}");
                }
            }
            Ok(EXIT_OK)
        }
    }
}

/// Review queue over parallel workstreams (I3).
///
/// The queue records DECISIONS, it does not execute them: accepting
/// does not merge and discarding does not delete the worktree —
/// those stay behind execution tickets in the operator's hands.
/// State lives in `<workspace>/.milo/reviews.json` (atomic save,
/// 1 MiB cap, fail-closed on corruption).
///
/// Modes (first match wins):
/// * `--execute <id> --yes` — act on a recorded decision (merge,
///   worktree removal, or requeue; ticketed + hash-evidenced)
/// * `--decide <id> --accept|--modify|--discard [--note N]`
/// * `--worktree W --branch B --title T [--summary S] [--evidence R]…`
/// * `--show <id>`
/// * default: list the queue.
///
/// Exit 0 on success; deciding an already-decided or unknown id is
/// an error (exit != 0), never a silent overwrite.
/// P5 — display redaction for operator-text output (V5 Sweeps 56/57):
/// schedule task-refs, review titles/summaries/notes may carry a pasted
/// secret. Serialized/printed stdout is display output: redact with the
/// union redactor (`redact`: local regexes `[REDACTED]` + canonical
/// fabric pass `[redacted]`). Storage (`*.save`) and fingerprints stay
/// raw by design — fidelity of the record beats display comfort there.
fn print_redacted_json(value: &impl serde::Serialize) -> Result<()> {
    let raw = serde_json::to_string(value)?;
    println!("{}", redact(&raw));
    Ok(())
}

/// Redact an already-rendered human-readable display string.
/// Same union as `redact` (single truth, no second rule set).
fn redact_display(rendered: impl AsRef<str>) -> String {
    redact(rendered.as_ref())
}

/// Build the `ToolContext` an agent run edits through.
///
/// Every mutating tool call then runs inside an
/// [`code_core::edit_tx::EditTransaction`] — a durable lease on the path,
/// a base-hash proof that the file is still what it was when the
/// transaction opened, a hash-chained journal of what changed, and a
/// restore path if any step fails. See `docs/EPIC_MAP.md` rows E03/E04/E06.
///
/// **Fails closed.** A workspace that cannot hold `.milo/edit-tx` is not
/// editable transactionally, and an agent that quietly lost its journal
/// is precisely the failure this layer exists to prevent — so the run
/// stops with a named reason instead of degrading to unguarded writes.
pub async fn transactional_tools(workspace: &std::path::Path, owner: &str) -> Result<ToolContext> {
    let coordinator = code_core::edit_tx::EditCoordinator::open(workspace, owner)
        .await
        .map_err(|e| anyhow!("cannot open the edit-transaction store: {e}"))?;
    Ok(ToolContext::new(workspace.to_path_buf()).with_transactions(Arc::new(coordinator)))
}

#[derive(Args, Debug, Clone)]
pub struct PruneArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    /// Keep the newest N decided items; older decided items are
    /// dropped. Pending items are never touched. Default 128.
    #[arg(long, default_value_t = 128)]
    pub keep: usize,
}

/// Drop the oldest decided review items (GC for the 256-item cap).
///
/// Only decided items are pruned, newest kept; pending work is never
/// touched. Pruned items take their `executed:` markers with them —
/// the git history (merge commits) remains the source of truth for
/// what was executed. Saves only when something was removed. Exit 0
/// (inventory maintenance, not a verdict).
pub async fn cmd_prune(args: PruneArgs, json: bool) -> Result<u8> {
    use code_core::review::{canonical_queue_path, ReviewQueue};
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize prune workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "prune workspace is not a directory: {}",
            workspace.display()
        ));
    }
    let path = canonical_queue_path(&workspace);
    let mut queue = ReviewQueue::load(&path)?;
    let pending = queue.pending().len();
    let removed = queue.prune_decided(args.keep);
    if removed > 0 {
        queue.save(&path)?;
    }
    let kept_decided = queue.len().saturating_sub(queue.pending().len());
    if json {
        print_redacted_json(&serde_json::json!({
            "removed": removed,
            "kept_decided": kept_decided,
            "pending": pending,
        }))?;
    } else {
        println!(
            "prune: removed {removed} decided review(s); {kept_decided} decided kept, {pending} pending untouched"
        );
    }
    Ok(EXIT_OK)
}

/// `milo tx` — inspect and drive the edit-transaction layer
/// (`code_core::edit_tx`: Epic E rows E03/E04/E06).
///
/// Every action is an operator surface over state the running agent
/// writes: leases show who is mid-edit on which file, `status` shows
/// what each transaction did, `recover` is the crash path, `rollback`
/// is the undo, `gc` reclaims storage.
#[derive(Args, Debug, Clone)]
pub struct TxArgs {
    #[arg(long, default_value = ".")]
    pub workspace: PathBuf,
    #[command(subcommand)]
    pub action: TxAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum TxAction {
    /// List transactions, newest first.
    Status {
        /// Only show transactions still in a non-terminal phase.
        #[arg(long, default_value_t = false)]
        open_only: bool,
    },
    /// Show one transaction in full.
    Show {
        /// Transaction id, or any unambiguous prefix of it.
        id: String,
    },
    /// Print and verify a transaction's hash-chained journal.
    Journal { id: String },
    /// List file leases and their fences.
    Leases {
        /// Include leases that have already expired.
        #[arg(long, default_value_t = false)]
        all: bool,
    },
    /// Reclaim expired leases and roll back interrupted transactions.
    ///
    /// This is the action to run after a crash: an interrupted
    /// transaction is undone, never rolled forward, because the process
    /// that intended it is gone.
    ///
    /// A transaction that still holds a valid lease is left alone and
    /// reported as skipped - the lease says somebody may still be
    /// writing, so it is not a crash candidate until the lease expires.
    ///
    /// `--force` rolls those back anyway. The lease holder carries the
    /// process id (`"<pid>:<owner>"`), so `milo tx leases` tells you
    /// whether the holder is still alive before you override it.
    Recover {
        /// Roll back even transactions whose lease is still valid.
        ///
        /// Use this when you know the holder is dead. It can destroy an
        /// edit that another process is still writing.
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Undo a committed transaction using its own before-image.
    Rollback { id: String },
    /// Re-apply a staged transaction on top of what is on disk now.
    ///
    /// The resolution half of conflict detection (E05). `status` and
    /// `recover` tell you a file moved; `rebase` performs the
    /// symbol-level three-way merge and refuses anything it cannot
    /// decide. Only an `open` or `prepared` transaction can be
    /// rebased, and only if it actually wrote something: a rebase
    /// re-applies THIS transaction's content, and a transaction that
    /// never wrote anything has no content to re-apply.
    ///
    /// A rebase leaves the result staged. `commit` is what puts it on
    /// disk.
    Rebase { id: String },
    /// Finish a staged or rebased transaction: write it and commit it.
    ///
    /// The other half of `rebase`. A rebase merges the change onto the
    /// current file and leaves it staged; this writes the staged
    /// content and closes the transaction. A transaction that was
    /// interrupted between the write and the commit can be finished
    /// here too.
    Commit { id: String },
    /// Drop old transactions and unreferenced content blobs.
    Gc {
        /// Transactions to keep, newest first.
        #[arg(long, default_value_t = 64)]
        keep: usize,
    },
}

/// The first 12 characters of a transaction id, counted in CHARS.
///
/// `&id[..12]` panics on a multi-byte character, and these ids are read
/// back off the filesystem. A short id is cosmetic; a panic in a report
/// is not.
fn short_tx_id(id: &str) -> String {
    id.chars().take(12).collect()
}

fn tx_workspace(workspace: &std::path::Path) -> Result<PathBuf> {
    let canonical = workspace
        .canonicalize()
        .with_context(|| format!("cannot canonicalize tx workspace: {}", workspace.display()))?;
    if !canonical.is_dir() {
        return Err(anyhow!(
            "tx workspace is not a directory: {}",
            canonical.display()
        ));
    }
    Ok(canonical)
}

/// Resolve a possibly-abbreviated transaction id.
///
/// Refuses an ambiguous prefix instead of picking one: two transactions
/// sharing a prefix means the operator named the wrong one, and rolling
/// back the wrong transaction is exactly the mistake this whole feature
/// exists to make impossible.
fn resolve_tx_id(
    manifests: &[code_core::edit_tx::TxManifest],
    corrupt: &[code_core::edit_tx::RecoverySkip],
    needle: &str,
    mutating: bool,
) -> Result<String> {
    let needle = needle.to_ascii_lowercase();
    // A manifest that could not be parsed is invisible to `list()`.
    // For a mutating action that is not good enough: if the unreadable
    // id shares the prefix, "unambiguous" may be an artefact of what
    // happened to parse. Refusing here is cheaper than rolling back the
    // wrong transaction.
    if mutating {
        let hidden = corrupt
            .iter()
            .filter(|c| c.tx_id.to_ascii_lowercase().starts_with(&needle))
            .count();
        if hidden > 0 {
            return Err(anyhow!(
                "`{needle}` also matches {hidden} unreadable manifest(s); \
                 run `milo tx status`, repair the store, then retry"
            ));
        }
    }
    let exact: Vec<&code_core::edit_tx::TxManifest> =
        manifests.iter().filter(|m| m.id == needle).collect();
    if exact.len() == 1 {
        return Ok(exact[0].id.clone());
    }
    let prefixed: Vec<&code_core::edit_tx::TxManifest> = manifests
        .iter()
        .filter(|m| m.id.starts_with(&needle))
        .collect();
    match prefixed.len() {
        0 => Err(anyhow!(
            "no transaction matches `{needle}`; `milo tx status` lists them"
        )),
        1 => Ok(prefixed[0].id.clone()),
        n => Err(anyhow!(
            "`{needle}` matches {n} transactions; use more characters of the id"
        )),
    }
}

/// `milo tx` — the operator surface over `code_core::edit_tx`.
///
/// Read-only unless the action says otherwise, and it never boots a
/// kernel, contacts a provider, or spends a credit: this is workspace
/// bookkeeping.
pub async fn cmd_tx(args: TxArgs, json: bool) -> Result<u8> {
    use code_core::edit_tx::{TransactionStore, TxPhase};

    let workspace = tx_workspace(&args.workspace)?;

    // Reading must not create the state directory. `TransactionStore::open`
    // creates `.milo/edit-tx/{blobs,journal,tx}` unconditionally, so a
    // `milo tx status` in a checkout that never ran a transaction would
    // leave a tree behind - and the read-only actions below would be
    // lying. The mutating actions (`recover`, `rollback`, `rebase`, `gc`)
    // are allowed to initialise it, because they exist to change it.
    let state_dir = workspace.join(code_core::edit_tx::STATE_DIR);
    if !state_dir.is_dir() {
        match &args.action {
            TxAction::Status { .. } => {
                if json {
                    print_redacted_json(&serde_json::json!({
                        "schema": code_core::edit_tx::TX_SCHEMA_VERSION,
                        "state_dir": state_dir.display().to_string(),
                        "count": 0,
                        "unreadable_manifests": [],
                        "transactions": [],
                    }))?;
                } else {
                    println!(
                        "0 transaction(s) in {} (never initialised)",
                        state_dir.display()
                    );
                }
                return Ok(EXIT_OK);
            }
            TxAction::Leases { .. } => {
                if json {
                    print_redacted_json(&serde_json::json!({
                        "count": 0,
                        "leases": [],
                    }))?;
                } else {
                    println!("0 lease(s) (state directory never initialised)");
                }
                return Ok(EXIT_OK);
            }
            TxAction::Show { id } | TxAction::Journal { id } => {
                return Err(anyhow!(
                    "no transaction matches `{id}`; `milo tx status` lists them"
                ));
            }
            TxAction::Recover { .. }
            | TxAction::Rollback { .. }
            | TxAction::Rebase { .. }
            | TxAction::Commit { .. }
            | TxAction::Gc { .. } => {}
        }
    }

    let store = TransactionStore::open(&workspace).await?;

    match args.action {
        TxAction::Status { open_only } => {
            let (manifests, corrupt) = store.list_detailed().await?;
            let filtered: Vec<_> = manifests
                .into_iter()
                .filter(|m| !open_only || !m.phase.is_terminal())
                .collect();
            if json {
                print_redacted_json(&serde_json::json!({
                    "schema": code_core::edit_tx::TX_SCHEMA_VERSION,
                    "state_dir": store.dir().display().to_string(),
                    "count": filtered.len(),
                    "unreadable_manifests": corrupt,
                    "transactions": filtered,
                }))?;
            } else {
                println!(
                    "{} transaction(s) in {}",
                    filtered.len(),
                    store.dir().display()
                );
                for m in &filtered {
                    println!(
                        "  {}  {:<11}  {:>2} file(s)  {}",
                        short_tx_id(&m.id),
                        m.phase.label(),
                        m.entries.len(),
                        m.label
                    );
                }
                for c in &corrupt {
                    println!("  UNREADABLE  {}  {}", c.tx_id, c.reason);
                }
            }
            Ok(EXIT_OK)
        }

        TxAction::Show { id } => {
            let (manifests, corrupt) = store.list_detailed().await?;
            let full = resolve_tx_id(&manifests, &corrupt, &id, false)?;
            let manifest = store.load(&full).await?;
            if json {
                print_redacted_json(&manifest)?;
            } else {
                println!("{}", manifest.render());
            }
            Ok(EXIT_OK)
        }

        TxAction::Journal { id } => {
            let (manifests, corrupt) = store.list_detailed().await?;
            let full = resolve_tx_id(&manifests, &corrupt, &id, false)?;
            let events = code_core::edit_tx::read_journal(&store.journal_dir(), &full).await?;
            if json {
                print_redacted_json(&serde_json::json!({
                    "tx_id": full,
                    "records": events.len(),
                    "events": events,
                }))?;
            } else {
                println!("journal {full}: {} record(s), chain verified", events.len());
                for (i, e) in events.iter().enumerate() {
                    println!("  {i:>4}  {e:?}");
                }
            }
            Ok(EXIT_OK)
        }

        TxAction::Leases { all } => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
                .unwrap_or(0);
            let views = store.leases().table().snapshot(now);
            let shown: Vec<_> = views.into_iter().filter(|v| all || v.active).collect();
            if json {
                print_redacted_json(&serde_json::json!({
                    "count": shown.len(),
                    "leases": shown,
                }))?;
            } else {
                println!("{} lease(s)", shown.len());
                for v in &shown {
                    println!(
                        "  fence {:<4}  {:>6}s  {:<28}  {:<24}  {}",
                        v.fence,
                        v.ttl_remaining_secs,
                        v.path,
                        v.holder,
                        if v.active {
                            v.owner.as_str()
                        } else {
                            "(expired)"
                        }
                    );
                }
            }
            Ok(EXIT_OK)
        }

        TxAction::Recover { force } => {
            let report = if force {
                store.recover_force().await?
            } else {
                store.recover().await?
            };
            if json {
                print_redacted_json(&report)?;
            } else {
                println!("{}", redact_display(report.render()));
            }
            Ok(if report.skips.is_empty() {
                EXIT_OK
            } else {
                // Something needed a human. Non-zero is the honest
                // answer: a clean recovery prints "clean" and exits 0,
                // and a partial one must not look the same.
                EXIT_TASK_FAILED
            })
        }

        TxAction::Rollback { id } => {
            let (manifests, corrupt) = store.list_detailed().await?;
            let full = resolve_tx_id(&manifests, &corrupt, &id, true)?;
            let manifest = store.load(&full).await?;
            if !matches!(
                manifest.phase,
                TxPhase::Committed | TxPhase::Committing | TxPhase::Prepared
            ) {
                return Err(anyhow!(
                    "transaction {} is {}; nothing to roll back",
                    short_tx_id(&full),
                    manifest.phase.label()
                ));
            }
            let mut tx = store.resume(&manifest).await?;
            let outcome = tx.rollback().await?;
            if json {
                print_redacted_json(&outcome)?;
            } else {
                println!("{}", redact_display(outcome.render()));
            }
            Ok(if outcome.rollback_failures.is_empty() {
                EXIT_OK
            } else {
                EXIT_TASK_FAILED
            })
        }

        TxAction::Rebase { id } => {
            let (manifests, corrupt) = store.list_detailed().await?;
            let full = resolve_tx_id(&manifests, &corrupt, &id, true)?;
            let manifest = store.load(&full).await?;
            if !matches!(manifest.phase, TxPhase::Open | TxPhase::Prepared) {
                // A rebased transaction still has to be prepared and
                // committed afterwards; rebasing anything else would be
                // either a no-op or a write behind an apply.
                return Err(anyhow!(
                    "transaction {} is {}; only an open or prepared transaction can be rebased",
                    short_tx_id(&full),
                    manifest.phase.label()
                ));
            }
            let mut tx = store.resume(&manifest).await?;
            match tx.rebase().await {
                Ok(reports) => {
                    if json {
                        print_redacted_json(&serde_json::json!({
                            "tx_id": full,
                            "rebased": reports.len(),
                            "reports": reports,
                        }))?;
                    } else if reports.is_empty() {
                        // Either nothing moved, or the rebase resolved
                        // the entire plan. `rebase` ends the transaction
                        // `aborted` in the second case; say which.
                        let phase = store
                            .load(&full)
                            .await
                            .map(|m| m.phase)
                            .unwrap_or(manifest.phase);
                        println!(
                            "transaction {}: nothing left to rebase (now {phase})",
                            short_tx_id(&full),
                            phase = phase.label()
                        );
                    } else {
                        println!(
                            "transaction {}: rebased {} file(s); run `milo tx status` to review, then commit",
                            short_tx_id(&full),
                            reports.len()
                        );
                        for r in &reports {
                            println!("{}", redact_display(r.render()));
                        }
                    }
                    Ok(EXIT_OK)
                }
                Err(e) => {
                    // A refused rebase is a CONFLICT verdict, not a
                    // crash: print the analysis and exit non-zero so a
                    // script can tell "ask a human" from "broke".
                    if json {
                        print_redacted_json(&serde_json::json!({
                            "tx_id": full,
                            "rebased": 0,
                            "error": format!("{e}"),
                            "report": e.conflict(),
                        }))?;
                    } else {
                        println!("rebase refused");
                        if let Some(r) = e.conflict() {
                            println!("{}", redact_display(r.render()));
                        }
                        eprintln!("{e}");
                    }
                    Ok(EXIT_TASK_FAILED)
                }
            }
        }

        TxAction::Commit { id } => {
            let (manifests, corrupt) = store.list_detailed().await?;
            let full = resolve_tx_id(&manifests, &corrupt, &id, true)?;
            let manifest = store.load(&full).await?;
            if manifest.phase.is_terminal() {
                return Err(anyhow!(
                    "transaction {} is {}; nothing to commit",
                    short_tx_id(&full),
                    manifest.phase.label()
                ));
            }
            let mut tx = store.resume(&manifest).await?;
            // Take the path back before writing it. A transaction that
            // does not hold the lease may not write the file, and a
            // resumed transaction holds none: the previous holder may be
            // gone, and its lease may have expired while it was.
            tx.lease_all(code_core::edit_tx::DEFAULT_LEASE_TTL_SECS)
                .await?;
            if tx.phase() == TxPhase::Open {
                // A rebased transaction that was never prepared still has
                // to prove its preconditions before anything is written.
                tx.prepare().await?;
            }
            let outcome = tx.commit().await?;
            if json {
                print_redacted_json(&outcome)?;
            } else {
                println!("{}", redact_display(outcome.render()));
            }
            Ok(EXIT_OK)
        }

        TxAction::Gc { keep } => {
            let report = store.gc(keep).await?;
            if json {
                print_redacted_json(&report)?;
            } else {
                println!("{}", redact_display(report.render()));
            }
            Ok(EXIT_OK)
        }
    }
}

pub async fn cmd_review(args: ReviewArgs, json: bool) -> Result<u8> {
    use code_core::review::{canonical_queue_path, ReviewDecision, ReviewQueue};
    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize review workspace: {}",
            args.workspace.display()
        )
    })?;
    if !workspace.is_dir() {
        return Err(anyhow!(
            "review workspace is not a directory: {}",
            workspace.display()
        ));
    }
    if !args.execute.trim().is_empty() {
        // P0 — no silent flag-dropping: every flag that `--execute`
        // would ignore is refused up front (the recorded decision is
        // executed as-is; nothing here amends it).
        if !args.decide.trim().is_empty()
            || !args.show.trim().is_empty()
            || !args.branch.trim().is_empty()
            || !args.title.trim().is_empty()
            || !args.worktree.trim().is_empty()
            || !args.summary.trim().is_empty()
            || !args.diff_stat.trim().is_empty()
            || !args.note.trim().is_empty()
            || !args.evidence.is_empty()
            || args.accept
            || args.modify
            || args.discard
        {
            return Err(anyhow!(
                "review --execute does not combine with --decide/--show/submit flags (--branch/--title/--worktree/--summary/--diff-stat/--evidence), --note, or --accept/--modify/--discard"
            ));
        }
        if !args.yes {
            return Err(anyhow!(
                "review --execute refuses without --yes (explicit consent for a mutating execution)"
            ));
        }
        let outcome =
            code_core::review_exec::execute_decision(&workspace, args.execute.trim()).await?;
        if json {
            // Operator text (titles/notes) may carry pasted secrets.
            println!(
                "{}",
                redact(
                    &serde_json::json!({
                        "review_id": outcome.review_id,
                        "evidence_ref": outcome.evidence_ref,
                        "ticket_serial": outcome.ticket_serial,
                        "detail": outcome.render(),
                    })
                    .to_string()
                )
            );
        } else {
            print!("{}", redact_display(outcome.render()));
        }
        return Ok(EXIT_OK);
    }
    let path = canonical_queue_path(&workspace);
    let mut queue = ReviewQueue::load(&path)?;

    if !args.decide.trim().is_empty() {
        // P0 — same rule as `--execute`: submit/show flags would be
        // silently ignored next to a decision. Refuse up front.
        if !args.show.trim().is_empty()
            || !args.branch.trim().is_empty()
            || !args.title.trim().is_empty()
            || !args.worktree.trim().is_empty()
            || !args.summary.trim().is_empty()
            || !args.diff_stat.trim().is_empty()
            || !args.evidence.is_empty()
        {
            return Err(anyhow!(
                "review --decide does not combine with --show or submit flags (--branch/--title/--worktree/--summary/--diff-stat/--evidence)"
            ));
        }
        let id = args.decide.trim();
        let votes = [args.accept, args.modify, args.discard]
            .iter()
            .filter(|v| **v)
            .count();
        if votes != 1 {
            return Err(anyhow!(
                "review --decide needs exactly one of --accept, --modify, --discard"
            ));
        }
        let note = args.note.clone();
        let decision = if args.accept {
            ReviewDecision::Accept { note }
        } else if args.modify {
            ReviewDecision::Modify { note }
        } else {
            ReviewDecision::Discard { note }
        };
        queue.decide(id, decision)?;
        queue.save(&path)?;
        let item = queue
            .get(id)
            .ok_or_else(|| anyhow!("review '{id}' vanished after decide"))?;
        if json {
            print_redacted_json(item)?;
        } else {
            print!("{}", redact_display(item.render()));
        }
        return Ok(EXIT_OK);
    }

    if !args.branch.trim().is_empty()
        || !args.title.trim().is_empty()
        || !args.worktree.trim().is_empty()
    {
        // P0 — `--show` would be silently dropped next to a submit.
        if !args.show.trim().is_empty() {
            return Err(anyhow!(
                "review --show does not combine with submit flags (--branch/--title/--worktree)"
            ));
        }
        let worktree = if args.worktree.trim().is_empty() {
            workspace
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "workspace".to_string())
        } else {
            args.worktree.trim().to_string()
        };
        if args.branch.trim().is_empty() || args.title.trim().is_empty() {
            return Err(anyhow!(
                "review submit needs --branch and --title (plus optional --worktree/--summary/--diff-stat/--evidence)"
            ));
        }
        let id = queue.submit(
            worktree,
            args.branch.trim().to_string(),
            args.title.trim().to_string(),
            args.summary.clone(),
            args.diff_stat.clone(),
            args.evidence.clone(),
        )?;
        queue.save(&path)?;
        let item = queue
            .get(&id)
            .ok_or_else(|| anyhow!("review '{id}' vanished after submit"))?;
        if json {
            print_redacted_json(item)?;
        } else {
            println!("review submitted: {id}");
            print!("{}", redact_display(item.render()));
        }
        return Ok(EXIT_OK);
    }

    if !args.show.trim().is_empty() {
        let id = args.show.trim();
        match queue.get(id) {
            None => return Err(anyhow!("unknown review '{id}'")),
            Some(item) => {
                if json {
                    print_redacted_json(item)?;
                } else {
                    print!("{}", redact_display(item.render()));
                }
            }
        }
        return Ok(EXIT_OK);
    }

    // P0 — orphaned submit companions: without --branch/--title nothing
    // is submitted and these flags would vanish silently into the list
    // output. (--execute/--decide were handled above and returned.)
    if !args.summary.trim().is_empty()
        || !args.diff_stat.trim().is_empty()
        || !args.evidence.is_empty()
        || !args.note.trim().is_empty()
        || args.accept
        || args.modify
        || args.discard
    {
        return Err(anyhow!(
            "review --summary/--diff-stat/--evidence need --branch and --title (submit); --note/--accept/--modify/--discard need --decide <id>"
        ));
    }

    if json {
        print_redacted_json(&queue)?;
    } else {
        print!("{}", redact_display(queue.render()));
    }
    Ok(EXIT_OK)
}

pub async fn cmd_replay(args: ReplayArgs, json: bool) -> Result<u8> {
    let data = data_dir()?;
    let path = data.join("trajectory.db");

    if !path.exists() {
        return Err(anyhow!("no trajectory log at {}", path.display()));
    }

    let log = Arc::new(code_core::trajectory::TrajectoryLog::open(&path).await?);

    let events = log.replay(&args.run_id).await?;

    if json {
        let limited = events
            .iter()
            .rev()
            .take(args.limit)
            .cloned()
            .collect::<Vec<_>>();

        let mut limited = limited;
        limited.reverse();

        let payload = json!({
            "type": "trajectory_replay",
            "run_id": args.run_id,
            "event_count": events.len(),
            "events_returned": limited.len(),
            "events": limited,
        });

        // Trajectory events carry tool outputs, diffs, and prompts —
        // all secret-capable. Same union redaction as every other
        // CLI surface (P5: display redacted, storage raw).
        println!("{}", redact(&serde_json::to_string_pretty(&payload)?));
    } else {
        // Buffer first so the union redactor sees the whole text
        // (same rule as the JSON arm above).
        let mut out = format!(
            "trajectory replay: {} ({} event(s))\n\nEvents (last {}):\n",
            args.run_id,
            events.len(),
            args.limit
        );

        for (idx, event) in events.iter().rev().take(args.limit).rev().enumerate() {
            out.push_str(&format!("  #{} {:?}\n", idx + 1, event));
        }
        print!("{}", redact(&out));
    }

    Ok(EXIT_OK)
}

pub async fn cmd_regress(args: RegressArgs, json: bool) -> Result<u8> {
    // The provider flag is accepted for CLI compatibility (CI calls
    // `milo regress --provider turbo`) but regression detection is
    // model-free: it runs the local `cargo test` suite and analyzes
    // the result deterministically. Say so visibly instead of
    // silently swallowing the flag — stderr, so `--json` on stdout
    // stays machine-clean.
    #[allow(clippy::cast_possible_truncation)]
    if args.provider != ProviderChoice::Local {
        eprintln!(
            "regress: --provider {:?} is accepted but unused — detection runs cargo test locally, no model calls",
            args.provider
        );
    }

    let workspace = args.workspace.canonicalize().with_context(|| {
        format!(
            "cannot canonicalize regression workspace: {}",
            args.workspace.display()
        )
    })?;

    if !workspace.is_dir() {
        return Err(anyhow!(
            "regression workspace is not a directory: {}",
            workspace.display()
        ));
    }

    let started = std::time::Instant::now();

    let output = code_core::childproc::cmd_async("cargo")
        .current_dir(&workspace)
// `--locked`: reproducible deps like every other gate.
        .args(["test", "--workspace", "--locked", "--no-fail-fast"])
        .output()
        .await
        .with_context(|| format!("failed to execute cargo test in {}", workspace.display()))?;

    #[allow(clippy::cast_possible_truncation)]
    let duration_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;

    let mut detail = String::new();

    if !output.stdout.is_empty() {
        detail.push_str(&String::from_utf8_lossy(&output.stdout));
    }

    if !output.stderr.is_empty() {
        if !detail.is_empty() {
            detail.push('\n');
        }
        detail.push_str(&String::from_utf8_lossy(&output.stderr));
    }

    let status = if output.status.success() {
        TestStatus::Passed
    } else {
        TestStatus::Failed
    };

    let mut test = TestResult::new("workspace::cargo_test", status)
        .with_name("cargo test --workspace --locked --no-fail-fast")
        .with_duration_ms(duration_ms);

    if !detail.is_empty() {
        test = test.with_message(detail);
    }

    let run = TestSuiteRun::new("milo-workspace")
        .with_tests(vec![test])
        .with_duration_ms(duration_ms)
        .with_truncated(false);

    let detector = RegressionDetector::new(RegressionConfig::fast())?;
    let report = detector.analyze_single(&run);

    if json {
        // The report embeds full test output (stdout+stderr), which
        // routinely contains secrets in failure messages.
        println!("{}", redact(&serde_json::to_string_pretty(&report)?));
    } else {
        println!("{}", redact_display(report.render()));
    }

    Ok(if report.passed() {
        EXIT_OK
    } else {
        EXIT_TASK_FAILED
    })
}

/// Bootstrap + crash-report snapshot for embedding.
/// NOT what the `milo doctor` binary runs: that executes the
/// Phase-1 exit gate. This stays as the library surface.
pub async fn cmd_doctor(args: DoctorArgs) -> Result<u8> {
    let workspace = args
        .workspace
        .canonicalize()
        .context("workspace does not exist")?;

    let outcome =
        bootstrap::boot(&BootstrapConfig::new()).map_err(|e| anyhow!("bootstrap failed: {e}"))?;

    // Crash reports on disk (local-first, never uploaded). A stale
    // count here is a bug report waiting to be read.
    let crash_reports: usize = data_dir()
        .ok()
        .map(|d| code_core::crash_report::count_reports(&d))
        .unwrap_or(0);

    // The credit state, in the same command. "Is this install healthy?"
    // and "is my charge history intact?" are the same question to an
    // operator, and an install that cannot answer the second one is not
    // healthy in the way that matters.
    //
    // The core owns the implementation, so the CLI and the kernel's
    // `doctor` report the same thing about the same ledger.
    let credits = code_core::commands::credits_doctor_output().await;

    let snapshot = json!({
        "type": "doctor",
        "workspace": workspace.display().to_string(),
        "bootstrap": serde_json::to_value(&outcome)?,
        "crash_reports": crash_reports,
        "credits": serde_json::to_value(&credits)?,
        // Video Studio readiness, env-only and free. It belongs in
        // `doctor` because "can this install render video, and with
        // which counterparty" is the same class of question as "did the
        // workspace bootstrap", and an operator should not have to know
        // that a second command exists. It never fails the command: an
        // unconfigured provider is a normal state for an install that
        // does not render video.
        "video_studio": serde_json::to_value(code_core::commands::video_studio_output())?,
    });

    let studio = code_core::commands::video_studio_output();

    if args.json {
        println!("{}", redact(&serde_json::to_string_pretty(&snapshot)?));
    } else {
        println!("workspace: {}", workspace.display());
        println!("{}", redact_display(outcome.render()));
        println!("crash reports: {crash_reports} (see data dir, never uploaded)");

        // The credit state, in words. The balance is the operator's
        // money, and the evidence verdict is the reason they can trust
        // it; both belong in the health check.
        let balance = credits
            .balance_micros
            .map(code_core::billing::format_credits)
            .unwrap_or_else(|| "unreadable".to_string());
        println!(
            "credits: balance {balance}, ledger {}",
            credits.ledger_chain
        );
        println!(
            "credits: evidence bundle {} ({} charge(s), {} refusal(s), {})",
            match credits.evidence_ok {
                Some(true) => "verifies",
                Some(false) => "DOES NOT VERIFY",
                None => "not present",
            },
            credits.settlements,
            credits.refusals,
            credits.note
        );

        // The model and the reseller are named in words, not inferred:
        // "Seedance 2.5 via ByteDance" and "Seedance 2.5 via ReAPI" are
        // different commercial arrangements and an operator reading this
        // output is entitled to know which one is in play.
        println!(
            "video studio: {} ({} via {}; price rule {})",
            studio.readiness, studio.model, studio.reseller, studio.price_rule
        );
        if let Some(why) = studio.reason.as_deref() {
            println!("  {}", redact_display(why));
        }

        for warning in &outcome.warnings {
            eprintln!("warning: {}", redact_display(warning.render()));
        }
    }

    Ok(EXIT_OK)
}

pub async fn cmd_critic(args: CriticArgs, json: bool) -> Result<u8> {
    use std::io::Read;
    let diff = if args.diff == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        buf
    } else {
        std::fs::read_to_string(&args.diff).context("read diff file")?
    };
    let mut critic_config = code_core::critic::CriticConfig::default();
    critic_config.use_model = args.use_llm;

    let critic = Critic::new(build_provider(args.provider)?, critic_config)?;
    let verdict = critic.review(&diff).await;
    if json {
        // Verdicts quote diff excerpts — the very place secrets live.
        println!("{}", redact(&serde_json::to_string(&verdict)?));
    } else {
        println!("{}", redact_display(verdict.render()));
    }
    Ok(if verdict.should_block() {
        EXIT_TASK_FAILED
    } else {
        EXIT_OK
    })
}

// ============================================================================
// PLATFORM
// ============================================================================

#[cfg(unix)]
pub fn is_root() -> bool {
    // Delegates to the one audited `uid(2)` boundary in
    // `milo-core::hardening::uid`.
    //
    // This crate therefore contains **zero** `unsafe`. It previously
    // declared its own `extern "C" { fn geteuid() -> u32; }` so that it
    // could ask this one question without taking a `libc` dependency.
    // That hand-written declaration is gone: a second copy of the same
    // FFI call is a second thing to audit, and
    // `docs/verification/hardening-gate-check.js` is what found it.
    code_core::hardening::uid::is_root()
}

#[cfg(not(unix))]
pub fn is_root() -> bool {
    false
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

    // ----------------------------------------------------------------
    // `milo release` — the command a release actually runs
    //
    // The core module proves the cryptography. These prove the WIRING:
    // argument mapping, key resolution, exit codes, and above all the
    // round-trip through the filesystem, where the manifest is written
    // into the directory it describes. That last part is where a real
    // bug lived — every core test verified an in-memory manifest
    // against a directory that never received one, so a
    // sign-then-verify sequence failed on every platform while the
    // whole core suite stayed green.
    // ----------------------------------------------------------------

    fn release_fixture() -> tempfile::TempDir {
        let d = tempfile::tempdir().expect("tempdir");
        std::fs::write(d.path().join("milo.exe"), b"MZ fake binary").expect("write bin");
        std::fs::create_dir(d.path().join("sbom")).expect("mkdir");
        std::fs::write(d.path().join("sbom").join("milo.json"), b"{\"bom\":1}")
            .expect("write sbom");
        d
    }

    fn sign_args(dir: &std::path::Path, key: &str) -> ReleaseSignArgs {
        ReleaseSignArgs {
            dir: dir.to_path_buf(),
            key: key.to_string(),
            generate: false,
            product: "milo".into(),
            version: "1.2.3".into(),
            commit: "cafebabe".into(),
            profile: "release".into(),
            toolchain: "stable".into(),
            json: false,
        }
    }

    fn verify_args(dir: &std::path::Path, trust: &str) -> ReleaseVerifyArgs {
        ReleaseVerifyArgs {
            dir: dir.to_path_buf(),
            manifest: String::new(),
            trust: vec![trust.to_string()],
            json: false,
        }
    }

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(f)
    }

    #[test]
    fn release_sign_then_verify_succeeds_on_the_signed_directory() {
        let d = release_fixture();
        let key = code_core::reproducibility_v2::SigningKey::generate();
        // `to_hex` is zeroize-on-drop; the `String` the args require is a
        // copy. Acceptable for a throwaway key in a test, and it is the
        // only way to exercise the flag the way a caller does.
        let secret = key.to_hex();
        let secret_hex = secret.as_str().to_string();
        let public_hex = key.verifying_key().to_hex();

        let rc = block_on(cmd_release_sign(sign_args(d.path(), &secret_hex))).expect("sign");
        assert_eq!(rc, EXIT_OK);
        assert!(
            d.path().join(RELEASE_MANIFEST_NAME).is_file(),
            "sign must write the manifest into the release directory"
        );

        let rc = block_on(cmd_release_verify(verify_args(d.path(), &public_hex))).expect("verify");
        assert_eq!(rc, EXIT_OK, "a freshly signed release must verify");
    }

    #[test]
    fn release_verify_refuses_a_planted_file() {
        let d = release_fixture();
        let key = code_core::reproducibility_v2::SigningKey::generate();
        let secret = key.to_hex();
        let secret_hex = secret.as_str().to_string();
        let public_hex = key.verifying_key().to_hex();
        block_on(cmd_release_sign(sign_args(d.path(), &secret_hex))).expect("sign");

        std::fs::write(d.path().join("backdoor.dll"), b"planted").expect("plant");
        let rc = block_on(cmd_release_verify(verify_args(d.path(), &public_hex))).expect("verify");
        assert_ne!(
            rc, EXIT_OK,
            "a file the manifest never named must fail verification"
        );
    }

    #[test]
    fn release_verify_refuses_a_modified_artifact() {
        let d = release_fixture();
        let key = code_core::reproducibility_v2::SigningKey::generate();
        let secret = key.to_hex();
        let secret_hex = secret.as_str().to_string();
        let public_hex = key.verifying_key().to_hex();
        block_on(cmd_release_sign(sign_args(d.path(), &secret_hex))).expect("sign");

        std::fs::write(d.path().join("milo.exe"), b"MZ modified").expect("tamper");
        let rc = block_on(cmd_release_verify(verify_args(d.path(), &public_hex))).expect("verify");
        assert_ne!(rc, EXIT_OK, "a modified artifact must fail verification");
    }

    #[test]
    fn release_verify_refuses_an_untrusted_signer() {
        let d = release_fixture();
        let key = code_core::reproducibility_v2::SigningKey::generate();
        let secret = key.to_hex();
        let secret_hex = secret.as_str().to_string();
        block_on(cmd_release_sign(sign_args(d.path(), &secret_hex))).expect("sign");

        let stranger = code_core::reproducibility_v2::SigningKey::generate();
        let stranger_hex = stranger.verifying_key().to_hex();
        let rc =
            block_on(cmd_release_verify(verify_args(d.path(), &stranger_hex))).expect("verify");
        assert_ne!(
            rc, EXIT_OK,
            "a genuine release signed by an untrusted key must not verify"
        );
    }

    #[test]
    fn release_sign_without_a_key_is_a_usage_error_not_a_silent_unsigned_release() {
        // `--generate` is the only path that mints a key, and an empty
        // `--key` with no env var must REFUSE rather than produce an
        // unsigned manifest that verifies against nobody.
        let d = release_fixture();
        let err = block_on(cmd_release_sign(sign_args(d.path(), ""))).unwrap_err();
        let msg = format!("{err:#}");
assert!(
            msg.contains("no signing key"),
            "expected a refusal, got: {msg}\n\
             (if CODE_SIGNING_KEY is set in your shell this test cannot \
             see the refusal — unset it)"
        );
        assert!(
            !d.path().join(RELEASE_MANIFEST_NAME).exists(),
            "a refused signing run must not leave a manifest behind"
        );
    }

    // The credit-evidence tests live in `code_core::credit_evidence`,
    // next to the money contract they describe. Testing the bundle
    // layout once, in core, is what keeps the CLI and the desktop shell
    // from writing divergent bundles.

    #[test]
    fn redact_masks_github_tokens() {
        let r = redact("token: ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789");
        assert!(r.contains("[REDACTED]"));
    }

    #[test]
    fn policy_for_none_blocks_everything() {
        let p = policy_for(ConsentChoice::None);
        assert_eq!(p.read, ConsentLevel::Never);
        assert_eq!(p.write, ConsentLevel::Never);
        assert_eq!(p.exec, ConsentLevel::Never);
    }

    #[test]
    fn pipeline_choice_single_is_default() {
        let _ = PipelineChoice::Single;
    }

    #[test]
    fn classify_error_returns_expected_codes() {
        assert_eq!(classify_error("request timed out"), EXIT_TIMEOUT as i32);
        assert_eq!(classify_error("http 500"), EXIT_PROVIDER as i32);
        assert_eq!(classify_error("blocked by policy"), EXIT_TOOL as i32);
        assert_eq!(classify_error("something else"), EXIT_TASK_FAILED as i32);
    }

    #[test]
    fn parse_timeout_override_cases() {
        assert_eq!(parse_timeout_override(None), None);
        assert_eq!(parse_timeout_override(Some("30")), Some(30));
        assert_eq!(parse_timeout_override(Some("  45 ")), Some(45));
        assert_eq!(parse_timeout_override(Some("")), None);
        assert_eq!(parse_timeout_override(Some("   ")), None);
        assert_eq!(parse_timeout_override(Some("abc")), None);
        assert_eq!(parse_timeout_override(Some("12x")), None);
        // Extreme numerics pass through here; the clamp lives in
        // `with_request_timeout` (proven in `milo-core` llm tests).
        assert_eq!(parse_timeout_override(Some("0")), Some(0));
        assert_eq!(
            parse_timeout_override(Some("18446744073709551615")),
            Some(u64::MAX)
        );
        // Beyond u64 is garbage like any other: warn + default.
        assert_eq!(parse_timeout_override(Some("99999999999999999999")), None);
    }

    #[test]
    fn install_crash_hook_never_fails() {
        // Best-effort by contract: installs the process hook (or
        // resolves to no-hook when no data dir exists) and never
        // panics. Second call is a verified no-op.
        install_crash_hook();
        install_crash_hook();
    }

    #[tokio::test]
    async fn coverage_joins_mission_with_evidence_snapshot() {
        use code_core::evidence::{ClaimKind, EvidenceKind, EvidenceStore, EvidenceStrength};
        use code_core::mission::{Epistemic, Mission, MissionRequirement, RequirementCategory};
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let mut m = Mission::skeleton("cover it");
        m.title = "Coverage test".into();
        m.requirements.push(MissionRequirement::new(
            "R1",
            RequirementCategory::Functional,
            "It works.",
            Epistemic::Known,
        ));
        m.content_hash = m.recompute_hash();
        let mission_path = dir.path().join("mission.json");
        std::fs::write(&mission_path, serde_json::to_string(&m).unwrap()).unwrap();
        let mut store = EvidenceStore::new();
        store
            .support(
                ClaimKind::Compiles,
                "R1",
                EvidenceKind::BuildResult,
                EvidenceStrength::Direct,
                "build.log",
            )
            .unwrap();
        let ev_path = dir.path().join("evidence.json");
        store.save(&ev_path).await.unwrap();
        let out = dir.path().join("out");
        let code = cmd_coverage(
            CoverageArgs {
                workspace: ws,
                mission: mission_path.to_string_lossy().into_owned(),
                evidence: ev_path.to_string_lossy().into_owned(),
                out: out.to_string_lossy().into_owned(),
            },
            false,
        )
        .await
        .unwrap();
        assert_eq!(code, EXIT_OK);
        // Inventory, not verdict: the report exists and names R1.
        let report = std::fs::read_to_string(
            out.join(
                std::fs::read_dir(&out)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .file_name(),
            ),
        )
        .unwrap();
        assert!(report.contains("\"R1\""));
        assert!(report.contains(&m.content_hash));
    }

    #[tokio::test]
    async fn coverage_refuses_missing_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let err = cmd_coverage(
            CoverageArgs {
                workspace: dir.path().to_path_buf(),
                mission: String::new(),
                evidence: String::new(),
                out: String::new(),
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("--mission"));
    }

    #[tokio::test]
    async fn threshold_exits_non_zero_when_the_bar_is_not_met() {
        // The whole point of `threshold` over `coverage`: a CI job needs
        // a verdict. One untrusted hint must not exit 0.
        use code_core::evidence::{ClaimKind, EvidenceKind, EvidenceStore, EvidenceStrength};
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let mut store = EvidenceStore::new();
        store
            .support(
                ClaimKind::Compiles,
                "R1",
                EvidenceKind::CommandOutput,
                EvidenceStrength::Hint,
                "note.txt",
            )
            .unwrap();
        let ev = dir.path().join("evidence.json");
        store.save(&ev).await.unwrap();
        let out = dir.path().join("out");
        let code = cmd_threshold(
            ThresholdArgs {
                workspace: ws,
                evidence: ev.to_string_lossy().into_owned(),
                out: out.to_string_lossy().into_owned(),
                policy: "standard".into(),
            },
            false,
        )
        .await
        .unwrap();
        assert_ne!(code, EXIT_OK, "a single untrusted hint is not proof");
    }

    #[tokio::test]
    async fn threshold_exits_zero_when_two_trusted_sources_agree() {
        use code_core::evidence::{ClaimKind, EvidenceKind, EvidenceStore, EvidenceStrength};
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let mut store = EvidenceStore::new();
        for (reference, producer) in [("build.log", "ci"), ("review.log", "reviewer")] {
            let e = code_core::evidence::Evidence::new(
                store.next_id(),
                ClaimKind::Compiles,
                "R1",
                EvidenceKind::CommandOutput,
                EvidenceStrength::Authoritative,
                code_core::evidence::EvidenceDirection::Supports,
                reference,
            )
            .with_producer(producer, true);
            store.record_evidence_struct(e).unwrap();
        }
        let ev = dir.path().join("evidence.json");
        store.save(&ev).await.unwrap();
        let out = dir.path().join("out");
        let code = cmd_threshold(
            ThresholdArgs {
                workspace: ws,
                evidence: ev.to_string_lossy().into_owned(),
                out: out.to_string_lossy().into_owned(),
                policy: "standard".into(),
            },
            false,
        )
        .await
        .unwrap();
        assert_eq!(code, EXIT_OK);
    }

    #[tokio::test]
    async fn threshold_rejects_an_unknown_policy() {
        let dir = tempfile::tempdir().unwrap();
        let err = cmd_threshold(
            ThresholdArgs {
                workspace: dir.path().to_path_buf(),
                evidence: "evidence.json".into(),
                out: String::new(),
                policy: "yolo".into(),
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("unknown --policy"));
    }

    #[tokio::test]
    async fn threshold_refuses_missing_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let err = cmd_threshold(
            ThresholdArgs {
                workspace: dir.path().to_path_buf(),
                evidence: String::new(),
                out: String::new(),
                policy: "standard".into(),
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("--evidence"));
    }

    #[tokio::test]
    async fn docs_appends_evidence_snapshot_when_passed() {
        use code_core::evidence::{ClaimKind, EvidenceKind, EvidenceStore, EvidenceStrength};
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let mut store = EvidenceStore::new();
        store
            .support(
                ClaimKind::Compiles,
                "docs-evidence-probe",
                EvidenceKind::BuildResult,
                EvidenceStrength::Direct,
                "build.log",
            )
            .unwrap();
        let ev_path = dir.path().join("evidence.json");
        store.save(&ev_path).await.unwrap();
        let code = cmd_docs(
            DocsArgs {
                workspace: ws.clone(),
                out: String::new(),
                evidence: ev_path.to_string_lossy().into_owned(),
            },
            false,
        )
        .await
        .unwrap();
        assert_eq!(code, EXIT_OK);
        let out_dir = ws.join("docs").join("verification");
        let name = std::fs::read_dir(&out_dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .file_name();
        let bundle = std::fs::read_to_string(out_dir.join(name)).unwrap();
        assert!(bundle.contains("## Evidence"));
        assert!(bundle.contains("docs-evidence-probe"));
    }

    #[tokio::test]
    async fn docs_refuses_corrupt_evidence_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let ev_path = dir.path().join("evidence.json");
        std::fs::write(&ev_path, b"{not json").unwrap();
        let err = cmd_docs(
            DocsArgs {
                workspace: ws,
                out: String::new(),
                evidence: ev_path.to_string_lossy().into_owned(),
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(format!("{err:#}").contains("parse evidence file"));
    }
}


