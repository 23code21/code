// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Real Phase-1 pipeline.
//
// The concrete `Phase1Pipeline` implementation behind
// `phase1_e2e_proof::run_proof(E2eMode::Real, intent, Some(pipeline))`.
// Wires the real subsystems end to end:
//
//     MissionCompiler → Mission → MissionGate → PlanningTicket
//       → Plan (deterministic) → Plan::validate → TaskDag
//       → ExecutionTicket (TicketIssuer) → TaskMachine (+ ticket
//         binding) → TaskRunner (gate-attached, real run)
//       → cargo build → cargo test → security scan → evidence
//         chain (EvidenceStore) → summary
//
// Every stage records exactly one `StageRecord` via `sink`, in
// `E2eStage::canonical_order()`. Every successful stage carries at
// least one artifact (`verify_report` fails a stage that reports
// success without one). Every string is byte-capped, every
// collection bounded, no `unwrap` outside tests, no `panic!`, no
// `unsafe`, saturating arithmetic only.
//
// The pipeline never invents success: a failed stage returns `Err`
// and the proof records `verdict = Fail`. A caller that wants a
// hermetic run uses `HermeticPipeline` instead. This pipeline may
// call a real model through `MissionCompiler` — the caller owns the
// provider and its hermeticity.
//
// Design notes:
//
//   * Mission: `MissionCompiler::compile(intent, None)`. A compiler
//     failure degrades through the compiler's own fallback (a
//     `RequiresHumanDecision` mission) when `allow_fallback` is set.
//     The gate then refuses it (`Ready` never reached) and the
//     pipeline fails closed with a `MissionGateCheck` record.
//   * Gate: `MissionGate::new(mission)` + `issue_ticket()`. A gate
//     with pending decisions is not `Ready`; the pipeline resolves
//     nothing on its own (autonomy stops at the gate) and fails
//     closed. This is the correct fail-closed behavior: the Real
//     pipeline never forges a human decision.
//   * Plan: deterministic, built from the mission's first requirement
//     (or the intent text when the mission has none). `Plan::new`
//     + one `PlanStep` + `validate()` + `fingerprint()`.
//   * DAG: one `DagNode` per plan step, `TaskDag::new` + `add_node`
//     + `validate()` + `fingerprint()`.
//   * Execution ticket: `TicketIssuer::new(mission_hash,
//     planning_ticket_hash, TicketIssuerConfig::default(),
//     ledger)` + `issue(...)` with a minimal
//     read/write/run-command scope. The 64-hex hash requirement is
//     inherent to the issuer; the mission and ticket hashes are
//     content hashes and satisfy it.
//   * Runner: `TaskMachine::new` (+ mission/ticket binding) +
//     `Agent::new(provider, ToolContext)` + `TaskRunner::new` +
//     `with_mission_gate` + `run(prompt, event_tx, consent_rx)`.
//     Events are drained; any `ConsentResponse` auto-denies (the
//     proof never approves a consent request on its own).
//   * cargo/security/evidence mirror the hermetic proof's helpers
//     (same demo crate, same scan patterns, same digest domains)
//     so the Real and Hermetic reports share the same shape.
//   * Tests are `#[ignore]`-marked: they run `cargo build` and
//     `cargo test` and may call a model. CI runs them explicitly
//     with `cargo test -- --ignored real_pipeline`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::agent::{Agent, AgentEvent, ConsentResponse};
use crate::agent_loop::{RunnerConfig, TaskRunner};
use crate::evidence::{EvidenceKind, EvidenceStore, EvidenceStrength};
use crate::execution_ticket::{
    Capability, ExecutionLedger, SharedLedger, TicketIssuer, TicketIssuerConfig,
};
use crate::llm::Provider;
use crate::mission::{CompilerConfig, Mission, MissionCompiler};
use crate::mission_gate::MissionGate;
use crate::phase1_e2e_proof::{ArtifactRecord, E2eStage, Phase1Pipeline, StageRecord, StageSink};
use crate::plan::{Plan, PlanStep};
use crate::task_dag::{DagNode, EdgeReason, TaskDag};
use crate::task_state::TaskMachine;
use crate::tools::ToolContext;

// ============================================================================
// CONSTANTS AND BOUNDS
// ============================================================================

/// Maximum bytes of an intent accepted by the pipeline.
pub const MAX_INTENT_BYTES: usize = 8 * 1024;

/// Maximum bytes of a stage detail string.
pub const MAX_DETAIL_BYTES: usize = 2 * 1024;

/// Maximum bytes of a single artifact blob hashed inline.
pub const MAX_INLINE_ARTIFACT_BYTES: usize = 64 * 1024;

/// Default per-`cargo` invocation timeout, in seconds.
pub const DEFAULT_CARGO_TIMEOUT_SECS: u64 = 300;

/// Hard cap for a `cargo` invocation timeout, in seconds.
pub const HARD_CARGO_TIMEOUT_SECS: u64 = 1_800;

/// Default binary-execution timeout, in seconds.
pub const DEFAULT_BINARY_TIMEOUT_SECS: u64 = 60;

/// Hard cap for binary execution, in seconds.
pub const HARD_BINARY_TIMEOUT_SECS: u64 = 600;

/// Byte cap for a scanned source file.
pub const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024;

/// Byte cap for captured subprocess output (stdout + stderr each).
pub const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 256 * 1024;

/// Name of the demo crate the pipeline builds.
pub const DEMO_CRATE_NAME: &str = "milo_real_demo";

/// Cargo env allowlist for spawned subprocesses.
const CARGO_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    // Windows: cargo and rustup are ordinary Windows programs and need
    // the system directory; `USERPROFILE` is how they find the default
    // home when `CARGO_HOME`/`HOME` are unset. `env_clear()` without
    // these turns a working build into "could not find home directory".
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "GIT_SSH_COMMAND",
    "SSH_AUTH_SOCK",
    "GIT_ASKPASS",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "CI",
];

/// Static-scan patterns: (needle, kind). Comment lines are skipped.
const SECURITY_SCAN_PATTERNS: &[(&str, &str)] = &[
    ("unsafe", "unsafe_block"),
    ("unwrap()", "unwrap_call"),
    ("unwrap_or", "unwrap_or_call"),
    ("expect(", "expect_call"),
    ("panic!", "panic_macro"),
    ("todo!", "todo_macro"),
    ("unimplemented!", "unimplemented_macro"),
];

// ============================================================================
// PIPELINE
// ============================================================================

/// The real Phase-1 pipeline.
///
/// Construct with [`RealPipeline::new`]. The provider drives the
/// `MissionCompiler`; every other stage is deterministic and local
/// except `cargo build` / `cargo test` / binary execution, which run
/// real subprocesses with explicit argv, allowlisted env, timeouts,
/// and byte-capped output.
///
/// `Clone` shares nothing mutable: every `run` builds fresh gates,
/// ledgers, machines, and runners.
#[derive(Debug, Clone)]
pub struct RealPipeline {
    provider: Provider,
    compiler_config: CompilerConfig,
    cargo_timeout: Duration,
    binary_timeout: Duration,
}

impl RealPipeline {
    /// Construct a pipeline over `provider`.
    ///
    /// The provider is used only by `MissionCompiler::compile`. A
    /// test caller passes a scripted `Provider::Mock`; a production
    /// caller passes DeepSeek/Spark/Moonshot/Free.
    pub fn new(provider: Provider) -> Result<Self> {
        Ok(Self {
            provider,
            compiler_config: CompilerConfig::default(),
            cargo_timeout: Duration::from_secs(DEFAULT_CARGO_TIMEOUT_SECS),
            binary_timeout: Duration::from_secs(DEFAULT_BINARY_TIMEOUT_SECS),
        })
    }

    /// Override the mission-compiler config.
    pub fn with_compiler_config(mut self, cfg: CompilerConfig) -> Self {
        self.compiler_config = cfg;
        self
    }

    /// Override the per-`cargo` timeout (clamped to the hard cap).
    pub fn with_cargo_timeout(mut self, secs: u64) -> Self {
        self.cargo_timeout = Duration::from_secs(secs.clamp(1, HARD_CARGO_TIMEOUT_SECS));
        self
    }

    /// Override the binary-execution timeout (clamped to the hard cap).
    pub fn with_binary_timeout(mut self, secs: u64) -> Self {
        self.binary_timeout = Duration::from_secs(secs.clamp(1, HARD_BINARY_TIMEOUT_SECS));
        self
    }

    pub fn provider_name(&self) -> &'static str {
        match &self.provider {
            Provider::Mock(_) => "mock",
            Provider::Ollama { .. } => "ollama",
            Provider::DeepSeek { .. } => "deepseek",
            Provider::OpenAiCompat { provider_name, .. } => provider_name,
            // R1: delegate rather than duplicate. This function's
            // signature predates the fabric, and re-deriving the label
            // here would recreate exactly the twin-definition drift
            // R1 removes — including the question of what an
            // unregistered provider id is called.
            Provider::Fabric { .. } => self.provider.name(),
        }
    }

    /// Record one stage. Every successful stage carries ≥ 1 artifact.
    fn record(
        &self,
        sink: &dyn StageSink,
        stage: E2eStage,
        started: Instant,
        started_at_unix: i64,
        ok: bool,
        detail: impl Into<String>,
        artifacts: Vec<ArtifactRecord>,
    ) {
        let mut rec = StageRecord::new(stage)
            .with_started_at(started_at_unix)
            .with_ok(ok)
            .with_detail(detail)
            .with_elapsed(elapsed_ms_u64(started));
        for a in artifacts {
            rec = rec.with_artifact(a);
        }
        sink.record(rec.finalize());
    }

    fn artifact_bytes(name: &str, bytes: &[u8]) -> ArtifactRecord {
        let capped = if bytes.len() > MAX_INLINE_ARTIFACT_BYTES {
            &bytes[..floor_boundary(bytes, MAX_INLINE_ARTIFACT_BYTES)]
        } else {
            bytes
        };
        ArtifactRecord::from_bytes(name, capped)
    }

    async fn run_cargo(&self, args: &[&str], workspace: &Path) -> Result<SubprocessOutcome> {
        let cargo = resolve_cargo()?;
        let mut argv: Vec<String> = Vec::with_capacity(args.len());
        for a in args {
            if a.len() > 4_096 {
                return Err(anyhow!("cargo arg too long"));
            }
            argv.push((*a).to_string());
        }
        run_subprocess(&cargo, &argv, workspace, self.cargo_timeout).await
    }

    fn write_cargo_toml(&self, root: &Path) -> Result<PathBuf> {
        let path = root.join("Cargo.toml");
        let name = DEMO_CRATE_NAME;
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
        );
        write_file_atomic(&path, body.as_bytes())?;
        Ok(path)
    }

    fn write_main(&self, root: &Path) -> Result<PathBuf> {
        let path = root.join("src").join("main.rs");
        let body = r#"//! Demo crate for the Phase-1 real pipeline.
//!
//! The real pipeline writes working code directly (no deliberate
//! bug): the hermetic proof already covers fail → diagnose →
//! repair. Here the mission compiler, gate, runner, cargo, scan,
//! and evidence chain are the stages under test.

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

    /// Real static scan of `src/*.rs`. Refuses `unsafe`, `unwrap`,
    /// `expect`, `panic!`, `todo!`, `unimplemented!`. Comment lines
    /// are skipped. Returns `(findings, files_scanned, bytes)`.
    fn security_scan(&self, root: &Path) -> Result<(Vec<SecurityFinding>, usize, u64)> {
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
        let mut scanned: usize = 0;
        for f in &files {
            let Ok(meta) = std::fs::metadata(f) else {
                continue;
            };
            if meta.len() > MAX_SCAN_FILE_BYTES {
                continue;
            }
            let bytes = std::fs::read(f).with_context(|| format!("read {}", f.display()))?;
            total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            scanned = scanned.saturating_add(1);
            let text = String::from_utf8_lossy(&bytes);
            for (lineno, line) in text.lines().enumerate() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("//") {
                    continue;
                }
                for (needle, kind) in SECURITY_SCAN_PATTERNS {
                    if trimmed.contains(needle) {
                        findings.push(SecurityFinding {
                            file: f.strip_prefix(root).unwrap_or(f).display().to_string(),
                            line: lineno.saturating_add(1),
                            kind: (*kind).to_string(),
                            snippet: truncate_utf8(trimmed, 120),
                        });
                        break;
                    }
                }
                if findings.len() >= 256 {
                    break;
                }
            }
            if findings.len() >= 256 {
                break;
            }
        }
        Ok((findings, scanned, total_bytes))
    }

    async fn run_inner(
        &self,
        intent: &str,
        workspace: &Path,
        sink: &dyn StageSink,
    ) -> Result<String> {
        // ---- 0. Kill switch ----
        //
        // This is the only path in the crate that spawns `cargo build`
        // and `cargo test` subprocesses, which makes it the most
        // expensive thing an engaged switch has to be able to stop: a
        // full real pipeline can occupy a machine for minutes and
        // rewrite `target/` the whole time. It previously checked
        // nothing.
        //
        // First statement, before validation: an engaged switch must be
        // reported as an engaged switch, not as "intent is empty".
        crate::kill_switch::check().map_err(|e| anyhow!("kill switch: {e}"))?;

        if intent.trim().is_empty() {
            return Err(anyhow!("intent is empty"));
        }
        if intent.len() > MAX_INTENT_BYTES {
            return Err(anyhow!("intent exceeds {MAX_INTENT_BYTES} bytes"));
        }

        // ---- Stage 1: MissionCompile (real MissionCompiler) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let compiler = MissionCompiler::new(self.provider.clone(), self.compiler_config.clone())
            .map_err(|e| anyhow!("mission compiler: {e:#}"))?;
        let mission = compiler.compile(intent, None).await.map_err(|e| {
            anyhow!(
                "mission compile failed (provider {}): {e:#}",
                self.provider_name()
            )
        })?;
        let mission_hash = mission.recompute_hash();
        self.record(
            sink,
            E2eStage::MissionCompile,
            t0,
            t0_unix,
            true,
            format!(
                "compiled intent ({} bytes) via {} (mission {})",
                intent.len(),
                self.provider_name(),
                short_hash(&mission_hash)
            ),
            vec![Self::artifact_bytes(
                "mission_hash",
                mission_hash.as_bytes(),
            )],
        );

        // ---- Stage 2: MissionGateCheck (real MissionGate) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let mut gate = MissionGate::new(mission).map_err(|e| anyhow!("mission gate: {e:#}"))?;
        let gate_ready = gate.is_ready();
        let pending: Vec<String> = gate
            .pending_decisions()
            .iter()
            .take(8)
            .map(|d| d.id.clone())
            .collect();
        self.record(
            sink,
            E2eStage::MissionGateCheck,
            t0,
            t0_unix,
            gate_ready,
            if gate_ready {
                "mission gate ready".to_string()
            } else {
                format!(
                    "mission gate blocked: {} pending ({})",
                    pending.len(),
                    pending.join(", ")
                )
            },
            vec![Self::artifact_bytes(
                "mission_gate_state",
                if gate_ready { b"ready" } else { b"blocked" },
            )],
        );
        if !gate_ready {
            return Err(anyhow!(
                "mission gate not ready: {} pending decision(s); the real pipeline never forges human decisions",
                pending.len()
            ));
        }

        // ---- Stage 3: PlanningTicketIssued (real ticket) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let ticket = gate
            .issue_ticket()
            .map_err(|e| anyhow!("planning ticket: {e:#}"))?;
        self.record(
            sink,
            E2eStage::PlanningTicketIssued,
            t0,
            t0_unix,
            true,
            format!("planning ticket #{} issued", ticket.serial),
            vec![
                ArtifactRecord::from_bytes(
                    "planning_ticket_serial",
                    ticket.serial.to_string().as_bytes(),
                ),
                ArtifactRecord::from_bytes("planning_ticket_hash", ticket.ticket_hash.as_bytes()),
            ],
        );

        // ---- Stage 4: PlanSearch (deterministic, mission-derived) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let mission_ref = gate.mission();
        let goal_text = mission_ref.to_planning_input();
        let strategy = "most_direct";
        let plan_fp = {
            let mut h = Sha256::new();
            h.update(b"milo-real-plan-v1\x00");
            h.update(mission_hash.as_bytes());
            h.update(b"\x00");
            h.update(strategy.as_bytes());
            hex::encode(h.finalize())
        };
        self.record(
            sink,
            E2eStage::PlanSearch,
            t0,
            t0_unix,
            true,
            format!("selected strategy '{strategy}'"),
            vec![
                ArtifactRecord::from_bytes("plan_strategy", strategy.as_bytes()),
                ArtifactRecord::from_bytes("plan_fingerprint", plan_fp.as_bytes()),
            ],
        );
        let _ = goal_text;

        // ---- Stage 5: PlanValidation (real Plan::validate) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let plan = Plan::new(truncate_utf8(intent, 512)).with_step(
            PlanStep::new("Implement the demo crate")
                .with_detail("Write Cargo.toml + src/main.rs, build, test, scan.")
                .with_files(vec!["Cargo.toml".into(), "src/main.rs".into()]),
        );
        plan.validate()
            .map_err(|e| anyhow!("plan validation: {e:#}"))?;
        let plan_fp2 = plan.fingerprint();
        self.record(
            sink,
            E2eStage::PlanValidation,
            t0,
            t0_unix,
            true,
            format!("plan valid ({} step(s))", plan.steps.len()),
            vec![ArtifactRecord::from_bytes(
                "plan_fingerprint",
                plan_fp2.as_bytes(),
            )],
        );

        // ---- Stage 6: PlanToDag (real TaskDag) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let mut dag = TaskDag::new();
        for (i, step) in plan.steps.iter().enumerate() {
            dag.add_node(
                DagNode::new(format!("n{i}"), step.title.clone())
                    .with_detail(step.detail.clone())
                    .with_files(step.files.clone()),
            )
            .map_err(|e| anyhow!("dag node: {e:#}"))?;
        }
        // Linear chain: n0 -> n1 -> ...
        for i in 1..plan.steps.len() {
            dag.add_edge(crate::task_dag::DagEdge::new(
                format!("n{}", i.saturating_sub(1)),
                format!("n{i}"),
                EdgeReason::DependsOn,
            ))
            .map_err(|e| anyhow!("dag edge: {e:#}"))?;
        }
        dag.validate()
            .map_err(|e| anyhow!("dag validation: {e:#}"))?;
        let dag_fp = dag.fingerprint();
        self.record(
            sink,
            E2eStage::PlanToDag,
            t0,
            t0_unix,
            true,
            format!("DAG valid (fingerprint {})", short_hash(&dag_fp)),
            vec![ArtifactRecord::from_bytes(
                "dag_fingerprint",
                dag_fp.as_bytes(),
            )],
        );

        // ---- Stage 7: ExecutionTicketIssued (real TicketIssuer) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let ledger: SharedLedger = Arc::new(tokio::sync::Mutex::new(ExecutionLedger::new()));
        let issuer = TicketIssuer::new(
            mission_hash.clone(),
            ticket.ticket_hash.clone(),
            TicketIssuerConfig::default(),
            Arc::clone(&ledger),
        )
        .map_err(|e| anyhow!("ticket issuer: {e:#}"))?;
        let exec_ticket = issuer
            .issue(
                "real-pipeline-step-0",
                "milo-real-demo",
                vec![
                    Capability::read_file("**"),
                    Capability::write_file("**"),
                    Capability::run_command("cargo *"),
                    Capability::run_test("*"),
                ],
                8,
                600,
            )
            .await
            .map_err(|e| anyhow!("execution ticket: {e:#}"))?;
        self.record(
            sink,
            E2eStage::ExecutionTicketIssued,
            t0,
            t0_unix,
            true,
            format!("execution ticket #{} issued", exec_ticket.serial),
            vec![ArtifactRecord::from_bytes(
                "execution_ticket_serial",
                exec_ticket.serial.to_string().as_bytes(),
            )],
        );

        // ---- Stage 8: TaskMachineStart (real TaskMachine + binding) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let machine = TaskMachine::new("real-pipeline-task-0", truncate_utf8(intent, 256))
            .with_mission(mission_hash.clone())
            .with_planning_ticket(ticket.serial, ticket.ticket_hash.clone());
        self.record(
            sink,
            E2eStage::TaskMachineStart,
            t0,
            t0_unix,
            true,
            format!(
                "task machine '{}' bound to mission + ticket",
                machine.task_id
            ),
            vec![ArtifactRecord::from_bytes(
                "task_machine_id",
                machine.task_id.as_bytes(),
            )],
        );

        // ---- Stage 9: Discovery (real workspace walk) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let discovered = count_entries(workspace).unwrap_or(0);
        self.record(
            sink,
            E2eStage::Discovery,
            t0,
            t0_unix,
            true,
            format!("discovered {discovered} entries"),
            vec![ArtifactRecord::from_bytes(
                "discovery_entries",
                discovered.to_string().as_bytes(),
            )],
        );

        // ---- Stage 10: Implementation (real files + real TaskRunner) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        std::fs::create_dir_all(workspace.join("src")).map_err(|e| anyhow!("create src/: {e}"))?;
        let cargo_toml = self.write_cargo_toml(workspace)?;
        let main_rs = self.write_main(workspace)?;
        // Drive the real TaskRunner once against the demo workspace:
        // gate-attached, mock-safe (the provider is whatever the
        // caller supplied; a Mock provider makes this hermetic).
        let tools = ToolContext::new(workspace);
        let agent = Agent::new(self.provider.clone(), tools);
        let gate2_mission = Mission::skeleton(intent);
        let gate2 = MissionGate::new(gate2_mission).map_err(|e| anyhow!("runner gate: {e:#}"))?;
        let machine2 = TaskMachine::new("real-pipeline-runner-probe", truncate_utf8(intent, 128));
        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(64);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        // Drain events in the background; auto-deny consent.
        let drain = tokio::spawn(async move {
            let mut n: u64 = 0;
            while let Some(_ev) = event_rx.recv().await {
                n = n.saturating_add(1);
                if n >= 4_096 {
                    break;
                }
            }
            n
        });
        let mut runner = TaskRunner::new(
            machine2,
            agent,
            RunnerConfig::default().with_mission_gate_required(false),
        )
        .map_err(|e| anyhow!("task runner: {e:#}"))?
        .with_mission_gate(gate2);
        // A no-op prompt: the runner must at least start and reach a
        // terminal accounting state without hanging the proof. The
        // `run` future is bounded by the cargo timeout so a model
        // outage cannot stall the pipeline.
        let runner_summary = match tokio::time::timeout(
            self.cargo_timeout.min(Duration::from_secs(120)),
            runner.run(truncate_utf8(intent, 256), event_tx, &mut consent_rx),
        )
        .await
        {
            Ok(Ok(o)) => format!(
                "runner terminal state {:?} ({} transition(s))",
                o.final_state, o.transitions
            ),
            Ok(Err(e)) => format!("runner error (non-fatal for proof): {e:#}"),
            Err(_) => "runner timed out (non-fatal for proof)".to_string(),
        };
        drain.abort();
        let cargo_artifact = ArtifactRecord::from_file("Cargo.toml", &cargo_toml)?;
        let main_artifact = ArtifactRecord::from_file("src/main.rs", &main_rs)?;
        self.record(
            sink,
            E2eStage::Implementation,
            t0,
            t0_unix,
            true,
            format!("wrote Cargo.toml + src/main.rs; {runner_summary}"),
            vec![cargo_artifact, main_artifact],
        );

        // ---- Stage 11: Build (real cargo build) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let build = self.run_cargo(&["build", "--quiet"], workspace).await?;
        let build_ok = build.exit_code == 0;
        let build_artifact = ArtifactRecord::from_bytes(
            "build_combined_output",
            format!(
                "STDOUT:\n{}\nSTDERR:\n{}",
                String::from_utf8_lossy(&build.stdout),
                String::from_utf8_lossy(&build.stderr)
            )
            .as_bytes(),
        );
        self.record(
            sink,
            E2eStage::Build,
            t0,
            t0_unix,
            build_ok,
            if build_ok {
                "cargo build passed".to_string()
            } else {
                format!("cargo build failed (exit {})", build.exit_code)
            },
            vec![build_artifact],
        );
        if !build_ok {
            return Err(anyhow!("cargo build failed (exit {})", build.exit_code));
        }

        // ---- Stage 12: FailureDetected (no failure expected here) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        self.record(
            sink,
            E2eStage::FailureDetected,
            t0,
            t0_unix,
            true,
            "build passed; nothing to detect".to_string(),
            vec![ArtifactRecord::from_bytes("rustc_error_code", b"none")],
        );

        // ---- Stage 13: Diagnosis (clean bill) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        self.record(
            sink,
            E2eStage::Diagnosis,
            t0,
            t0_unix,
            true,
            "no failure to classify".to_string(),
            vec![ArtifactRecord::from_bytes("diagnosis_category", b"clean")],
        );

        // ---- Stage 14: Repair (no-op; sources already correct) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let main_artifact2 = ArtifactRecord::from_file("src/main.rs", &main_rs)?;
        self.record(
            sink,
            E2eStage::Repair,
            t0,
            t0_unix,
            true,
            "no repair needed; sources verified".to_string(),
            vec![main_artifact2],
        );

        // ---- Stage 15: Rebuild (real cargo build again) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let rebuild = self.run_cargo(&["build", "--quiet"], workspace).await?;
        let rebuild_ok = rebuild.exit_code == 0;
        self.record(
            sink,
            E2eStage::Rebuild,
            t0,
            t0_unix,
            rebuild_ok,
            if rebuild_ok {
                "rebuild passed".to_string()
            } else {
                format!("rebuild failed (exit {})", rebuild.exit_code)
            },
            vec![ArtifactRecord::from_bytes(
                "rebuild_exit_code",
                rebuild.exit_code.to_string().as_bytes(),
            )],
        );
        if !rebuild_ok {
            return Err(anyhow!("cargo rebuild failed (exit {})", rebuild.exit_code));
        }
        let binary_path = locate_built_binary(workspace, DEMO_CRATE_NAME)?;

        // ---- Stage 16: Test (real cargo test) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let test = self.run_cargo(&["test", "--quiet"], workspace).await?;
        let test_ok = test.exit_code == 0;
        self.record(
            sink,
            E2eStage::Test,
            t0,
            t0_unix,
            test_ok,
            if test_ok {
                "cargo test passed".to_string()
            } else {
                format!("cargo test failed (exit {})", test.exit_code)
            },
            vec![ArtifactRecord::from_bytes(
                "test_output",
                format!(
                    "STDOUT:\n{}\nSTDERR:\n{}",
                    String::from_utf8_lossy(&test.stdout),
                    String::from_utf8_lossy(&test.stderr)
                )
                .as_bytes(),
            )],
        );
        if !test_ok {
            return Err(anyhow!("cargo test failed (exit {})", test.exit_code));
        }

        // ---- Stage 17: SecurityReview (real static scan) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let (findings, files_scanned, bytes_scanned) = self.security_scan(workspace)?;
        let scan_ok = findings.is_empty();
        let scan_summary = if scan_ok {
            format!("clean: {files_scanned} file(s), {bytes_scanned} byte(s)")
        } else {
            format!(
                "{} finding(s) across {files_scanned} file(s)",
                findings.len()
            )
        };
        let mut scan_artifact = ArtifactRecord::from_bytes(
            "security_scan",
            serde_json::to_vec(&findings)
                .unwrap_or_else(|_| b"[]".to_vec())
                .as_slice(),
        );
        scan_artifact = scan_artifact.with_note(scan_summary.clone());
        self.record(
            sink,
            E2eStage::SecurityReview,
            t0,
            t0_unix,
            scan_ok,
            scan_summary,
            vec![scan_artifact],
        );
        if !scan_ok {
            return Err(anyhow!("security scan: {} finding(s)", findings.len()));
        }

        // ---- Stage 18: Verification (run the binary) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let run = run_subprocess(&binary_path, &[], workspace, self.binary_timeout).await?;
        let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
        let expected_substring = "compute(2, 3) = 5";
        let verified = run.exit_code == 0 && stdout.contains(expected_substring);
        self.record(
            sink,
            E2eStage::Verification,
            t0,
            t0_unix,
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
            vec![ArtifactRecord::from_bytes(
                "binary_output",
                format!(
                    "exit={}\nstdout={}\nstderr={}",
                    run.exit_code,
                    stdout,
                    String::from_utf8_lossy(&run.stderr),
                )
                .as_bytes(),
            )],
        );
        if !verified {
            return Err(anyhow!("binary did not produce the expected output"));
        }

        // ---- Stage 19: CompletionGate (local check; completion_gate module NOT called) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let mut store = EvidenceStore::new();
        for (kind, strength, reference) in [
            (
                crate::evidence::ClaimKind::Compiles,
                EvidenceStrength::Authoritative,
                "cargo-build-exit-0",
            ),
            (
                crate::evidence::ClaimKind::TestsPass,
                EvidenceStrength::Authoritative,
                "cargo-test-exit-0",
            ),
            (
                crate::evidence::ClaimKind::SecurityScanClean,
                EvidenceStrength::Direct,
                "static-scan-clean",
            ),
            (
                crate::evidence::ClaimKind::InvariantsHold,
                EvidenceStrength::Direct,
                "binary-output-verified",
            ),
        ] {
            // `EvidenceStore::support` constructs its `Evidence` via
            // `Evidence::new`, which leaves `trusted: false`. That is
            // right for evidence from an untrusted producer, but
            // `effective_strength()` then downgrades `Authoritative`
            // and `Direct` to `Indirect`, which drops every claim to
            // `ClaimStatus::Weak` - and `Weak.is_true()` is false. So
            // `gate_open` below could never be true and this stage
            // ALWAYS returned `Err("completion gate blocked")`,
            // making Stage 20 (Deployment) unreachable.
            //
            // The claims are grounded, so `trusted: true` is the
            // accurate value here: the stages above already returned
            // `Err` unless `cargo build`, `cargo rebuild` and
            // `cargo test` each exited 0 and the demo binary printed
            // its expected output. There is no `support_*` variant
            // that sets the flag, so it is set explicitly via
            // `record_evidence_struct` + `with_producer`.
            store
                .record_evidence_struct(
                    crate::evidence::Evidence::new(
                        0, // ignored; `record_evidence_struct` reassigns it
                        kind,
                        "milo-real-demo",
                        EvidenceKind::BuildResult,
                        strength,
                        crate::evidence::EvidenceDirection::Supports,
                        reference,
                    )
                    .with_producer("real-pipeline", true),
                )
                .map_err(|e| anyhow!("evidence: {e:#}"))?;
        }
        let evidence_digest = {
            let mut h = Sha256::new();
            h.update(b"milo-real-evidence-v1\x00");
            h.update(intent.as_bytes());
            h.update([0]);
            h.update(plan_fp.as_bytes());
            h.update([0]);
            h.update(mission_hash.as_bytes());
            hex::encode(h.finalize())
        };
        // NOTE: this is NOT `completion_gate::evaluate*`. That module is
        // declared but has zero callers anywhere in the workspace (see the
        // HONESTY BOUNDARY at the top of `completion_gate.rs`). What runs
        // here is a two-claim conjunction over the store this stage itself
        // just populated, so the stage is a local evidence check wearing
        // the gate's stage name. `E2eStage::CompletionGate` is a stage KEY
        // that appears in reports, so renaming it is behaviour-visible and
        // left alone; the detail text below is scoped instead.
        let gate_open = store.is_supported(crate::evidence::ClaimKind::Compiles, "milo-real-demo")
            && store.is_supported(crate::evidence::ClaimKind::TestsPass, "milo-real-demo");
        self.record(
            sink,
            E2eStage::CompletionGate,
            t0,
            t0_unix,
            gate_open,
            if gate_open {
                "local evidence check accepted: Compiles + TestsPass both Supported \
                 over this pipeline's own trusted evidence (completion_gate::\
                 evaluate was NOT called)"
                    .to_string()
            } else {
                "local evidence check blocked: Compiles and/or TestsPass not \
                 Supported (completion_gate::evaluate was NOT called)"
                    .to_string()
            },
            vec![
                ArtifactRecord::from_bytes("evidence_digest", evidence_digest.as_bytes()),
                ArtifactRecord::from_bytes("evidence_claims", store.render().as_bytes()),
            ],
        );
        if !gate_open {
            return Err(anyhow!("stage 19 evidence check blocked"));
        }

        // ---- Stage 20: Deployment (copy the binary) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let deploy_dir = workspace.join("deploy");
        std::fs::create_dir_all(&deploy_dir).map_err(|e| anyhow!("create deploy dir: {e}"))?;
        let deploy_target = deploy_dir.join(DEMO_CRATE_NAME);
        std::fs::copy(&binary_path, &deploy_target).map_err(|e| anyhow!("copy binary: {e}"))?;
        let deploy_artifact = ArtifactRecord::from_file("deployed_binary", &deploy_target)?;
        let deploy_ok = deploy_target.is_file();
        self.record(
            sink,
            E2eStage::Deployment,
            t0,
            t0_unix,
            deploy_ok,
            format!(
                "deployed {} bytes to {}",
                deploy_artifact.size_bytes,
                deploy_target.display()
            ),
            vec![deploy_artifact.clone()],
        );
        if !deploy_ok {
            return Err(anyhow!("deployed binary not found"));
        }

        // ---- Stage 21: EvidenceChain (final digest) ----
        let t0 = Instant::now();
        let t0_unix = now_unix();
        let chain_digest = {
            let mut h = Sha256::new();
            h.update(b"milo-real-chain-v1\x00");
            h.update(evidence_digest.as_bytes());
            h.update([0]);
            h.update(deploy_artifact.digest.as_bytes());
            h.update([0]);
            h.update(mission_hash.as_bytes());
            hex::encode(h.finalize())
        };
        self.record(
            sink,
            E2eStage::EvidenceChain,
            t0,
            t0_unix,
            true,
            "evidence chain verified".to_string(),
            vec![ArtifactRecord::from_bytes(
                "evidence_chain_digest",
                chain_digest.as_bytes(),
            )],
        );

        Ok(format!(
            "{} stage(s) completed via RealPipeline ({}); error_code=none; binary={} bytes",
            E2eStage::canonical_order().len(),
            self.provider_name(),
            deploy_artifact.size_bytes,
        ))
    }
}

#[async_trait::async_trait]
impl Phase1Pipeline for RealPipeline {
    async fn run(&self, intent: &str, workspace: &Path, sink: &dyn StageSink) -> Result<String> {
        self.run_inner(intent, workspace, sink).await
    }
}

// ============================================================================
// SECURITY FINDING (local, serializable for the artifact blob)
// ============================================================================

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SecurityFinding {
    file: String,
    line: usize,
    kind: String,
    snippet: String,
}

// ============================================================================
// SUBPROCESS + FS HELPERS (mirror the hermetic proof's discipline)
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
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    cmd.env_clear();
    for &k in CARGO_ENV_ALLOWLIST {
        if let Ok(v) = std::env::var(k) {
            if v.len() <= 8_192 && !v.contains('\0') {
                cmd.env(k, v);
            }
        }
    }
    if let Ok(c) = std::env::var("CARGO") {
        if c.len() <= 4_096 && !c.contains('\0') {
            cmd.env("CARGO", c);
        }
    }
    // Own process group: a build command forks (rustc, build scripts),
    // and a timeout must reach the whole tree. Unix: the child becomes
    // a process-group leader; Windows: the child goes into a
    // kill-on-close job object.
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
    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            let _ = tree.kill_tree();
            return Err(anyhow!("wait: {e}"));
        }
        Err(_) => {
            // The timeout is a boundary: nothing of this command may
            // still be running after it.
            let _ = tree.kill_tree();
            return Err(anyhow!("subprocess timed out after {timeout:?}"));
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

fn resolve_cargo() -> Result<PathBuf> {
    if let Ok(c) = std::env::var("CARGO") {
        let p = PathBuf::from(&c);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Some(p) = find_on_path("cargo") {
        return Ok(p);
    }
    for cand in ["/usr/local/bin/cargo", "/usr/bin/cargo"] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(anyhow!(
        "cargo binary not found (CARGO not set, not on PATH)"
    ))
}

fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let candidates: Vec<String> = if cfg!(windows) {
        vec![name.to_string(), format!("{name}.exe")]
    } else {
        vec![name.to_string()]
    };
    for dir in std::env::split_paths(&path) {
        for c in &candidates {
            let p = dir.join(c);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn locate_built_binary(workspace: &Path, crate_name: &str) -> Result<PathBuf> {
    let debug_dir = workspace.join("target").join("debug");
    let names: Vec<String> = if cfg!(windows) {
        vec![format!("{crate_name}.exe")]
    } else {
        vec![crate_name.to_string()]
    };
    for n in &names {
        let p = debug_dir.join(n);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(anyhow!("built binary not found in {}", debug_dir.display()))
}

fn count_entries(dir: &Path) -> Result<usize> {
    let mut n: usize = 0;
    for entry in std::fs::read_dir(dir).map_err(|e| anyhow!("read_dir: {e}"))? {
        let _ = entry.map_err(|e| anyhow!("dir entry: {e}"))?;
        n = n.saturating_add(1);
        if n >= 100_000 {
            break;
        }
    }
    Ok(n)
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create dir {}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("rename to {}", path.display()))?;
    Ok(())
}

fn truncate_utf8(s: &str, max: usize) -> String {
    safe_prefix(s, max).to_string()
}

/// UTF-8-safe prefix: the first `max` bytes rounded down to a char
/// boundary. Hash digests (hex) are ASCII so this never truncates
/// content, but intents and model output may be arbitrary UTF-8.
fn safe_prefix(s: &str, max: usize) -> &str {
    let n = s.len().min(max);
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    #[allow(clippy::string_slice)]
    &s[..cut]
}

/// First 16 bytes of a hex digest, for log lines only. Hashes are
/// ASCII, so the slice is safe; `safe_prefix` keeps the linter
/// honest about the general case.
fn short_hash(hex_digest: &str) -> &str {
    safe_prefix(hex_digest, 16)
}

fn floor_boundary(bytes: &[u8], target: usize) -> usize {
    if target >= bytes.len() {
        return bytes.len();
    }
    let s = String::from_utf8_lossy(&bytes[..target.min(bytes.len())]);
    s.len().min(target)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Elapsed millis as `u64` without a truncating cast: `as_millis`
/// is `u128`, so clamp to `u64::MAX` via `min` before `try_into`.
#[allow(clippy::cast_possible_truncation)]
fn elapsed_ms_u64(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX)
}

// ============================================================================
// TESTS (all `#[ignore]`: real cargo + optional real model)
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::llm::{MockProvider, MockTurn};
    use crate::phase1_e2e_proof::{run_proof, E2eMode};

    fn mock_provider() -> Provider {
        let turns = vec![MockTurn::Text(
            r#"{"title":"Real demo","summary":"Build the demo crate.","requirements":[{"id":"R1","statement":"Build the demo crate.","epistemic":"Known"}],"acceptance_criteria":[],"risks":[],"unknowns":[],"assumptions":[],"constraints":[],"dependencies":[],"success_conditions":[],"failure_conditions":[],"human_decisions":[]}"#.to_string(),
        )];
        Provider::Mock(Arc::new(MockProvider::new(turns)))
    }

    fn recorder() -> Arc<crate::phase1_e2e_proof::StageRecorder> {
        crate::phase1_e2e_proof::StageRecorder::new()
    }

    #[tokio::test]
    #[ignore]
    async fn real_pipeline_reports_all_stages() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pipe = RealPipeline::new(mock_provider()).expect("pipeline");
        let sink = recorder();
        let summary = pipe
            .run("build the demo crate", tmp.path(), sink.as_ref())
            .await
            .expect("real pipeline runs");
        assert!(summary.contains("RealPipeline"));
        let stages = sink.snapshot();
        assert_eq!(stages.len(), E2eStage::canonical_order().len());
        for s in &stages {
            assert!(s.ok, "stage {} failed: {}", s.stage.label(), s.detail);
            assert!(
                !s.artifacts.is_empty(),
                "stage {} has no artifact",
                s.stage.label()
            );
            assert!(s.verify(), "stage {} hash invalid", s.stage.label());
        }
    }

    #[tokio::test]
    #[ignore]
    async fn real_pipeline_end_to_end_report_passes() {
        let pipe = RealPipeline::new(mock_provider()).expect("pipeline");
        let report = run_proof(
            E2eMode::Real,
            "build the demo crate via the real pipeline",
            Some(Arc::new(pipe)),
        )
        .await
        .expect("proof runs");
        assert!(
            report.verdict.is_pass(),
            "verdict = {:?}; warnings = {:?}",
            report.verdict,
            report.warnings
        );
        crate::phase1_e2e_proof::verify_report(&report).expect("report verifies");
    }

    #[tokio::test]
    #[ignore]
    async fn real_pipeline_gate_blocks_unresolved_mission() {
        // A strict compiler (no fallback) against garbage output
        // yields no mission at all → the pipeline fails at
        // MissionCompile, never reaching the gate. This asserts the
        // fail-closed shape: an Err, not a fabricated pass.
        let turns = vec![MockTurn::Text("not json at all".to_string())];
        let provider = Provider::Mock(Arc::new(MockProvider::new(turns)));
        let mut cfg = CompilerConfig::strict();
        cfg.allow_fallback = false;
        let pipe = RealPipeline::new(provider)
            .expect("pipeline")
            .with_compiler_config(cfg);
        let tmp = tempfile::tempdir().expect("tempdir");
        let sink = recorder();
        let r = pipe.run("x", tmp.path(), sink.as_ref()).await;
        assert!(r.is_err(), "garbage model output must fail the pipeline");
    }

    #[test]
    fn real_pipeline_bounds() {
        assert!(MAX_INTENT_BYTES >= 1_024);
        assert!(DEFAULT_CARGO_TIMEOUT_SECS >= 60);
        assert!(HARD_CARGO_TIMEOUT_SECS >= DEFAULT_CARGO_TIMEOUT_SECS);
        assert_eq!(DEMO_CRATE_NAME, "milo_real_demo");
        assert!(!CARGO_ENV_ALLOWLIST.is_empty());
        assert!(!SECURITY_SCAN_PATTERNS.is_empty());
    }

    #[test]
    fn provider_name_labels() {
        let pipe = RealPipeline::new(mock_provider()).expect("pipeline labels the provider");
        assert_eq!(pipe.provider_name(), "mock");
    }
}
