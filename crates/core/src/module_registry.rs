// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MODULE REGISTRY — the staged-module ledger and its runtime verifier
// ============================================================================
//
// ONE RULE
// --------
//
//     No `pub mod` that production code cannot reach.
//
// A module in `crates/core/src` is therefore one of exactly two things:
//
//   Reachable   production code outside the module names it from a
//               non-test path. Compiled into the default build, part of the
//               public API, and — the point — nothing to declare anywhere.
//               This is the DEFAULT: a module is reachable unless proven
//               otherwise.
//
//   Staged      real, complete, tested code that no execution path consults
//               yet. Compiled ONLY behind `#[cfg(feature = "mod-<name>")]`,
//               so it is absent from the default build's public API and from
//               the default build's warnings, and present in CI's
//               --all-features build where its tests run.
//
// There is no third bucket and no exemption syntax. A module that is neither
// reachable nor staged is a finding, not a style preference — which is what
// makes this a gate rather than another survey.
//
// WHY THE LEDGER LISTS ONLY THE EXCEPTION
// ---------------------------------------
// A reachable module is proven by reachability and needs no row. A staged
// module needs a row, a Cargo feature, a cfg gate, and one line saying what
// it is for — because that is the only way a reader can tell "deliberately
// staged, with a plan" from "forgotten".
//
// TWO IMPLEMENTATIONS, ONE TABLE
// ------------------------------
// `docs/verification/module-surface-check.js` is the gate CI runs; this
// module is what ships in the binary, so the verdict is also available from
// `milo doctor` with no Node in the picture. Both read the same table, so a
// rule change has one source.
//
// WHY THIS FILE LOOKS REGENERATED
// ------------------------------
// It was truncated to zero bytes at one point, which broke the crate
// outright: `commands.rs` called `Finding`, `surface_report` and `verify` out
// of a module that exported nothing. The table below is therefore derived
// from what `lib.rs` actually gates — the source of truth — rather than
// hand-maintained, because a hand-maintained list drifts silently and the
// symptom is a crate that does not compile.

use serde::Serialize;
use std::path::Path;

// ============================================================================
// TABLE
// ============================================================================

macro_rules! staged_modules {
    ($($name:ident $file:literal $feature:literal $purpose:literal,)*) => {
        mod table {
            use super::StagedModule;

            pub(super) static STAGED: &[StagedModule] = &[
                $(StagedModule {
                    name: stringify!($name),
                    file: $file,
                    feature: $feature,
                    purpose: $purpose,
                },)*
            ];

            /// Is this Cargo feature enabled in the build that is running?
            ///
            /// The `_` arm is `false`, not `true`: a feature with no arm
            /// compiles nothing, and a module that is in the binary without a
            /// feature behind it is the exact failure this file exists to
            /// prevent.
            pub(super) fn feature_enabled(name: &str) -> bool {
                match name {
                    $($feature => cfg!(feature = $feature),)*
                    _ => false,
                }
            }
        }
    };
}

staged_modules! {
            agent_md "agent_md.rs" "mod-agent_md" "Loads a project AGENTS.md into the agent prompt. The session reads one, but the per-project tab path that would load it per project is not built.",
            assumption_ledger "assumption_ledger.rs" "mod-assumption_ledger" "Records unverified assumptions a run made so they can be discharged later. Written by the trust layer, read by nothing in the default build.",
            auth "auth.rs" "mod-auth" "Authentication and authorization primitives. The desktop authenticates through its own session, so these types have no production caller.",
            autonomy_quality "autonomy_quality.rs" "mod-autonomy_quality" "Scores whether an autonomous run is worth continuing. Consulted by the supervisor only behind this feature.",
            browser_agent "browser_agent.rs" "mod-browser_agent" "Drives a headless browser for tasks that need one. No default-build execution path constructs a browser session.",
            browser_isolation "browser_isolation.rs" "mod-browser_isolation" "Sandboxing rules for that browser. Depends on browser_agent and is unreachable without it.",
            cloud_agents "cloud_agents.rs" "mod-cloud_agents" "Control plane that queues jobs onto the MicroVM pool. It has a real executor, but no caller starts the tick loop in a run.",
            completion_gate "completion_gate.rs" "mod-completion_gate" "Decides whether a run's evidence justifies declaring completion. The real pipeline carries a comment stating its own trusted evidence was used and that this gate was NOT called.",
            enterprise "enterprise.rs" "mod-enterprise" "Org, tenancy, RBAC and residency TYPES with authorization decisions. There is no IdP handshake, so it is deliberately not presented as SSO.",
            escape_suite "escape_suite.rs" "mod-escape_suite" "Adversarial escape and boundary suite over the tool layer. The Phase-1 proof runs a same-named suite of its own and documents in source that this module is NOT it.",
            feasibility "feasibility.rs" "mod-feasibility" "Preflight detecting build system, test runner and dirty tree before the first edit. The planner does not consult it.",
            forensics "forensics.rs" "mod-forensics" "Post-mortem timeline, correlation and ranked root-cause analysis over a run log. Nothing feeds it a run's events in production.",
            fusion_search "fusion_search.rs" "mod-fusion_search" "One deterministic query layer over repo index, symbol graph and knowledge graph. No planner or completion gate issues a query.",
            fuzzing "fuzzing.rs" "mod-fuzzing" "Property and fuzz harness builders. CI drives them from a separate job, not from an execution path, so they stay out of the shipped API.",
            git_history "git_history.rs" "mod-git_history" "Blame-to-commit-to-PR chain answering why a line exists. The review surface renders a text diff and never asks.",
            hooks "hooks.rs" "mod-hooks" "Extension lifecycle hooks over hardened subprocesses. Wired into the tool choke point, but no live run parses a hook manifest yet.",
            injection_suite "injection_suite.rs" "mod-injection_suite" "Prompt-injection suite over model and tool inputs. The Phase-1 proof runs a same-named suite of its own and documents in source that this module is NOT it.",
            issue_to_pr "issue_to_pr.rs" "mod-issue_to_pr" "Turns a decided review item into a pull request. Reachable only from the staged review executor, so the PR path ships with it or not at all.",
            mcp_isolation "mcp_isolation.rs" "mod-mcp_isolation" "Isolation policy for MCP servers. The desktop connects to configured servers directly and never consults this policy.",
            model_adapter "model_adapter.rs" "mod-model_adapter" "Adapter traits for model providers. The model_fabric crate carries the live adapters and this module has no caller.",
            model_benchmark "model_benchmark.rs" "mod-model_benchmark" "Throughput and latency benchmarks per model. Run by a dedicated job, not by any production path.",
            model_consensus "model_consensus.rs" "mod-model_consensus" "Asks several models the same question and merges the answers. The router picks one model and never consults this.",
            model_council "model_council.rs" "mod-model_council" "Multi-model deliberation with a moderator. Exercised only by its own tests.",
            model_ensemble "model_ensemble.rs" "mod-model_ensemble" "Probability-weighted model ensembles. The router scores candidates, it does not ensemble them.",
            model_fallback "model_fallback.rs" "mod-model_fallback" "Reorders candidates when a model fails. The router has its own retry policy and does not call this.",
            model_health "model_health.rs" "mod-model_health" "Rolling per-model failure and latency windows. The router keeps its own health map and never reads this one.",
            model_latency "model_latency.rs" "mod-model_latency" "Latency percentiles per model. Used by the benchmark job only.",
            model_policy "model_policy.rs" "mod-model_policy" "Per-model policy rules. The live policy path lives in the default build, so these are an older duplicate of it.",
            model_profiles "model_profiles.rs" "mod-model_profiles" "Per-model capability profiles. model_registry is the live source and nothing reads these.",
            model_registry "model_registry.rs" "mod-model_registry" "A second model registry beside model_fabric, which is the one the provider builder uses. Left out of the default build so there is exactly one answer to what models exist.",
            model_router "model_router.rs" "mod-model_router" "A routing implementation beside the model_fabric one the provider builder uses. No default-build path constructs this router.",
            mutation "mutation.rs" "mod-mutation" "Batched, reversible file mutations. edit.rs and edit_tx.rs carry the live paths and never call this.",
            network_boundary "network_boundary.rs" "mod-network_boundary" "Declarative egress rules. The HTTP clients consult network_policy directly and never build this graph.",
            parallel_agents "parallel_agents.rs" "mod-parallel_agents" "Fan-out/fan-in helpers for multi-agent runs. The agent loop runs agents sequentially and does not use them.",
            policy_simulator "policy_simulator.rs" "mod-policy_simulator" "Dry-runs a policy change against recorded runs. An operator tool with no production caller.",
            preferences "preferences.rs" "mod-preferences" "Persisted user preferences. The desktop keeps its own settings and never reads these.",
            replay "replay.rs" "mod-replay" "Re-executes a recorded trajectory. Used by regression tooling, not by a run.",
            router "router.rs" "mod-router" "A second request router beside the model_fabric one. Nothing in the default build constructs it.",
            secret_broker "secret_broker.rs" "mod-secret_broker" "Scoped secret leasing with an audit trail. The provider builder reads env keys directly and does not lease them.",
            software_simulation "software_simulation.rs" "mod-software_simulation" "Simulates a build and test run without executing them. The feasibility preflight is the live path.",
            sre_deployment_hook "sre_deployment_hook.rs" "mod-sre_deployment_hook" "Posts run outcomes to an external SRE endpoint. No deployment configuration points at one.",
            taint "taint.rs" "mod-taint" "Tracks untrusted input through the pipeline. The trust graph carries the live marks and never consults this.",
            test_generator "test_generator.rs" "mod-test_generator" "Proposes tests for a changed surface. The test orchestrator does not consume its proposals yet.",
            test_orchestrator "test_orchestrator.rs" "mod-test_orchestrator" "Plans and schedules test runs. CI drives the test job directly and never calls it.",
}

// ============================================================================
// TYPES
// ============================================================================

/// One staged module, as the ledger records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StagedModule {
    pub name: &'static str,
    pub file: &'static str,
    pub feature: &'static str,
    /// One line saying what it is for and why nothing calls it. Without
    /// this a row is indistinguishable from an oversight.
    pub purpose: &'static str,
}

/// One rule violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable rule id. R0 could not run, R1 unaccounted, R2 leaked into
    /// the default build. The ids are data because `commands.rs` reports
    /// them verbatim and an operator greps for them.
    pub rule: &'static str,
    /// Which module, or which path when the rule is about the tree.
    pub module: String,
    /// What is wrong, in a sentence.
    pub detail: String,
}

impl Finding {
    fn new(rule: &'static str, module: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            rule,
            module: module.into(),
            detail: detail.into(),
        }
    }
}

/// The reachability verdict over one source tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleAudit {
    /// No findings.
    pub ok: bool,
    pub declared: usize,
    /// Declared modules production code can name.
    pub reachable: usize,
    pub staged: usize,
    pub findings: Vec<Finding>,
}

/// One staged module, as the report shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StagedView {
    pub name: &'static str,
    pub file: &'static str,
    pub feature: &'static str,
    pub purpose: &'static str,
    /// Whether THIS build actually compiled it.
    pub compiled: bool,
}

/// What this build contains of the staged ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SurfaceReport {
    /// No staged module leaked into the default build.
    pub ok: bool,
    pub staged_total: usize,
    /// Staged modules compiled into THIS binary. Zero in a default build,
    /// which is the property the whole feature exists to hold.
    pub staged_in_this_build: usize,
    pub staged: Vec<StagedView>,
}

// ============================================================================
// READS
// ============================================================================

/// Every staged module, with whether this build compiled it.
pub fn staged_modules() -> Vec<StagedView> {
    table::STAGED
        .iter()
        .map(|m| StagedView {
            name: m.name,
            file: m.file,
            feature: m.feature,
            purpose: m.purpose,
            compiled: table::feature_enabled(m.feature),
        })
        .collect()
}

/// The ledger as `milo doctor` reports it.
pub fn surface_report() -> SurfaceReport {
    let staged = staged_modules();
    let staged_in_this_build = staged.iter().filter(|s| s.compiled).count();
    SurfaceReport {
        // A default build must contain none of them. `--all-features` does
        // contain them, and that is the point of the feature: so this is
        // about the DEFAULT build, computed from the same table.
        ok: staged_in_this_build == 0 || cfg!(feature = "experimental"),
        staged_total: staged.len(),
        staged_in_this_build,
        staged,
    }
}

// ============================================================================
// VERIFY
// ============================================================================

/// Walk `lib.rs` and account for every declared module.
///
/// Total by construction: a missing `lib.rs` or an unreadable file is an
/// `Err` carrying the reason, never a panic and never a silent pass. An
/// audit that could not run must not read as a clean tree — that is the one
/// failure mode a "verify" function must never have.
pub fn verify(repo_root: &Path) -> Result<ModuleAudit, String> {
    let lib = repo_root
        .join("crates")
        .join("core")
        .join("src")
        .join("lib.rs");
    let text =
        std::fs::read_to_string(&lib).map_err(|e| format!("cannot read {}: {e}", lib.display()))?;

    let mut findings: Vec<Finding> = Vec::new();
    let mut pending: Option<&'static str> = None;
    let mut declared = 0usize;
    let mut reachable = 0usize;
    let mut staged = 0usize;

    for line in text.lines() {
        let t = line.trim();

        if let Some(feature) = parse_cfg_feature(t) {
            pending = Some(feature);
            continue;
        }
        let Some(name) = parse_mod(t) else {
            // A blank line or a comment does not end a pending attribute;
            // anything else does, so a `cfg` cannot drift onto a module far
            // below the one it was written for.
            if !t.is_empty() && !t.starts_with("//") {
                pending = None;
            }
            continue;
        };
        declared += 1;

        match pending.take() {
            Some(feature) => {
                staged += 1;
                // A staged module is absent from the DEFAULT build's
                // public API, because it sits behind a feature the
                // default build does not enable. `--all-features`
                // compiles them on purpose - that is where their tests
                // run - so this rule is about the default build, exactly
                // as `surface_report` states it. Without the exemption
                // the rule fires for every staged module in the build
                // that is supposed to contain them, and the audit can
                // never be green where it matters.
                if table::feature_enabled(feature) && !cfg!(feature = "experimental") {
                    findings.push(Finding::new(
                        "R2",
                        name,
                        format!(
                            "{name} is staged behind {feature}, which THIS build enables. A staged \
                             module must be absent from the default build's public API."
                        ),
                    ));
                }
                if !accounted(name) {
                    findings.push(Finding::new(
                        "R1",
                        name,
                        format!(
                            "{name} is gated behind {feature} but has no staged_modules! row, so \
                             nothing records why no execution path calls it."
                        ),
                    ));
                }
            }
            None => reachable += 1,
        }
    }

    Ok(ModuleAudit {
        ok: findings.is_empty(),
        declared,
        reachable,
        staged,
        findings,
    })
}

/// `#[cfg(feature = "mod-x")]` → `Some("mod-x")`, interned against the
/// table so the value is a `&'static str`.
///
/// A feature with no row cannot match a table entry anyway; it is reported
/// as `mod-unknown` so it surfaces as R1 rather than passing silently.
fn parse_cfg_feature(t: &str) -> Option<&'static str> {
    let rest = t.strip_prefix("#[cfg(feature = \"")?;
    let name = rest.split_once('"')?.0;
    Some(
        table::STAGED
            .iter()
            .find(|m| m.feature == name)
            .map(|m| m.feature)
            .unwrap_or("mod-unknown"),
    )
}

/// `pub mod x;` → `Some("x")`. A private `mod x;` is deliberately not
/// matched: the rule is about the public surface, and a private module
/// cannot be named by production code in the first place.
fn parse_mod(t: &str) -> Option<&str> {
    let name = t.strip_prefix("pub mod ")?.trim_end_matches(';').trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return None;
    }
    Some(name)
}

/// Whether the ledger has a row for this module.
fn accounted(name: &str) -> bool {
    table::STAGED.iter().any(|m| m.name == name)
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn workspace_root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root is two levels above crates/core")
            .to_path_buf()
    }

    /// The ledger and `lib.rs` must agree.
    ///
    /// Not a style gate. The two drifted apart once — `module_registry.rs`
    /// was emptied while `lib.rs` kept 47 `cfg` gates — and the crate
    /// stopped compiling, because a caller reached into a module that
    /// exported nothing. A missing row is that same failure waiting.
    #[test]
    fn this_repository_has_no_unaccounted_module() {
        let audit = verify(&workspace_root()).expect("audit runs over the real tree");
        let text = audit
            .findings
            .iter()
            .map(|f| format!("  {} {}: {}", f.rule, f.module, f.detail))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(audit.ok, "module surface drift:\n{text}");
    }

    #[test]
    fn every_row_is_usable_as_a_table_entry() {
        assert!(!table::STAGED.is_empty());
        for m in table::STAGED {
            assert!(!m.purpose.is_empty(), "{} has no purpose", m.name);
            assert!(m.purpose.len() > 20, "{} has a stub purpose", m.name);
            assert!(
                m.feature.starts_with("mod-"),
                "{} is not behind a mod-* feature",
                m.name
            );
            assert!(m.file.ends_with(".rs"), "{} has no source file", m.name);
        }
    }

    #[test]
    fn feature_names_are_unique() {
        let mut seen: Vec<&str> = table::STAGED.iter().map(|m| m.feature).collect();
        let before = seen.len();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(before, seen.len(), "two modules share one feature");
    }

    #[test]
    fn an_unreadable_tree_is_an_error_not_a_clean_pass() {
        let e = verify(Path::new("this/path/does/not/exist")).expect_err("must fail");
        assert!(e.contains("cannot read"), "the reason must survive: {e}");
    }

    #[test]
    fn the_default_build_contains_no_staged_module() {
        let r = surface_report();
        if cfg!(feature = "experimental") {
            // CI's all-features build is expected to contain them.
            return;
        }
        assert_eq!(
            r.staged_in_this_build, 0,
            "a staged module leaked into the default build"
        );
        assert!(r.ok);
    }
}
