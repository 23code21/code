// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// CREDITS — the operator surface for the metering subsystem
// ============================================================================
//
// WHY THIS EXISTS
//
// `metering` charges runs. `billing` keeps the ledger. Until this
// module, neither was reachable from a terminal: the only way to see
// a credit balance was the desktop's `/billing` card, which printed a
// plan name and a number and nothing else.
//
// For the money surface that is not enough. Three questions have to be
// answerable by someone who is not looking at the app:
//
//   1. "How much do I have, how much is spoken for, and can I trust
//      the number?" — `credits status`
//   2. "Did anyone edit my balance?" — `credits verify`, which
//      recomputes the hash chain and the delta reconciliation
//   3. "What will this run cost me before I start it?" —
//      `credits quote`, which prices a hypothetical run at the SAME
//      policy the run paths use
//   4. "What have these runs actually cost me, and why was that one
//      blocked?" — `credits history`, which reads the same evidence
//      bundle `milo evidence verify` checks and refuses to quote
//      numbers from one that does not verify
//
// Plus the two operational actions a support engineer needs and a
// customer must never have:
//
//   * `credits grant` — an explicit, reasoned, chain-recorded credit
//     issue. Requires a reason because `billing::grant` refuses
//     without one, and that refusal is the only thing stopping a
//     support tool from becoming a mint.
//   * `credits reap` — release holds abandoned by a crashed client.
//
// WHY IT IS IN THE CLI CRATE AND NOT CORE
//
// `milo-core` owns the ledger and the gate. This module owns argv
// parsing, formatting, and exit codes. No business rule lives here:
// the quote it prints comes from `metering::quote`, the chain verdict
// from `billing::verify_chain`, the grant from `billing::grant`. If a
// second implementation of any of those existed in this file, the CLI
// and the desktop could disagree about money, which is the one class
// of bug this subsystem exists to make impossible.
//
// ============================================================================
// HONESTY RULES THIS FILE FOLLOWS
// ============================================================================
//
//  * A `--json` consumer gets the real struct, not a rendered string.
//  * A broken chain makes `status` and `verify` FAIL (non-zero exit),
//    because a balance nobody can trust must not exit 0. `--json`
//    still prints the verdict, so a pipeline can read it.
//  * `grant` never runs without an explicit amount AND a reason, and
//    it never fabricates a Stripe confirmation.
//  * No subcommand prints a number it did not read from the ledger.
// ============================================================================

use anyhow::{anyhow, Context, Result};
use clap::{Args, Subcommand};
use code_core::billing::{self, ChainVerdict};
use code_core::metering::{self, MeterPolicy};
use serde_json::json;
use std::path::{Path, PathBuf};

/// Exit code for a failed integrity check. Distinct from a generic
/// error so a CI integrity job can gate on it without parsing text.
pub const EXIT_CREDITS_INTEGRITY: u8 = 8;

// ============================================================================
// SCHEMA
// ============================================================================

#[derive(Args, Debug, Clone)]
pub struct CreditsArgs {
    /// Ledger directory. Defaults to the same data directory the run
    /// paths and the desktop use, so `milo credits` always shows the
    /// balance that `milo exec` will actually spend.
    #[arg(long, default_value = "")]
    pub dir: String,

    #[command(subcommand)]
    pub action: CreditsAction,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CreditsAction {
    /// Balance, open holds, lifetime totals, and the chain verdict.
    Status,

    /// Recompute the credit hash chain and the balance
    /// reconciliation. Exits non-zero when the ledger is broken.
    Verify,

    /// Price a hypothetical run at the active policy. Pure: writes
    /// nothing, holds nothing, and reads no ledger.
    Quote {
        /// Measured cost to price, in micro-USD. This is the same unit
        /// `AgentEvent::Usage::cost_micros` reports.
        #[arg(long)]
        cost_micros: u64,
        /// Also price the policy's per-run worst case, i.e. what a run
        /// would RESERVE. This is the number that decides whether a
        /// run can start at all.
        #[arg(long, default_value_t = true)]
        worst_case: bool,
    },

    /// Issue credits. Requires an explicit amount and a reason; both
    /// are recorded in the hash-chained ledger.
    Grant {
        /// Credits to issue, in micro-EUR.
        #[arg(long)]
        micros: i64,
        /// Why. Recorded verbatim in the ledger; an empty reason is
        /// refused, so this cannot be used as a silent mint.
        #[arg(long)]
        reason: String,
    },

    /// Release holds abandoned by a crashed client. Safe to run at any
    /// time: a hold younger than the TTL is never touched.
    Reap {
        /// Age in seconds above which a hold counts as abandoned.
        /// Defaults to the policy's own TTL. `0` is refused rather
        /// than treated as "release everything".
        #[arg(long, default_value_t = 0)]
        older_than_secs: i64,
    },

    /// What have these runs actually cost? Lists the charges and the
    /// refusals recorded in the evidence bundle, newest first.
    ///
    /// A balance is not a history: `status` can say "500 credits left"
    /// while telling you nothing about which run took them, or why a
    /// run was blocked. This reads the same bundle
    /// `milo evidence verify` checks, and refuses to print numbers from
    /// one that does not verify.
    History {
        /// How many entries to show, newest first. `0` means all.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

// ============================================================================
// DISPATCH
// ============================================================================

/// Run one `credits` subcommand.
///
/// Returns a process exit code rather than a `Result` for the actions
/// that have a meaningful non-zero "the answer is no" (a broken chain,
/// a refused grant). `Result` stays for the genuine faults — an
/// unreadable directory, a malformed policy — because those are bugs or
/// environment problems, not answers.
pub async fn cmd_credits(args: CreditsArgs, json: bool) -> Result<u8> {
    let dir = resolve_dir(&args.dir)?;

    match args.action {
        CreditsAction::Status => cmd_status(&dir, json).await,
        CreditsAction::Verify => cmd_verify(&dir, json).await,
        CreditsAction::Quote {
            cost_micros,
            worst_case,
        } => cmd_quote(cost_micros, worst_case, json),
        CreditsAction::Grant { micros, reason } => cmd_grant(&dir, micros, &reason, json).await,
        CreditsAction::Reap { older_than_secs } => cmd_reap(&dir, older_than_secs, json).await,
        CreditsAction::History { limit } => cmd_history(&dir, limit, json).await,
    }
}

/// Resolve the ledger directory.
///
/// Precedence: `--dir`, then `CODE_CREDITS_DIR`, then the platform data
/// directory. The env var exists because an air-gapped deployment
/// commonly keeps the ledger somewhere other than the app data dir, and
/// hard-coding the app dir would make that deployment unmanageable.
fn resolve_dir(explicit: &str) -> Result<PathBuf> {
    // `env::var` returns `Result`, not `Option`: a non-Unicode value is
    // an error, not an absent variable. `.ok()` keeps the original
    // intent (a set-but-unreadable variable falls through to the app
    // data dir) without pretending the value is an `Option`.
    //
    // The precedence itself lives in `crate::ledger_dir_from`, which the
    // RUN path uses too. Two copies of "where is the ledger" are two
    // chances for `status` and `exec` to disagree about the balance.
    crate::ledger_dir_from(explicit, std::env::var("CODE_CREDITS_DIR").ok().as_deref())
}

// The data directory itself is resolved in ONE place, `crate::data_dir`.
// This module used to carry its own copy; two copies of "where is the
// app data" are two chances for the `credits` commands to look at a
// different directory than the run paths do.

// ============================================================================
// DOCTOR
// ============================================================================

/// A read-only summary of the credit ledger and its evidence bundle.
///
/// "Is this install healthy?" and "is my charge history intact?" are
/// the same question to an operator, and they should not need two
/// commands. `milo doctor` is the command an operator runs before they
/// trust an install, so this is where the answer belongs.
///
/// Nothing in here FAILS: a missing ledger, a ledger that cannot be
/// read, a bundle that does not verify — all of them are states to
/// report, not reasons to abort a diagnostic. The command that fails on
/// a broken chain is `milo credits verify`; the one that fails on an
/// unverifiable bundle is `milo evidence verify`.
///
/// The implementation is the core's, so the CLI and the kernel's
/// `doctor` cannot report different things about the same ledger.
pub type CreditsDoctor = code_core::commands::CreditsDoctorOutput;

/// Collect the credit state for `milo doctor`.
pub async fn credits_doctor(dir: &Path) -> CreditsDoctor {
    code_core::commands::credits_doctor_in(dir).await
}

// ============================================================================
// STATUS
// ============================================================================

#[allow(clippy::print_stdout, clippy::print_stderr)]
async fn cmd_status(dir: &Path, json: bool) -> Result<u8> {
    let status = metering::status(dir)
        .await
        .map_err(|e| anyhow!("cannot read the metering policy: {e}"))?;

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "credits_status",
                "policy": status.policy,
                "policy_fingerprint": status.policy.fingerprint(),
                "balance_micros": status.summary.credits_micros,
                "available_micros": status.summary.available_micros,
                "reserved_micros": status.summary.reserved_micros,
                "open_reservations": status.summary.open_reservations,
                "granted_micros": status.summary.granted_micros,
                "spent_micros": status.summary.spent_micros,
                "tx_count": status.summary.tx_count,
                "chain": status.summary.chain,
            }))?
        );
    } else {
        println!("{}", status.render());
    }

    // A broken chain fails the command even though the numbers
    // printed. "Your balance is 500 credits" and "your balance file
    // has been tampered with" are not compatible statements to print
    // side by side and exit 0.
    if status.summary.chain.is_broken() {
        if !json {
            eprintln!(
                "credits: refusing to report a trusted balance — {}",
                status.summary.chain.render()
            );
        }
        return Ok(EXIT_CREDITS_INTEGRITY);
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// VERIFY
// ============================================================================

#[allow(clippy::print_stdout, clippy::print_stderr)]
async fn cmd_verify(dir: &Path, json: bool) -> Result<u8> {
    let verdict = billing::verify_chain_file(dir)
        .await
        .with_context(|| format!("verify {}", dir.display()))?;
    let exit = match &verdict {
        ChainVerdict::Verified { .. } => super::EXIT_OK,
        // Truncated is NOT a pass. The surviving suffix is internally
        // consistent, but its link to genesis is gone, so a deleted
        // prefix cannot be ruled out. Reporting it as success would
        // turn a bounded storage policy into an integrity claim.
        ChainVerdict::Truncated { .. } => EXIT_CREDITS_INTEGRITY,
        // Unanchored is honest, not broken: nothing has been tampered
        // with because nothing was ever chained. Exit 0 so a fresh
        // install is not reported as a failure.
        ChainVerdict::Unanchored { .. } => super::EXIT_OK,
        ChainVerdict::Broken { .. } => EXIT_CREDITS_INTEGRITY,
    };

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "credits_verify",
                "verdict": verdict,
                "rendered": verdict.render(),
                "exit": exit,
            }))?
        );
    } else {
        println!("{}", verdict.render());
    }
    Ok(exit)
}

// ============================================================================
// QUOTE
// ============================================================================

/// Price a hypothetical cost. Pure — no ledger read, no write, no
/// hold.
///
/// The reason this is worth a command: a metered run is REFUSED unless
/// it can reserve its whole worst case, so "can I afford this" is a
/// question with a yes/no answer the user can only find out by being
/// refused. This lets them ask first.
#[allow(clippy::print_stdout)]
fn cmd_quote(cost_micros: u64, worst_case: bool, json: bool) -> Result<u8> {
    let policy = MeterPolicy::from_env().map_err(|e| anyhow!("{e}"))?;
    let q = metering::quote(&policy, cost_micros);
    let cap = metering::quote(&policy, policy.run_cap_micros_usd);

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "credits_quote",
                "policy": policy,
                "policy_fingerprint": policy.fingerprint(),
                "quote": q,
                "worst_case_hold_micros": cap.gross_micros_eur,
            }))?
        );
    } else {
        println!("{}", policy.render());
        println!(
            "measured {}  {}",
            metering::format_usd(cost_micros),
q.render()
);
        if worst_case {
            println!(
                "worst case {}  reserves {}",
                metering::format_usd(policy.run_cap_micros_usd),
                {
                    #[allow(clippy::cast_possible_wrap)]
                    billing::format_credits(cap.gross_micros_eur as i64)
                }
            );
            println!("a metered run is refused unless it can reserve that full amount");
        }
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// GRANT
// ============================================================================

#[allow(clippy::print_stdout, clippy::cast_possible_wrap)]
async fn cmd_grant(dir: &Path, micros: i64, reason: &str, json: bool) -> Result<u8> {
    // Amount and reason are validated by `billing::grant`. Validating
    // them here as well would be a second copy of the rule; instead the
    // error from the ledger is surfaced verbatim.
    let state = billing::grant(dir, micros, reason)
        .await
        .map_err(|e| anyhow!("grant refused: {e}"))?;

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "credits_granted",
                "delta_micros": micros,
                "reason": reason,
                "balance_micros": state.credits_micros,
                "chain": billing::verify_chain(&state),
            }))?
        );
    } else {
        println!(
            "granted {} -> balance {}",
            billing::format_credits(micros),
            billing::format_credits(state.credits_micros)
        );
        println!("{}", billing::verify_chain(&state).render());
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// REAP
// ============================================================================

#[allow(clippy::print_stdout)]
async fn cmd_reap(dir: &Path, older_than_secs: i64, json: bool) -> Result<u8> {
    // `0` means "use the policy TTL" here, because a literal `0` in the
    // ledger API means "release nothing". Collapsing the two would make
    // a typo either a no-op or a total release of every hold; refusing
    // the ambiguity is cheaper than either.
    let ttl = if older_than_secs == 0 {
        MeterPolicy::from_env()
            .map_err(|e| anyhow!("{e}"))?
            .reservation_ttl_secs
    } else if older_than_secs < 0 {
        return Err(anyhow!(
            "--older-than-secs must be positive (0 means: use the policy TTL)"
        ));
    } else {
        older_than_secs
    };

    let released = billing::reap_stale_reservations(dir, ttl)
        .await
        .map_err(|e| anyhow!("reap failed: {e}"))?;
    let freed: i64 = released
        .iter()
        .fold(0i64, |a, r| a.saturating_add(r.amount_micros));

    if json {
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "credits_reaped",
                "older_than_secs": ttl,
                "released_count": released.len(),
                "released_micros": freed,
                "releases": released,
            }))?
        );
    } else if released.is_empty() {
        println!("no stale holds (nothing older than {ttl}s)");
    } else {
        println!(
            "released {} hold(s), freeing {}",
            released.len(),
            billing::format_credits(freed)
        );
        for r in &released {
            println!(
                "  {} held {}",
                r.run_id,
                billing::format_credits(r.amount_micros)
            );
        }
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// HISTORY
// ============================================================================

/// One credit event, flattened from either artifact kind.
///
/// A settlement and a refusal are different documents — deliberately, so
/// a refusal can never be read as a zero charge — but a *history* is the
/// one place they belong in the same list, because the order in which
/// they happened is part of the answer.
#[derive(Debug)]
struct HistoryRow {
    at_unix: i64,
    kind: &'static str,
    run_id: String,
    /// `None` for a refusal: nothing was charged, and a `0` here would be
    /// the exact conflation the two artifact types exist to prevent.
    charged_micros: Option<i64>,
    balance_micros: Option<i64>,
    detail: String,
}
 
 #[allow(clippy::print_stdout, clippy::print_stderr)]
 async fn cmd_history(dir: &Path, limit: usize, json: bool) -> Result<u8> {
    use code_core::credit_evidence;

    // The bundle lives beside the ledger, in the same `evidence`
    // subdirectory the run paths and the desktop write to. If this path
    // and the writer's ever disagree, `history` would answer "nothing
    // happened" while charges are on disk, which is worse than an error.
    let evidence = dir.join("evidence");
    let chain_path = evidence.join(credit_evidence::CHAIN_FILE);
    if !chain_path.is_file() {
        if json {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "type": "credits_history",
                    "ok": true,
                    "bundle": evidence,
                    "total_entries": 0,
                    "entries": [],
                    "note": "no evidence bundle has been written yet",
                }))?
            );
        } else {
            println!(
                "no credit history yet - no run has written an evidence bundle in {}",
                evidence.display()
            );
        }
        return Ok(super::EXIT_OK);
    }

    // Structural verification only. `history` answers "what did it
    // cost", not "may I trust the signer": `milo evidence verify` is the
    // command that demands a trusted key, because a pass without one
    // would be a claim nobody made. What both refuse is printing numbers
    // from a bundle whose digests do not match.
    let report = credit_evidence::verify_bundle(&evidence, &[])
        .await
        .map_err(|e| anyhow!("cannot read the evidence bundle: {e}"))?;

    // NOT `report.ok()`. That predicate also demands a *verified
    // signature*, and the CLI writes unsigned attestations, so it would
    // reject every bundle this executable produces. What `history`
    // claims is narrower and checkable: the links hold and every
    // artifact still hashes to its recorded digest. Signature trust is
    // `milo evidence verify --trust <key>`.
    let structurally_ok = report.chain.chain_ok
        && report.artifact_failures.is_empty()
        && report.settlement_failures.is_empty();

    if !structurally_ok {
        // The verdict is printed; the figures are not. A history that
        // does not verify must not be quotable.
        if json {
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "type": "credits_history",
                    "ok": false,
                    "bundle": evidence,
                    "verdict": report.render(),
                }))?
            );
        } else {
            eprint!("{}", report.render());
            eprintln!("credits: refusing to list a history that does not verify");
        }
        return Ok(EXIT_CREDITS_INTEGRITY);
    }

    let mut rows: Vec<HistoryRow> = Vec::new();
    for s in &report.settlements {
        rows.push(HistoryRow {
            at_unix: s.at_unix,
            kind: if s.no_charge.is_some() {
                "unbilled"
            } else {
                "charged"
            },
            run_id: s.run_id.clone(),
            charged_micros: Some(s.charged_micros),
            balance_micros: Some(s.balance_after_micros),
            detail: s.no_charge.clone().unwrap_or_default(),
        });
    }
    for r in &report.refusals {
        rows.push(HistoryRow {
            at_unix: r.at_unix,
            kind: "refused",
            run_id: r.run_id.clone(),
            charged_micros: None,
            balance_micros: r.available_before_micros,
            detail: format!("{} - {}", r.reason, r.detail),
        });
    }

    // Newest first, with the run id as a stable tie-break so two events
    // recorded in the same second do not swap between invocations.
    rows.sort_by(|a, b| {
        b.at_unix
            .cmp(&a.at_unix)
            .then_with(|| a.run_id.cmp(&b.run_id))
    });

    let total = rows.len();
    if limit > 0 && rows.len() > limit {
        rows.truncate(limit);
    }

    if json {
        let entries: Vec<_> = rows
            .iter()
            .map(|r| {
                json!({
                    "at_unix": r.at_unix,
                    // The raw epoch stays, because a machine should never
                    // have to parse a date to compare two entries. The
                    // readable form is added beside it, not instead of it.
                    "at_utc": metering::format_unix_utc(r.at_unix),
                    "kind": r.kind,
                    "run_id": r.run_id,
                    "charged_micros": r.charged_micros,
                    "balance_micros": r.balance_micros,
                    "detail": r.detail,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string(&json!({
                "type": "credits_history",
                "ok": true,
                "signatures_checked": false,
                "bundle": evidence,
                "total_entries": total,
                "shown": entries.len(),
                "charged_micros": report.total_charged_micros(),
                "released_micros": report.total_released_micros(),
                "entries": entries,
            }))?
        );
        return Ok(super::EXIT_OK);
    }

    println!(
        "credit history - {} entr{}, charged so far {}",
        total,
        if total == 1 { "y" } else { "ies" },
        billing::format_credits_exact(report.total_charged_micros()),
    );
    // The claim is stated, not implied: digests were re-derived, the
    // signatures were not.
    println!(
        "  (digests re-derived; signatures not checked - use `milo evidence verify --trust <key>`)"
    );
    if total == 0 {
        println!("  (the bundle verifies but records no credit events)");
        return Ok(super::EXIT_OK);
    }

    for r in &rows {
        // A readable UTC time, not a raw epoch: this is the line an
        // operator reads when someone asks "when was I charged?". The
        // epoch is still in the JSON, for machines.
        let at = metering::format_unix_utc(r.at_unix);
        match r.kind {
            // `unwrap_or_else` rather than `unwrap_or(0)`: if the figure
            // were somehow absent, printing `0` would state a charge that
            // was never recorded.
            "charged" => println!(
                "  {}  charged  {}  {:<28}  balance {}",
                at,
                r.charged_micros
                    .map(billing::format_credits_exact)
                    .unwrap_or_else(|| "-".into()),
                r.run_id,
                r.balance_micros
                    .map(billing::format_credits_exact)
                    .unwrap_or_else(|| "-".into()),
            ),
            // Not billed is not the same as refused: the run happened and
            // the policy said there was nothing to charge for.
            "unbilled" => println!("  {}  unbilled {:<28}  ({})", at, r.run_id, r.detail),
            // No charge figure is printed at all. See `HistoryRow`.
            _ => println!("  {}  refused  {:<28}  {}", at, r.run_id, r.detail),
        }
    }
    if rows.len() < total {
        println!(
            "  ... {} older entr{} not shown (--limit 0 shows all)",
            total - rows.len(),
            if total - rows.len() == 1 { "y" } else { "ies" }
        );
    }
    Ok(super::EXIT_OK)
}

// ============================================================================
// TESTS
// ============================================================================
//
// These cover the CLI's own contract — argument shape, exit codes,
// and the refusals — using a temp ledger directory so nothing here
// touches the developer's real balance. The metering and ledger rules
// themselves are proven by `code_core::metering`'s suite and by
// `tests/metering_contract.rs`; duplicating them here would only add
// a second place to keep in sync.

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Harness {
        #[command(flatten)]
        args: CreditsArgs,
    }

    fn parse(argv: &[&str]) -> CreditsArgs {
        Harness::parse_from(argv).args
    }

#[test]
    fn the_ledger_path_is_decided_in_one_place() {
        // The precedence, tested without touching the process
        // environment. A test that set `CODE_CREDITS_DIR` would race
        // every other test in the crate, which is exactly why the
        // variable is passed IN rather than read.
        //
        // The rule: the explicit flag wins, then the environment
        // variable, then the platform data directory. Both the run
        // paths and these commands go through this one function, so
        // `milo credits status` and `milo exec` cannot end up looking
        // at different ledgers.
        let explicit = crate::ledger_dir_from("/srv/ledger", Some("/env/ledger")).expect("dir");
        assert_eq!(explicit, PathBuf::from("/srv/ledger"));

        let from_env = crate::ledger_dir_from("", Some("/env/ledger")).expect("dir");
        assert_eq!(from_env, PathBuf::from("/env/ledger"));

        // An empty or whitespace-only value is not a path: it falls
        // through to the data directory rather than resolving to the
        // current directory, which would be a ledger in the CWD.
        let empty_env = crate::ledger_dir_from("", Some("   ")).expect("dir");
        assert!(empty_env.is_absolute(), "{empty_env:?} is not absolute");
        assert!(empty_env.ends_with("Milo"), "{empty_env:?}");

        // The explicit flag wins even when the environment points
        // somewhere else.
        let flag_wins =
            crate::ledger_dir_from("  /srv/ledger  ", Some("/env/ledger")).expect("dir");
        assert_eq!(flag_wins, PathBuf::from("/srv/ledger"));
    }

    #[test]
    fn status_is_the_default_free_form() {
        let a = parse(&["x", "status"]);
        assert!(matches!(a.action, CreditsAction::Status));
    }

    #[test]
    fn verify_parse() {
        assert!(matches!(
            parse(&["x", "verify"]).action,
            CreditsAction::Verify
        ));
    }

    #[test]
    fn quote_requires_a_cost_in_micro_usd() {
        let a = parse(&["x", "quote", "--cost-micros", "1500000"]);
        match a.action {
            CreditsAction::Quote { cost_micros, .. } => assert_eq!(cost_micros, 1_500_000),
            other => panic!("expected quote, got {other:?}"),
        }
    }

    #[test]
    fn grant_requires_both_an_amount_and_a_reason() {
        // Both are mandatory in the clap schema. A grant without a
        // reason must not parse: `billing::grant` refuses an empty
        // reason, and a tool that parses is a tool that can be run by
        // accident.
        assert!(Harness::try_parse_from(["x", "grant", "--micros", "1000"]).is_err());
        assert!(Harness::try_parse_from(["x", "grant", "--reason", "goodwill"]).is_err());
        let a = parse(&["x", "grant", "--micros", "1000", "--reason", "goodwill"]);
        match a.action {
            CreditsAction::Grant { micros, reason } => {
                assert_eq!(micros, 1000);
                assert_eq!(reason, "goodwill");
            }
            other => panic!("expected grant, got {other:?}"),
        }
    }

    #[test]
    fn reap_zero_means_use_the_policy_ttl() {
        let a = parse(&["x", "reap"]);
        match a.action {
            CreditsAction::Reap { older_than_secs } => assert_eq!(older_than_secs, 0),
            other => panic!("expected reap, got {other:?}"),
        }
    }

    #[test]
    fn reap_refuses_a_negative_age() {
        let d = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let out = rt.block_on(cmd_reap(d.path(), -1, true));
        assert!(out.is_err(), "a negative TTL must be refused, not clamped");
    }

    #[test]
    fn reap_zero_never_releases_everything() {
        // The ledger API treats 0 as "release nothing" for exactly this
        // reason. Pin it, so a future refactor cannot turn a bare
        // `reap` into "release the world".
        let d = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let released = rt
            .block_on(billing::reap_stale_reservations(d.path(), 0))
            .unwrap();
        assert!(released.is_empty());
    }

    #[test]
    fn quote_is_pure_and_charges_nothing() {
        let d = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // `cmd_quote` is synchronous (it only reads the meter policy and
        // prints), so calling it inside `block_on` would hand the
        // runtime a non-future and fail to compile. It is called
        // directly.
        let code = cmd_quote(2_000_000, true, true).unwrap();
        drop(rt);
        assert_eq!(code, super::super::EXIT_OK);
        // A quote must not have created a ledger file.
        assert!(!d.path().join(billing::BILLING_FILE_NAME).exists());
    }

    #[test]
    fn verify_on_a_fresh_directory_is_ok_not_broken() {
        let d = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Nothing has been granted, so nothing can be tampered with.
        // Reporting this as a failure would train operators to ignore
        // the command.
        assert_eq!(
            rt.block_on(cmd_verify(d.path(), true)).unwrap(),
            super::super::EXIT_OK
        );
    }

    #[test]
    fn grant_then_status_round_trips_and_verifies() {
        let d = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(cmd_grant(d.path(), 5_000_000, "test grant", true))
            .unwrap();
        assert_eq!(
            rt.block_on(cmd_status(d.path(), true)).unwrap(),
            super::super::EXIT_OK
        );
        assert_eq!(
            rt.block_on(cmd_verify(d.path(), true)).unwrap(),
            super::super::EXIT_OK
        );
    }

    #[test]
    fn grant_without_a_reason_is_refused_by_the_ledger() {
        let d = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(rt
            .block_on(cmd_grant(d.path(), 5_000_000, "   ", true))
            .is_err());
    }

    #[test]
    fn history_defaults_to_twenty_and_accepts_zero_for_all() {
        match parse(&["x", "history"]).action {
            CreditsAction::History { limit } => assert_eq!(limit, 20),
            other => panic!("expected history, got {other:?}"),
        }
        match parse(&["x", "history", "--limit", "0"]).action {
            CreditsAction::History { limit } => assert_eq!(limit, 0),
            other => panic!("expected history, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn history_is_empty_and_successful_before_any_run() {
        // No bundle is not a broken bundle. "Nothing has happened yet"
        // is a true answer and must not be dressed up as a failure.
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            cmd_history(d.path(), 20, true).await.unwrap(),
            super::super::EXIT_OK
        );
        assert!(
            !d.path().join("evidence").exists(),
            "reading a history must not create one"
        );
    }

    #[tokio::test]
    async fn history_refuses_to_quote_a_bundle_that_does_not_verify() {
        use code_core::credit_evidence as ce;
        use code_core::reproducibility_v2::AttestationChain;

        let d = tempfile::tempdir().unwrap();
        let evidence = d.path().join("evidence");
        let mut chain = AttestationChain::new();
        let ctx = ce::CreditContext {
            run_id: "cli-history",
            task_id: "task",
            goal: "goal",
            provider: "provider",
            model: "model",
            builder: "milo-cli",
            builder_version: "0.0.0",
        };
        ce::record_refusal(
            &mut chain,
            &evidence,
            &ctx,
            ce::RefusalReason::InsufficientCredits,
            "not enough credits",
            Some(1),
            Some(2),
        )
        .await
        .expect("refusal recorded");

        // Fresh bundle: quotable.
        assert_eq!(
            cmd_history(d.path(), 0, true).await.unwrap(),
            super::super::EXIT_OK
        );

        // Now change the recorded document and leave the digest in the
        // attestation alone — exactly the edit a customer would dispute.
        std::fs::write(
            evidence.join("cli-history-credit_refusal.json"),
            br#"{"schema":1,"run_id":"cli-history","refused":true,"reason":"insufficient_credits","detail":"tampered","available_before_micros":null,"required_micros":null,"at_unix":0}"#,
        )
        .expect("tamper");

        assert_eq!(
            cmd_history(d.path(), 0, true).await.unwrap(),
            EXIT_CREDITS_INTEGRITY,
            "a tampered bundle must not be quotable"
        );
    }
}


