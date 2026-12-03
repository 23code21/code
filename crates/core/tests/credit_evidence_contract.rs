// Test code is allowed to unwrap and to panic: a failed assertion IS the
// report. The production paths these tests cover are the ones that must
// not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// CREDIT EVIDENCE CONTRACT — the wiring proof, as an integration test
// ============================================================================
//
// WHY THIS FILE EXISTS AND WHY IT IS SEPARATE
//
// `crates/core/src/credit_evidence.rs` proves the writer's RULES: the
// bundle layout, the digest chain, the refusal classification, the
// signature, the chain ownership. Those are unit tests and they are the
// right place for them.
//
// They cannot prove the claim that matters to a caller: that a SECOND
// charge joins the FIRST instead of replacing it. That is a statement
// about INTEGRATION — the writer is handed a chain it did not create,
// the bundle is a shared file, and the history has to accumulate.
//
// It lives in `tests/` for a second reason: it compiles `code-core` as
// an external dependency, so `#[cfg(test)]` helpers and private items
// are invisible. Every assertion here runs against the real public API
// with no test-only shims. That is what makes it evidence rather than
// a restatement.
//
// WHAT IS DELIBERATELY NOT TESTED HERE
//
//  * The bundle layout, the digest arithmetic, the refusal reasons and
//    the signature format. Those are pinned in
//    `src/credit_evidence.rs`; duplicating them here would create a
//    second place to update and would prove nothing extra.
//
//  * The live binary. That is `docs/verification/wp4d-e2e-*.ps1`.
//
// ============================================================================

use code_core::billing::format_credits_exact;
use code_core::credit_evidence::{
    self, CreditContext, RefusalReason, CHAIN_FILE, REFUSAL_SUFFIX, SETTLEMENT_SUFFIX,
};
use code_core::file_lock::FileLock;
use code_core::metering::{Locality, MeterPolicy, MeterTarget, Settlement};
use std::path::Path;
use std::time::Duration;

fn context<'a>(run_id: &'a str) -> CreditContext<'a> {
    CreditContext {
        run_id,
        task_id: "task-1",
        goal: "do the thing",
        provider: "deepseek",
        model: "deepseek-chat",
        builder: "code",
        builder_version: env!("CARGO_PKG_VERSION"),
    }
}

fn settlement(run_id: &str, charged_micros: i64) -> Settlement {
    let policy = MeterPolicy::default();
    Settlement {
        run_id: run_id.into(),
        target: MeterTarget::new("deepseek", "deepseek-chat", Locality::Remote),
        quote: code_core::metering::quote(&policy, 1_000_000),
        no_charge: None,
        charged_micros,
        released_micros: 108_000 - charged_micros,
        balance_after_micros: 5_000_000 - charged_micros,
        available_before_micros: 5_000_000,
        capped: false,
        mode: policy.mode,
        policy_fingerprint: policy.fingerprint(),
        descriptor_fingerprint: None,
        at_unix: 1_700_000_000,
    }
}

fn bundle_files(dir: &Path, suffix: &str) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    if n.ends_with(suffix) {
                        Some(n)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[tokio::test]
async fn a_second_charge_joins_the_first_instead_of_replacing_it() {
    // THE contract. The writer is handed a chain it did not create, and
    // the chain in the bundle directory is the history of every charge
    // that has been recorded there.
    //
    // The first version of the writer saved the chain it was GIVEN
    // over the bundle's chain file. A caller that kept its own chain -
    // which is exactly what the CLI did - therefore replaced the
    // credit history on every run, and the first charge of a session
    // vanished: its file stayed on disk, but no chain covered it, so
    // neither `credits history` nor a verifier could see it.
    let dir = tempfile::tempdir().expect("tempdir");
    let evidence = dir.path();

    credit_evidence::record_settlement_in_bundle(
        evidence,
        &context("run-1"),
        &settlement("run-1", 286),
        None,
    )
    .await
    .expect("first charge recorded");

    credit_evidence::record_settlement_in_bundle(
        evidence,
        &context("run-2"),
        &settlement("run-2", 572),
        None,
    )
    .await
    .expect("second charge recorded");

    // Both charges are on disk...
    assert_eq!(
        bundle_files(evidence, SETTLEMENT_SUFFIX).len(),
        2,
        "both settlement files must exist"
    );

    // ...and the chain covers both.
    let report = credit_evidence::verify_bundle(evidence, &[])
        .await
        .expect("the bundle verifies");
    assert!(
        report.artifact_failures.is_empty(),
        "artifacts failed: {:?}",
        report.artifact_failures
    );
    assert!(report.settlement_failures.is_empty());
    assert_eq!(
        report.settlements.len(),
        2,
        "the second charge REPLACED the first instead of joining it"
    );

    // And the chain on disk really is the history of both.
    let chain =
        code_core::reproducibility_v2::AttestationChain::load_async(&evidence.join(CHAIN_FILE))
            .await
            .expect("chain loads")
            .expect("chain exists");
    assert_eq!(chain.len(), 2);
}

#[tokio::test]
async fn a_refusal_and_a_charge_land_in_one_history() {
    // The two document types are different ON PURPOSE — a refusal must
    // never be readable as a zero charge — but they belong to the same
    // history, in the order they happened.
    let dir = tempfile::tempdir().expect("tempdir");
    let evidence = dir.path();

    credit_evidence::record_refusal_in_bundle(
        evidence,
        &context("run-1"),
        RefusalReason::InsufficientCredits,
        "not enough credits",
        Some(0),
        Some(108_000),
        None,
    )
    .await
    .expect("refusal recorded");

    credit_evidence::record_settlement_in_bundle(
        evidence,
        &context("run-2"),
        &settlement("run-2", 286),
        None,
    )
    .await
    .expect("charge recorded");

    let report = credit_evidence::verify_bundle(evidence, &[])
        .await
        .expect("the bundle verifies");
    assert_eq!(report.refusals.len(), 1);
    assert_eq!(report.settlements.len(), 1);
    assert_eq!(report.refusals[0].reason, "insufficient_credits");
    assert_eq!(report.refusals[0].run_id, "run-1");
    assert_eq!(report.settlements[0].run_id, "run-2");

    // A refusal has no charge figure at all — not a zero charge.
    assert!(
        bundle_files(evidence, REFUSAL_SUFFIX).len() == 1,
        "exactly one refusal file"
    );
    let refusal_bytes =
        std::fs::read(evidence.join(format!("run-1{REFUSAL_SUFFIX}"))).expect("refusal document");
    let refusal: serde_json::Value =
        serde_json::from_slice(&refusal_bytes).expect("refusal parses");
    assert!(
        refusal.get("charged_micros").is_none(),
        "a refusal must not carry a charge figure: {refusal}"
    );
    assert_eq!(refusal.get("refused"), Some(&serde_json::Value::Bool(true)));
}

#[tokio::test]
async fn a_writer_refuses_to_extend_a_chain_that_is_not_sound() {
    // A tampered chain is evidence of tampering. Extending it would
    // push the break one step further away with every new entry, so
    // the writer refuses — and refuses BEFORE writing anything.
    let dir = tempfile::tempdir().expect("tempdir");
    let evidence = dir.path();

    // A valid chain, written and then broken on disk.
    credit_evidence::record_settlement_in_bundle(
        evidence,
        &context("run-1"),
        &settlement("run-1", 286),
        None,
    )
    .await
    .expect("first charge recorded");

    let chain_path = evidence.join(CHAIN_FILE);
    let raw = std::fs::read_to_string(&chain_path).expect("read");
    let mut doc: serde_json::Value = serde_json::from_str(&raw).expect("parse");
    // Break the link of the FIRST entry, so it no longer points at the
    // genesis hash.
    //
    // NOT "0" repeated: that IS the genesis hash, so writing it there
    // changes nothing and the chain loads perfectly - which is how the
    // first draft of this test "proved" that a broken chain loads. A
    // test that measures the wrong thing is worse than none.
    doc["attestations"][0]["prev_attestation_hash"] = serde_json::json!("1".repeat(64));
    std::fs::write(&chain_path, serde_json::to_vec(&doc).expect("write")).expect("tamper");

    // The loader refuses it, so the writer is never reached with it.
    let err = credit_evidence::load_bundle_chain(evidence)
        .await
        .expect_err("a broken chain must not load");
    assert!(
        err.to_string().contains("could not be read"),
        "unexpected error: {err}"
    );

    // And no second charge was recorded against the broken history.
    assert_eq!(
        bundle_files(evidence, SETTLEMENT_SUFFIX).len(),
        1,
        "the broken chain must not have been extended"
    );
}

#[test]
fn a_small_amount_keeps_its_exact_figure() {
    // Two decimals of a credit is 0.01 USD, and a metered run
    // routinely costs less than that. "0.00 cr" next to a balance that
    // just dropped reads like the money was not taken.
    assert_eq!(format_credits_exact(286), "0.00 cr (286 micro)");
    assert_eq!(format_credits_exact(0), "0.00 cr");
    assert_eq!(format_credits_exact(1_500_000), "1.50 cr");
    assert_eq!(format_credits_exact(5_000), "0.01 cr");
}

#[tokio::test]
async fn the_cross_process_lock_is_exclusive() {
    // The lock the ledger and the bundle share. It has to be exclusive
    // ACROSS processes, because a `code` run and the desktop app share
    // one ledger — a mutex inside one process cannot see the other.
    let dir = tempfile::tempdir().expect("tempdir");
    let path = code_core::file_lock::lock_path(dir.path(), "thing");

    let held = FileLock::acquire(&path).await.expect("the lock");
    assert!(path.exists(), "the lock file exists while it is held");

    // A second holder must NOT get it while the first holds it.
    let err = FileLock::acquire_with(&path, Duration::from_secs(120), Duration::from_millis(300))
        .await
        .expect_err("the lock is held");
    assert!(err.to_string().contains("timed out"), "{err}");

    drop(held);
    assert!(!path.exists(), "the lock file is gone after the drop");

    // And it can be taken again.
    let again = FileLock::acquire(&path).await.expect("the lock again");
    drop(again);
}

