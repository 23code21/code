// Test code is allowed to unwrap and to panic: a failed assertion IS the
// report. The production paths these tests cover are the ones that must
// not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// METERING CONTRACT — the wiring proof, as an integration test
// ============================================================================
//
// WHY THIS FILE EXISTS AND WHY IT IS SEPARATE
//
// `crates/core/src/metering.rs` proves the metering RULES are correct:
// the quote arithmetic, the policy bounds, the idempotent settlement,
// the tamper detection. Those are unit tests and they are the right
// place for them.
//
// They cannot prove the claim the roadmap actually makes, which is:
//
//     "credits are no longer a number that never moves."
//
// That is a statement about INTEGRATION — that the enforcement gate is
// on a real run path, that the ledger it touches is the same ledger
// the user buys credits into, and that a refused run leaves the money
// untouched. A module that tests itself perfectly in isolation cannot
// detect that nothing calls it. This file is the test that calls it,
// from OUTSIDE the crate, through the public surface a caller uses.
//
// It lives in `tests/` rather than in `src/` for a second reason: it
// compiles `code-core` as an external dependency, so `#[cfg(test)]`
// helpers are invisible. Every assertion here runs against the real
// public API with no test-only shims. That is what makes it evidence
// rather than a restatement.
//
// ============================================================================
// WHAT IS DELIBERATELY NOT TESTED HERE
// ============================================================================
//
//  * The quote arithmetic, policy validation, and mode semantics.
//    Those are pinned in `metering.rs`; duplicating them here would
//    create a second place to update and would prove nothing extra.
//  * The Stripe paths. They require network and credentials and are
//    not what this contract is about.
//  * The desktop's WebView click path. Untestable headless, and
//    recorded as such in STATUS.md rather than claimed here.
// ============================================================================

use code_core::billing;
use code_core::metering::{Locality, MeterPolicy, MeterTarget, MeteringGate, NoChargeReason};
use std::path::Path;

/// A provider the fabric registry prices. DeepSeek has builtin
/// descriptors, so this resolves to a real `CostProfile` and the quote
/// is a measurement rather than an assumption.
const PRICED_PROVIDER: &str = "deepseek";
const PRICED_MODEL: &str = "deepseek-v4-flash";

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

/// Give the ledger a starting balance through the public grant path,
/// so the test never hand-edits the JSON.
async fn fund(dir: &Path, micros: i64) {
    billing::grant(dir, micros, "metering-contract: fund")
        .await
        .expect("grant must succeed");
}

fn remote_priced() -> MeterTarget {
    MeterTarget::new(PRICED_PROVIDER, PRICED_MODEL, Locality::Remote)
}

fn local() -> MeterTarget {
    MeterTarget::new("ollama", "qwen2.5-coder", Locality::Loopback)
}

fn policy() -> MeterPolicy {
    MeterPolicy::default()
}

/// The charge the default policy produces for a 1-cent measured cost.
///
/// Spelled out as a named helper rather than inlined so the test reads
/// as "the ledger records exactly what `quote` says" instead of
/// duplicating the quote formula and therefore agreeing with itself.
fn settlement_charge_for_1_000_000_usd_micros() -> i64 {
    code_core::metering::quote(&MeterPolicy::default(), 1_000_000).gross_micros_eur as i64
}

/// The credit the gate reserves for one default-policy run: the policy's
/// worst case (`DEFAULT_RUN_CAP_MICROS_USD`) converted and marked up.
///
/// Derived, never hardcoded, and that is the whole point. The cap is
/// micro-USD of *cost*; the reservation is micro-EUR of *credit*. The
/// two differ by the FX rate and the markup, so writing the cap as if it
/// were the balance under-funds every fixture by exactly that factor.
/// When the default FX or the markup moved, six "a funded run starts"
/// tests below failed at once with `Insufficient { have: 5000000, need:
/// 5400000 }` — a fixture that had quietly become a lie about its own
/// arithmetic.
fn worst_case_credit_micros() -> i64 {
    code_core::metering::quote(
        &MeterPolicy::default(),
        code_core::metering::DEFAULT_RUN_CAP_MICROS_USD,
    )
    .gross_micros_eur as i64
}

// ---------------------------------------------------------------------------
// 1. The money actually moves.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_metered_run_reduces_the_balance_and_leaves_the_ledger_verifiable() {
    let dir = scratch();
    fund(dir.path(), worst_case_credit_micros()).await;

    let before = billing::ledger_summary(dir.path()).await;
    assert!(before.chain.is_verified(), "fixture must start verified");

    let mut lease = MeteringGate::open(dir.path(), &policy(), "run-moves-money", remote_priced())
        .await
        .expect("a funded metered run must start")
        .into_lease()
        .expect("remote target must be tracked");

    // A realistic measured cost: 1 cent of model spend.
    let settlement = lease
        .settle(1_000_000)
        .await
        .expect("settlement must succeed");

    assert!(
        settlement.was_charged(),
        "a priced remote run that measured 1 cent must be charged"
    );

    let after = billing::ledger_summary(dir.path()).await;
    assert!(
        after.credits_micros < before.credits_micros,
        "the balance must fall by the charge ({} -> {})",
        before.credits_micros,
        after.credits_micros
    );
    assert_eq!(
        after.credits_micros,
        before.credits_micros - settlement.charged_micros,
        "the balance must fall by EXACTLY the reported charge"
    );
    assert_eq!(
        after.credits_micros, settlement.balance_after_micros,
        "the settlement's balance read-back must match the ledger"
    );
    assert!(
        after.chain.is_verified(),
        "a metered run must leave the ledger verifiable: {}",
        after.chain.render()
    );
    assert!(
        after.spent_micros >= settlement.charged_micros,
        "lifetime spend must include this run"
    );
}

// ---------------------------------------------------------------------------
// 2. The charge is reproducible from the record alone.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_charge_can_be_recomputed_from_the_settlement_record() {
    let dir = scratch();
    fund(dir.path(), worst_case_credit_micros()).await;

    let p = policy();
    let mut lease = MeteringGate::open(dir.path(), &p, "run-recompute", remote_priced())
        .await
        .expect("run must start")
        .into_lease()
        .expect("tracked");

    let measured = 750_000u64;
    let s = lease.settle(measured).await.expect("settle");

    // Recompute with the same inputs. If this ever diverges from what
    // was charged, a customer's dispute is unanswerable — so the test
    // asserts the arithmetic, not just that a charge happened.
    let recomputed = code_core::metering::quote(&p, s.quote.cost_micros_usd);
    assert_eq!(
        recomputed, s.quote,
        "the recorded quote must be reproducible from the policy"
    );
    assert_eq!(
        recomputed.gross_micros_eur as i64, s.charged_micros,
        "the charge must equal the quote of the measured cost"
    );
    assert_eq!(s.quote.cost_micros_usd, measured);
    assert_eq!(
        s.policy_fingerprint,
        p.fingerprint(),
        "the settlement must bind the run to the exact policy that priced it"
    );
    assert!(
        s.descriptor_fingerprint.is_some(),
        "a priced model must record the price-table fingerprint it used"
    );
}

// ---------------------------------------------------------------------------
// 3. Fail-closed leaves the money untouched.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_unaffordable_run_is_refused_and_costs_nothing() {
    let dir = scratch();
    // One micro-credit: structurally less than any run cap.
    fund(dir.path(), 1).await;

    let before = billing::ledger_summary(dir.path()).await;

    let err = MeteringGate::open(dir.path(), &policy(), "run-broke", remote_priced())
        .await
        .expect_err("a run that cannot reserve its worst case must be refused");

    assert!(
        matches!(err, code_core::metering::MeterError::Insufficient { .. }),
        "the refusal must name the real reason, got {err:?}"
    );
    assert_eq!(err.charged_micros(), 0, "a refusal charges nothing");

    let after = billing::ledger_summary(dir.path()).await;
    assert_eq!(
        after.credits_micros, before.credits_micros,
        "a refused run must not move the balance"
    );
    assert_eq!(
        after.tx_count, before.tx_count,
        "a refused run must not append a ledger transaction"
    );
    assert_eq!(
        after.open_reservations, 0,
        "a refused run must not leave a hold behind"
    );
    assert!(after.chain.is_verified());
}

// ---------------------------------------------------------------------------
// 4. The free tier is a fact about the network, not a promotion.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn local_inference_is_never_billed_and_never_blocked() {
    let dir = scratch();
    // No grant at all: a zero balance.

    let decision = MeteringGate::open(dir.path(), &policy(), "run-local", local())
        .await
        .expect("a local run must never be refused for credits");

    match decision {
        code_core::metering::Meter::NotBilled { reason, .. } => {
            assert_eq!(
                reason,
                NoChargeReason::LocalInference,
                "the reason must be the locality, stated explicitly"
            );
        }
        code_core::metering::Meter::Tracked(_) => {
            panic!("a loopback run must not be billed")
        }
    }
    let after = billing::ledger_summary(dir.path()).await;
    assert_eq!(after.credits_micros, 0);
    assert_eq!(after.open_reservations, 0);
}

#[tokio::test]
async fn an_unpriced_remote_model_is_refused_rather_than_assumed_free() {
    let dir = scratch();
    fund(dir.path(), worst_case_credit_micros()).await;

    // A provider the registry has never heard of, leaving the machine.
    // The two errors available here are "charge me" and "let me run
    // free"; only the first is honest.
    let target = MeterTarget::new("not-a-real-provider", "not-a-real-model", Locality::Remote);
    let err = MeteringGate::open(dir.path(), &policy(), "run-unpriced", target)
        .await
        .expect_err("an unpriced remote model must not run for free");

    assert!(
        matches!(err, code_core::metering::MeterError::UnpricedModel { .. }),
        "the refusal must name the unpriced model, got {err:?}"
    );
    assert_eq!(
        billing::ledger_summary(dir.path()).await.open_reservations,
        0
    );
}

// ---------------------------------------------------------------------------
// 5. The kill switch is checked before anything is written.
//
// NOT re-proven here on purpose. `kill_switch::test_guard` is compiled
// only under `cfg(test)` / the non-default `test-support` feature, and
// the switch is one-way and process-global: engaging it from an
// integration test without a reset would poison every later test in the
// same binary. The ordering property is already pinned by
// `metering::tests::the_kill_switch_refuses_before_anything_is_written`
// in the unit suite, where the guard is available. Duplicating it here
// would add a feature-gated test target and buy no coverage.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 6. The ledger cannot be quietly edited.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hand_editing_the_balance_is_detected() {
    let dir = scratch();
    fund(dir.path(), worst_case_credit_micros()).await;
    let mut lease = MeteringGate::open(dir.path(), &policy(), "run-tamper", remote_priced())
        .await
        .expect("run must start")
        .into_lease()
        .expect("tracked");
    lease.settle(250_000).await.expect("settle");

    // Mint credits by editing the JSON, exactly what an attacker with
    // filesystem access would do.
    let path = dir.path().join(billing::BILLING_FILE_NAME);
    let raw = tokio::fs::read_to_string(&path).await.expect("read");
    let mut v: serde_json::Value = serde_json::from_str(&raw).expect("parse");
    v["credits_micros"] = serde_json::json!(900_000_000i64);
    tokio::fs::write(&path, serde_json::to_vec_pretty(&v).unwrap())
        .await
        .expect("write");

    let verdict = billing::verify_chain_file(dir.path())
        .await
        .expect("verification itself must not error");
    assert!(
        verdict.is_broken(),
        "an inflated balance must be reported as broken, got {}",
        verdict.render()
    );
}

#[tokio::test]
async fn deleting_a_transaction_is_detected() {
    let dir = scratch();
    fund(dir.path(), worst_case_credit_micros()).await;

    let path = dir.path().join(billing::BILLING_FILE_NAME);
    let raw = tokio::fs::read_to_string(&path).await.expect("read");
    let mut v: serde_json::Value = serde_json::from_str(&raw).expect("parse");
    v["transactions"] = serde_json::json!([]);
    tokio::fs::write(&path, serde_json::to_vec_pretty(&v).unwrap())
        .await
        .expect("write");

    let verdict = billing::verify_chain_file(dir.path())
        .await
        .expect("verification must not error");
    assert!(
        verdict.is_broken(),
        "a wiped history must be reported as broken, got {}",
        verdict.render()
    );
}

// ---------------------------------------------------------------------------
// 7. A crashed client cannot freeze a balance forever.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn an_abandoned_hold_is_released_by_the_crash_reaper() {
    let dir = scratch();
    let funded = worst_case_credit_micros();
    fund(dir.path(), funded).await;

    // Simulate a client that reserved and died: write the hold, never
    // settle it.
    let reserved = 4_000_000;
    billing::reserve(dir.path(), "run-crashed", reserved)
        .await
        .expect("reserve");

    let held = billing::ledger_summary(dir.path()).await;
    // The expectation is DERIVED, not hard-coded: the funded amount is
    // the metered worst case (price, FX and markup), and it moves with
    // the pricing policy. What the contract pins is that the hold
    // reduces the headroom by exactly what was reserved.
    assert_eq!(
        held.available_micros,
        funded - reserved,
        "the hold must reduce headroom"
    );
    assert_eq!(held.open_reservations, 1);

    // Nothing has aged out yet, so the reaper must not touch it.
    let too_young = billing::reap_stale_reservations(dir.path(), 3_600)
        .await
        .expect("reap");
    assert!(too_young.is_empty(), "a fresh hold must survive the reaper");

    // Age it past the TTL by rewriting the timestamp, then reap.
    let path = dir.path().join(billing::BILLING_FILE_NAME);
    let raw = tokio::fs::read_to_string(&path).await.expect("read");
    let mut v: serde_json::Value = serde_json::from_str(&raw).expect("parse");
    v["reservations"][0]["at_unix"] = serde_json::json!(0i64);
    tokio::fs::write(&path, serde_json::to_vec_pretty(&v).unwrap())
        .await
        .expect("write");

    let released = billing::reap_stale_reservations(dir.path(), 60)
        .await
        .expect("reap");
    assert_eq!(released.len(), 1, "the abandoned hold must be released");
    assert_eq!(released[0].run_id, "run-crashed");

    let after = billing::ledger_summary(dir.path()).await;
    assert_eq!(after.open_reservations, 0);
    assert_eq!(
        after.available_micros,
        worst_case_credit_micros(),
        "the credits must be back"
    );
}

// ---------------------------------------------------------------------------
// 8. Concurrency: two runs cannot spend one balance.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn two_concurrent_runs_cannot_double_spend_one_balance() {
    let dir = scratch();
    // Exactly enough for ONE run's worst case, and deliberately not two:
    // the second `open` has to be refused, which is the whole assertion.
    fund(dir.path(), worst_case_credit_micros()).await;

    let first = MeteringGate::open(dir.path(), &policy(), "run-a", remote_priced()).await;
    assert!(first.is_ok(), "the first run must be funded and start");

    let second = MeteringGate::open(dir.path(), &policy(), "run-b", remote_priced())
        .await
        .expect_err("the second run must be refused: the hold is already taken");

    assert!(
        matches!(second, code_core::metering::MeterError::Insufficient { .. }),
        "the refusal must be an insufficient-credit refusal, got {second:?}"
    );

    let after = billing::ledger_summary(dir.path()).await;
    assert_eq!(
        after.open_reservations, 1,
        "only the first run may hold; the refused one must leave nothing"
    );
    assert_eq!(
        after.credits_micros,
        worst_case_credit_micros(),
        "the balance must be untouched"
    );
}

// ---------------------------------------------------------------------------
// 9. Settling twice charges once.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_retried_settlement_does_not_double_charge() {
    let dir = scratch();
    fund(dir.path(), worst_case_credit_micros()).await;
    let mut lease = MeteringGate::open(dir.path(), &policy(), "run-retry", remote_priced())
        .await
        .expect("run must start")
        .into_lease()
        .expect("tracked");

    let first = lease.settle(400_000).await.expect("first settle");
    let after_first = billing::ledger_summary(dir.path()).await;

    assert_eq!(
        after_first.credits_micros,
        worst_case_credit_micros() - first.charged_micros,
        "the balance must fall by exactly the reported charge"
    );

    // A retry on the same lease is refused rather than charged again.
    let retry = lease.settle(400_000).await;
    assert!(
        retry.is_err(),
        "a closed lease must refuse a second settlement"
    );

    let after_retry = billing::ledger_summary(dir.path()).await;
    assert_eq!(
        after_retry.credits_micros, after_first.credits_micros,
        "a refused retry must not move the balance"
    );
    assert_eq!(
        after_retry.tx_count, after_first.tx_count,
        "a refused retry must not append a transaction"
    );
}

// ---------------------------------------------------------------------------
// 10. The operator can tell the truth about the ledger.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_operator_view_reconciles_balance_holds_and_integrity() {
    let dir = scratch();
    fund(dir.path(), 9_000_000).await;
    let mut lease = MeteringGate::open(dir.path(), &policy(), "run-status", remote_priced())
        .await
        .expect("run must start")
        .into_lease()
        .expect("tracked");
    lease.settle(1_000_000).await.expect("settle");

    let status = code_core::metering::status(dir.path())
        .await
        .expect("status");

    assert!(
        status.summary.chain.is_verified(),
        "an operator view must report the integrity verdict: {}",
        status.summary.chain.render()
    );
    assert_eq!(
        status.summary.available_micros, status.summary.credits_micros,
        "with no live holds, all of the balance is spendable"
    );
    assert!(status.summary.granted_micros >= status.summary.spent_micros);
    assert_eq!(
        status.summary.spent_micros,
        settlement_charge_for_1_000_000_usd_micros(),
        "lifetime spend must be exactly the one settled charge"
    );

    let rendered = status.render();
    assert!(
        rendered.contains("metering: mode=enforce"),
        "the policy must state its mode; got: {rendered}"
    );
    assert!(
        rendered.contains("chain verified"),
        "the render must carry the integrity verdict; got: {rendered}"
    );
}

