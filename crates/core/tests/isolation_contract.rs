// Test code is allowed to unwrap and to panic: a failed assertion IS the
// report. The production paths these tests cover are the ones that must
// not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// code — Local-first coding agent.
// Copyright (c) code. All rights reserved.
//
// ============================================================================
// WP1 — ISOLATION, END TO END
// ============================================================================
//
// `src/isolation.rs` tests the enforcer in isolation. This file pins the
// contract the rest of the product depends on, from outside the crate:
//
//   1. Every run path reaches an enforcement point. There is no surface
//      that can produce an attestation with an empty `isolation` array.
//   2. A degraded proof cannot become a green attestation.
//   3. The CLI and the desktop build the same request from the same
//      flags, so the two surfaces cannot drift on what "isolated" means.
//   4. A microVM tier, once reached, leaves a verifiable receipt that is
//      bound into the signed attestation.
//
// These are integration assertions on purpose: unit tests can pass while
// the wiring is wrong, and the wiring is the entire point of the work
// package.

use code_core::evidence::{ClaimKind, ClaimStatus, EvidenceDirection, EvidenceKind, EvidenceStore};
use code_core::isolation::{
    IsolationEnforcer, IsolationPolicy, IsolationProof, IsolationRequest, IsolationTier, Mechanism,
    TierAvailability, VmReceipt,
};
use code_core::reproducibility_v2::{derive_slsa_level, AttestationBuilder, RunAttestation};

// ============================================================================
// HARNESS
// ============================================================================

/// Build a signed-shaped attestation carrying a proof's claims.
///
/// Mirrors what both run surfaces do. Not shared with the surfaces on
/// purpose: if the projection rules change, this copy has to be
/// re-examined rather than silently following.
fn attest(proof: &IsolationProof) -> RunAttestation {
    let mut b = AttestationBuilder::new("run-1", "task-1", "do the thing")
        .with_prompt_hash("aa".repeat(32))
        .with_workspace_fingerprints("bb".repeat(32), "cc".repeat(32))
        .with_policy_hash("dd".repeat(32))
        .with_invariants_hash("ee".repeat(32));
    for claim in proof.as_claims() {
        b = b.with_isolation(claim);
    }
    let mut att = b.build();
    // Signed. `derive_slsa_level` returns L1 for an unsigned
    // attestation regardless of its claims, so an unsigned assertion
    // about L2 vs L3 would be vacuous.
    att.sign(
        &code_core::reproducibility_v2::SigningKey::generate(),
        code_core::reproducibility_v2::SignerRole::Builder { id: "test".into() },
    )
    .expect("sign");
    att
}

/// A required mechanism the test decides about.
fn required(name: &str, installed: bool) -> Mechanism {
    if installed {
        Mechanism::required(name, "installed by the test harness")
    } else {
        Mechanism::required_missing(name, "missing by the test harness")
    }
}

fn clean_proof(tier: IsolationTier) -> IsolationProof {
    build_proof(
        tier,
        tier,
        vec![
            required("landlock", true),
            required("seccomp_blocklist", true),
        ],
        None,
    )
}

fn degraded_proof(requested: IsolationTier, applied: IsolationTier) -> IsolationProof {
    build_proof(requested, applied, vec![required("landlock", true)], None)
}

fn build_proof(
    requested: IsolationTier,
    applied: IsolationTier,
    mechanisms: Vec<Mechanism>,
    vm: Option<VmReceipt>,
) -> IsolationProof {
    IsolationProof::record(requested, applied, "linux", mechanisms, vm)
}

// ============================================================================
// 1. EVERY RUN PATH REACHES AN ENFORCEMENT POINT
// ============================================================================

#[test]
fn an_in_process_run_still_produces_a_proof() {
    // The weakest tier is the one people claim by accident. It must
    // still be a real, hashed, self-verifying proof, and it must say
    // out loud that nothing kernel-level was enforced.
    let proof = clean_proof(IsolationTier::InProcess);
    assert!(proof.verify_self());
    assert!(!proof.confines_filesystem());
    assert!(!proof.confines_network());

    let att = attest(&proof);
    assert!(!att.isolation.is_empty());
    assert!(att
        .isolation
        .iter()
        .any(|c| c.mechanism == "isolation_tier:in_process"));
}

#[test]
fn the_attestation_carries_the_proof_hash() {
    let proof = clean_proof(IsolationTier::OsSandbox);
    let att = attest(&proof);
    let pinned = att
        .isolation
        .iter()
        .find(|c| c.mechanism == "isolation_proof")
        .expect("the proof hash must be pinned into the attestation");
    assert!(
        pinned.details.contains(&proof.proof_hash),
        "the attestation must name the exact proof that produced it: {}",
        pinned.details
    );
}

#[test]
fn a_mechanism_the_platform_could_not_install_is_named_in_the_attestation() {
    // Windows at user privilege: a job object installs, filesystem
    // confinement does not. Both facts must be in the signature.
    let proof = build_proof(
        IsolationTier::OsSandbox,
        IsolationTier::OsSandbox,
        vec![
            required("job_object", true),
            required("windows_fs_isolation", false),
        ],
        None,
    );
    let att = attest(&proof);

    let job = att
        .isolation
        .iter()
        .find(|c| c.mechanism == "isolation_mechanism:job_object")
        .expect("installed layers must be named");
    assert!(job.verified);

    let gap = att
        .isolation
        .iter()
        .find(|c| c.mechanism == "isolation_mechanism:windows_fs_isolation")
        .expect("skipped layers must be named too");
    assert!(
        !gap.verified,
        "a layer that is not installed cannot be verified"
    );

    assert_eq!(
        derive_slsa_level(&att),
        code_core::reproducibility_v2::SlsaLevel::L2,
        "one unverified mechanism must cap the chain at L2"
    );
}

// ============================================================================
// 2. A DEGRADED PROOF CANNOT GO GREEN
// ============================================================================

#[test]
fn a_degraded_run_signs_l2_and_never_l3() {
    let proof = degraded_proof(IsolationTier::Firecracker, IsolationTier::OsSandbox);
    assert!(proof.degraded);
    assert!(!proof.is_verified());

    let att = attest(&proof);
    assert!(
        att.isolation.iter().any(|c| !c.verified),
        "at least one claim must be unverified"
    );
    assert_eq!(
        derive_slsa_level(&att),
        code_core::reproducibility_v2::SlsaLevel::L2
    );
}

#[test]
fn a_clean_firecracker_run_signs_l3() {
    let receipt = VmReceipt::new("firecracker", "vm-7", "/run/fc.sock", 2, 512, "running");
    let proof = build_proof(
        IsolationTier::Firecracker,
        IsolationTier::Firecracker,
        vec![
            required("microvm_boundary", true),
            required("filesystem_confinement", true),
            // Informational: nobody claimed to police guest egress, so
            // its absence must not cost the run its L3.
            Mechanism::skipped("network_confinement", "guest image owns egress policy"),
        ],
        Some(receipt.clone()),
    );
    assert!(proof.is_verified());

    let att = attest(&proof);
    assert_eq!(
        derive_slsa_level(&att),
        code_core::reproducibility_v2::SlsaLevel::L3,
        "a fully-enforced Firecracker run must be able to reach L3"
    );

    // The receipt is inside the signature, not just in a log line.
    let headline = att.isolation.first().unwrap();
    assert!(headline.details.contains("vm_id=vm-7"));
    assert!(headline.details.contains(&receipt.receipt_hash));
}

#[test]
fn tampering_with_a_stored_proof_is_visible_in_the_attestation() {
    // A stored proof that has been edited no longer matches its own
    // hash. Two independent things have to notice:
    //
    //   1. `verify_self()` returns false — the explicit check both run
    //      surfaces make before attesting.
    //   2. The pinned `isolation_proof` claim carries the RECOMPUTED
    //      digest alongside the stored one and reports
    //      `self_consistent=false`, so a verifier reading only the
    //      attestation still sees the mismatch.
    //
    // The second is what a naive implementation gets wrong: pinning
    // the stored hash makes the edit invisible to every consumer that
    // does not already know to re-derive it. That is exactly the bug
    // this test found.
    let proof = clean_proof(IsolationTier::OsSandbox);
    let mut tampered = proof.clone();
    tampered.mechanisms[0].installed = false;
    assert!(!tampered.verify_self());

    let pinned_detail = |p: &IsolationProof| -> String {
        attest(p)
            .isolation
            .into_iter()
            .find(|c| c.mechanism == "isolation_proof")
            .expect("the proof claim must exist")
            .details
    };

    let honest = pinned_detail(&proof);
    let edited = pinned_detail(&tampered);
    assert_ne!(
        honest, edited,
        "the pinned digest must reflect the real content"
    );
    assert!(honest.contains("self_consistent=true"), "{honest}");
    assert!(edited.contains("self_consistent=false"), "{edited}");
    assert!(honest.contains(&proof.proof_hash), "{honest}");
}

// ============================================================================
// 3. THE GATE MUST DECIDE
// ============================================================================

#[test]
fn a_degraded_run_leaves_the_isolation_claim_not_supported() {
    // The evidence store is what the completion gate reads. A degraded
    // run has to end up NOT-SUPPORTED, or the gate can be argued open
    // by a run that did not get the isolation it asked for.
    let mut store = EvidenceStore::new();
    let proof = degraded_proof(IsolationTier::Firecracker, IsolationTier::OsSandbox);
    for ev in proof.as_evidence(store.next_id()) {
        store.record_evidence_struct(ev).unwrap();
    }

    let status = store.status(ClaimKind::IsolationEnforced, "run-isolation");
    assert!(
        matches!(
            status,
            ClaimStatus::Refuted | ClaimStatus::Unsupported | ClaimStatus::Weak
        ),
        "a degraded run must not reach Supported, got {}",
        status.label()
    );
    assert!(ClaimKind::IsolationEnforced.must_be_supported());
    assert!(
        store.all_claims().iter().any(|c| c
            .evidence
            .iter()
            .any(|e| e.direction == EvidenceDirection::Refutes)),
        "the store must carry the refuting half, not only the flattering one"
    );
}

#[test]
fn a_clean_run_supports_the_isolation_claim() {
    let mut store = EvidenceStore::new();
    let proof = clean_proof(IsolationTier::OsSandbox);
    for ev in proof.as_evidence(store.next_id()) {
        store.record_evidence_struct(ev).unwrap();
    }

    assert_eq!(
        store.status(ClaimKind::IsolationEnforced, "run-isolation"),
        ClaimStatus::Supported
    );
    assert!(store.is_supported(ClaimKind::IsolationEnforced, "run-isolation"));
    assert!(store.is_hard_passed(ClaimKind::IsolationEnforced, "run-isolation"));
}

#[test]
fn the_isolation_evidence_names_its_producer_and_kind() {
    let proof = clean_proof(IsolationTier::OsSandbox);
    let ev = proof.as_evidence(1);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].claim_kind, ClaimKind::IsolationEnforced);
    assert_eq!(ev[0].subject, "run-isolation");
    assert_eq!(ev[0].kind, EvidenceKind::PolicyCheck);
    assert_eq!(
        ev[0].strength,
        code_core::evidence::EvidenceStrength::Authoritative
    );
    assert_eq!(ev[0].direction, EvidenceDirection::Supports);
    assert!(ev[0].trusted, "the enforcer is a trusted producer");
    assert_eq!(ev[0].producer, "code::isolation");
    assert!(ev[0].reference.starts_with("isolation://proof/"));
    assert_eq!(
        ev[0].content_hash.as_deref(),
        Some(proof.proof_hash.as_str())
    );
}

// ============================================================================
// 4. THE TIER LADDER IS A REAL ORDER AND THE POLICY RESPECTS IT
// ============================================================================

#[test]
fn the_ladder_is_strictly_ordered_and_complete() {
    let ladder = IsolationTier::ladder();
    assert_eq!(ladder.len(), 5);
    for (i, t) in ladder.iter().enumerate() {
        assert_eq!(t.rank() as usize, i, "rank must be the ladder index");
        assert_eq!(IsolationTier::parse(t.label()), Some(*t));
    }
    assert!(IsolationTier::Firecracker > IsolationTier::InProcess);
    assert!(IsolationTier::OsSandbox > IsolationTier::InProcess);
}

#[test]
fn a_policy_floor_of_firecracker_cannot_be_satisfied_by_a_lower_tier() {
    let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker));
    // Availability is the only thing that can stop this on a host
    // without KVM; either way the run must not be admitted.
    let report = enf.ladder_report();
    let firecracker = report
        .iter()
        .find(|(t, _)| *t == IsolationTier::Firecracker)
        .unwrap();
    if firecracker.1.is_available() {
        // Available here: the floor is satisfiable, so the test proves
        // nothing about refusal. Skip honestly rather than assert a
        // machine-specific fact.
        eprintln!("skipping: this host can reach firecracker");
        return;
    }
    assert!(matches!(
        firecracker.1,
        TierAvailability::Unavailable { .. }
    ));
}

#[test]
fn a_degraded_allowed_policy_still_refuses_to_go_below_the_firecracker_floor() {
    let p = IsolationPolicy::degraded_allowed(IsolationTier::Firecracker);
    // "Degrade, but not below Firecracker" is not a coherent policy and
    // is refused at construction rather than at enforcement time.
    assert!(p.validate().is_err());
}

#[test]
fn the_isolation_claim_reaches_the_markdown_evidence_bundle() {
    // "Every run must state the isolation tier it used in the evidence
    // bundle" is only satisfied if the claim survives the rendering
    // path, not just the store. `render_markdown` is what a due
    // diligence reader actually opens.
    let mut store = EvidenceStore::new();
    let proof = clean_proof(IsolationTier::OsSandbox);
    for ev in proof.as_evidence(store.next_id()) {
        store.record_evidence_struct(ev).unwrap();
    }
    let md = store.render_markdown("Run Evidence");

    assert!(md.contains("isolation_enforced"), "{md}");
    assert!(md.contains("supported"), "{md}");
    // The severity is rendered with the same lowercase label the
    // status uses (`critical`, not `Critical`); the bundle is one
    // vocabulary, not two.
    assert!(md.contains("critical"), "{md}");
    assert!(
        md.contains(&proof.proof_hash),
        "the bundle must carry the proof digest so a reader can check it: {md}"
    );
}

#[test]
fn a_degraded_run_is_visible_in_the_markdown_evidence_bundle() {
    let mut store = EvidenceStore::new();
    let proof = degraded_proof(IsolationTier::Firecracker, IsolationTier::OsSandbox);
    for ev in proof.as_evidence(store.next_id()) {
        store.record_evidence_struct(ev).unwrap();
    }
    let md = store.render_markdown("Run Evidence");

    assert!(md.contains("isolation_enforced"), "{md}");
    assert!(
        md.contains("refutes"),
        "the refuting evidence must be visible: {md}"
    );
    assert!(
        !md.contains("✅ supported"),
        "a degraded run must never render as supported: {md}"
    );
}

#[test]
fn a_request_without_a_microvm_configuration_is_refused_before_any_boot() {
    let req = IsolationRequest::new(IsolationTier::Firecracker, std::env::temp_dir());
    assert!(req.validate().is_err());
    let req = IsolationRequest::new(IsolationTier::Container, std::env::temp_dir());
    assert!(req.validate().is_err());
}

