// Tests for the extracted glue. Each one names the failure it catches.

use super::*;
use reproducibility_v2::RunAttestation;

fn chain_doc(attestations: Vec<RunAttestation>) -> String {
    serde_json::to_string_pretty(&AttestationChain { attestations }).expect("doc")
}

async fn write_bundle(dir: &Path, files: &[(&str, &str)], atts: Vec<RunAttestation>) {
    tokio::fs::create_dir_all(dir).await.expect("dir");
    for (name, body) in files {
        tokio::fs::write(dir.join(name), body).await.expect("file");
    }
    tokio::fs::write(dir.join("attestation-chain.json"), chain_doc(atts))
        .await
        .expect("chain");
}

/// An attestation carrying one artifact that points at `name`.
fn att_with(run_id: &str, name: &str, body: &str) -> RunAttestation {
    RunAttestation {
        run_id: run_id.into(),
        artifacts: vec![Artifact::from_bytes(metering::SETTLEMENT_ARTIFACT, body.as_bytes())
            .with_path(name)
            .with_media_type("application/json")],
    }
}

fn settlement_json(run_id: &str, charged: i64) -> String {
    serde_json::json!({
        "schema": 1,
        "run_id": run_id,
        "charged_micros": charged,
        "released_micros": 0,
        "balance_after_micros": 100,
        "available_before_micros": 200,
        "capped": false,
        "policy_fingerprint": "fp",
        "descriptor_fingerprint": null,
        "no_charge": null,
        "at_unix": 1,
    })
    .to_string()
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().expect("tmp")
}

#[tokio::test]
async fn a_matching_bundle_re_hashes_the_artifact_and_reads_the_charge() {
    let d = tmp();
    let body = settlement_json("run-a", 1_080_000);
    write_bundle(
        d.path(),
        &[("run-a-credit_settlement.json", body.as_str())],
        vec![att_with("settlement-run-a", "run-a-credit_settlement.json", &body)],
    )
    .await;

    let r = verify_bundle(d.path(), &[]).await.expect("verifies");
    assert_eq!(r.artifacts_checked, 1, "the artifact was re-hashed");
    assert_eq!(r.settlements.len(), 1);
    assert_eq!(r.settlements[0].charged_micros, 1_080_000);
    assert_eq!(r.total_charged_micros(), 1_080_000);
    assert!(r.artifact_failures.is_empty(), "{:?}", r.artifact_failures);
}

#[tokio::test]
async fn an_edited_settlement_is_caught_by_the_digest_check() {
    // THE property: change the number on disk, the bundle stops verifying.
    let d = tmp();
    let honest = settlement_json("run-a", 1_080_000);
    let forged = settlement_json("run-a", 1);
    write_bundle(
        d.path(),
        &[("run-a-credit_settlement.json", forged.as_str())],
        vec![att_with("settlement-run-a", "run-a-credit_settlement.json", &honest)],
    )
    .await;

    let r = verify_bundle(d.path(), &[]).await.expect("verifies");
    assert!(!r.ok(), "a forged charge must not verify");
    assert!(
        r.artifact_failures[0].reason.contains("digest mismatch"),
        "got: {}",
        r.artifact_failures[0].reason
    );
    assert!(r.settlements.is_empty(), "the charge must not be reported");
    assert_eq!(r.total_charged_micros(), 0);
}

#[tokio::test]
async fn a_deleted_artifact_is_a_failure_not_a_skip() {
    let d = tmp();
    let body = settlement_json("run-a", 5);
    write_bundle(
        d.path(),
        &[], // no settlement file on disk
        vec![att_with("settlement-run-a", "run-a-credit_settlement.json", &body)],
    )
    .await;

    let r = verify_bundle(d.path(), &[]).await.expect("verifies");
    assert!(!r.ok());
    assert_eq!(r.artifact_failures.len(), 1);
    assert!(
        r.artifact_failures[0].reason.contains("unreadable"),
        "got: {}",
        r.artifact_failures[0].reason
    );
    assert_eq!(r.artifacts_checked, 0);
}

#[tokio::test]
async fn a_settlement_that_is_not_json_is_reported_as_unparseable() {
    // The bytes match the recorded digest, so the digest check PASSES —
    // the settlement still has to be readable, or a charge is a number
    // nobody can see.
    let d = tmp();
    let body = "this is not a settlement".to_string();
    write_bundle(
        d.path(),
        &[("run-a-credit_settlement.json", body.as_str())],
        vec![att_with("settlement-run-a", "run-a-credit_settlement.json", &body)],
    )
    .await;

    let r = verify_bundle(d.path(), &[]).await.expect("verifies");
    assert_eq!(r.artifacts_checked, 1, "the digest did match");
    assert_eq!(r.settlement_failures.len(), 1, "but it is not a settlement");
    assert!(
        r.settlement_failures[0].reason.contains("unparseable"),
        "got: {}",
        r.settlement_failures[0].reason
    );
    assert!(!r.ok());
}

#[tokio::test]
async fn a_chain_pointing_outside_the_bundle_cannot_read_the_file() {
    // A chain is attacker-supplied. A planted file outside the bundle
    // must never be read, and must never appear as a verified artifact.
    let base = std::env::temp_dir().join("glue-harness-escape");
    let bundle = base.join("bundle");
    tokio::fs::create_dir_all(&bundle).await.expect("dirs");
    let secret = settlement_json("stolen", 999_999_999);
    tokio::fs::write(base.join("secret.json"), secret.as_str())
        .await
        .expect("plant");

    // The digest is CORRECT for the outside file — so only the
    // containment guard can stop this one.
    let att = att_with("settlement-x", "../secret.json", &secret);
    tokio::fs::write(bundle.join("attestation-chain.json"), chain_doc(vec![att]))
        .await
        .expect("chain");

    let r = verify_bundle(&bundle, &[]).await.expect("verifies");
    assert!(!r.ok(), "a bundle reaching outside itself must not verify");
    assert_eq!(r.settlements.len(), 0, "the planted charge must not appear");
    assert!(
        r.artifact_failures
            .iter()
            .any(|f| f.reason.contains("escapes the bundle")),
        "expected an escape refusal, got {:?}",
        r.artifact_failures
    );
    let _ = tokio::fs::remove_dir_all(&base).await;
}

#[tokio::test]
async fn every_bad_artifact_is_collected_not_just_the_first() {
    // A verifier that stops at the first failure reports one problem and
    // hides the rest. All of them must surface in one pass.
    let d = tmp();
    let a = settlement_json("run-a", 1);
    let b = settlement_json("run-b", 2);
    // Neither file exists -> two independent failures.
    write_bundle(
        d.path(),
        &[],
        vec![
            att_with("settlement-run-a", "a.json", &a),
            att_with("settlement-run-b", "b.json", &b),
        ],
    )
    .await;

    let r = verify_bundle(d.path(), &[]).await.expect("verifies");
    assert_eq!(r.artifact_failures.len(), 2, "both must be reported");
    assert!(!r.ok());
}

#[tokio::test]
async fn artifacts_without_a_path_are_skipped_silently_and_that_is_correct() {
    // `credit_policy` names no file — it commits to a short string and
    // the value travels inside the settlement. Skipping it is right; the
    // failure mode to avoid is reporting a phantom failure for it.
    let d = tmp();
    let body = settlement_json("run-a", 42);
    let mut att = att_with("settlement-run-a", "run-a-credit_settlement.json", &body);
    att.artifacts
        .push(Artifact::from_bytes("credit_policy", b"fingerprint-bytes"));
    write_bundle(
        d.path(),
        &[("run-a-credit_settlement.json", body.as_str())],
        vec![att],
    )
    .await;

    let r = verify_bundle(d.path(), &[]).await.expect("verifies");
    assert!(r.ok(), "the path-less artifact must not fail it: {}", r.render());
    assert_eq!(r.settlements.len(), 1);
    // Exactly ONE artifact was re-hashed: the settlement. The policy
    // fingerprint was not treated as a missing file.
    assert_eq!(r.artifacts_checked, 1);
    assert!(r.artifact_failures.is_empty(), "{:?}", r.artifact_failures);
}

#[tokio::test]
async fn settlements_are_returned_in_a_stable_order() {
    // Two runs written b-then-a must still verify in a-then-b order, so
    // a diff between two verifications of one bundle is empty.
    let d = tmp();
    let a = settlement_json("run-a", 10);
    let b = settlement_json("run-b", 20);
    write_bundle(
        d.path(),
        &[
            ("a.json", a.as_str()),
            ("b.json", b.as_str()),
        ],
        vec![att_with("settlement-run-b", "b.json", &b), att_with("settlement-run-a", "a.json", &a)],
    )
    .await;

    let r = verify_bundle(d.path(), &[]).await.expect("verifies");
    let ids: Vec<&str> = r.settlements.iter().map(|s| s.run_id.as_str()).collect();
    assert_eq!(ids, vec!["run-a", "run-b"]);
}

#[tokio::test]
async fn a_directory_with_no_chain_is_an_error_not_a_pass() {
    let d = tmp();
    assert!(
        verify_bundle(d.path(), &[]).await.is_err(),
        "an empty directory must not verify as anything"
    );
}

#[tokio::test]
async fn a_size_that_disagrees_with_the_digest_is_still_a_failure() {
    // Defence in depth: if a future hash change ever collided, the size
    // is the second, independent check.
    let d = tmp();
    let body = settlement_json("run-a", 7);
    let mut att = att_with("settlement-run-a", "a.json", &body);
    att.artifacts[0].size_bytes += 1; // lie about the size only
    tokio::fs::write(d.path().join("a.json"), body.as_str())
        .await
        .expect("file");
    tokio::fs::write(d.path().join("attestation-chain.json"), chain_doc(vec![att]))
        .await
        .expect("chain");

    let r = verify_bundle(d.path(), &[]).await.expect("verifies");
    assert!(!r.ok());
    assert!(
        r.artifact_failures[0].reason.contains("size mismatch"),
        "got: {}",
        r.artifact_failures[0].reason
    );
}