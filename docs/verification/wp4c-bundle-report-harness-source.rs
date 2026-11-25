// The BundleReport DECISION LOGIC, extracted verbatim from
// crates/core/src/credit_evidence.rs.
//
// This is the code that decides whether a bundle is GREEN. The rule the
// roadmap states is that UNVERIFIED must never go green, so the tests
// attack exactly that: every failure mode is constructed and asserted
// to produce a non-green verdict.
//
// `ChainVerifyReport` and `SettlementArtifact` are stubbed with the
// identical field sets the real ones expose to this code, because the
// real types drag in the whole reproducibility module. Nothing in
// BundleReport calls a method on either; it only reads fields.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub ok: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ChainVerifyReport {
    pub ok: bool,
    pub chain_ok: bool,
    pub total: usize,
    pub first_broken: Option<usize>,
    pub reason: Option<String>,
    pub sig_failures: Vec<(usize, VerifyReport)>,
    pub entry_reports: Vec<(usize, VerifyReport)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementArtifact {
    pub schema: u32,
    pub run_id: String,
    pub target: String,
    pub mode: String,
    pub no_charge: Option<String>,
    pub cost_micros_usd: u64,
    pub net_micros_eur: u64,
    pub markup_micros_eur: u64,
    pub gross_micros_eur: u64,
    pub fx_eur_per_usd_ppm: u64,
    pub markup_bps: u64,
    pub charged_micros: i64,
    pub released_micros: i64,
    pub balance_after_micros: i64,
    pub available_before_micros: i64,
    pub capped: bool,
    pub policy_fingerprint: String,
    pub descriptor_fingerprint: Option<String>,
    pub at_unix: i64,
}

/// One artifact that did not verify.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactFailure {
    /// Which attestation the artifact belongs to.
    pub run_id: String,
    /// The artifact's recorded name.
    pub name: String,
    /// The recorded path, exactly as written in the chain.
    pub path: String,
    /// Why it failed, in one line fit to print.
    pub reason: String,
}

/// The outcome of verifying one bundle.
#[derive(Debug, Clone)]
pub struct BundleReport {
    /// Link and signature verdict from the chain's own verification.
    pub chain: ChainVerifyReport,
    /// Artifacts whose recorded digest was re-derived from disk.
    pub artifacts_checked: usize,
    /// Artifacts that did not verify.
    pub artifact_failures: Vec<ArtifactFailure>,
    /// Credit settlements read back out of the bundle.
    pub settlements: Vec<SettlementArtifact>,
    /// Settlement artifacts whose content could not be read back.
    pub settlement_failures: Vec<ArtifactFailure>,
}

impl BundleReport {
    /// Whether the bundle fully verified.
    ///
    /// Every term is required. A bundle with one bad artifact is not
    /// "mostly fine" — it is unverified, and the only honest verdict for
    /// an unverified bundle is failure.
    pub fn ok(&self) -> bool {
        self.chain.ok && self.artifact_failures.is_empty() && self.settlement_failures.is_empty()
    }

    /// Total credits charged across every settlement in the bundle.
    pub fn total_charged_micros(&self) -> i64 {
        self.settlements
            .iter()
            .fold(0i64, |a, s| a.saturating_add(s.charged_micros))
    }

    /// Total credits released back across every settlement.
    pub fn total_released_micros(&self) -> i64 {
        self.settlements
            .iter()
            .fold(0i64, |a, s| a.saturating_add(s.released_micros))
    }

    /// One-line-per-finding render for a terminal.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "bundle verify: {} - {} attestation(s), {} artifact(s) re-hashed, {} settlement(s)\n",
            if self.ok() { "OK" } else { "FAIL" },
            self.chain.total,
            self.artifacts_checked,
            self.settlements.len(),
        ));
        if !self.chain.chain_ok {
            out.push_str(&format!(
                "  CHAIN BROKEN at index {:?}: {}\n",
                self.chain.first_broken,
                self.chain.reason.as_deref().unwrap_or("no reason recorded")
            ));
        }
        if !self.chain.sig_failures.is_empty() {
            out.push_str(&format!(
                "  {} signature(s) failed\n",
                self.chain.sig_failures.len()
            ));
        }
        for f in self.artifact_failures.iter().chain(self.settlement_failures.iter()) {
            out.push_str(&format!(
                "  ARTIFACT {} ({}) at {}: {}\n",
                f.name, f.run_id, f.path, f.reason
            ));
        }
        for s in &self.settlements {
            out.push_str(&format!(
                "  charge {} charged={} released={} balance={}{}\n",
                s.run_id,
                s.charged_micros,
                s.released_micros,
                s.balance_after_micros,
                match s.no_charge.as_deref() {
                    Some(reason) => format!("  [{reason}]"),
                    None => String::new(),
                }
            ));
        }
        out.push_str(&format!(
            "  totals: charged={} released={}\n",
            self.total_charged_micros(),
            self.total_released_micros()
        ));
        out
    }
}




// ---- the tests -----------------------------------------------------

fn good_chain() -> ChainVerifyReport {
    ChainVerifyReport {
        ok: true,
        chain_ok: true,
        total: 2,
        first_broken: None,
        reason: None,
        sig_failures: Vec::new(),
        entry_reports: Vec::new(),
    }
}

fn charge(run_id: &str, charged: i64, released: i64) -> SettlementArtifact {
    SettlementArtifact {
        schema: 1,
        run_id: run_id.into(),
        target: "openai/gpt-5.6".into(),
        mode: "enforce".into(),
        no_charge: None,
        cost_micros_usd: 1_000_000,
        net_micros_eur: 900_000,
        markup_micros_eur: 180_000,
        gross_micros_eur: 1_080_000,
        fx_eur_per_usd_ppm: 900_000,
        markup_bps: 2_000,
        charged_micros: charged,
        released_micros: released,
        balance_after_micros: 5_000_000,
        available_before_micros: 10_000_000,
        capped: false,
        policy_fingerprint: "abc".into(),
        descriptor_fingerprint: None,
        at_unix: 1,
    }
}

fn fail(run: &str, reason: &str) -> ArtifactFailure {
    ArtifactFailure {
        run_id: run.into(),
        name: "credit_settlement".into(),
        path: "x.json".into(),
        reason: reason.into(),
    }
}

#[test]
fn a_clean_bundle_is_green() {
    let r = BundleReport {
        chain: good_chain(),
        artifacts_checked: 1,
        artifact_failures: vec![],
        settlements: vec![charge("run-a", 1_080_000, 4_320_000)],
        settlement_failures: vec![],
    };
    assert!(r.ok(), "a clean bundle must verify: {}", r.render());
}

#[test]
fn one_bad_artifact_is_not_green() {
    let r = BundleReport {
        chain: good_chain(),
        artifacts_checked: 0,
        artifact_failures: vec![fail("run-a", "digest mismatch")],
        settlements: vec![],
        settlement_failures: vec![],
    };
    assert!(!r.ok(), "a bundle with one bad artifact must not verify");
    assert!(r.render().contains("FAIL"), "{}", r.render());
}

#[test]
fn one_unreadable_settlement_is_not_green() {
    let r = BundleReport {
        chain: good_chain(),
        artifacts_checked: 1,
        artifact_failures: vec![],
        settlements: vec![],
        settlement_failures: vec![fail("run-a", "unparseable")],
    };
    assert!(!r.ok(), "a settlement that could not be read must not verify");
}

#[test]
fn a_broken_chain_is_not_green_even_with_no_failures() {
    let mut chain = good_chain();
    chain.ok = false;
    chain.chain_ok = false;
    chain.first_broken = Some(1);
    chain.reason = Some("chain break at index 1".into());
    let r = BundleReport {
        chain,
        artifacts_checked: 1,
        artifact_failures: vec![],
        settlements: vec![charge("run-a", 1, 0)],
        settlement_failures: vec![],
    };
    assert!(!r.ok(), "a broken chain must not verify");
    let out = r.render();
    assert!(out.contains("CHAIN BROKEN"), "{out}");
}

#[test]
fn a_failed_signature_is_not_green_even_when_the_chain_links() {
    // The chain can be internally perfect and still unsigned-dishonest.
    let mut chain = good_chain();
    chain.ok = false;
    chain.chain_ok = true;
    chain.sig_failures = vec![(1, VerifyReport { ok: false })];
    let r = BundleReport {
        chain,
        artifacts_checked: 1,
        artifact_failures: vec![],
        settlements: vec![],
        settlement_failures: vec![],
    };
    assert!(!r.ok(), "a bad signature must not verify");
    assert!(r.render().contains("signature"), "{}", r.render());
}

#[test]
fn totals_are_the_sum_of_every_settlement() {
    let r = BundleReport {
        chain: good_chain(),
        artifacts_checked: 2,
        artifact_failures: vec![],
        settlements: vec![charge("run-a", 1_080_000, 4_320_000), charge("run-b", 500, 250)],
        settlement_failures: vec![],
    };
    assert_eq!(r.total_charged_micros(), 1_080_500);
    assert_eq!(r.total_released_micros(), 4_320_250);
}

#[test]
fn totals_saturate_instead_of_overflowing() {
    // Two settlements at i64::MAX must not wrap into a negative total,
    // which would be a refund presented as a charge.
    let r = BundleReport {
        chain: good_chain(),
        artifacts_checked: 2,
        artifact_failures: vec![],
        settlements: vec![charge("run-a", i64::MAX, 0), charge("run-b", i64::MAX, 0)],
        settlement_failures: vec![],
    };
    assert_eq!(r.total_charged_micros(), i64::MAX);
}

#[test]
fn a_failing_render_never_prints_a_green_banner() {
    let r = BundleReport {
        chain: good_chain(),
        artifacts_checked: 0,
        artifact_failures: vec![fail("run-a", "unreadable")],
        settlements: vec![],
        settlement_failures: vec![],
    };
    let out = r.render();
    assert!(out.starts_with("bundle verify: FAIL"), "{out}");
    assert!(!out.contains("bundle verify: OK"), "{out}");
}

#[test]
fn an_uncharged_run_renders_its_reason_rather_than_nothing() {
    let mut s = charge("run-free", 0, 0);
    s.no_charge = Some("local_inference".into());
    let r = BundleReport {
        chain: good_chain(),
        artifacts_checked: 1,
        artifact_failures: vec![],
        settlements: vec![s],
        settlement_failures: vec![],
    };
    assert!(r.ok(), "a verified zero charge is still verified");
    assert_eq!(r.total_charged_micros(), 0);
    let out = r.render();
    assert!(out.contains("local_inference"), "{out}");
}
