// GLUE HARNESS — the artifact-walking half of `verify_bundle`, tested
// against a stubbed attestation chain.
//
// `verify_bundle` and `resolve_within` below are extracted VERBATIM from
// crates/core/src/credit_evidence.rs. Everything around them is a stub
// carrying the same field set and the same method signatures the real
// code touches, because the real types drag in the whole
// reproducibility module (and, currently, ~130 unrelated compile
// errors in this workspace).
//
// What this proves: the part of verification that is MINE — loading the
// chain document, walking every attestation, resolving each artifact
// path, re-hashing the bytes, comparing against the recorded digest and
// size, parsing settlements, and collecting every failure instead of
// bailing at the first one.
//
// What this does not prove: that the real `AttestationChain::load_async`
// parses the same JSON, or that the real `chain.verify` computes the
// signature verdict. Those are the real module's tests' job.

#![allow(dead_code)]

use anyhow::{anyhow, Context, Result};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Stubs: identical field sets and signatures to the real types, for the
// fields/methods `verify_bundle` actually touches.
// ---------------------------------------------------------------------------

pub mod metering {
    use serde::{Deserialize, Serialize};

    /// Mirrors `metering::SETTLEMENT_ARTIFACT`.
    pub const SETTLEMENT_ARTIFACT: &str = "credit_settlement";

    /// Mirrors the real `SettlementArtifact`'s money fields.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct SettlementArtifact {
        pub schema: u32,
        pub run_id: String,
        pub charged_micros: i64,
        pub released_micros: i64,
        pub balance_after_micros: i64,
        pub available_before_micros: i64,
        pub capped: bool,
        pub policy_fingerprint: String,
        pub descriptor_fingerprint: Option<String>,
        pub no_charge: Option<String>,
        pub at_unix: i64,
    }
}

pub mod reproducibility_v2 {
    use anyhow::{anyhow, Context, Result};
    use serde::{Deserialize, Serialize};
    use std::path::Path;

    /// Mirrors `Artifact`'s five fields verbatim.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Artifact {
        pub name: String,
        pub path: Option<String>,
        pub digest: String,
        pub size_bytes: u64,
        pub media_type: Option<String>,
    }

    impl Artifact {
        /// Same construction as the real one: hash, discard the bytes.
        pub fn from_bytes(name: impl Into<String>, bytes: &[u8]) -> Self {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(bytes);
            Self {
                name: name.into(),
                path: None,
                digest: hex::encode(h.finalize()),
                size_bytes: bytes.len() as u64,
                media_type: None,
            }
        }
        pub fn with_path(mut self, p: impl Into<String>) -> Self {
            self.path = Some(p.into());
            self
        }
        pub fn with_size(mut self, n: u64) -> Self {
            self.size_bytes = n;
            self
        }
        pub fn with_media_type(mut self, m: impl Into<String>) -> Self {
            self.media_type = Some(m.into());
            self
        }
    }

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

    /// Stand-in for the ed25519 verifying key: the glue only passes the
    /// slice through, it never inspects it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VerifyingKey(pub [u8; 32]);

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct RunAttestation {
        pub run_id: String,
        #[serde(default)]
        pub artifacts: Vec<Artifact>,
    }

    /// Mirrors the three methods `verify_bundle` calls.
    #[derive(Debug, Clone, Serialize, Deserialize, Default)]
    pub struct AttestationChain {
        #[serde(default)]
        pub attestations: Vec<RunAttestation>,
    }

    impl AttestationChain {
        pub async fn load_async(path: &Path) -> Result<Option<Self>> {
            match tokio::fs::read_to_string(path).await {
                Ok(raw) => serde_json::from_str(&raw)
                    .map(Some)
                    .map_err(|e| anyhow!("parse {}: {e}", path.display())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
            }
        }
        pub fn attestations(&self) -> &[RunAttestation] {
            &self.attestations
        }
        /// The harness cannot check signatures, so it reports the link
        /// structure only. Tests that need a red chain set `chain_ok`
        /// through `BundleReport` directly.
        pub fn verify(&self, _trusted: &[VerifyingKey]) -> ChainVerifyReport {
            ChainVerifyReport {
                ok: true,
                chain_ok: true,
                total: self.attestations.len(),
                first_broken: None,
                reason: None,
                sig_failures: Vec::new(),
                entry_reports: Vec::new(),
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum RunStatus {
        Completed,
        Failed,
        Paused,
        RolledBack,
    }
}

use crate::metering::SettlementArtifact;
use crate::reproducibility_v2::{Artifact, AttestationChain, ChainVerifyReport, VerifyingKey};

// ---------------------------------------------------------------------------
// EXTRACTED VERBATIM: ArtifactFailure + BundleReport + resolve_within +
// verify_bundle
// ---------------------------------------------------------------------------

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

/// Resolve an artifact path against the bundle, refusing to escape it.
///
/// Returns the REASON as a `String` rather than an `anyhow::Error`: the
/// only caller renders it straight into an [`ArtifactFailure`], and a
/// plain message keeps that a format rather than a re-wrapping.
fn resolve_within(dir: &Path, recorded: &str) -> std::result::Result<PathBuf, String> {
    let candidate = Path::new(recorded);
    // Lexical rejection first. This is the check that does the real
    // work and it never depends on the filesystem: an absolute path, a
    // drive prefix, a root, or a `..` component is refused on sight.
    if candidate.is_absolute() {
        return Err(format!("path is absolute: {recorded}"));
    }
    for component in candidate.components() {
        match component {
            Component::ParentDir => {
                return Err(format!("path escapes the bundle: {recorded}"))
            }
            Component::Prefix(_) | Component::RootDir => {
                return Err(format!("path is not relative: {recorded}"))
            }
            _ => {}
        }
    }

    let joined = dir.join(candidate);

    // Symlink escape check, which DOES need the filesystem and so is
    // best-effort by nature. It runs only when the target exists; if it
    // does not, the caller will fail on the read with a better message,
    // and refusing here would reject a perfectly ordinary path whose
    // intermediate directory has not been created yet.
    if joined.exists() {
        let root = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        let real = joined
            .canonicalize()
            .map_err(|e| format!("cannot resolve {}: {e}", joined.display()))?;
        if !real.starts_with(&root) {
            return Err(format!("path escapes the bundle: {recorded}"));
        }
    }
    Ok(joined)
}

/// Verify a bundle directory.
///
/// `trusted` may be empty, in which case link integrity and artifact
/// digests are still checked and the signature verdict is simply "no keys
/// supplied". A caller that needs a signed verdict — a CI gate, or the
/// CLI — must supply keys and refuse otherwise, so that an unverified
/// bundle can never be reported as verified.
pub async fn verify_bundle(dir: &Path, trusted: &[VerifyingKey]) -> Result<BundleReport> {
    let chain_path = dir.join("attestation-chain.json");
    let chain = AttestationChain::load_async(&chain_path)
        .await
        .with_context(|| format!("read {}", chain_path.display()))?
        .ok_or_else(|| anyhow!("no attestation chain at {}", chain_path.display()))?;

    let chain_report = chain.verify(trusted);

    use sha2::{Digest, Sha256};
    let mut artifacts_checked = 0usize;
    let mut artifact_failures = Vec::new();
    let mut settlements = Vec::new();
    let mut settlement_failures = Vec::new();

    for att in chain.attestations() {
        for artifact in &att.artifacts {
            // Only artifacts that name a file can be re-checked. The
            // `credit_policy` fingerprint deliberately names none: it
            // commits to a short string, and the value travels in the
            // settlement artifact.
            let Some(recorded) = artifact.path.as_deref() else {
                continue;
            };

            let fail = |reason: String| ArtifactFailure {
                run_id: att.run_id.clone(),
                name: artifact.name.clone(),
                path: recorded.to_string(),
                reason,
            };

            let path = match resolve_within(dir, recorded) {
                Ok(p) => p,
                Err(reason) => {
                    artifact_failures.push(fail(reason));
                    continue;
                }
            };

            let bytes = match tokio::fs::read(&path).await {
                Ok(b) => b,
                Err(e) => {
                    artifact_failures.push(fail(format!("unreadable: {e}")));
                    continue;
                }
            };

            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let digest = hex::encode(hasher.finalize());
            if digest != artifact.digest {
                artifact_failures.push(fail(format!(
                    "digest mismatch: file hashes to {} but the attestation records {}",
                    &digest[..16.min(digest.len())],
                    &artifact.digest[..16.min(artifact.digest.len())]
                )));
                continue;
            }
            if artifact.size_bytes != bytes.len() as u64 {
                artifact_failures.push(fail(format!(
                    "size mismatch: file is {} byte(s), the attestation records {}",
                    bytes.len(),
                    artifact.size_bytes
                )));
                continue;
            }
            artifacts_checked += 1;

            if artifact.name == metering::SETTLEMENT_ARTIFACT {
                match serde_json::from_slice::<SettlementArtifact>(&bytes) {
                    Ok(s) => settlements.push(s),
                    Err(e) => settlement_failures.push(fail(format!("unparseable: {e}"))),
                }
            }
        }
    }

    // Canonical order, so two verifications of one bundle agree.
    settlements.sort_by(|a, b| a.run_id.cmp(&b.run_id));

    Ok(BundleReport {
        chain: chain_report,
        artifacts_checked,
        artifact_failures,
        settlements,
        settlement_failures,
    })
}
#[cfg(test)]
mod tests;
