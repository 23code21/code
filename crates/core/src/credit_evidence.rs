// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// CREDIT EVIDENCE — the on-disk bundle that makes a charge checkable
// ============================================================================
//
// WHY THIS MODULE EXISTS
//
// `metering::Settlement` is produced by `MeterLease::settle` and carries
// everything needed to recompute a charge: the quote inputs, the rate,
// the policy fingerprint, and the balance read back from the ledger.
// That is a promise, and until this module existed nothing discharged
// it. Both run surfaces took the settlement, printed one line of it, and
// dropped the value — so a customer disputing a charge had terminal
// scrollback and no record.
//
// This module owns the storage contract for that record, and it lives
// here rather than in a surface crate for two reasons:
//
//   1. ONE IMPLEMENTATION. The CLI and the desktop shell both meter runs.
//      A layout defined per-surface is a layout that will diverge, and a
//      bundle that two surfaces write differently is not a bundle any
//      verifier can rely on.
//   2. IT IS TESTABLE WHERE IT MATTERS. The money contract is in
//      `metering`; the artifact that commits to it belongs beside it,
//      under the same tests.
//
// ============================================================================
// WHY TWO FILES AND NOT ONE
// ============================================================================
//
// `reproducibility_v2::Artifact` stores a DIGEST, not content:
//
//     pub struct Artifact {
//         pub name: String,
//         pub path: Option<String>,
//         pub digest: String,
//         pub size_bytes: u64,
//         pub media_type: Option<String>,
//     }
//
// `Artifact::from_bytes` SHA-256s the bytes and discards them. An
// artifact carrying only a settlement's hash would prove the charge has
// not been ALTERED while telling a verifier nothing about what was
// CHARGED — and a credit dispute is precisely the case where the amount
// has to be readable by someone who does not trust this process.
//
// So the content is written as a file, and the attestation references it
// by name, path, digest and size. The signature commits to the bytes;
// the file supplies them. `record` recomputes nothing and trusts
// nothing: the digest it writes is computed from the bytes it just
// wrote.
//
// ============================================================================
// THE CHAINING, STATED PRECISELY
// ============================================================================
//
// The settlement attestation's `prev_attestation_hash` is the RUN
// attestation's hash, so the charge cannot be removed without changing
// the chain head.
//
// What that does and does not buy is worth stating exactly, because the
// stronger version of the claim is false:
//
//   * It DOES buy: a verifier who holds a head hash cannot later be
//     handed a chain with the settlement removed and be told nothing is
//     owed. The heads differ, and the difference is checkable.
//
//   * It does NOT buy: infallible truncation detection. A chain with its
//     last attestation deleted is still INTERNALLY consistent —
//     `validate_links()` returns `None` for it, because every surviving
//     link still agrees. Detecting that requires an external anchor for
//     the head, which this module does not provide and does not claim.
//
// The settlement attestation uses `run_id = "settlement-<run>"` rather
// than the run's own id, so `AttestationChain::get(run_id)` keeps
// returning the RUN. A settlement that shadowed the run's record would
// make the chain harder to audit, not easier.
//
// ============================================================================
// UNCHARGED RUNS ARE EVIDENCED TOO
// ============================================================================
//
// "We did not charge you, and here is why" is a claim, and silence is
// not a record of it. A free-tier run produces the same file with
// `charged_micros: 0` and `no_charge` naming the reason. A surface that
// wrote evidence only when money moved would be a surface whose silence
// is ambiguous.
//
// ============================================================================

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

// `RefusalReason` and the evidence records below are written to the
// ledger and read back by the CLI's verifier, so they must serialize
// with the stable snake_case names the on-disk records already use. The
// derive attributes ride on the types themselves.
use crate::metering::{self, Settlement, SettlementArtifact};
use crate::reproducibility_v2::{
    Artifact, AttestationBuilder, AttestationChain, ChainVerifyReport, RunStatus, VerifyingKey,
};

/// File name of the chain document inside a bundle directory.
pub const CHAIN_FILE: &str = "attestation-chain.json";

/// Suffix of the per-run settlement document.
pub const SETTLEMENT_SUFFIX: &str = "-credit_settlement.json";

/// Media type recorded for the settlement document.
const SETTLEMENT_MEDIA_TYPE: &str = "application/json";

/// Upper bound on the sanitised run-id portion of a filename.
const MAX_STEM_BYTES: usize = 64;

/// What the settlement attestation says about the run it charges for.
///
/// Passed explicitly rather than read out of the agent or the machine:
/// the bundle must record what the run actually WAS, not whatever a
/// live object happens to hold when the run finishes.
#[derive(Debug, Clone)]
pub struct CreditContext<'a> {
    /// The run's id, as the meter saw it.
    pub run_id: &'a str,
    /// The task id the attestation is filed under.
    pub task_id: &'a str,
    /// The goal, for the human reading the bundle later.
    pub goal: &'a str,
    /// Provider label.
    pub provider: &'a str,
    /// Model label.
    pub model: &'a str,
    /// Who built the run, e.g. `milo` or `milo-desktop`.
    pub builder: &'a str,
    /// Builder version.
    pub builder_version: &'a str,
}

/// Reduce a run id to a safe single path segment.
///
/// This is a PATH-TRAVERSAL guard, not tidiness. The run id reaches a
/// filename from configuration and environment; an id containing a
/// separator or `..` would write outside the bundle directory the
/// attestation describes, turning a credential-free audit artifact into
/// an arbitrary-write primitive.
///
/// Everything outside `[A-Za-z0-9_-]` becomes `_`. `.`, `..` and empty
/// results are refused outright, because a name that survives
/// sanitising to nothing must still be a usable, non-traversing one.
pub fn evidence_file_stem(run_id: &str) -> String {
    let mut out = String::with_capacity(run_id.len().min(MAX_STEM_BYTES));
    for ch in run_id.chars() {
        if out.len() >= MAX_STEM_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "run".to_string();
    }
    trimmed.to_string()
}

/// The bundle file name for a run's settlement.
pub fn settlement_file_name(run_id: &str) -> String {
    format!("{}{SETTLEMENT_SUFFIX}", evidence_file_stem(run_id))
}

/// Write `bytes` to `path` through a temp file and a rename.
///
/// A torn write would leave a file whose SHA-256 does not match the
/// digest the attestation recorded, so verification would fail — the
/// right direction, but it fails a run that actually succeeded. The
/// rename makes that unreachable on the normal path, and leaves the
/// digest mismatch as the detector for the abnormal one.
async fn write_evidence_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| anyhow!("creating the evidence directory: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    tokio::fs::write(&tmp, bytes)
        .await
        .map_err(|e| anyhow!("writing {}: {e}", tmp.display()))?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|e| anyhow!("publishing {} -> {}: {e}", tmp.display(), path.display()))
}

/// Process-wide lock for the evidence bundle's read-modify-write cycle.
///
/// The bundle chain is loaded, extended and saved. Without a lock, two
/// runs in the same process — the desktop runs many — could both load
/// the same chain, both append, and the second save would silently
/// drop the first one's charge. The ledger's own mutation lock guards
/// the same shape of cycle for the same reason; this one follows it.
///
/// It is a PROCESS lock, not a machine lock: two `milo` processes
/// writing one bundle at the same moment can still lose one entry.
/// That is the same limitation the billing ledger has, and it is
/// stated here rather than assumed away.
fn bundle_mutation_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Load the bundle's OWN chain, so that a new record EXTENDS the
/// history instead of replacing it.
///
/// The bundle chain is the credit history. A writer that overwrites it
/// with a chain of its own making does not record a history, it
/// records only the last run — and the earlier charges become files on
/// disk that no chain covers, so no verifier and no `credits history`
/// ever sees them again. The first charge of a session is the one that
/// disappears, which is the worst possible way to lose a charge.
///
/// An unreadable or corrupt chain file is an ERROR, never an empty
/// chain: overwriting a chain we could not read would destroy the
/// record of every charge that came before it, quietly, in the name
/// of writing the next one.
///
/// Callers that are about to append should prefer
/// [`record_settlement_in_bundle`] / [`record_refusal_in_bundle`],
/// which do the load-append-save cycle under a lock.
pub async fn load_bundle_chain(dir: &Path) -> Result<AttestationChain> {
    let path = dir.join(CHAIN_FILE);
    match AttestationChain::load_async(&path).await {
        Ok(Some(chain)) => Ok(chain),
        Ok(None) => Ok(AttestationChain::new()),
        Err(e) => Err(anyhow!(
            "the evidence chain at {} could not be read: {e}",
            path.display()
        )),
    }
}

/// Record a settlement into the bundle, extending the bundle's OWN
/// chain under a lock.
///
/// This is the entry point every surface should use. It does the whole
/// cycle — load, check, append, save — while holding the bundle lock,
/// so a second run in the same process cannot lose the first one's
/// charge. The chain-taking [`record_signed`] stays available for
/// callers that manage a chain of their own.
pub async fn record_settlement_in_bundle(
    dir: &Path,
    ctx: &CreditContext<'_>,
    settlement: &Settlement,
    signer: Option<&crate::reproducibility_v2::SigningKey>,
) -> Result<PathBuf> {
    let _guard = bundle_mutation_lock().lock().await;
    // The cross-process half of the lock. The mutex above serialises
    // this process; a `milo` run and the desktop app - or two `milo`
    // runs - share one bundle directory, and without this the second
    // writer's save would drop the first writer's charge. Measured, not
    // assumed: see the concurrency script in docs/verification.
    let _file_guard =
        crate::file_lock::FileLock::acquire(&crate::file_lock::lock_path(dir, "attestation-chain"))
            .await?;
    // Loaded INSIDE the lock: a chain loaded before it would be the
    // state the other writer is about to replace.
    let mut chain = load_bundle_chain(dir).await?;
    record_signed(&mut chain, dir, ctx, settlement, signer).await
}

/// Record a refusal into the bundle, extending the bundle's OWN chain
/// under a lock. The refusal counterpart of
/// [`record_settlement_in_bundle`].
pub async fn record_refusal_in_bundle(
    dir: &Path,
    ctx: &CreditContext<'_>,
    reason: RefusalReason,
    detail: impl Into<String>,
    available_before_micros: Option<i64>,
    required_micros: Option<i64>,
    signer: Option<&crate::reproducibility_v2::SigningKey>,
) -> Result<PathBuf> {
    let _guard = bundle_mutation_lock().lock().await;
    // The cross-process half of the lock - see
    // `record_settlement_in_bundle` for why it exists.
    let _file_guard =
        crate::file_lock::FileLock::acquire(&crate::file_lock::lock_path(dir, "attestation-chain"))
            .await?;
    let mut chain = load_bundle_chain(dir).await?;
    record_refusal_signed(
        &mut chain,
        dir,
        ctx,
        reason,
        detail,
        available_before_micros,
        required_micros,
        signer,
    )
    .await
}

/// Refuse to extend a chain that is not structurally sound.
///
/// Two things are checked, and both are about the chain's own
/// integrity rather than about anybody's trust:
///
///   * the links hold — every attestation's `prev_attestation_hash`
///     is the previous attestation's chain hash;
///   * every attestation still hashes to the content hash it stores.
///
/// A chain that fails either is evidence of tampering or of a write
/// that was interrupted. Extending it would launder the damage: the
/// next entry would hash over a broken history and the break would be
/// pushed one step further away every time. So the writer stops here.
/// `milo evidence verify` is not the only place a break can be
/// caught, and it is not the first place it should be caught.
///
/// Signatures are deliberately NOT part of this check. A chain written
/// without a key is unsigned, and that is a fact about trust, not
/// about structure: refusing to extend an unsigned chain would make
/// the unsigned case a dead end instead of a weaker record.
fn assert_chain_is_sound(chain: &AttestationChain) -> Result<()> {
    let report = chain.verify(&[]);
    if !report.chain_ok {
        return Err(anyhow!(
            "refusing to extend a broken attestation chain: {}",
            report.reason.as_deref().unwrap_or("the links do not hold")
        ));
    }
    for (i, entry) in report.entry_reports.iter() {
        if !entry.content_hash_ok {
            return Err(anyhow!(
                "refusing to extend a tampered attestation chain: entry {i} does not \
                 hash to its own content hash"
            ));
        }
        if !entry.slsa_level_ok {
            return Err(anyhow!(
                "refusing to extend a tampered attestation chain: entry {i} carries a \
                 level it does not derive to"
            ));
        }
    }
    Ok(())
}

/// Record one run's credit evidence into `dir` and return the chain
/// path.
///
/// Writes:
///
///   * `dir/<run>-credit_settlement.json` — the numbers, in the
///     canonical form [`metering::settlement_bytes`];
///   * `dir/attestation-chain.json` — the hash-chained record whose
///     settlement attestation points at the file above. Signed when a
///     key is supplied; a verifier sees the absence otherwise.
///
/// The chain is saved only after the settlement attestation is appended,
/// so a verifier never sees a chain that references a file which was not
/// written.
///
/// The chain passed in is EXTENDED, and it is saved over the file in
/// `dir`. The caller must therefore pass the bundle's own chain (see
/// [`load_bundle_chain`]), not a chain of its own: saving a different
/// chain over the bundle's would drop every charge recorded before
/// this one.
pub async fn record(
    chain: &mut AttestationChain,
    dir: &Path,
    ctx: &CreditContext<'_>,
    settlement: &Settlement,
) -> Result<PathBuf> {
    record_signed(chain, dir, ctx, settlement, None).await
}

/// [`record`], with an optional signer.
///
/// `AttestationChain::verify` requires at least one signature verified
/// against a trusted key, so an unsigned bundle can never pass
/// `milo evidence verify` — correctly: "nobody signed this" is not a
/// weaker pass, it is not a pass. The writer therefore signs when it is
/// given a key and records nothing extra when it is not; a verifier sees
/// the absence rather than an implied claim.
pub async fn record_signed(
    chain: &mut AttestationChain,
    dir: &Path,
    ctx: &CreditContext<'_>,
    settlement: &Settlement,
    signer: Option<&crate::reproducibility_v2::SigningKey>,
) -> Result<PathBuf> {
    let file_name = settlement_file_name(&settlement.run_id);
    let bytes = metering::settlement_bytes(settlement);

    // BEFORE anything is written. A writer that discovers a broken
    // chain after it has already written the settlement file leaves a
    // file on disk that no chain covers — an orphan the verifier
    // cannot see and `credits history` cannot list.
    assert_chain_is_sound(chain)?;

    write_evidence_file(&dir.join(&file_name), &bytes).await?;

    let artifact = Artifact::from_bytes(metering::SETTLEMENT_ARTIFACT, &bytes)
        .with_path(file_name)
        .with_size(bytes.len() as u64)
        .with_media_type(SETTLEMENT_MEDIA_TYPE);

    // The fingerprint travels as its own artifact so a verifier can bind
    // the charge to a rate without re-parsing the whole settlement.
    let fingerprint = Artifact::from_bytes(
        metering::SETTLEMENT_ARTIFACT_POLICY,
        settlement.policy_fingerprint.as_bytes(),
    );

    let mut attestation = AttestationBuilder::new(
        format!("settlement-{}", settlement.run_id),
        ctx.task_id.to_string(),
        ctx.goal.to_string(),
    )
    .with_builder(ctx.builder, ctx.builder_version)
    .with_model(ctx.provider, ctx.model)
    .with_artifact(artifact)
    .with_artifact(fingerprint)
    .with_status(RunStatus::Completed)
    // The measured cost travels here too, so the attestation states what
    // the charge was DERIVED FROM and not only what it was.
    .with_usage(
        0,
        settlement.quote.cost_micros_usd,
        0,
        0,
        0,
    )
    .with_prev_attestation_hash(chain.head_hash())
    .build();

    // Signed before `append`, because the chain hash covers the
    // attestation as appended: signing afterwards would leave a saved
    // chain whose hash was computed over a different document.
    if let Some(key) = signer {
        attestation
            .sign(
                key,
                crate::reproducibility_v2::SignerRole::Builder {
                    id: ctx.builder.to_string(),
                },
            )
            .map_err(|e| anyhow!("signing the credit settlement: {e}"))?;
    }

    chain
        .append(attestation)
        .map_err(|e| anyhow!("recording the credit settlement: {e}"))?;

    let chain_path = dir.join(CHAIN_FILE);
    chain
        .save_async(&chain_path)
        .await
        .map_err(|e| anyhow!("saving the attestation chain: {e}"))?;
    Ok(chain_path)
}

// ============================================================================
// VERIFICATION — the half that makes the bundle worth writing
// ============================================================================
//
// A bundle nothing can check is decoration. `AttestationChain::verify`
// exists and, until this was written, had zero production callers: the
// chain could be built and never examined.
//
// `verify_bundle` does what `chain.verify` alone cannot:
//
//   1. chain links and signatures, via the chain's own `verify`;
//   2. EVERY artifact that names a file is resolved on disk and its
//      SHA-256 re-derived — `chain.verify` checks the attestation
//      document's internal consistency and never opens the artifacts it
//      points at;
//   3. every `credit_settlement` artifact is parsed back into money, so a
//      verifier sees the amounts rather than a hash of them.
//
// ============================================================================
// UNTRUSTED INPUT, TREATED AS UNTRUSTED
// ============================================================================
//
// The chain document is supplied by whoever hands over the bundle, which
// makes `Artifact.path` attacker-controlled. `dir.join(path)` on an
// unvalidated string is an arbitrary-read primitive: a chain naming
// `../../../etc/shadow` would make the verifier read outside the bundle
// and report its hash.
//
// A path is therefore accepted only when it is RELATIVE, contains no
// `..` component, and still resolves inside the bundle directory after
// canonicalisation. Everything else becomes a reported FAILURE — never a
// silent skip, because a bundle that cannot be verified must say why.
//
// ============================================================================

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
    /// Refused runs read back out of the bundle.
    pub refusals: Vec<RefusalArtifact>,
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
            "bundle verify: {} - {} attestation(s), {} artifact(s) re-hashed, {} settlement(s), {} refused\n",
            if self.ok() { "OK" } else { "FAIL" },
            self.chain.total,
            self.artifacts_checked,
            self.settlements.len(),
            self.refusals.len(),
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
        for f in self
            .artifact_failures
            .iter()
            .chain(self.settlement_failures.iter())
        {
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
        if !self.refusals.is_empty() {
            out.push_str(&format!(
                "  {} run(s) refused before starting:\n",
                self.refusals.len()
            ));
            for r in &self.refusals {
                // The balance is printed only when one was measured: a
                // kill-switch refusal reads none, and rendering `None`
                // as `0` would put a number in the report that nothing
                // observed.
                let balance = match r.available_before_micros {
                    Some(v) => format!(" have={v}"),
                    None => String::new(),
                };
                out.push_str(&format!(
                    "  refused {} [{}]{} — {}\n",
                    r.run_id, r.reason, balance, r.detail
                ));
            }
        }
        out
    }
}

// ============================================================================
// REFUSALS — the other half of the ledger
// ============================================================================
//
// A run the meter REFUSED is not a run that produced no evidence. It is
// a run the user was told nothing would happen, and the first question
// a blocked customer asks is "why". Silence is not an answer, and a
// charge ledger that only records charges cannot answer it: the entry
// that is missing is exactly the one being disputed.
//
// So the bundle records both outcomes. A refusal writes
//
//   * `<run>-credit_refusal.json` — what was attempted, and the exact
//     reason, including the balance and the amount that would have been
//     needed;
//   * a chained attestation pointing at that file by digest.
//
// The shape deliberately differs from a settlement: there is no quote,
// no margin, and `charged_micros` is structurally absent rather than
// zero. "We charged you nothing" and "we refused to charge you"
// are different claims, and collapsing them is how a customer ends up
// arguing with a number that does not mean what they think.
//
// ============================================================================

/// Artifact name for a refusal document.
pub const REFUSAL_ARTIFACT: &str = "credit_refusal";

/// Suffix of the per-run refusal document.
pub const REFUSAL_SUFFIX: &str = "-credit_refusal.json";

/// Schema version of the refusal document.
pub const REFUSAL_SCHEMA: u32 = 1;

/// Why a run was refused before it started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    /// The balance could not cover the run's worst case.
    InsufficientCredits,
    /// The model has no price in the registry. Refused rather than
    /// assumed free.
    UnpricedModel,
    /// The kill switch was engaged.
    KillSwitch,
    /// The metering policy was invalid.
    InvalidPolicy,
    /// The run was refused for a reason the surface supplied.
    Other,
}

impl RefusalReason {
    /// Stable label, recorded in the document and comparable across
    /// versions. Derived from the serde tag so the two cannot drift.
    pub fn label(self) -> &'static str {
        match self {
            Self::InsufficientCredits => "insufficient_credits",
            Self::UnpricedModel => "unpriced_model",
            Self::KillSwitch => "kill_switch",
            Self::InvalidPolicy => "invalid_policy",
            Self::Other => "other",
        }
    }

    /// Classify a `MeterError` so a surface does not have to. Every
    /// refusal reason maps to exactly one of these; `Other` is the
    /// honest catch-all rather than a default that hides a new variant.
    pub fn from_meter_error(e: &metering::MeterError) -> Self {
        match e {
            metering::MeterError::Insufficient { .. } => Self::InsufficientCredits,
            metering::MeterError::UnpricedModel { .. } => Self::UnpricedModel,
            metering::MeterError::KillSwitch(_) => Self::KillSwitch,
            metering::MeterError::Policy { .. } => Self::InvalidPolicy,
            metering::MeterError::RunCapOutOfRange { .. }
            | metering::MeterError::Ledger(_)
            | metering::MeterError::Chain(_)
            | metering::MeterError::Storage(_) => Self::Other,
        }
    }
}

/// The record of a run that was refused before it started.
///
/// Deliberately NOT a `SettlementArtifact`: there is no quote, no rate
/// and no charge here, and a type that can express a zero charge is a
/// type that will eventually be read as one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusalArtifact {
    pub schema: u32,
    pub run_id: String,
    /// Always `true`. Present so a reader that finds the file by glob
    /// does not have to infer the shape from the filename.
    pub refused: bool,
    /// Owned, not `&'static str`.
    ///
    /// `RefusalReason::label()` hands back a `&'static str`, so writing
    /// with it is free — but READING this document back goes through
    /// `serde_json::from_slice` over a local buffer, and a `&'static str`
    /// field can never borrow from a runtime buffer. The field made
    /// `verify_bundle` uncompilable: the deserializer wanted a lifetime
    /// the local `bytes` could not supply. An owned `String` serializes to
    /// exactly the same bytes and deserializes into any lifetime.
    pub reason: String,
    /// The full message, which names the figures involved.
    pub detail: String,
    /// Balance at the moment of refusal, when known. `None` when the
    /// refusal happened before the ledger was read — a kill switch
    /// reads no balance, and pretending otherwise would put a number in
    /// the evidence that nothing measured.
    pub available_before_micros: Option<i64>,
    /// What the run would have needed, when the reason is a balance.
    pub required_micros: Option<i64>,
    pub at_unix: i64,
}

impl RefusalArtifact {
    /// Canonical bytes for hashing. Infallible for the same reason as
    /// [`SettlementArtifact::to_canonical_bytes`].
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| b"null".to_vec())
    }
}

/// Record a refused run into `dir` and return the chain path.
///
/// Appends to the same chain a settlement would, so the sequence of
/// credit events for a workspace is one ordered, linked history rather
/// than two files that must be correlated by timestamp.
pub async fn record_refusal(
    chain: &mut AttestationChain,
    dir: &Path,
    ctx: &CreditContext<'_>,
    reason: RefusalReason,
    detail: impl Into<String>,
    available_before_micros: Option<i64>,
    required_micros: Option<i64>,
) -> Result<PathBuf> {
    record_refusal_signed(
        chain,
        dir,
        ctx,
        reason,
        detail,
        available_before_micros,
        required_micros,
        None,
    )
    .await
}

/// [`record_refusal`], with an optional signer. See [`record_signed`] for
/// why signing happens before the attestation is appended.
#[allow(clippy::too_many_arguments)]
pub async fn record_refusal_signed(
    chain: &mut AttestationChain,
    dir: &Path,
    ctx: &CreditContext<'_>,
    reason: RefusalReason,
    detail: impl Into<String>,
    available_before_micros: Option<i64>,
    required_micros: Option<i64>,
    signer: Option<&crate::reproducibility_v2::SigningKey>,
) -> Result<PathBuf> {
    let document = RefusalArtifact {
        schema: REFUSAL_SCHEMA,
        run_id: ctx.run_id.to_string(),
        refused: true,
        reason: reason.label().to_string(),
        detail: cap_detail(detail.into()),
        available_before_micros,
        required_micros,
        at_unix: chrono::Utc::now().timestamp(),
    };
    let bytes = document.to_canonical_bytes();

    // Before anything is written, for the same reason as the
    // settlement path: a refusal that cannot be chained must not leave
    // a file behind that no chain covers.
    assert_chain_is_sound(chain)?;

    let file_name = format!("{}{REFUSAL_SUFFIX}", evidence_file_stem(ctx.run_id));
    write_evidence_file(&dir.join(&file_name), &bytes).await?;

    let artifact = Artifact::from_bytes(REFUSAL_ARTIFACT, &bytes)
        .with_path(file_name)
        .with_size(bytes.len() as u64)
        .with_media_type(SETTLEMENT_MEDIA_TYPE);

    let mut attestation = AttestationBuilder::new(
        format!("refusal-{}", ctx.run_id),
        ctx.task_id.to_string(),
        ctx.goal.to_string(),
    )
    .with_builder(ctx.builder, ctx.builder_version)
    .with_model(ctx.provider, ctx.model)
    .with_artifact(artifact)
    .with_status(RunStatus::Failed)
    .with_prev_attestation_hash(chain.head_hash())
    .build();

    if let Some(key) = signer {
        attestation
            .sign(
                key,
                crate::reproducibility_v2::SignerRole::Builder {
                    id: ctx.builder.to_string(),
                },
            )
            .map_err(|e| anyhow!("signing the credit refusal: {e}"))?;
    }

    chain
        .append(attestation)
        .map_err(|e| anyhow!("recording the credit refusal: {e}"))?;

    let chain_path = dir.join(CHAIN_FILE);
    chain
        .save_async(&chain_path)
        .await
        .map_err(|e| anyhow!("saving the attestation chain: {e}"))?;
    Ok(chain_path)
}

/// Bound the free-text detail a refusal carries.
///
/// The detail is a `MeterError` render and can quote provider and model
/// names. It is capped for the same reason every other caller-supplied
/// string in this module is: no allocation here may be driven by a
/// configuration value's length.
fn cap_detail(detail: String) -> String {
    const MAX: usize = 512;
    if detail.len() <= MAX {
        return detail;
    }
    let mut cut = MAX;
    while cut > 0 && !detail.is_char_boundary(cut) {
        cut -= 1;
    }
    detail.get(..cut).unwrap_or_default().to_string()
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
            std::path::Component::ParentDir => {
                return Err(format!("path escapes the bundle: {recorded}"))
            }
            std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                return Err(format!("path is not relative: {recorded}"))
            }
            std::path::Component::CurDir | std::path::Component::Normal(_) => {}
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
    use sha2::{Digest, Sha256};
    let chain_path = dir.join(CHAIN_FILE);
    let chain = AttestationChain::load_async(&chain_path)
        .await
        .with_context(|| format!("read {}", chain_path.display()))?
        .ok_or_else(|| anyhow!("no attestation chain at {}", chain_path.display()))?;

    let chain_report = chain.verify(trusted);

    let mut artifacts_checked = 0usize;
    let mut artifact_failures = Vec::new();
    let mut settlements = Vec::new();
    let mut refusals = Vec::new();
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
                    digest.get(..16.min(digest.len())).unwrap_or_default(),
                    artifact
                        .digest
                        .get(..16.min(artifact.digest.len()))
                        .unwrap_or_default()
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
            if artifact.name == REFUSAL_ARTIFACT {
                match serde_json::from_slice::<RefusalArtifact>(&bytes) {
                    Ok(r) => refusals.push(r),
                    Err(e) => settlement_failures.push(fail(format!("unparseable: {e}"))),
                }
            }
        }
    }

    // Canonical order, so two verifications of one bundle agree.
    settlements.sort_by(|a, b| a.run_id.cmp(&b.run_id));
    refusals.sort_by(|a, b| a.run_id.cmp(&b.run_id));

    Ok(BundleReport {
        chain: chain_report,
        artifacts_checked,
        artifact_failures,
        settlements,
        refusals,
        settlement_failures,
    })
}

// ============================================================================
// TESTS
// ============================================================================
//
// Each test names the failure it would catch. The bundle's whole value
// is that someone else, later, can check it — so the tests are written
// as a verifier would: read the files back off disk, recompute, compare.

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::metering::{Locality, MeterPolicy, MeterTarget, NoChargeReason, SettlementArtifact};

    fn context<'a>(run_id: &'a str) -> CreditContext<'a> {
        CreditContext {
            run_id,
            task_id: "task-1",
            goal: "do the thing",
            provider: "openai",
            model: "gpt-5.6",
            builder: "milo",
            builder_version: env!("CARGO_PKG_VERSION"),
        }
    }

    fn charged_settlement() -> Settlement {
        let policy = MeterPolicy::default();
        Settlement {
            run_id: "cli-1".into(),
            target: MeterTarget::new("openai", "gpt-5.6", Locality::Remote),
            quote: metering::quote(&policy, 1_000_000),
            no_charge: None,
            charged_micros: 1_080_000,
            released_micros: 4_320_000,
            balance_after_micros: 8_920_000,
            available_before_micros: 10_000_000,
            capped: false,
            mode: policy.mode,
            policy_fingerprint: policy.fingerprint(),
            descriptor_fingerprint: None,
            at_unix: 1_700_000_000,
        }
    }

    fn unbilled_settlement() -> Settlement {
        let policy = MeterPolicy::default();
        metering::unbilled_settlement(
            &policy,
            "cli-free",
            &MeterTarget::new("ollama", "qwen3.6:27b", Locality::Loopback),
            NoChargeReason::LocalInference,
            12_345,
        )
    }

    fn chain_with_a_run() -> AttestationChain {
        let mut chain = AttestationChain::new();
        let run = AttestationBuilder::new("run-1", "task-1", "do the thing")
            .with_builder("milo", env!("CARGO_PKG_VERSION"))
            .with_prev_attestation_hash(chain.head_hash())
            .build();
        chain.append(run).expect("run attestation appends");
        chain
    }

    #[tokio::test]
    async fn a_second_record_extends_the_bundle_chain_instead_of_replacing_it() {
        // The defect this pins: the writer saves the chain it is given
        // over the bundle's chain file. When the caller passed its own
        // chain, the second charge of a session REPLACED the first, and
        // the first charge became a file on disk that no chain covered
        // — invisible to `credits history` and to `milo evidence
        // verify`. The first charge of a session is the one that
        // disappears, which is the worst possible way to lose a charge.
        let dir = tempfile::tempdir().expect("tempdir");
        let evidence = dir.path();

        let mut first = load_bundle_chain(evidence).await.expect("first chain");
        record(
            &mut first,
            evidence,
            &context("cli-1"),
            &charged_settlement(),
        )
        .await
        .expect("first record");

        // The second record loads the bundle's OWN chain and extends it.
        let mut second = load_bundle_chain(evidence).await.expect("second chain");
        let mut other = charged_settlement();
        other.run_id = "cli-2".into();
        record(&mut second, evidence, &context("cli-2"), &other)
            .await
            .expect("second record");

        // The same thing through the entry point the CLI and the desktop
        // use, which is the path the defect actually lived on.
        let dir2 = tempfile::tempdir().expect("tempdir");
        let evidence2 = dir2.path();
        record_settlement_in_bundle(evidence2, &context("cli-1"), &charged_settlement(), None)
            .await
            .expect("first record");
        let mut other2 = charged_settlement();
        other2.run_id = "cli-2".into();
        record_settlement_in_bundle(evidence2, &context("cli-2"), &other2, None)
            .await
            .expect("second record");
        let report2 = verify_bundle(evidence2, &[]).await.expect("verify");
        assert_eq!(
            report2.settlements.len(),
            2,
            "the second record replaced the first instead of extending it"
        );

        // Both charges are in the chain, and both are verifiable.
        let report = verify_bundle(evidence, &[]).await.expect("verify");
        assert!(
            report.artifact_failures.is_empty(),
            "artifacts failed: {:?}",
            report.artifact_failures
        );
        assert!(report.settlement_failures.is_empty());
        assert_eq!(
            report.settlements.len(),
            2,
            "the second record replaced the first instead of extending it"
        );

        // And the file on disk really holds both.
        let chain = AttestationChain::load_async(&evidence.join(CHAIN_FILE))
            .await
            .expect("chain loads")
            .expect("chain exists");
        assert_eq!(chain.attestations().len(), 2);
    }

    #[tokio::test]
    async fn a_refusal_joins_the_same_bundle_chain_as_a_settlement() {
        // The two document types must land in ONE history, in the order
        // they happened. Before the bundle chain had an owner, a
        // settlement replaced the file while a refusal extended it, and
        // the two paths disagreed about what the file contained.
        let dir = tempfile::tempdir().expect("tempdir");
        let evidence = dir.path();

        record_settlement_in_bundle(evidence, &context("cli-1"), &charged_settlement(), None)
            .await
            .expect("settlement");

        record_refusal_in_bundle(
            evidence,
            &context("cli-2"),
            RefusalReason::InsufficientCredits,
            "not enough credits",
            Some(0),
            Some(1_080_000),
            None,
        )
        .await
        .expect("refusal");

        let report = verify_bundle(evidence, &[]).await.expect("verify");
        assert!(report.artifact_failures.is_empty());
        assert!(report.settlement_failures.is_empty());
        assert_eq!(report.settlements.len(), 1);
        assert_eq!(report.refusals.len(), 1);
        assert_eq!(report.refusals[0].reason, "insufficient_credits");
    }

    #[tokio::test]
    async fn a_writer_refuses_to_extend_a_broken_chain() {
        // A chain whose links do not hold is evidence of tampering. The
        // writer must stop rather than extend it: the next entry would
        // hash over a broken history, and every later entry would push
        // the break one step further away.
        //
        // There are two layers, and both are exercised here. The LOADER
        // already refuses a chain whose links do not hold — it is the
        // first line of defence, and it means a tampered file never
        // reaches a writer at all. The WRITER's own check is the second
        // line: it catches a chain that was built in memory and never
        // went through the loader.
        let dir = tempfile::tempdir().expect("tempdir");
        let evidence = dir.path();
        let chain_path = evidence.join(CHAIN_FILE);

        // A valid two-entry chain, written to disk.
        let mut chain = AttestationChain::new();
        for i in 0..2 {
            let run = AttestationBuilder::new(format!("run-{i}"), "task-1", "do the thing")
                .with_builder("milo", env!("CARGO_PKG_VERSION"))
                .with_prev_attestation_hash(chain.head_hash())
                .build();
            chain.append(run).expect("append");
        }
        chain.save_async(&chain_path).await.expect("save");

        // Break the link of the second entry.
        let raw = std::fs::read_to_string(&chain_path).expect("read");
        let mut doc: serde_json::Value = serde_json::from_str(&raw).expect("parse");
        doc["attestations"][1]["prev_attestation_hash"] = serde_json::json!("0".repeat(64));
        std::fs::write(&chain_path, serde_json::to_vec(&doc).expect("write")).expect("tamper");

        // Layer one: the loader refuses it.
        let load_err = load_bundle_chain(evidence)
            .await
            .expect_err("a broken chain must not load");
        assert!(
            load_err.to_string().contains("could not be read"),
            "unexpected error: {load_err}"
        );

        // Layer two: the same broken chain, held in memory, is refused
        // by the writer itself.
        let mut broken: AttestationChain =
            serde_json::from_value(doc).expect("the tampered chain still parses");
        let err = record(
            &mut broken,
            evidence,
            &context("cli-1"),
            &charged_settlement(),
        )
        .await
        .expect_err("a broken chain must not be extended");
        assert!(
            err.to_string().contains("broken attestation chain"),
            "unexpected error: {err}"
        );

        // Nothing was written: not the settlement, and not a chain that
        // points at a file nobody can find.
        assert!(
            !evidence.join(settlement_file_name("cli-1")).exists(),
            "a refused record must not leave a file behind"
        );
    }

    #[tokio::test]
    async fn a_writer_refuses_to_extend_a_tampered_chain() {
        // The links hold, but the attestation's own content no longer
        // hashes to the content hash it stores. That is a tampered
        // entry, and it is just as disqualifying as a broken link.
        let dir = tempfile::tempdir().expect("tempdir");
        let evidence = dir.path();

        let mut chain = AttestationChain::new();
        let mut run = AttestationBuilder::new("run-1", "task-1", "do the thing")
            .with_builder("milo", env!("CARGO_PKG_VERSION"))
            .with_prev_attestation_hash(chain.head_hash())
            .build();
        // Change the content without changing the stored hash.
        run.task_goal = "something else entirely".to_string();
        chain.append(run).expect("append");

        let err = record(
            &mut chain,
            evidence,
            &context("cli-1"),
            &charged_settlement(),
        )
        .await
        .expect_err("a tampered chain must not be extended");
        assert!(
            err.to_string().contains("tampered attestation chain"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn an_unreadable_bundle_chain_is_an_error_not_an_empty_chain() {
        // Overwriting a chain we could not read would destroy the record
        // of every charge that came before it. The loader must refuse
        // instead of starting a fresh chain.
        let dir = tempfile::tempdir().expect("tempdir");
        let evidence = dir.path();
        std::fs::write(evidence.join(CHAIN_FILE), b"{ this is not json").expect("write");

        let err = load_bundle_chain(evidence)
            .await
            .expect_err("a corrupt chain must not load as empty");
        assert!(
            err.to_string().contains("could not be read"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn the_bundle_is_written_and_readable_by_a_third_party() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();

        let chain_path = record(
            &mut chain,
            dir.path(),
            &context("cli-1"),
            &charged_settlement(),
        )
        .await
        .expect("bundle written");

        assert!(chain_path.is_file(), "the chain is on disk");
        let settlement_file = dir.path().join("cli-1-credit_settlement.json");
        assert!(settlement_file.is_file(), "the settlement is on disk");

        // Read it back the way a verifier would: bytes off disk, parsed,
        // compared to the money that was supposedly charged.
        let bytes = tokio::fs::read(&settlement_file).await.expect("read");
        let parsed: SettlementArtifact =
            serde_json::from_slice(&bytes).expect("the written file parses");
        assert_eq!(parsed.run_id, "cli-1");
        assert_eq!(parsed.charged_micros, 1_080_000);
        assert_eq!(parsed.balance_after_micros, 8_920_000);

        // And the chain loads and still verifies.
        let reloaded = AttestationChain::load_async(&chain_path)
            .await
            .expect("load")
            .expect("present");
        assert_eq!(reloaded.len(), 2);
        assert!(reloaded.validate_links().is_none());
    }

    #[tokio::test]
    async fn the_recorded_digest_matches_the_file_on_disk() {
        use sha2::{Digest, Sha256};
        // An artifact that names a file whose digest does not match it
        // is a reference to nothing.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        record(
            &mut chain,
            dir.path(),
            &context("cli-1"),
            &charged_settlement(),
        )
        .await
        .expect("bundle written");

        let att = chain
            .attestations()
            .iter()
            .find(|a| a.run_id.starts_with("settlement-"))
            .expect("settlement attestation");
        let artifact = att
            .artifacts
            .iter()
            .find(|a| a.name == metering::SETTLEMENT_ARTIFACT)
            .expect("settlement artifact");

        let path = artifact
            .path
            .clone()
            .expect("an artifact naming no file is not readable evidence");
        let bytes = std::fs::read(dir.path().join(&path)).expect("read");

        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        assert_eq!(artifact.digest, hex::encode(hasher.finalize()));
        assert_eq!(artifact.size_bytes, bytes.len() as u64);
        assert_eq!(artifact.media_type.as_deref(), Some(SETTLEMENT_MEDIA_TYPE));
    }

    #[tokio::test]
    async fn the_run_attestation_is_not_displaced_by_its_settlement() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        record(
            &mut chain,
            dir.path(),
            &context("cli-1"),
            &charged_settlement(),
        )
        .await
        .expect("bundle written");

        assert!(chain.get("run-1").is_some(), "the run is still findable");
        assert!(chain.get("settlement-cli-1").is_some());
    }

    #[tokio::test]
    async fn stripping_the_settlement_changes_the_head() {
        // The precise guarantee, asserted precisely: head divergence.
        // Truncation detection itself is NOT claimed — see the module
        // header.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        record(
            &mut chain,
            dir.path(),
            &context("cli-1"),
            &charged_settlement(),
        )
        .await
        .expect("bundle written");
        let with_settlement = chain.head_hash();

        let mut value = serde_json::to_value(&chain).expect("serialize");
        if let Some(list) = value.get_mut("attestations").and_then(|v| v.as_array_mut()) {
            list.pop();
        }
        let stripped: AttestationChain = serde_json::from_value(value).expect("deserialize");

        // A stripped chain is internally consistent — the honest limit.
        assert!(stripped.validate_links().is_none());
        // But it is not the same proof.
        assert_ne!(stripped.head_hash(), with_settlement);
    }

    #[tokio::test]
    async fn an_uncharged_run_is_still_evidenced() {
        // Silence is not a record of "we did not charge you".
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        record(
            &mut chain,
            dir.path(),
            &context("cli-free"),
            &unbilled_settlement(),
        )
        .await
        .expect("bundle written");

        let bytes = tokio::fs::read(dir.path().join("cli-free-credit_settlement.json"))
            .await
            .expect("read");
        let parsed: SettlementArtifact = serde_json::from_slice(&bytes).expect("parses");
        assert!(!parsed.was_charged());
        assert_eq!(parsed.no_charge.as_deref(), Some("local_inference"));
        assert_eq!(parsed.charged_micros, 0);
        assert_eq!(parsed.balance_after_micros, 12_345);
    }

    #[tokio::test]
    async fn the_policy_fingerprint_is_recorded_alongside_the_charge() {
        use sha2::{Digest, Sha256};
        // A charge that cannot be tied to a rate is not checkable.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        let settlement = charged_settlement();
        record(&mut chain, dir.path(), &context("cli-1"), &settlement)
            .await
            .expect("bundle written");

        let att = chain
            .attestations()
            .iter()
            .find(|a| a.run_id.starts_with("settlement-"))
            .expect("settlement attestation");
        let fingerprint = att
            .artifacts
            .iter()
            .find(|a| a.name == metering::SETTLEMENT_ARTIFACT_POLICY)
            .expect("fingerprint artifact");

        let mut hasher = Sha256::new();
        hasher.update(settlement.policy_fingerprint.as_bytes());
        assert_eq!(fingerprint.digest, hex::encode(hasher.finalize()));
    }

    #[tokio::test]
    async fn a_tampered_settlement_file_is_detectable_against_the_recorded_digest() {
        use sha2::{Digest, Sha256};
        // The property that makes writing the file worthwhile: editing
        // the amount changes the hash the attestation committed to.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        record(
            &mut chain,
            dir.path(),
            &context("cli-1"),
            &charged_settlement(),
        )
        .await
        .expect("bundle written");

        let att = chain
            .attestations()
            .iter()
            .find(|a| a.run_id.starts_with("settlement-"))
            .expect("settlement attestation");
        let artifact = att
            .artifacts
            .iter()
            .find(|a| a.name == metering::SETTLEMENT_ARTIFACT)
            .expect("artifact");
        let recorded = artifact.digest.clone();
        let path = artifact.path.clone().expect("path");

        // Forge the file on disk: a smaller charge.
        let file = dir.path().join(&path);
        let bytes = std::fs::read(&file).expect("read");
        let forged = String::from_utf8(bytes)
            .expect("utf8")
            .replace("\"charged_micros\":1080000", "\"charged_micros\":1");
        std::fs::write(&file, forged).expect("write");

        let mut hasher = Sha256::new();
        hasher.update(&std::fs::read(&file).expect("read"));
        assert_ne!(
            recorded,
            hex::encode(hasher.finalize()),
            "a forged charge must not match the digest the attestation recorded"
        );
    }

    // -- the filename guard -------------------------------------------

    #[test]
    fn a_traversal_run_id_cannot_escape_the_bundle_directory() {
        for hostile in [
            "../../etc/passwd",
            "..\\..\\windows\\system32",
            "a/b/c",
            "....//....//x",
            "..%2f..%2fetc",
        ] {
            let stem = evidence_file_stem(hostile);
            assert!(
                !stem.contains('/') && !stem.contains('\\'),
                "{hostile} produced a path-bearing stem: {stem}"
            );
            assert!(!stem.is_empty());
            assert_ne!(stem, "..");
            assert_ne!(stem, ".");
            assert!(!settlement_file_name(hostile).contains('/'));
        }
    }

    #[test]
    fn a_degenerate_run_id_still_yields_a_usable_name() {
        for degenerate in ["", "   ", "..", ".", "///", "\u{0}", "-_-"] {
            let stem = evidence_file_stem(degenerate);
            assert!(!stem.is_empty(), "{degenerate:?} produced an empty stem");
            assert_ne!(stem, "..");
            assert_ne!(stem, ".");
            assert!(!stem.contains('/'));
            assert!(!stem.contains('\\'));
        }
    }

    #[test]
    fn an_ordinary_run_id_is_left_readable() {
        assert_eq!(
            evidence_file_stem("cli-12345-1700000000"),
            "cli-12345-1700000000"
        );
        assert_eq!(
            settlement_file_name("cli-1"),
            "cli-1-credit_settlement.json"
        );
        // Over-long ids are capped rather than rejected.
        let long = "r".repeat(500);
        assert_eq!(evidence_file_stem(&long).len(), MAX_STEM_BYTES);
    }

    #[test]
    fn the_bundle_names_are_distinct_per_run() {
        // Two runs must not collide onto one settlement file.
        assert_ne!(settlement_file_name("run-a"), settlement_file_name("run-b"));
    }

    // -- verification -------------------------------------------------

    async fn write_bundle(dir: &Path) -> AttestationChain {
        let mut chain = chain_with_a_run();
        record(&mut chain, dir, &context("cli-1"), &charged_settlement())
            .await
            .expect("bundle written");
        chain
    }

    #[tokio::test]
    async fn a_freshly_written_bundle_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_bundle(dir.path()).await;

        let report = verify_bundle(dir.path(), &[]).await.expect("verifies");

        // With no keys supplied the signature verdict cannot be "ok", and
        // `ok()` must say so rather than pass a link-only check as if it
        // were a full one.
        assert!(report.chain.chain_ok, "links must hold");
        assert_eq!(report.artifacts_checked, 1, "the settlement was re-hashed");
        assert_eq!(report.settlements.len(), 1);
        assert!(report.artifact_failures.is_empty());
        assert!(report.settlement_failures.is_empty());
    }

    #[tokio::test]
    async fn a_signed_bundle_passes_a_signature_check() {
        // The point of `record_signed`: before it existed, `verify` could
        // only ever say "no", because no writer signed anything.
        let dir = tempfile::tempdir().expect("tempdir");
        let key = crate::reproducibility_v2::SigningKey::generate();
        let mut chain = AttestationChain::new();
        record_signed(
            &mut chain,
            dir.path(),
            &context("cli-signed"),
            &charged_settlement(),
            Some(&key),
        )
        .await
        .expect("recorded");

        let report = verify_bundle(dir.path(), &[key.verifying_key()])
            .await
            .expect("verifies");
        assert!(
            report.ok(),
            "a bundle signed by a trusted key must PASS: chain={:?}",
            report.chain
        );
        assert_eq!(report.settlements.len(), 1);
        assert_eq!(report.total_charged_micros(), 1_080_000);
    }

    #[tokio::test]
    async fn an_unsigned_bundle_fails_even_with_a_trusted_key() {
        // "Nobody signed this" is not a weaker pass; it is not a pass.
        let dir = tempfile::tempdir().expect("tempdir");
        let key = crate::reproducibility_v2::SigningKey::generate();
        let mut chain = AttestationChain::new();
        record(
            &mut chain,
            dir.path(),
            &context("cli-unsigned"),
            &charged_settlement(),
        )
        .await
        .expect("recorded");

        let report = verify_bundle(dir.path(), &[key.verifying_key()])
            .await
            .expect("reads");
        assert!(
            !report.ok(),
            "an unsigned bundle must not pass just because a key was supplied"
        );
        // The artifacts are still internally consistent; it is only the
        // signature claim that fails.
        assert!(report.chain.chain_ok);
        assert!(report.artifact_failures.is_empty());
    }

    #[tokio::test]
    async fn verification_reads_the_charge_back_as_money() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_bundle(dir.path()).await;

        let report = verify_bundle(dir.path(), &[]).await.expect("verifies");
        let s = &report.settlements[0];
        assert_eq!(s.run_id, "cli-1");
        assert_eq!(s.charged_micros, 1_080_000);
        assert_eq!(
            report.total_charged_micros(),
            1_080_000,
            "totals must agree"
        );
    }

    #[tokio::test]
    async fn a_forged_charge_is_caught_by_the_digest_check() {
        // The property that makes the bundle worth anything: editing the
        // number on disk breaks verification.
        let dir = tempfile::tempdir().expect("tempdir");
        write_bundle(dir.path()).await;

        let file = dir.path().join("cli-1-credit_settlement.json");
        let bytes = std::fs::read(&file).expect("read");
        let forged = String::from_utf8(bytes)
            .expect("utf8")
            .replace("\"charged_micros\":1080000", "\"charged_micros\":1");
        std::fs::write(&file, forged).expect("write");

        let report = verify_bundle(dir.path(), &[]).await.expect("verifies");
        assert!(!report.ok(), "a forged charge must not verify");
        assert_eq!(report.artifact_failures.len(), 1);
        assert!(
            report.artifact_failures[0]
                .reason
                .contains("digest mismatch"),
            "got: {}",
            report.artifact_failures[0].reason
        );
        assert!(
            report.settlements.is_empty(),
            "the charge must not be reported"
        );
    }

    #[tokio::test]
    async fn a_missing_artifact_is_a_failure_not_a_skip() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_bundle(dir.path()).await;
        std::fs::remove_file(dir.path().join("cli-1-credit_settlement.json")).expect("remove");

        let report = verify_bundle(dir.path(), &[]).await.expect("verifies");
        assert!(!report.ok());
        assert_eq!(report.artifact_failures.len(), 1);
        assert!(
            report.artifact_failures[0].reason.contains("unreadable"),
            "got: {}",
            report.artifact_failures[0].reason
        );
    }

    #[tokio::test]
    async fn an_artifact_pointing_outside_the_bundle_is_refused() {
        // The chain document is attacker-supplied. A path that escapes the
        // bundle must be refused, not read.
        let dir = tempfile::tempdir().expect("tempdir");
        let secret = dir
            .path()
            .parent()
            .expect("parent")
            .join("outside-secret.txt");
        std::fs::write(&secret, b"not yours").expect("plant");
        write_bundle(dir.path()).await;

        // Rewrite the recorded path to escape.
        let chain_path = dir.path().join(CHAIN_FILE);
        let mut doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&chain_path).expect("read"))
                .expect("json");
        // Find the settlement attestation and repoint its settlement
        // artifact at the planted file.
        if let Some(list) = doc.get_mut("attestations").and_then(|v| v.as_array_mut()) {
            for att in list.iter_mut() {
                if let Some(artifacts) = att.get_mut("artifacts").and_then(|v| v.as_array_mut()) {
                    for art in artifacts.iter_mut() {
                        if art.get("name").and_then(|v| v.as_str())
                            == Some(metering::SETTLEMENT_ARTIFACT)
                        {
                            art["path"] = serde_json::json!("../outside-secret.txt");
                        }
                    }
                }
            }
        }
        std::fs::write(
            &chain_path,
            serde_json::to_string_pretty(&doc).expect("write"),
        )
        .expect("write");

        let report = verify_bundle(dir.path(), &[]).await;
        // Either the chain no longer links (the artifact digest is part of
        // the hashed body) or the artifact is refused — both are
        // "not verified", and neither may read the planted file.
        match report {
            Ok(r) => {
                assert!(
                    !r.ok(),
                    "a bundle repointing outside itself must not verify"
                );
            }
            Err(_) => {
                // A refused chain is an acceptable outcome too; the point
                // is that no successful verification was produced.
            }
        }
        let _ = std::fs::remove_file(&secret);
    }

    #[tokio::test]
    async fn an_absolute_artifact_path_is_refused() {
        assert!(resolve_within(Path::new("/tmp/bundle"), "/etc/passwd").is_err());
        assert!(resolve_within(Path::new("C:/bundle"), "C:/Windows/system32").is_err());
    }

    #[test]
    fn a_parent_component_is_refused_outright() {
        // No filesystem access needed: the component check is structural.
        assert!(resolve_within(Path::new("/tmp/bundle"), "../secret").is_err());
        assert!(resolve_within(Path::new("/tmp/bundle"), "a/../../secret").is_err());
    }

    #[test]
    fn an_ordinary_artifact_path_is_accepted() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(resolve_within(dir.path(), "cli-1-credit_settlement.json").is_ok());
        assert!(resolve_within(dir.path(), "sub/dir/file.json").is_ok());
    }

    #[tokio::test]
    async fn a_bundle_with_no_chain_is_an_error_not_a_pass() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(
            verify_bundle(dir.path(), &[]).await.is_err(),
            "an empty directory must not verify as anything"
        );
    }

    #[tokio::test]
    async fn the_report_names_the_failure_and_never_softens_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_bundle(dir.path()).await;
        let file = dir.path().join("cli-1-credit_settlement.json");
        std::fs::write(&file, b"{}").expect("clobber");

        let report = verify_bundle(dir.path(), &[]).await.expect("verifies");
        assert!(!report.ok());
        let rendered = report.render();
        assert!(rendered.contains("FAIL"), "{rendered}");
        assert!(rendered.contains("ARTIFACT"), "{rendered}");
        assert!(
            !rendered.contains("OK -"),
            "a failing report must not print an OK banner: {rendered}"
        );
    }

    // -- refusals -----------------------------------------------------

    #[tokio::test]
    async fn a_refused_run_is_recorded_with_its_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        record_refusal(
            &mut chain,
            dir.path(),
            &context("cli-refused"),
            RefusalReason::InsufficientCredits,
            "insufficient credits for run 'cli-refused'",
            Some(1_000),
            Some(5_400_000),
        )
        .await
        .expect("refusal recorded");

        let file = dir.path().join("cli-refused-credit_refusal.json");
        assert!(file.is_file(), "the refusal document is on disk");
        let bytes = std::fs::read(&file).expect("read");
        let doc: RefusalArtifact = serde_json::from_slice(&bytes).expect("parses");

        assert_eq!(doc.schema, REFUSAL_SCHEMA);
        assert!(doc.refused, "the shape must be self-describing");
        assert_eq!(doc.reason, "insufficient_credits");
        assert_eq!(doc.available_before_micros, Some(1_000));
        assert_eq!(doc.required_micros, Some(5_400_000));
        assert!(doc.detail.contains("insufficient credits"));
    }

    #[tokio::test]
    async fn a_refusal_chains_into_the_same_history_as_a_settlement() {
        // One ordered, linked history — not two files correlated by
        // timestamp.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();

        record(
            &mut chain,
            dir.path(),
            &context("cli-ok"),
            &charged_settlement(),
        )
        .await
        .expect("settlement");
        record_refusal(
            &mut chain,
            dir.path(),
            &context("cli-no"),
            RefusalReason::UnpricedModel,
            "no price for 'x/y'",
            None,
            None,
        )
        .await
        .expect("refusal");

        assert_eq!(chain.len(), 3, "run + settlement + refusal");
        assert!(
            chain.validate_links().is_none(),
            "both records chain: {:?}",
            chain.validate_links()
        );
        // `record` derives the settlement's id from the SETTLEMENT
        // (it carries its own run_id), while `record_refusal` has only
        // the context to work from. Each uses the id it actually has;
        // the prefixes are what must not collide.
        assert!(
            chain.get("settlement-cli-1").is_some(),
            "the settlement attestation is findable"
        );
        assert!(
            chain.get("refusal-cli-no").is_some(),
            "the refusal attestation is findable"
        );
        // The run must still be findable under its own id.
        assert!(chain.get("run-1").is_some());
    }

    #[tokio::test]
    async fn a_refusal_does_not_report_a_balance_it_never_measured() {
        // A kill-switch refusal reads no balance. Recording `Some(0)`
        // would put a number in the evidence that nothing measured.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        record_refusal(
            &mut chain,
            dir.path(),
            &context("cli-killed"),
            RefusalReason::KillSwitch,
            "kill switch engaged",
            None,
            None,
        )
        .await
        .expect("refusal recorded");

        let bytes = std::fs::read(dir.path().join("cli-killed-credit_refusal.json")).expect("read");
        let doc: RefusalArtifact = serde_json::from_slice(&bytes).expect("parses");
        assert_eq!(
            doc.available_before_micros, None,
            "an unmeasured balance must be absent, not zero"
        );
        assert_eq!(doc.required_micros, None);
        assert_eq!(doc.reason, "kill_switch");
    }

    #[test]
    fn every_meter_error_maps_to_exactly_one_refusal_reason() {
        use crate::metering::MeterError;
        let cases: Vec<(MeterError, RefusalReason)> = vec![
            (
                MeterError::Insufficient {
                    run_id: "r".into(),
                    have: 1,
                    need: 2,
                },
                RefusalReason::InsufficientCredits,
            ),
            (
                MeterError::UnpricedModel {
                    provider: "p".into(),
                    model: "m".into(),
                },
                RefusalReason::UnpricedModel,
            ),
            (
                MeterError::KillSwitch("x".into()),
                RefusalReason::KillSwitch,
            ),
            (
                MeterError::Policy {
                    key: "k".into(),
                    detail: "d".into(),
                },
                RefusalReason::InvalidPolicy,
            ),
        ];
        for (err, expected) in cases {
            assert_eq!(
                RefusalReason::from_meter_error(&err),
                expected,
                "{err} was classified wrongly"
            );
        }
    }

    #[test]
    fn a_refusal_detail_is_capped_without_splitting_a_code_point() {
        let huge = "é".repeat(4_000);
        let capped = cap_detail(huge);
        assert!(capped.len() <= 512, "got {} bytes", capped.len());
        assert!(std::str::from_utf8(capped.as_bytes()).is_ok());
        assert_eq!(cap_detail("short".into()), "short");
    }

    #[test]
    fn a_refusal_run_id_is_sanitised_like_a_settlement() {
        // Same guard: this filename is built from configuration too.
        for hostile in ["../../etc/passwd", "a/b", ".."] {
            let name = format!("{}{REFUSAL_SUFFIX}", evidence_file_stem(hostile));
            assert!(!name.contains('/'), "{hostile} -> {name}");
            assert!(!name.contains('\\'), "{hostile} -> {name}");
            assert_ne!(evidence_file_stem(hostile), "..");
        }
    }

    #[test]
    fn a_refusal_reason_label_matches_its_serde_tag() {
        // Derived from the same match, so the two cannot drift; this
        // fails the moment someone adds a variant without a label.
        for reason in [
            RefusalReason::InsufficientCredits,
            RefusalReason::UnpricedModel,
            RefusalReason::KillSwitch,
            RefusalReason::InvalidPolicy,
            RefusalReason::Other,
        ] {
            let json = serde_json::to_string(&reason).expect("serialises");
            assert_eq!(
                json.trim_matches('"'),
                reason.label(),
                "label and serde tag disagree for {reason:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_uncharged_bundle_reports_zero_rather_than_omitting_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut chain = chain_with_a_run();
        record(
            &mut chain,
            dir.path(),
            &context("cli-free"),
            &unbilled_settlement(),
        )
        .await
        .expect("bundle written");

        let report = verify_bundle(dir.path(), &[]).await.expect("verifies");
        assert_eq!(report.settlements.len(), 1);
        assert_eq!(report.total_charged_micros(), 0);
        assert!(!report.settlements[0].was_charged());
        assert_eq!(
            report.settlements[0].no_charge.as_deref(),
            Some("local_inference")
        );
        // A zero charge is still a verified record of a zero charge.
        assert_eq!(report.settlements[0].balance_after_micros, 12_345);
    }
}
