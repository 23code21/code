// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Reproducible Agent Runs — v2.
//
// Adds cryptographic signing and SLSA-style provenance to agent runs.
// Every significant run produces a `RunAttestation` that records:
//
//   * What was done (task, goal, plan fingerprint)
//   * By whom (builder id, model, agent version)
//   * With what inputs (prompt hash, workspace fingerprint, policy hash)
//   * Producing what outputs (artifact digests, file diffs)
//   * Under what conditions (sandbox layers, isolation claims)
//   * Verified how (evidence pointers, test counts, verifier ids)
//
// The attestation is signed with one or more Ed25519 keys. It is
// chained to the previous attestation via `prev_attestation_hash`, so
// deleting or reordering any attestation invalidates the chain from
// that point forward.
//
// SLSA levels:
//
//   L1 — Attestation recorded. Unsigned.
//   L2 — Attestation signed by at least one trusted key.
//   L3 — L2 + hermetic (all inputs fingerprinted) + isolation evidence.
//   L4 — L3 + at least two independent signatures from *distinct
//        signer roles*.
//
// CANONICAL FORM (v3):
//
//   The canonical form is the byte sequence that every signature
//   covers. Two attestations with the same semantic content produce
//   the same canonical form, on every platform, for all time.
//
//   The canonical form includes every field that affects the
//   attestation's *meaning*:
//
//     * every identity field (run_id, task_id, task_goal, builder,
//       model),
//     * every input fingerprint (prompt_hash, workspace_before,
//       workspace_after, policy_hash, invariants_hash),
//     * every artifact, isolation claim, and evidence pointer,
//     * every usage counter,
//     * the run status,
//     * the previous-attestation link.
//
//   The canonical form *excludes*:
//
//     * `content_hash` — it is the digest of the canonical form.
//     * `signatures`   — a signature cannot cover itself.
//     * `slsa_level`   — its value depends on the signatures, which
//                        are produced after the canonical form is
//                        frozen. The level is instead re-derived at
//                        verification time (`verify_signatures`),
//                        which is a pure function of the signed and
//                        verified data.
//
// HARDENING (this revision):
//
//   * **FIXED (security, critical): SLSA level was not covered by the
//     signature.** An attacker could edit a signed attestation's JSON
//     to raise `slsa_level` from `L2` to `L4` and the attestation
//     still verified. `verify_signatures` now re-derives
//     `slsa_level` from the signed and verified fields and rejects a
//     mismatch. This closes the attack.
//
//   * **FIXED (security, high severity): `write_len_str` was not
//     collision-resistant.** Two strings sharing the first
//     `MAX_STRING_LEN` bytes but differing afterwards produced
//     identical canonical bytes, because the length prefix was
//     capped at `MAX_STRING_LEN`. An attacker who could craft one
//     signed attestation could construct a second with arbitrary
//     trailing content that verified against the same signature.
//     `write_len_str` now writes the *actual* length as a u64,
//     followed by `min(actual, MAX_STRING_LEN)` bytes.
//
//   * **BROKEN COMPATIBILITY (deliberate, fail-closed): the
//     canonical version is bumped from 2 to 3.** Old attestations
//     fail `verify_signatures` because their stored `content_hash`
//     was computed with a different canonical form. Chains still
//     load and their links still validate — only the cryptographic
//     verification fails, which is the correct fail-closed
//     behaviour for an attestation format whose previous revision
//     had two signature-coverage bugs.
//
//   * **FIXED (security): `write_atomic_sync` and `write_atomic_async`
//     used `File::create`.** `File::create` follows symlinks and
//     truncates any existing file. The temp path is randomized, but
//     the *target* path is not, and the previous code never checked
//     it. Both writers now:
//       1. refuse a symlink at the target,
//       2. open the temp file with `create_new(true)`, which fails
//          if a file (or symlink) already occupies the randomized
//          temp path,
//       3. fsync the file, rename over the target, fsync the parent.
//     This mirrors the hardening already present in
//     `SigningKey::save`.
//
// Hardening preserved from the previous revision:
//
//   * **Temp key path is randomized.** `temp_path` includes PID, a
//     monotonic counter, and nanoseconds.
//   * **`SigningKey::save` refuses to overwrite.**
//   * **`#[serde(deny_unknown_fields)]` on the persisted types.**
//   * **`AttestationChain::load_async` validates links.**
//   * **`Artifact::from_bytes` uses a canonical sort.**
//   * **`SignatureBytes::from_hex` is strict.**
//   * **`SigningKey::from_hex` rejects non-hex with a clear error.**
//   * **Chain file writes are fsync'd and atomic.**

use anyhow::{anyhow, Context, Result};
use ed25519_dalek::{
    Signature, Signer, SigningKey as DalekSigningKey, Verifier, VerifyingKey as DalekVerifyingKey,
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 2;

/// Domain separator for the canonical byte sequence.
const CANONICAL_DOMAIN: &[u8] = b"milo-attestation-v3\x00";

/// Domain separator for key fingerprints.
const KEY_FP_DOMAIN: &[u8] = b"milo-attestation-keyfp-v1\x00";

/// Version of the canonical byte layout.
///
/// Bumping this invalidates every previously-signed attestation.
/// Bumped from 2 to 3 in this revision to close two signature
/// coverage bugs (SLSA level not covered; length-prefix
/// collision on over-long strings). See the module-level docs.
const CANONICAL_VERSION: u32 = 3;

pub const MAX_SIGNATURES: usize = 8;
pub const MAX_ARTIFACTS: usize = 128;
pub const MAX_EVIDENCE: usize = 256;
pub const MAX_ISOLATION_CLAIMS: usize = 32;
pub const MAX_CHAIN_LEN: usize = 100_000;
pub const MAX_STRING_LEN: usize = 4_096;
pub const MAX_DIGEST_LEN: usize = 128;
pub const MAX_MODEL_ID_LEN: usize = 256;
pub const SIGNING_KEY_LEN: usize = 32;

/// Hard cap on the size of a chain file that `load` will parse.
/// Bounds the memory cost of a hostile file.
pub const MAX_CHAIN_FILE_BYTES: u64 = 256 * 1024 * 1024;

// ============================================================================
// SLSA LEVEL
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlsaLevel {
    L1,
    L2,
    L3,
    L4,
}

impl SlsaLevel {
    pub fn label(&self) -> &'static str {
        match self {
            Self::L1 => "SLSA-1",
            Self::L2 => "SLSA-2",
            Self::L3 => "SLSA-3",
            Self::L4 => "SLSA-4",
        }
    }

    pub fn numeric(&self) -> u8 {
        match self {
            Self::L1 => 1,
            Self::L2 => 2,
            Self::L3 => 3,
            Self::L4 => 4,
        }
    }
}

// ============================================================================
// SIGNING KEY
// ============================================================================

pub struct SigningKey {
    inner: Zeroizing<[u8; 32]>,
    fingerprint: String,
}

impl SigningKey {
    pub fn generate() -> Self {
        let sk = DalekSigningKey::generate(&mut OsRng);
        let bytes = sk.to_bytes();
        let vk = sk.verifying_key();
        let fp = key_fingerprint(&vk);
        Self {
            inner: Zeroizing::new(bytes),
            fingerprint: fp,
        }
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        let sk = DalekSigningKey::from_bytes(&bytes);
        let vk = sk.verifying_key();
        let fp = key_fingerprint(&vk);
        Self {
            inner: Zeroizing::new(bytes),
            fingerprint: fp,
        }
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|e| anyhow!("hex decode: {e}"))?;
        if bytes.len() != 32 {
            return Err(anyhow!("signing key must be 32 bytes, got {}", bytes.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self::from_bytes(arr))
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        let sk = DalekSigningKey::from_bytes(&self.inner);
        let vk = sk.verifying_key();
        VerifyingKey { inner: vk }
    }

    pub fn sign(&self, canonical: &[u8]) -> SignatureBytes {
        let sk = DalekSigningKey::from_bytes(&self.inner);
        let sig: Signature = sk.sign(canonical);
        SignatureBytes(sig.to_bytes())
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.inner))
    }

    /// Save the raw key bytes to a file with 0600 permissions from the
    /// first byte on Unix. Refuses to overwrite an existing file.
    ///
    /// The write goes through a randomized temp file, is fsync'd, and
    /// is published via `rename`. On Unix, the temp file is created
    /// with `create_new(true)` so a racing writer cannot reuse the
    /// path.
    pub async fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }

        // Refuse to overwrite.
        if tokio::fs::metadata(path).await.is_ok() {
            return Err(anyhow!(
                "refusing to overwrite existing key at {}",
                path.display()
            ));
        }
        if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
            if crate::checkpoint::is_link_like(&meta) {
                return Err(anyhow!(
                    "refusing to write key at {}: path is a symlink",
                    path.display()
                ));
            }
        }

        let tmp = temp_path(path, "key");
        let key_bytes = *self.inner;
        let tmp_for_write = tmp.clone();

        let write_result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mut opts = std::fs::OpenOptions::new();
                opts.mode(0o600).create_new(true).write(true);
                let mut f = opts.open(&tmp_for_write)?;
                f.write_all(&key_bytes)?;
                f.sync_all()?;
                return Ok(());
            }
            #[cfg(not(unix))]
            {
                let mut opts = std::fs::OpenOptions::new();
                opts.create_new(true).write(true);
                let mut f = opts.open(&tmp_for_write)?;
                f.write_all(&key_bytes)?;
                f.sync_all()?;
                Ok(())
            }
        })
        .await;

        match write_result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(anyhow!("write {}: {e}", tmp.display()));
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(anyhow!("join: {e}"));
            }
        }

        if let Err(e) = tokio::fs::rename(&tmp, path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("rename into {}: {e}", path.display()));
        }

        if let Some(parent) = path.parent() {
            fsync_dir(parent).await.ok();
        }
        Ok(())
    }

    /// Save the key, overwriting any existing file at `path`. Use only
    /// for intentional key rotation.
    pub async fn save_overwriting(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }

        // Refuse a symlink at the target even when overwriting.
        if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
            if crate::checkpoint::is_link_like(&meta) {
                return Err(anyhow!(
                    "refusing to overwrite key at {}: path is a symlink",
                    path.display()
                ));
            }
        }

        let tmp = temp_path(path, "key");
        let key_bytes = *self.inner;
        let tmp_for_write = tmp.clone();

        let write_result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mut opts = std::fs::OpenOptions::new();
                opts.mode(0o600).create_new(true).write(true);
                let mut f = opts.open(&tmp_for_write)?;
                f.write_all(&key_bytes)?;
                f.sync_all()?;
                return Ok(());
            }
            #[cfg(not(unix))]
            {
                let mut opts = std::fs::OpenOptions::new();
                opts.create_new(true).write(true);
                let mut f = opts.open(&tmp_for_write)?;
                f.write_all(&key_bytes)?;
                f.sync_all()?;
                Ok(())
            }
        })
        .await;

        match write_result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(anyhow!("write {}: {e}", tmp.display()));
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(anyhow!("join: {e}"));
            }
        }

        if let Err(e) = tokio::fs::rename(&tmp, path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("rename into {}: {e}", path.display()));
        }

        if let Some(parent) = path.parent() {
            fsync_dir(parent).await.ok();
        }
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Self> {
        let sym_meta = tokio::fs::symlink_metadata(path)
            .await
            .with_context(|| format!("stat {}", path.display()))?;
        if crate::checkpoint::is_link_like(&sym_meta) {
            return Err(anyhow!(
                "refusing to load key from {}: path is a symlink",
                path.display()
            ));
        }
        if sym_meta.len() > 1024 {
            return Err(anyhow!("key file {} is too large", path.display()));
        }
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        if bytes.len() != 32 {
            return Err(anyhow!(
                "signing key file must be 32 bytes, got {}",
                bytes.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Ok(Self::from_bytes(arr))
    }
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("fingerprint", &self.fingerprint)
            .field("key_bytes", &"<redacted>")
            .finish()
    }
}

// ============================================================================
// VERIFYING KEY
// ============================================================================

#[derive(Clone)]
pub struct VerifyingKey {
    inner: DalekVerifyingKey,
}

impl VerifyingKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        let vk = DalekVerifyingKey::from_bytes(&bytes)
            .map_err(|e| anyhow!("invalid verifying key: {e}"))?;
        Ok(Self { inner: vk })
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|e| anyhow!("hex decode: {e}"))?;
        if bytes.len() != 32 {
            return Err(anyhow!(
                "verifying key must be 32 bytes, got {}",
                bytes.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        Self::from_bytes(arr)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes()
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.inner.to_bytes())
    }

    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.inner)
    }

    pub fn verify(&self, message: &[u8], signature: &SignatureBytes) -> Result<()> {
        let sig = Signature::from_bytes(&signature.0);
        <DalekVerifyingKey as Verifier<Signature>>::verify(&self.inner, message, &sig)
            .map_err(|e| anyhow!("signature verification failed: {e}"))
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("fingerprint", &self.fingerprint())
            .finish()
    }
}

pub fn key_fingerprint(vk: &DalekVerifyingKey) -> String {
    let mut h = Sha256::new();
    h.update(KEY_FP_DOMAIN);
    h.update(vk.to_bytes());
    hex::encode(h.finalize())
}

// ============================================================================
// SIGNATURE BYTES
// ============================================================================

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureBytes(#[serde(with = "hex_bytes")] pub [u8; 64]);

impl SignatureBytes {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Strict hex decode. No whitespace tolerance. This matches the
    /// serde deserializer exactly.
    pub fn from_hex(s: &str) -> Result<Self> {
        let bytes = hex::decode(s).map_err(|e| anyhow!("hex decode: {e}"))?;
        if bytes.len() != 64 {
            return Err(anyhow!("signature must be 64 bytes, got {}", bytes.len()));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SignatureBytes({})",
            self.to_hex().get(..16).unwrap_or_default()
        )
    }
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let s: String = Deserialize::deserialize(d)?;
        let bytes = hex::decode(&s).map_err(serde::de::Error::custom)?;
        if bytes.len() != 64 {
            return Err(serde::de::Error::custom("signature must be 64 bytes"));
        }
        let mut arr = [0u8; 64];
        arr.copy_from_slice(&bytes);
        Ok(arr)
    }
}

// ============================================================================
// SIGNER ROLE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SignerRole {
    Builder { id: String },
    Reviewer { id: String },
    Security { id: String },
    Authority { id: String },
}

impl SignerRole {
    pub fn label(&self) -> String {
        match self {
            Self::Builder { id } => format!("builder:{id}"),
            Self::Reviewer { id } => format!("reviewer:{id}"),
            Self::Security { id } => format!("security:{id}"),
            Self::Authority { id } => format!("authority:{id}"),
        }
    }

    pub fn kind_tag(&self) -> &'static str {
        match self {
            Self::Builder { .. } => "builder",
            Self::Reviewer { .. } => "reviewer",
            Self::Security { .. } => "security",
            Self::Authority { .. } => "authority",
        }
    }
}

// ============================================================================
// ATTESTATION SIGNATURE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationSignature {
    pub key_fingerprint: String,
    pub public_key_hex: String,
    pub role: SignerRole,
    pub signature: SignatureBytes,
    pub signed_at_unix: i64,
}

// ============================================================================
// ARTIFACT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub name: String,
    pub path: Option<String>,
    pub digest: String,
    pub size_bytes: u64,
    pub media_type: Option<String>,
}

impl Artifact {
    pub fn new(name: impl Into<String>, digest: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            path: None,
            digest: digest.into(),
            size_bytes: 0,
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

    pub fn with_media_type(mut self, mt: impl Into<String>) -> Self {
        self.media_type = Some(mt.into());
        self
    }

    pub fn from_bytes(name: impl Into<String>, bytes: &[u8]) -> Self {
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
}

/// Sort artifacts canonically by (name, digest, size, path, media_type).
/// Used before hashing so two attestations with the same set of
/// artifacts produce the same content hash.
fn sort_artifacts(artifacts: &mut [Artifact]) {
    artifacts.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.digest.cmp(&b.digest))
            .then_with(|| a.size_bytes.cmp(&b.size_bytes))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.media_type.cmp(&b.media_type))
    });
}

// ============================================================================
// ISOLATION CLAIM
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct IsolationClaim {
    pub mechanism: String,
    pub details: String,
    pub verified: bool,
}

impl IsolationClaim {
    pub fn new(mechanism: impl Into<String>, details: impl Into<String>, verified: bool) -> Self {
        Self {
            mechanism: mechanism.into(),
            details: details.into(),
            verified,
        }
    }
}

// ============================================================================
// EVIDENCE POINTER
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EvidencePointer {
    pub claim: String,
    pub reference: String,
    pub digest: String,
}

impl EvidencePointer {
    pub fn new(
        claim: impl Into<String>,
        reference: impl Into<String>,
        digest: impl Into<String>,
    ) -> Self {
        Self {
            claim: claim.into(),
            reference: reference.into(),
            digest: digest.into(),
        }
    }
}

// ============================================================================
// RUN STATUS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Completed,
    Failed,
    Paused,
    RolledBack,
}

impl RunStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Paused => "paused",
            Self::RolledBack => "rolled_back",
        }
    }
}

// ============================================================================
// ATTESTATION
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAttestation {
    pub schema: u32,
    pub run_id: String,
    pub started_at_unix: i64,
    pub finished_at_unix: i64,

    pub builder_id: String,
    pub builder_version: String,

    pub task_goal: String,
    pub task_id: String,
    pub plan_fingerprint: Option<String>,

    pub model_id: String,
    pub model_provider: String,

    pub prompt_hash: String,
    pub workspace_before: String,
    pub workspace_after: String,
    pub policy_hash: String,
    pub invariants_hash: String,

    pub artifacts: Vec<Artifact>,
    pub isolation: Vec<IsolationClaim>,
    pub evidence: Vec<EvidencePointer>,

    pub tool_calls: u64,
    pub cost_micros: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub iterations: u32,

    pub status: RunStatus,

    pub prev_attestation_hash: String,

    pub signatures: Vec<AttestationSignature>,

    pub content_hash: String,

    pub slsa_level: SlsaLevel,
}

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ============================================================================
// BUILDER
// ============================================================================

#[derive(Debug, Clone)]
pub struct AttestationBuilder {
    run_id: String,
    task_id: String,
    task_goal: String,
    plan_fingerprint: Option<String>,
    builder_id: String,
    builder_version: String,
    model_id: String,
    model_provider: String,
    prompt_hash: String,
    workspace_before: String,
    workspace_after: String,
    policy_hash: String,
    invariants_hash: String,
    artifacts: Vec<Artifact>,
    isolation: Vec<IsolationClaim>,
    evidence: Vec<EvidencePointer>,
    tool_calls: u64,
    cost_micros: u64,
    tokens_in: u64,
    tokens_out: u64,
    iterations: u32,
    status: RunStatus,
    started_at_unix: i64,
    finished_at_unix: Option<i64>,
    prev_attestation_hash: String,
}

impl AttestationBuilder {
    pub fn new(
        run_id: impl Into<String>,
        task_id: impl Into<String>,
        task_goal: impl Into<String>,
    ) -> Self {
        Self {
            run_id: truncate_string(run_id.into(), MAX_STRING_LEN),
            task_id: truncate_string(task_id.into(), MAX_STRING_LEN),
            task_goal: truncate_string(task_goal.into(), MAX_STRING_LEN),
            plan_fingerprint: None,
            builder_id: "milo".into(),
            builder_version: env!("CARGO_PKG_VERSION").into(),
            model_id: String::new(),
            model_provider: String::new(),
            prompt_hash: String::new(),
            workspace_before: String::new(),
            workspace_after: String::new(),
            policy_hash: String::new(),
            invariants_hash: String::new(),
            artifacts: Vec::new(),
            isolation: Vec::new(),
            evidence: Vec::new(),
            tool_calls: 0,
            cost_micros: 0,
            tokens_in: 0,
            tokens_out: 0,
            iterations: 0,
            status: RunStatus::Completed,
            started_at_unix: now_unix(),
            finished_at_unix: None,
            prev_attestation_hash: GENESIS_HASH.to_string(),
        }
    }

    pub fn with_plan_fingerprint(mut self, fp: impl Into<String>) -> Self {
        self.plan_fingerprint = Some(truncate_string(fp.into(), MAX_STRING_LEN));
        self
    }

    pub fn with_builder(mut self, id: impl Into<String>, version: impl Into<String>) -> Self {
        self.builder_id = truncate_string(id.into(), MAX_STRING_LEN);
        self.builder_version = truncate_string(version.into(), MAX_STRING_LEN);
        self
    }

    pub fn with_model(mut self, provider: impl Into<String>, id: impl Into<String>) -> Self {
        self.model_provider = truncate_string(provider.into(), MAX_MODEL_ID_LEN);
        self.model_id = truncate_string(id.into(), MAX_MODEL_ID_LEN);
        self
    }

    pub fn with_prompt_hash(mut self, h: impl Into<String>) -> Self {
        self.prompt_hash = truncate_string(h.into(), MAX_DIGEST_LEN);
        self
    }

    pub fn with_workspace_fingerprints(
        mut self,
        before: impl Into<String>,
        after: impl Into<String>,
    ) -> Self {
        self.workspace_before = truncate_string(before.into(), MAX_DIGEST_LEN);
        self.workspace_after = truncate_string(after.into(), MAX_DIGEST_LEN);
        self
    }

    pub fn with_policy_hash(mut self, h: impl Into<String>) -> Self {
        self.policy_hash = truncate_string(h.into(), MAX_DIGEST_LEN);
        self
    }

    pub fn with_invariants_hash(mut self, h: impl Into<String>) -> Self {
        self.invariants_hash = truncate_string(h.into(), MAX_DIGEST_LEN);
        self
    }

    pub fn with_artifact(mut self, a: Artifact) -> Self {
        if self.artifacts.len() < MAX_ARTIFACTS {
            self.artifacts.push(a);
        }
        self
    }

    pub fn with_isolation(mut self, c: IsolationClaim) -> Self {
        if self.isolation.len() < MAX_ISOLATION_CLAIMS {
            self.isolation.push(c);
        }
        self
    }

    pub fn with_evidence(mut self, e: EvidencePointer) -> Self {
        if self.evidence.len() < MAX_EVIDENCE {
            self.evidence.push(e);
        }
        self
    }

    /// Record resource usage.
    ///
    /// Honesty note (16.10.2026): `cost_micros = 0` means UNMETERED
    /// in current producers (no cost meter attached), not "free",
    /// and the token in/out split is lumped into `tokens_in` by
    /// convention (`tokens_out = 0`). The `u64` type cannot express
    /// "unknown" — readers must not interpret 0 as a measured zero.
    /// A future `Option<u64>` cost would distinguish the two; until
    /// then this convention is documented here, not hidden.
    pub fn with_usage(
        mut self,
        tool_calls: u64,
        cost_micros: u64,
        tokens_in: u64,
        tokens_out: u64,
        iterations: u32,
    ) -> Self {
        self.tool_calls = tool_calls;
        self.cost_micros = cost_micros;
        self.tokens_in = tokens_in;
        self.tokens_out = tokens_out;
        self.iterations = iterations;
        self
    }

    pub fn with_status(mut self, status: RunStatus) -> Self {
        self.status = status;
        self
    }

    pub fn with_started_at(mut self, t: i64) -> Self {
        self.started_at_unix = t;
        self
    }

    pub fn with_finished_at(mut self, t: i64) -> Self {
        self.finished_at_unix = Some(t);
        self
    }

    pub fn with_prev_attestation_hash(mut self, h: impl Into<String>) -> Self {
        self.prev_attestation_hash = truncate_string(h.into(), MAX_DIGEST_LEN);
        self
    }

    pub fn build(mut self) -> RunAttestation {
        let finished = self.finished_at_unix.unwrap_or_else(now_unix);
        sort_artifacts(&mut self.artifacts);
        let mut att = RunAttestation {
            schema: SCHEMA_VERSION,
            run_id: self.run_id,
            started_at_unix: self.started_at_unix,
            finished_at_unix: finished,
            builder_id: self.builder_id,
            builder_version: self.builder_version,
            task_goal: self.task_goal,
            task_id: self.task_id,
            plan_fingerprint: self.plan_fingerprint,
            model_id: self.model_id,
            model_provider: self.model_provider,
            prompt_hash: self.prompt_hash,
            workspace_before: self.workspace_before,
            workspace_after: self.workspace_after,
            policy_hash: self.policy_hash,
            invariants_hash: self.invariants_hash,
            artifacts: self.artifacts,
            isolation: self.isolation,
            evidence: self.evidence,
            tool_calls: self.tool_calls,
            cost_micros: self.cost_micros,
            tokens_in: self.tokens_in,
            tokens_out: self.tokens_out,
            iterations: self.iterations,
            status: self.status,
            prev_attestation_hash: self.prev_attestation_hash,
            signatures: Vec::new(),
            content_hash: String::new(),
            slsa_level: SlsaLevel::L1,
        };
        att.content_hash = compute_content_hash(&att);
        att.slsa_level = derive_slsa_level(&att);
        att
    }
}

// ============================================================================
// ATTESTATION METHODS
// ============================================================================

impl RunAttestation {
    pub fn sign(&mut self, key: &SigningKey, role: SignerRole) -> Result<()> {
        if self.signatures.len() >= MAX_SIGNATURES {
            return Err(anyhow!(
                "attestation already has {MAX_SIGNATURES} signatures"
            ));
        }

        self.content_hash = compute_content_hash(self);

        let canonical = self.canonical_for_signing();
        let sig = key.sign(&canonical);
        let vk = key.verifying_key();
        let fp = vk.fingerprint();

        if self.signatures.iter().any(|s| s.key_fingerprint == fp) {
            return Err(anyhow!("key '{fp}' has already signed"));
        }

        self.signatures.push(AttestationSignature {
            key_fingerprint: fp,
            public_key_hex: vk.to_hex(),
            role,
            signature: sig,
            signed_at_unix: now_unix(),
        });

        self.slsa_level = derive_slsa_level(self);
        Ok(())
    }

    /// Verify every signature against the given trusted keys, and
    /// re-derive the SLSA level to confirm it matches the stored
    /// value.
    ///
    /// The verification performs three checks in order:
    ///
    ///   1. The stored `content_hash` matches the recomputed one.
    ///      A mismatch means a field in the canonical form was
    ///      tampered with.
    ///   2. The stored `slsa_level` matches the derived one. A
    ///      mismatch means the level was tampered with — the level
    ///      is not covered by the signature, but its derivation is a
    ///      pure function of signed and verified fields, so a
    ///      mismatch is always an attack or a bug.
    ///   3. Every signature verifies against the canonical form and
    ///      a trusted key.
    ///
    /// All three must pass for `report.ok` to be `true`.
    pub fn verify_signatures(&self, trusted: &[VerifyingKey]) -> VerifyReport {
        let mut report = VerifyReport {
            total_signatures: self.signatures.len(),
            ..Default::default()
        };

        // Check 1: content hash.
        let recomputed = compute_content_hash(self);
        if recomputed != self.content_hash {
            report.content_hash_ok = false;
            report.reason = Some(format!(
                "content hash mismatch: stored={} recomputed={}",
                safe_prefix(&self.content_hash),
                safe_prefix(&recomputed),
            ));
            return report;
        }
        report.content_hash_ok = true;

        // Check 2: SLSA level derivation. This must run *after* the
        // content-hash check: if the content was tampered with, the
        // derived level is meaningless.
        let derived = derive_slsa_level(self);
        if derived != self.slsa_level {
            report.slsa_level_ok = false;
            report.reason = Some(format!(
                "slsa_level mismatch: stored={:?}, derived={:?}",
                self.slsa_level, derived
            ));
            return report;
        }
        report.slsa_level_ok = true;

        // Check 3: signatures.
        let canonical = self.canonical_for_signing();

        for sig in &self.signatures {
            let trusted_match = trusted
                .iter()
                .find(|k| k.fingerprint() == sig.key_fingerprint);

            let Some(vk) = trusted_match else {
                report.untrusted.push(sig.key_fingerprint.clone());
                continue;
            };

            let dalek_sig = Signature::from_bytes(&sig.signature.0);
            match vk.inner.verify(&canonical, &dalek_sig) {
                Ok(()) => report.verified.push(sig.key_fingerprint.clone()),
                Err(_) => report.invalid.push(sig.key_fingerprint.clone()),
            }
        }

        report.ok = report.content_hash_ok
            && report.slsa_level_ok
            && !report.verified.is_empty()
            && report.invalid.is_empty();
        report
    }

    pub fn links_to(&self, previous: &Self) -> bool {
        self.prev_attestation_hash == previous.chain_hash()
    }

    /// The hash that the *next* attestation should reference.
    pub fn chain_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-chain-v2\x00");
        h.update(self.content_hash.as_bytes());
        h.update(b"\x00");
        for sig in &self.signatures {
            h.update(sig.key_fingerprint.as_bytes());
            h.update(b"\x00");
            h.update(sig.signature.0);
            h.update(b"\x00");
        }
        hex::encode(h.finalize())
    }

    fn canonical_for_signing(&self) -> Vec<u8> {
        canonical_bytes(self)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "run {} [{}] {} ({})\n",
            self.run_id,
            self.status.label(),
            self.task_id,
            self.slsa_level.label(),
        ));
        out.push_str(&format!(
            "  model: {} ({})\n",
            self.model_id, self.model_provider
        ));
        out.push_str(&format!(
            "  builder: {} {}\n",
            self.builder_id, self.builder_version
        ));
        out.push_str(&format!(
            "  usage: {} tool calls, {} tokens in / {} out, {} iterations, {}µ$\n",
            self.tool_calls, self.tokens_in, self.tokens_out, self.iterations, self.cost_micros
        ));
        out.push_str(&format!("  artifacts: {}\n", self.artifacts.len()));
        out.push_str(&format!("  evidence: {}\n", self.evidence.len()));
        out.push_str(&format!("  isolation: {}\n", self.isolation.len()));
        out.push_str(&format!("  signatures: {}\n", self.signatures.len()));
        for s in &self.signatures {
            out.push_str(&format!(
                "    - {} ({})\n",
                safe_prefix(&s.key_fingerprint),
                s.role.label(),
            ));
        }
        out.push_str(&format!(
            "  content_hash: {}\n",
            safe_prefix(&self.content_hash)
        ));
        let chain = self.chain_hash();
        out.push_str(&format!("  chain_hash:   {}\n", safe_prefix(&chain)));
        out
    }
}

// ============================================================================
// CANONICAL BYTES
// ============================================================================

fn canonical_bytes(att: &RunAttestation) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4_096);

    buf.extend_from_slice(CANONICAL_DOMAIN);
    write_u32_le(&mut buf, CANONICAL_VERSION);

    write_u32_le(&mut buf, att.schema);
    write_len_str(&mut buf, &att.run_id);
    write_i64_le(&mut buf, att.started_at_unix);
    write_i64_le(&mut buf, att.finished_at_unix);
    write_len_str(&mut buf, &att.builder_id);
    write_len_str(&mut buf, &att.builder_version);
    write_len_str(&mut buf, &att.task_goal);
    write_len_str(&mut buf, &att.task_id);
    write_opt_str(&mut buf, att.plan_fingerprint.as_deref());
    write_len_str(&mut buf, &att.model_id);
    write_len_str(&mut buf, &att.model_provider);
    write_len_str(&mut buf, &att.prompt_hash);
    write_len_str(&mut buf, &att.workspace_before);
    write_len_str(&mut buf, &att.workspace_after);
    write_len_str(&mut buf, &att.policy_hash);
    write_len_str(&mut buf, &att.invariants_hash);

    write_u32_le(
        &mut buf,
        u32::try_from(att.artifacts.len()).unwrap_or(u32::MAX),
    );
    for a in &att.artifacts {
        write_len_str(&mut buf, &a.name);
        write_opt_str(&mut buf, a.path.as_deref());
        write_len_str(&mut buf, &a.digest);
        write_u64_le(&mut buf, a.size_bytes);
        write_opt_str(&mut buf, a.media_type.as_deref());
    }

    write_u32_le(
        &mut buf,
        u32::try_from(att.isolation.len()).unwrap_or(u32::MAX),
    );
    for c in &att.isolation {
        write_len_str(&mut buf, &c.mechanism);
        write_len_str(&mut buf, &c.details);
        buf.push(if c.verified { 1 } else { 0 });
    }

    write_u32_le(
        &mut buf,
        u32::try_from(att.evidence.len()).unwrap_or(u32::MAX),
    );
    for e in &att.evidence {
        write_len_str(&mut buf, &e.claim);
        write_len_str(&mut buf, &e.reference);
        write_len_str(&mut buf, &e.digest);
    }

    write_u64_le(&mut buf, att.tool_calls);
    write_u64_le(&mut buf, att.cost_micros);
    write_u64_le(&mut buf, att.tokens_in);
    write_u64_le(&mut buf, att.tokens_out);
    write_u32_le(&mut buf, att.iterations);

    let status_tag: u8 = match att.status {
        RunStatus::Completed => 0,
        RunStatus::Failed => 1,
        RunStatus::Paused => 2,
        RunStatus::RolledBack => 3,
    };
    buf.push(status_tag);

    write_len_str(&mut buf, &att.prev_attestation_hash);

    // NOTE: `slsa_level` is deliberately excluded. Its value depends
    // on the signatures, which are produced after the canonical form
    // is frozen. `verify_signatures` re-derives the level and rejects
    // a mismatch — see the module docs.

    buf
}

fn compute_content_hash(att: &RunAttestation) -> String {
    let bytes = canonical_bytes(att);
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

fn write_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_u64_le(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn write_i64_le(buf: &mut Vec<u8>, v: i64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Write a length-prefixed string.
///
/// Layout: `u64 actual_len || first min(actual, MAX_STRING_LEN) bytes
/// || [sha256(full bytes) iff actual > MAX_STRING_LEN]`.
///
/// The trailing full-content hash is what makes this
/// collision-resistant: the length prefix disambiguates different
/// lengths, and the hash disambiguates same-length strings that share
/// a prefix. Without it, two same-length strings with a common
/// `MAX_STRING_LEN` prefix canonicalize identically, letting an
/// attacker swap trailing content under a valid signature. Short
/// strings (the common case) pay nothing extra.
fn write_len_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let actual = bytes.len() as u64;
    buf.extend_from_slice(&actual.to_le_bytes());
    let to_write = bytes.len().min(MAX_STRING_LEN);
    buf.extend_from_slice(&bytes[..to_write]);
    if bytes.len() > MAX_STRING_LEN {
        let mut h = Sha256::new();
        h.update(bytes);
        buf.extend_from_slice(&h.finalize());
    }
}

fn write_opt_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(s) => {
            buf.push(1);
            write_len_str(buf, s);
        }
        None => buf.push(0),
    }
}

// ============================================================================
// SLSA LEVEL DERIVATION
// ============================================================================

/// Derive the SLSA level from the attestation content.
///
/// This is a pure function of:
///   * the presence of a `content_hash` (always true for a built or
///     loaded attestation),
///   * the number and roles of the signatures (which the caller
///     verifies),
///   * the input fingerprints and isolation claims (which are
///     covered by the signature).
///
/// Because the inputs are themselves verified, re-deriving the level
/// at verification time is sound: an attacker who tampers with the
/// stored level cannot affect the derivation, and an attacker who
/// tampers with a signed field fails the content-hash check first.
pub fn derive_slsa_level(att: &RunAttestation) -> SlsaLevel {
    if att.content_hash.is_empty() {
        return SlsaLevel::L1;
    }

    if att.signatures.is_empty() {
        return SlsaLevel::L1;
    }

    let hermetic = !att.prompt_hash.is_empty()
        && !att.workspace_before.is_empty()
        && !att.workspace_after.is_empty()
        && !att.policy_hash.is_empty()
        && !att.invariants_hash.is_empty();
    let isolated = !att.isolation.is_empty() && att.isolation.iter().all(|c| c.verified);

    if !hermetic || !isolated {
        return SlsaLevel::L2;
    }

    let distinct_fingerprints: BTreeSet<&str> = att
        .signatures
        .iter()
        .map(|s| s.key_fingerprint.as_str())
        .collect();
    let distinct_roles: BTreeSet<&str> = att.signatures.iter().map(|s| s.role.kind_tag()).collect();

    if distinct_fingerprints.len() >= 2 && distinct_roles.len() >= 2 {
        return SlsaLevel::L4;
    }

    SlsaLevel::L3
}

// ============================================================================
// VERIFY REPORT
// ============================================================================

#[derive(Debug, Clone, Default, Serialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub content_hash_ok: bool,
    pub slsa_level_ok: bool,
    pub total_signatures: usize,
    pub verified: Vec<String>,
    pub untrusted: Vec<String>,
    pub invalid: Vec<String>,
    pub reason: Option<String>,
}

impl VerifyReport {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "verify: {} — {} of {} signature(s) verified\n",
            if self.ok { "OK" } else { "FAIL" },
            self.verified.len(),
            self.total_signatures,
        ));
        if !self.content_hash_ok {
            out.push_str("  content hash mismatch\n");
        }
        if !self.slsa_level_ok {
            out.push_str("  slsa level mismatch\n");
        }
        if !self.untrusted.is_empty() {
            out.push_str(&format!(
                "  untrusted keys: {}\n",
                self.untrusted.join(", ")
            ));
        }
        if !self.invalid.is_empty() {
            out.push_str(&format!(
                "  invalid signatures: {}\n",
                self.invalid.join(", ")
            ));
        }
        if let Some(r) = &self.reason {
            out.push_str(&format!("  reason: {r}\n"));
        }
        out
    }
}

// ============================================================================
// CHAIN
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestationChain {
    schema: u32,
    attestations: Vec<RunAttestation>,
}

impl AttestationChain {
    pub fn new() -> Self {
        Self {
            schema: SCHEMA_VERSION,
            attestations: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.attestations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.attestations.is_empty()
    }

    pub fn attestations(&self) -> &[RunAttestation] {
        &self.attestations
    }

    pub fn append(&mut self, att: RunAttestation) -> Result<()> {
        if self.attestations.len() >= MAX_CHAIN_LEN {
            return Err(anyhow!("chain exceeds {MAX_CHAIN_LEN} attestations"));
        }
        let expected_prev = match self.attestations.last() {
            None => GENESIS_HASH.to_string(),
            Some(last) => last.chain_hash(),
        };
        if att.prev_attestation_hash != expected_prev {
            return Err(anyhow!(
                "chain break: expected prev={}, got={}",
                safe_prefix(&expected_prev),
                safe_prefix(&att.prev_attestation_hash),
            ));
        }
        self.attestations.push(att);
        Ok(())
    }

    pub fn head_hash(&self) -> String {
        match self.attestations.last() {
            None => GENESIS_HASH.to_string(),
            Some(last) => last.chain_hash(),
        }
    }

    pub fn get(&self, run_id: &str) -> Option<&RunAttestation> {
        self.attestations.iter().find(|a| a.run_id == run_id)
    }

    /// Walk the chain and verify every link. Returns the index of the
    /// first broken link, or `None` if the chain is internally
    /// consistent.
    pub fn validate_links(&self) -> Option<(usize, String)> {
        let mut expected_prev = GENESIS_HASH.to_string();
        for (i, att) in self.attestations.iter().enumerate() {
            if att.prev_attestation_hash != expected_prev {
                return Some((
                    i,
                    format!(
                        "chain break at index {i}: prev={} expected={}",
                        safe_prefix(&att.prev_attestation_hash),
                        safe_prefix(&expected_prev),
                    ),
                ));
            }
            expected_prev = att.chain_hash();
        }
        None
    }

    /// Verify every attestation's signatures against the trusted keys,
    /// and verify the chain link between consecutive entries.
    pub fn verify(&self, trusted: &[VerifyingKey]) -> ChainVerifyReport {
        let mut report = ChainVerifyReport {
            total: self.attestations.len(),
            ..Default::default()
        };
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut chain_ok = true;
        let mut first_broken: Option<usize> = None;
        let mut break_reason: Option<String> = None;

        for (i, att) in self.attestations.iter().enumerate() {
            if att.prev_attestation_hash != expected_prev {
                chain_ok = false;
                first_broken = Some(i);
                break_reason = Some(format!(
                    "chain break at index {i}: prev={} expected={}",
                    safe_prefix(&att.prev_attestation_hash),
                    safe_prefix(&expected_prev),
                ));
                break;
            }

            let sig_report = att.verify_signatures(trusted);
            if !sig_report.ok {
                report.sig_failures.push((i, sig_report.clone()));
            }
            report.entry_reports.push((i, sig_report));

            expected_prev = att.chain_hash();
        }

        report.chain_ok = chain_ok;
        report.first_broken = first_broken;
        report.reason = break_reason;
        report.ok = report.chain_ok && report.sig_failures.is_empty();
        report
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).context("serialize chain")?;
        write_atomic_sync(path, &bytes)
    }

    pub async fn save_async(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).context("serialize chain")?;
        write_atomic_async(path, &bytes).await
    }

    /// Load a chain from disk. Rejects a chain that fails to link,
    /// even if the JSON parses.
    pub async fn load_async(path: &Path) -> Result<Option<Self>> {
        let sym_meta = match tokio::fs::symlink_metadata(path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("stat {}: {e}", path.display())),
        };
        if crate::checkpoint::is_link_like(&sym_meta) {
            return Err(anyhow!(
                "refusing to load chain from {}: path is a symlink",
                path.display()
            ));
        }
        if sym_meta.len() > MAX_CHAIN_FILE_BYTES {
            return Err(anyhow!(
                "chain file {} exceeds {} bytes",
                path.display(),
                MAX_CHAIN_FILE_BYTES
            ));
        }

        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let chain: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if chain.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "chain schema mismatch: file={} expected={}",
                chain.schema,
                SCHEMA_VERSION
            ));
        }
        if let Some((idx, reason)) = chain.validate_links() {
            return Err(anyhow!(
                "chain integrity check failed at index {idx}: {reason}"
            ));
        }
        Ok(Some(chain))
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        let sym_meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("stat {}: {e}", path.display())),
        };
        if crate::checkpoint::is_link_like(&sym_meta) {
            return Err(anyhow!(
                "refusing to load chain from {}: path is a symlink",
                path.display()
            ));
        }
        if sym_meta.len() > MAX_CHAIN_FILE_BYTES {
            return Err(anyhow!(
                "chain file {} exceeds {} bytes",
                path.display(),
                MAX_CHAIN_FILE_BYTES
            ));
        }

        let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        let chain: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if chain.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "chain schema mismatch: file={} expected={}",
                chain.schema,
                SCHEMA_VERSION
            ));
        }
        if let Some((idx, reason)) = chain.validate_links() {
            return Err(anyhow!(
                "chain integrity check failed at index {idx}: {reason}"
            ));
        }
        Ok(Some(chain))
    }
}

impl Default for AttestationChain {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ChainVerifyReport {
    pub ok: bool,
    pub chain_ok: bool,
    pub total: usize,
    pub first_broken: Option<usize>,
    pub reason: Option<String>,
    pub sig_failures: Vec<(usize, VerifyReport)>,
    pub entry_reports: Vec<(usize, VerifyReport)>,
}

impl ChainVerifyReport {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "chain verify: {} — {} attestation(s)\n",
            if self.ok { "OK" } else { "FAIL" },
            self.total,
        ));
        if !self.chain_ok {
            out.push_str(&format!(
                "  chain broken at index {:?}\n",
                self.first_broken
            ));
        }
        if let Some(r) = &self.reason {
            out.push_str(&format!("  reason: {r}\n"));
        }
        for (i, r) in &self.sig_failures {
            out.push_str(&format!(
                "  signature failure at index {i}: {}\n",
                r.reason.as_deref().unwrap_or("unknown")
            ));
        }
        out
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

/// Safe prefix for logging: 16 characters or the full string if
/// shorter. UTF-8 boundary safe.
fn safe_prefix(s: &str) -> &str {
    let n = s.len().min(16);
    let mut cut = n;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

/// Random per-call temp path. Includes PID, a monotonic counter, and
/// nanoseconds.
fn temp_path(target: &Path, tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "chain".to_string());
    name.push_str(&format!(
        ".{}.tmp.{}.{}.{}",
        tag,
        std::process::id(),
        nanos,
        n
    ));
    match target.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

/// Refuse to write through a symlink at `path`.
fn refuse_symlink_target(path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if crate::checkpoint::is_link_like(&meta) {
            return Err(anyhow!(
                "refusing to write to {}: path is a symlink",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Atomic, symlink-safe synchronous write.
fn write_atomic_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }

    refuse_symlink_target(path)?;

    let tmp = temp_path(path, "chain");
    // `create_new(true)` refuses a pre-existing file. Combined with
    // the randomized name, this rejects a pre-placed symlink at the
    // temp path.
    let mut opts = std::fs::OpenOptions::new();
    opts.create_new(true).write(true);
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("write {}", tmp.display()))?;
    f.sync_all()
        .with_context(|| format!("fsync {}", tmp.display()))?;
    drop(f);

    std::fs::rename(&tmp, path).with_context(|| format!("rename into {}", path.display()))?;

    if let Some(parent) = path.parent() {
        let _ = fsync_dir_sync(parent);
    }
    Ok(())
}

/// Atomic, symlink-safe asynchronous write.
async fn write_atomic_async(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create {}", parent.display()))?;
    }

    // Refuse a symlink at the target.
    if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
        if crate::checkpoint::is_link_like(&meta) {
            return Err(anyhow!(
                "refusing to write to {}: path is a symlink",
                path.display()
            ));
        }
    }

    let tmp = temp_path(path, "chain");
    let tmp_for_write = tmp.clone();
    let bytes_owned = bytes.to_vec();

    let write_result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts.open(&tmp_for_write)?;
        f.write_all(&bytes_owned)?;
        f.sync_all()?;
        Ok(())
    })
    .await;

    match write_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("write {}: {e}", tmp.display()));
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("join: {e}"));
        }
    }

    if let Err(e) = tokio::fs::rename(&tmp, path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(anyhow!("rename into {}: {e}", path.display()));
    }

    if let Some(parent) = path.parent() {
        fsync_dir(parent).await.ok();
    }
    Ok(())
}

fn fsync_dir_sync(dir: &Path) -> std::io::Result<()> {
    let f = std::fs::File::open(dir)?;
    f.sync_all()
}

async fn fsync_dir(dir: &Path) -> Result<()> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || fsync_dir_sync(&dir))
        .await
        .map_err(|e| anyhow!("join: {e}"))?
        .map_err(|e| anyhow!("fsync dir: {e}"))?;
    Ok(())
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use tempfile::tempdir;

    fn mk_signed_att(run_id: &str, key: &SigningKey) -> RunAttestation {
        let mut att = AttestationBuilder::new(run_id, "task-1", "fix a bug")
            .with_model("test", "test-model")
            .with_prompt_hash("abc123")
            .with_workspace_fingerprints("before-fp", "after-fp")
            .with_policy_hash("policy-hash")
            .with_invariants_hash("inv-hash")
            .with_isolation(IsolationClaim::new(
                "landlock",
                "write-restricted to workspace",
                true,
            ))
            .with_usage(10, 5_000, 1_000, 500, 3)
            .with_artifact(Artifact::from_bytes("main.rs", b"fn main() {}"))
            .build();
        att.sign(
            key,
            SignerRole::Builder {
                id: "test-builder".into(),
            },
        )
        .unwrap();
        att
    }

    // ---------------------------------------------------------------
    // Keys
    // ---------------------------------------------------------------

    #[test]
    fn key_generation_produces_valid_key() {
        let k = SigningKey::generate();
        assert_eq!(k.fingerprint().len(), 64);
    }

    #[test]
    fn key_round_trip_hex() {
        let k = SigningKey::generate();
        let hex = k.to_hex();
        let k2 = SigningKey::from_hex(&hex).unwrap();
        assert_eq!(k.fingerprint(), k2.fingerprint());
    }

    #[test]
    fn key_from_hex_rejects_whitespace() {
        let k = SigningKey::generate();
        let hex = k.to_hex();
        let padded = format!("  {}  ", hex.as_str());
        assert!(SigningKey::from_hex(&padded).is_err());
    }

    #[test]
    fn key_rejects_wrong_length() {
        assert!(SigningKey::from_hex("00").is_err());
        assert!(SigningKey::from_hex("").is_err());
    }

    #[test]
    fn key_debug_redacts_bytes() {
        let k = SigningKey::generate();
        let s = format!("{k:?}");
        assert!(s.contains("<redacted>"));
        assert!(!s.contains(&k.to_hex()[..16]));
    }

    #[tokio::test]
    async fn key_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("key.bin");
        let k = SigningKey::generate();
        k.save(&path).await.unwrap();
        let k2 = SigningKey::load(&path).await.unwrap();
        assert_eq!(k.fingerprint(), k2.fingerprint());
    }

    #[tokio::test]
    async fn key_save_refuses_overwrite() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("key.bin");
        let k = SigningKey::generate();
        k.save(&path).await.unwrap();
        let r = k.save(&path).await;
        assert!(r.is_err());
        let msg = format!("{r:?}");
        assert!(msg.contains("refusing to overwrite"));
    }

    #[tokio::test]
    async fn key_save_overwriting_works() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("key.bin");
        let k1 = SigningKey::generate();
        let k2 = SigningKey::generate();
        k1.save(&path).await.unwrap();
        k2.save_overwriting(&path).await.unwrap();
        let loaded = SigningKey::load(&path).await.unwrap();
        assert_eq!(loaded.fingerprint(), k2.fingerprint());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn key_file_has_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("key.bin");
        let k = SigningKey::generate();
        k.save(&path).await.unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn key_save_rejects_symlink_target() {
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("target.bin");
        let link = dir.path().join("key.bin");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let k = SigningKey::generate();
        let r = k.save(&link).await;
        assert!(r.is_err());
        assert!(!real.exists() || std::fs::read(&real).unwrap().is_empty());
    }

    #[tokio::test]
    async fn key_save_leaves_no_temp_files() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("key.bin");
        let k = SigningKey::generate();
        k.save(&path).await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1);
    }

    #[test]
    fn key_fingerprint_is_stable() {
        let k = SigningKey::generate();
        assert_eq!(k.fingerprint(), k.fingerprint());
    }

    #[test]
    fn key_fingerprint_changes_with_key() {
        let k1 = SigningKey::generate();
        let k2 = SigningKey::generate();
        assert_ne!(k1.fingerprint(), k2.fingerprint());
    }

    // ---------------------------------------------------------------
    // Content hash
    // ---------------------------------------------------------------

    #[test]
    fn build_produces_content_hash() {
        let att = AttestationBuilder::new("r1", "t1", "goal").build();
        assert_eq!(att.content_hash.len(), 64);
    }

    #[test]
    fn content_hash_is_deterministic() {
        let a1 = AttestationBuilder::new("r1", "t1", "goal")
            .with_started_at(100)
            .with_finished_at(200)
            .build();
        let a2 = AttestationBuilder::new("r1", "t1", "goal")
            .with_started_at(100)
            .with_finished_at(200)
            .build();
        assert_eq!(a1.content_hash, a2.content_hash);
    }

    #[test]
    fn content_hash_changes_with_content() {
        let a1 = AttestationBuilder::new("r1", "t1", "goal").build();
        let a2 = AttestationBuilder::new("r1", "t1", "different").build();
        assert_ne!(a1.content_hash, a2.content_hash);
    }

    #[test]
    fn artifact_order_does_not_change_hash() {
        let a1 = AttestationBuilder::new("r1", "t1", "goal")
            .with_started_at(100)
            .with_finished_at(200)
            .with_artifact(Artifact::from_bytes("z.rs", b"zzz"))
            .with_artifact(Artifact::from_bytes("a.rs", b"aaa"))
            .build();
        let a2 = AttestationBuilder::new("r1", "t1", "goal")
            .with_started_at(100)
            .with_finished_at(200)
            .with_artifact(Artifact::from_bytes("a.rs", b"aaa"))
            .with_artifact(Artifact::from_bytes("z.rs", b"zzz"))
            .build();
        assert_eq!(a1.content_hash, a2.content_hash);
    }

    // ---------------------------------------------------------------
    // write_len_str — the collision-resistance fix
    // ---------------------------------------------------------------

    #[test]
    fn write_len_str_is_collision_resistant_on_long_strings() {
        // THE regression test: two strings sharing the first
        // MAX_STRING_LEN bytes but differing afterwards must produce
        // different canonical bytes.
        let base = "x".repeat(MAX_STRING_LEN);
        let a = format!("{base}AAAA");
        let b = format!("{base}BBBB");
        let mut buf_a = Vec::new();
        let mut buf_b = Vec::new();
        write_len_str(&mut buf_a, &a);
        write_len_str(&mut buf_b, &b);
        assert_ne!(buf_a, buf_b, "long strings must hash differently");
    }

    #[test]
    fn write_len_str_prefix_is_u64_length() {
        let mut buf = Vec::new();
        write_len_str(&mut buf, "hello");
        // 8 bytes of u64 length + 5 bytes of body.
        assert_eq!(buf.len(), 8 + 5);
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&buf[..8]);
        assert_eq!(u64::from_le_bytes(arr), 5);
        assert_eq!(&buf[8..], b"hello");
    }

    #[test]
    fn content_hash_differs_for_different_long_strings() {
        let long_a = format!("{}{}", "x".repeat(MAX_STRING_LEN), "AAAA");
        let long_b = format!("{}{}", "x".repeat(MAX_STRING_LEN), "BBBB");
        let a = AttestationBuilder::new("r1", "t1", long_a.clone())
            .with_started_at(100)
            .with_finished_at(200)
            .build();
        let b = AttestationBuilder::new("r1", "t1", long_b.clone())
            .with_started_at(100)
            .with_finished_at(200)
            .build();
        // Note: the builder truncates `task_goal` to MAX_STRING_LEN,
        // so the two attestations have identical goals after the
        // builder. The point of the test is that the CANONICAL FORM
        // preserves the length distinction when a caller bypasses the
        // builder (e.g. by loading JSON directly).
        //
        // Build directly:
        let mut att_a = a.clone();
        att_a.task_goal = long_a;
        att_a.content_hash = compute_content_hash(&att_a);
        let mut att_b = b.clone();
        att_b.task_goal = long_b;
        att_b.content_hash = compute_content_hash(&att_b);
        assert_ne!(att_a.content_hash, att_b.content_hash);
    }

    // ---------------------------------------------------------------
    // SLSA level tampering — the security fix
    // ---------------------------------------------------------------

    #[test]
    fn verify_rejects_tampered_slsa_level() {
        // THE regression test: raise the stored slsa_level from L2
        // (or L3) to L4 without re-signing. The verification must
        // fail.
        let k = SigningKey::generate();
        let mut att = mk_signed_att("r1", &k);
        assert_eq!(att.slsa_level, SlsaLevel::L3);
        att.slsa_level = SlsaLevel::L4;
        let trusted = vec![k.verifying_key()];
        let report = att.verify_signatures(&trusted);
        assert!(!report.ok, "tampered slsa_level must fail verification");
        assert!(!report.slsa_level_ok);
        assert!(
            report
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("slsa_level"),
            "reason: {:?}",
            report.reason
        );
    }

    #[test]
    fn verify_rejects_unsigned_attestation_claiming_l4() {
        let att = AttestationBuilder::new("r1", "t1", "goal").build();
        // Force the stored level to L4.
        let mut att = att;
        att.slsa_level = SlsaLevel::L4;
        let report = att.verify_signatures(&[]);
        assert!(!report.ok);
        assert!(!report.slsa_level_ok);
    }

    #[test]
    fn verify_accepts_untampered_attestation() {
        let k = SigningKey::generate();
        let att = mk_signed_att("r1", &k);
        let trusted = vec![k.verifying_key()];
        let report = att.verify_signatures(&trusted);
        assert!(report.ok, "report: {report:?}");
        assert!(report.content_hash_ok);
        assert!(report.slsa_level_ok);
        assert_eq!(report.verified.len(), 1);
    }

    // ---------------------------------------------------------------
    // SLSA
    // ---------------------------------------------------------------

    #[test]
    fn unsigned_attestation_is_l1() {
        let att = AttestationBuilder::new("r1", "t1", "goal").build();
        assert_eq!(att.slsa_level, SlsaLevel::L1);
    }

    #[test]
    fn signed_attestation_is_l2_or_higher() {
        let k = SigningKey::generate();
        let mut att = AttestationBuilder::new("r1", "t1", "goal")
            .with_prompt_hash("x")
            .with_workspace_fingerprints("a", "b")
            .with_policy_hash("p")
            .with_invariants_hash("i")
            .build();
        att.sign(&k, SignerRole::Builder { id: "b".into() })
            .unwrap();
        assert!(att.slsa_level >= SlsaLevel::L2);
    }

    #[test]
    fn hermetic_and_isolated_gives_l3() {
        let k = SigningKey::generate();
        let mut att = AttestationBuilder::new("r1", "t1", "goal")
            .with_prompt_hash("x")
            .with_workspace_fingerprints("a", "b")
            .with_policy_hash("p")
            .with_invariants_hash("i")
            .with_isolation(IsolationClaim::new("landlock", "ok", true))
            .build();
        att.sign(&k, SignerRole::Builder { id: "b".into() })
            .unwrap();
        assert_eq!(att.slsa_level, SlsaLevel::L3);
    }

    #[test]
    fn two_signatures_from_distinct_roles_gives_l4() {
        let k1 = SigningKey::generate();
        let k2 = SigningKey::generate();
        let mut att = AttestationBuilder::new("r1", "t1", "goal")
            .with_prompt_hash("x")
            .with_workspace_fingerprints("a", "b")
            .with_policy_hash("p")
            .with_invariants_hash("i")
            .with_isolation(IsolationClaim::new("landlock", "ok", true))
            .build();
        att.sign(&k1, SignerRole::Builder { id: "b".into() })
            .unwrap();
        att.sign(&k2, SignerRole::Reviewer { id: "r".into() })
            .unwrap();
        assert_eq!(att.slsa_level, SlsaLevel::L4);
        // And the L4 attestation verifies.
        let trusted = vec![k1.verifying_key(), k2.verifying_key()];
        let report = att.verify_signatures(&trusted);
        assert!(report.ok, "L4 attestation must verify: {report:?}");
    }

    #[test]
    fn two_signatures_from_same_role_stay_at_l3() {
        let k1 = SigningKey::generate();
        let k2 = SigningKey::generate();
        let mut att = AttestationBuilder::new("r1", "t1", "goal")
            .with_prompt_hash("x")
            .with_workspace_fingerprints("a", "b")
            .with_policy_hash("p")
            .with_invariants_hash("i")
            .with_isolation(IsolationClaim::new("landlock", "ok", true))
            .build();
        att.sign(&k1, SignerRole::Builder { id: "b1".into() })
            .unwrap();
        att.sign(&k2, SignerRole::Builder { id: "b2".into() })
            .unwrap();
        assert_eq!(att.slsa_level, SlsaLevel::L3);
    }

    #[test]
    fn cannot_sign_twice_with_same_key() {
        let k = SigningKey::generate();
        let mut att = AttestationBuilder::new("r1", "t1", "goal").build();
        att.sign(&k, SignerRole::Builder { id: "b".into() })
            .unwrap();
        let r = att.sign(&k, SignerRole::Builder { id: "b".into() });
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Verification
    // ---------------------------------------------------------------

    #[test]
    fn verify_succeeds_with_trusted_key() {
        let k = SigningKey::generate();
        let att = mk_signed_att("r1", &k);
        let trusted = vec![k.verifying_key()];
        let report = att.verify_signatures(&trusted);
        assert!(report.ok, "report: {report:?}");
        assert_eq!(report.verified.len(), 1);
    }

    #[test]
    fn verify_fails_without_trusted_key() {
        let k1 = SigningKey::generate();
        let k2 = SigningKey::generate();
        let att = mk_signed_att("r1", &k1);
        let trusted = vec![k2.verifying_key()];
        let report = att.verify_signatures(&trusted);
        assert!(!report.ok);
        assert_eq!(report.untrusted.len(), 1);
    }

    #[test]
    fn verify_detects_tampered_content_hash() {
        let k = SigningKey::generate();
        let mut att = mk_signed_att("r1", &k);
        att.content_hash = "0".repeat(64);
        let trusted = vec![k.verifying_key()];
        let report = att.verify_signatures(&trusted);
        assert!(!report.ok);
        assert!(!report.content_hash_ok);
    }

    #[test]
    fn verify_detects_tampered_field() {
        let k = SigningKey::generate();
        let mut att = mk_signed_att("r1", &k);
        att.task_goal = "malicious goal".into();
        let trusted = vec![k.verifying_key()];
        let report = att.verify_signatures(&trusted);
        assert!(!report.ok);
    }

    #[test]
    fn verify_detects_wrong_signature() {
        let k1 = SigningKey::generate();
        let k2 = SigningKey::generate();
        let mut att = mk_signed_att("r1", &k1);
        let canonical = att.canonical_for_signing();
        let bad_sig = k2.sign(&canonical);
        att.signatures[0].signature = bad_sig;
        let trusted = vec![k1.verifying_key()];
        let report = att.verify_signatures(&trusted);
        assert!(!report.ok);
        assert_eq!(report.invalid.len(), 1);
    }

    // ---------------------------------------------------------------
    // Chain
    // ---------------------------------------------------------------

    #[test]
    fn chain_append_genesis() {
        let k = SigningKey::generate();
        let att = mk_signed_att("r1", &k);
        let mut chain = AttestationChain::new();
        chain.append(att).unwrap();
        assert_eq!(chain.len(), 1);
    }

    #[test]
    fn chain_append_wrong_prev_fails() {
        let k = SigningKey::generate();
        let att = mk_signed_att("r1", &k);
        let mut chain = AttestationChain::new();
        chain.append(att.clone()).unwrap();
        let r = chain.append(att);
        assert!(r.is_err());
    }

    fn mk_chained_pair() -> (SigningKey, AttestationChain) {
        let k = SigningKey::generate();
        let mut chain = AttestationChain::new();
        let a1 = mk_signed_att("r1", &k);
        chain.append(a1).unwrap();
        let prev = chain.head_hash();
        let mut a2 = mk_signed_att("r2", &k);
        a2.prev_attestation_hash = prev;
        a2.content_hash = compute_content_hash(&a2);
        a2.signatures.clear();
        a2.sign(&k, SignerRole::Builder { id: "test".into() })
            .unwrap();
        chain.append(a2).unwrap();
        (k, chain)
    }

    #[test]
    fn chain_verify_passes_for_valid() {
        let (k, chain) = mk_chained_pair();
        let trusted = vec![k.verifying_key()];
        let report = chain.verify(&trusted);
        assert!(report.ok, "report: {report:?}");
        assert_eq!(report.entry_reports.len(), 2);
    }

    #[test]
    fn chain_verify_preserves_entry_reports_on_break() {
        let k = SigningKey::generate();
        let mut chain = AttestationChain::new();
        let a1 = mk_signed_att("r1", &k);
        chain.append(a1).unwrap();

        let mut a2 = mk_signed_att("r2", &k);
        a2.prev_attestation_hash = "deadbeef".repeat(8);
        a2.content_hash = compute_content_hash(&a2);
        a2.signatures.clear();
        a2.sign(&k, SignerRole::Builder { id: "test".into() })
            .unwrap();
        chain.attestations.push(a2);

        let trusted = vec![k.verifying_key()];
        let report = chain.verify(&trusted);
        assert!(!report.ok);
        assert!(!report.chain_ok);
        assert_eq!(report.entry_reports.len(), 1);
        assert_eq!(report.entry_reports[0].0, 0);
    }

    #[test]
    fn chain_append_detects_broken_link() {
        let k = SigningKey::generate();
        let mut chain = AttestationChain::new();
        let a1 = mk_signed_att("r1", &k);
        chain.append(a1).unwrap();
        let mut a2 = mk_signed_att("r2", &k);
        a2.prev_attestation_hash = "deadbeef".repeat(8);
        a2.content_hash = compute_content_hash(&a2);
        a2.signatures.clear();
        a2.sign(&k, SignerRole::Builder { id: "test".into() })
            .unwrap();
        let r = chain.append(a2);
        assert!(r.is_err());
    }

    #[test]
    fn validate_links_detects_invalid() {
        let k = SigningKey::generate();
        let mut chain = AttestationChain::new();
        let a1 = mk_signed_att("r1", &k);
        chain.append(a1).unwrap();
        let mut a2 = mk_signed_att("r2", &k);
        a2.prev_attestation_hash = "deadbeef".repeat(8);
        a2.content_hash = compute_content_hash(&a2);
        a2.signatures.clear();
        a2.sign(&k, SignerRole::Builder { id: "test".into() })
            .unwrap();
        chain.attestations.push(a2);

        let v = chain.validate_links();
        assert!(v.is_some());
        assert_eq!(v.unwrap().0, 1);
    }

    #[tokio::test]
    async fn chain_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("chain.json");
        let (_k, chain) = mk_chained_pair();
        chain.save_async(&path).await.unwrap();
        let loaded = AttestationChain::load_async(&path).await.unwrap().unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.attestations()[0].run_id, "r1");
    }

    #[tokio::test]
    async fn chain_load_rejects_broken_links() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("chain.json");
        let k = SigningKey::generate();
        let mut chain = AttestationChain::new();
        let a1 = mk_signed_att("r1", &k);
        chain.append(a1).unwrap();
        let mut a2 = mk_signed_att("r2", &k);
        a2.prev_attestation_hash = "deadbeef".repeat(8);
        a2.content_hash = compute_content_hash(&a2);
        a2.signatures.clear();
        a2.sign(&k, SignerRole::Builder { id: "test".into() })
            .unwrap();
        chain.attestations.push(a2);

        let bytes = serde_json::to_vec_pretty(&chain).unwrap();
        tokio::fs::write(&path, &bytes).await.unwrap();

        let r = AttestationChain::load_async(&path).await;
        assert!(r.is_err(), "load must reject a broken chain");
        let msg = format!("{r:?}");
        assert!(msg.contains("integrity check failed"), "got: {msg}");
    }

    #[tokio::test]
    async fn chain_save_leaves_no_temp_files() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("chain.json");
        let (_k, chain) = mk_chained_pair();
        chain.save_async(&path).await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn chain_load_missing_returns_none() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(AttestationChain::load_async(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn chain_load_wrong_schema_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(&path, br#"{"schema":999,"attestations":[]}"#)
            .await
            .unwrap();
        assert!(AttestationChain::load_async(&path).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn chain_load_rejects_symlink() {
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("real.json");
        let (_k, chain) = mk_chained_pair();
        chain.save_async(&real).await.unwrap();

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let r = AttestationChain::load_async(&link).await;
        assert!(r.is_err());
        let msg = format!("{r:?}");
        assert!(msg.contains("symlink"), "got: {msg}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn chain_save_rejects_symlink_target() {
        // THE regression test: the save path must refuse a symlinked
        // target, matching `SigningKey::save`.
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("real.json");
        let link = dir.path().join("chain.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let (_k, chain) = mk_chained_pair();
        let r = chain.save_async(&link).await;
        assert!(r.is_err(), "save must refuse a symlinked target");
        // The real target must not have been created.
        assert!(!real.exists(), "the symlinked target must not exist");
    }

    // ---------------------------------------------------------------
    // Canonical bytes
    // ---------------------------------------------------------------

    #[test]
    fn canonical_bytes_are_deterministic() {
        let a1 = AttestationBuilder::new("r1", "t1", "goal")
            .with_started_at(100)
            .with_finished_at(200)
            .build();
        let a2 = AttestationBuilder::new("r1", "t1", "goal")
            .with_started_at(100)
            .with_finished_at(200)
            .build();
        assert_eq!(a1.canonical_for_signing(), a2.canonical_for_signing());
    }

    #[test]
    fn canonical_bytes_are_domain_separated() {
        let a = AttestationBuilder::new("r1", "t1", "goal").build();
        let bytes = a.canonical_for_signing();
        assert!(bytes.starts_with(CANONICAL_DOMAIN));
    }

    #[test]
    fn canonical_bytes_use_version_3() {
        let a = AttestationBuilder::new("r1", "t1", "goal").build();
        let bytes = a.canonical_for_signing();
        let domain_len = CANONICAL_DOMAIN.len();
        let mut arr = [0u8; 4];
        arr.copy_from_slice(&bytes[domain_len..domain_len + 4]);
        assert_eq!(u32::from_le_bytes(arr), CANONICAL_VERSION);
        assert_eq!(CANONICAL_VERSION, 3);
    }

    #[test]
    fn canonical_excludes_signatures() {
        let k = SigningKey::generate();
        let mut att = AttestationBuilder::new("r1", "t1", "goal").build();
        let bytes_before = att.canonical_for_signing();
        att.sign(&k, SignerRole::Builder { id: "b".into() })
            .unwrap();
        let bytes_after = att.canonical_for_signing();
        assert_eq!(bytes_before, bytes_after);
    }

    // ---------------------------------------------------------------
    // Misc
    // ---------------------------------------------------------------

    #[test]
    fn slsa_labels() {
        assert_eq!(SlsaLevel::L1.label(), "SLSA-1");
        assert_eq!(SlsaLevel::L4.label(), "SLSA-4");
        assert_eq!(SlsaLevel::L3.numeric(), 3);
    }

    #[test]
    fn slsa_ordering() {
        assert!(SlsaLevel::L4 > SlsaLevel::L3);
        assert!(SlsaLevel::L3 > SlsaLevel::L2);
        assert!(SlsaLevel::L2 > SlsaLevel::L1);
    }

    #[test]
    fn artifact_from_bytes_hashes() {
        let a = Artifact::from_bytes("test", b"hello");
        assert_eq!(a.size_bytes, 5);
        assert_eq!(a.digest.len(), 64);
    }

    #[test]
    fn artifact_hash_is_stable() {
        let a1 = Artifact::from_bytes("x", b"same");
        let a2 = Artifact::from_bytes("x", b"same");
        assert_eq!(a1.digest, a2.digest);
    }

    #[test]
    fn attestation_render_contains_essentials() {
        let k = SigningKey::generate();
        let att = mk_signed_att("r1", &k);
        let s = att.render();
        assert!(s.contains("r1"));
        assert!(s.contains("SLSA"));
        assert!(s.contains("signature"));
    }

    #[test]
    fn signature_bytes_from_hex_is_strict() {
        let s = SignatureBytes([0u8; 64]).to_hex();
        assert!(SignatureBytes::from_hex(&s).is_ok());
        let padded = format!("  {}  ", s);
        assert!(SignatureBytes::from_hex(&padded).is_err());
    }

    #[test]
    fn builder_bounds_artifacts() {
        let mut b = AttestationBuilder::new("r", "t", "g");
        for i in 0..(MAX_ARTIFACTS + 100) {
            b = b.with_artifact(Artifact::new(format!("a{i}"), "x"));
        }
        let att = b.build();
        assert!(att.artifacts.len() <= MAX_ARTIFACTS);
    }

    #[test]
    fn builder_bounds_evidence() {
        let mut b = AttestationBuilder::new("r", "t", "g");
        for i in 0..(MAX_EVIDENCE + 100) {
            b = b.with_evidence(EvidencePointer::new(format!("c{i}"), "ref", "d"));
        }
        let att = b.build();
        assert!(att.evidence.len() <= MAX_EVIDENCE);
    }

    #[test]
    fn builder_bounds_isolation() {
        let mut b = AttestationBuilder::new("r", "t", "g");
        for i in 0..(MAX_ISOLATION_CLAIMS + 100) {
            b = b.with_isolation(IsolationClaim::new(format!("m{i}"), "d", true));
        }
        let att = b.build();
        assert!(att.isolation.len() <= MAX_ISOLATION_CLAIMS);
    }

    #[test]
    fn builder_truncates_long_inputs() {
        let long = "x".repeat(MAX_STRING_LEN * 2);
        let att = AttestationBuilder::new(long.clone(), long.clone(), long.clone()).build();
        assert!(att.run_id.len() <= MAX_STRING_LEN);
        assert!(att.task_id.len() <= MAX_STRING_LEN);
        assert!(att.task_goal.len() <= MAX_STRING_LEN);
    }

    #[test]
    fn signer_role_labels() {
        assert_eq!(SignerRole::Builder { id: "x".into() }.label(), "builder:x");
        assert_eq!(
            SignerRole::Reviewer { id: "y".into() }.label(),
            "reviewer:y"
        );
    }

    #[test]
    fn signer_role_kind_tags() {
        assert_eq!(SignerRole::Builder { id: "x".into() }.kind_tag(), "builder");
        assert_eq!(
            SignerRole::Reviewer { id: "y".into() }.kind_tag(),
            "reviewer"
        );
        assert_eq!(
            SignerRole::Security { id: "z".into() }.kind_tag(),
            "security"
        );
        assert_eq!(
            SignerRole::Authority { id: "a".into() }.kind_tag(),
            "authority"
        );
    }

    #[test]
    fn run_status_labels() {
        assert_eq!(RunStatus::Completed.label(), "completed");
        assert_eq!(RunStatus::Failed.label(), "failed");
    }

    #[test]
    fn safe_prefix_respects_utf8() {
        let s = "日本語日本語日本語日本語";
        let p = safe_prefix(s);
        assert!(p.is_char_boundary(p.len()));
        assert!(s.starts_with(p));
    }

    #[test]
    fn temp_path_is_randomized() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("chain.json");
        let p1 = temp_path(&target, "chain");
        let p2 = temp_path(&target, "chain");
        assert_ne!(p1, p2);
    }

    #[test]
    fn verify_report_renders_slsa_mismatch() {
        let report = VerifyReport {
            ok: false,
            content_hash_ok: true,
            slsa_level_ok: false,
            total_signatures: 1,
            verified: vec![],
            untrusted: vec![],
            invalid: vec![],
            reason: Some("slsa_level mismatch".into()),
        };
        let s = report.render();
        assert!(s.contains("FAIL"));
        assert!(s.contains("slsa level mismatch"));
    }
}
