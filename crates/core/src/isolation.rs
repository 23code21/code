// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// ISOLATION — the single enforcement point for run isolation
// ============================================================================
//
// WHY THIS FILE EXISTS
//
// Before this module, `sandbox::apply` had exactly one production
// caller (the CLI's `--sandbox` flag) and `microvm_firecracker` had
// zero. The attestation layer described both facts honestly in prose
// inside a comment — "no OS sandbox applied (sandbox::apply has no
// production caller)" — which is the right thing to write in a comment
// and the wrong thing to ship as an architecture. A signed
// `IsolationClaim` saying "desktop_wiring: no OS sandbox applied" is a
// truthful attestation about a product that does not isolate.
//
// This module is the fix, and it is deliberately a *module*, not a
// flag:
//
//   * ONE entry point. `IsolationEnforcer::enforce` is the only
//     function in the workspace that applies OS-level isolation. The
//     CLI, the desktop shell and `WiredAgentV2` all go through it.
//     There is no second path that a future contributor can pick
//     instead.
//   * ONE verdict type. `IsolationProof` records what was requested,
//     what was actually installed, per mechanism, with a content hash.
//     That hash is what goes into the signed attestation, so "we ran
//     under Firecracker" becomes a verifiable claim rather than a
//     comment.
//   * FAIL-CLOSED BY CONSTRUCTION. The enforcer always calls the
//     platform backend in non-strict mode so it can collect a complete
//     honest report of everything that was and was not installed. The
//     fail-closed *decision* is made here, in one place, against a
//     declared policy — never in four platform backends that each
//     interpret "strict" on their own.
//
// THE TIER LADDER
//
//   InProcess (0) — logical confinement only: `tools::safe_join`
//                    confines every path to the workspace root,
//                    `AuthorizedExecutor` gates every mutating call.
//                    No kernel enforcement. A hostile subprocess
//                    inherits nothing and can write anywhere the
//                    user can.
//   OsSandbox (1) — kernel-enforced: Landlock + seccomp on Linux,
//                    sandbox_init on macOS, Job Objects on Windows.
//                    Applies to the whole process tree.
//   Container (2) — Linux namespaces + cgroups inside a container
//                    runtime.
//   MicroVm   (3) — hardware-virtualized microVM (QEMU).
//   Firecracker(4) — KVM microVM driven through the Firecracker API.
//
// Ranks are a total order and `enforce` treats them as such: a policy
// that demands tier N is not satisfied by tier N-1.
//
// DESIGN CONTRACT
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every bound is a named constant.
//   3. Every string written into a proof is byte-capped.
//   4. The proof hash is domain-separated and length-prefixed, so no
//      two distinct proofs can collide by field reordering.
//   5. `IsolationProof::as_claims` never emits `verified: true` for a
//      mechanism that was not installed. That single rule is what
//      makes a degraded run drop to SLSA L2 instead of quietly
//      claiming L3.
//   6. A proof is only constructible through `IsolationProof::record`,
//      which computes `proof_hash` from the content. A caller cannot
//      hand-edit a proof into a different shape without breaking its
//      own hash, and `verify_self` re-checks it on load.
//   7. The microVM tier is a trait (`MicroVmRuntime`) so the
//      enforcement path is testable without a hypervisor, and so the
//      Firecracker implementation and any future backend share exactly
//      one caller.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
// `Path` is reachable only from the Linux-gated hypervisor code
// (`FirecrackerRuntime::resolve_binary` and the `/dev/kvm` probe), so
// importing it unconditionally leaves an unused import on every other
// target — and CI compiles with `-D warnings`. `PathBuf` is used by the
// portable types above and is always needed.
#[cfg(any(target_os = "linux", test))]
use std::path::Path;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::evidence::{ClaimKind, Evidence, EvidenceDirection, EvidenceKind, EvidenceStrength};
use crate::reproducibility_v2::IsolationClaim;
use crate::sandbox::{self, SandboxConfig};

// ============================================================================
// SCHEMA + BOUNDS
// ============================================================================

/// Schema version of `IsolationProof`. Bumped when the serialized
/// shape changes incompatibly. The hash domain string is versioned in
/// lockstep so a v1 proof can never be re-hashed as a v2 proof.
pub const SCHEMA_VERSION: u32 = 1;

const PROOF_HASH_DOMAIN: &[u8] = b"milo-isolation-proof-v1\x00";

/// Maximum bytes of a mechanism name.
pub const MAX_MECHANISM_NAME_BYTES: usize = 128;

/// Maximum bytes of a mechanism detail string.
pub const MAX_MECHANISM_DETAIL_BYTES: usize = 512;

/// Maximum bytes of a degradation reason.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Maximum bytes of a rendered summary line.
pub const MAX_SUMMARY_BYTES: usize = 4_096;

/// Maximum bytes of an availability reason.
pub const MAX_AVAILABILITY_REASON_BYTES: usize = 512;

/// Maximum mechanisms recorded in one proof.
pub const MAX_MECHANISMS: usize = 32;

/// Maximum `writable_extra` paths in one request.
pub const MAX_WRITABLE_EXTRA: usize = 64;

/// Maximum vcpus for a microVM tier.
pub const MAX_VCPUS: u32 = 256;

/// Minimum vcpus for a microVM tier.
pub const MIN_VCPUS: u32 = 1;

/// Maximum guest memory, MiB.
pub const MAX_MEMORY_MIB: u32 = 1_048_576;

/// Minimum guest memory, MiB. Matches the Firecracker client floor.
pub const MIN_MEMORY_MIB: u32 = 64;

/// Hard cap on the Firecracker boot timeout.
pub const HARD_BOOT_TIMEOUT_SECS: u64 = 600;

/// Default Firecracker boot timeout.
pub const DEFAULT_BOOT_TIMEOUT_SECS: u64 = 60;

/// Maximum bytes of the Firecracker `boot_args` kernel command line.
///
/// Mirrors `microvm_firecracker::MAX_BOOT_ARGS_BYTES` but is declared
/// here so validation is available on every target: the Firecracker
/// client is `#[cfg(unix)]`, and a request that names an impossible
/// boot command line must be refused on Windows too — not accepted here
/// and rejected three layers deeper on a Linux host.
pub const MAX_BOOT_ARGS_BYTES: usize = 4_096;

/// The evidence-store subject under which the isolation claim is
/// recorded. Constant so a verifier knows where to look.
pub const EVIDENCE_SUBJECT: &str = "run-isolation";

// ============================================================================
// HELPERS
// ============================================================================

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

#[expect(
    clippy::string_slice,
    reason = "the cut index is walked down to a char boundary"
)]
fn truncate_string(s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    // Do not split a UTF-8 code point in half.
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn write_len(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
}

// ============================================================================
// TIER
// ============================================================================

/// The isolation ladder. Ordered by `rank()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationTier {
    /// Logical confinement only. No kernel enforcement.
    InProcess,
    /// Kernel-enforced OS sandbox on the whole process tree.
    OsSandbox,
    /// Linux container (namespaces + cgroups).
    Container,
    /// Hardware-virtualized microVM (QEMU).
    MicroVm,
    /// KVM microVM driven through the Firecracker API.
    Firecracker,
}

impl IsolationTier {
    /// Total order. Higher is stronger.
    pub fn rank(self) -> u8 {
        match self {
            Self::InProcess => 0,
            Self::OsSandbox => 1,
            Self::Container => 2,
            Self::MicroVm => 3,
            Self::Firecracker => 4,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::InProcess => "in_process",
            Self::OsSandbox => "os_sandbox",
            Self::Container => "container",
            Self::MicroVm => "microvm",
            Self::Firecracker => "firecracker",
        }
    }

    /// Every tier, weakest first. Used by `doctor`-style renders.
    pub fn ladder() -> &'static [Self] {
        &[
            Self::InProcess,
            Self::OsSandbox,
            Self::Container,
            Self::MicroVm,
            Self::Firecracker,
        ]
    }

    /// Parse from the canonical label. Accepts the CLI spelling too.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "in_process" | "inprocess" | "none" | "off" => Some(Self::InProcess),
            "os_sandbox" | "os" | "sandbox" | "auto" | "strict" => Some(Self::OsSandbox),
            "container" => Some(Self::Container),
            "microvm" | "qemu" => Some(Self::MicroVm),
            "firecracker" | "fc" => Some(Self::Firecracker),
            _ => None,
        }
    }

    /// Whether this tier is kernel-enforced. `InProcess` is the only
    /// tier that is not, and the only one that confines nothing
    /// outside the Milo's own code paths.
    pub fn is_kernel_enforced(self) -> bool {
        self.rank() >= Self::OsSandbox.rank()
    }

    /// Whether reaching this tier implies the microVM runtime ran.
    pub fn requires_microvm(self) -> bool {
        matches!(self, Self::Container | Self::MicroVm | Self::Firecracker)
    }
}

// ============================================================================
// AVAILABILITY
// ============================================================================

/// The answer to "can this tier be reached on this machine, right
/// now?". Never a boolean: the reason is the whole point, because it
/// is what a fail-closed error has to print.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierAvailability {
    Available,
    Unavailable { reason: String },
}

impl TierAvailability {
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self::Unavailable {
            reason: truncate_string(reason.into(), MAX_AVAILABILITY_REASON_BYTES),
        }
    }

    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Available => None,
            Self::Unavailable { reason } => Some(reason),
        }
    }
}

// ============================================================================
// FIRECRACKER REQUEST
// ============================================================================

/// Everything needed to boot a Firecracker microVM that a run executes
/// inside.
///
/// Every field is required. There is no default kernel and no default
/// rootfs: a run that asked for Firecracker isolation and did not say
/// where the kernel lives must fail closed, not boot a distro default
/// from `$PATH`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerRequest {
    /// Firecracker binary. `None` resolves the first existing entry of
    /// `BackendKind::Firecracker::default_binaries()`.
    pub binary: Option<PathBuf>,
    /// Uncompressed kernel image, absolute.
    pub kernel_image: PathBuf,
    /// Root filesystem image, absolute.
    pub rootfs_image: PathBuf,
    /// Directory for the API socket, logs and metrics.
    pub runtime_dir: PathBuf,
    pub vcpus: u32,
    pub memory_mib: u32,
    /// Guest vsock CID. Must be >= 3 per the Firecracker API.
    pub guest_cid: u32,
    /// Kernel command line. `None` uses the Firecracker default.
    pub boot_args: Option<String>,
    /// Wall-clock budget for boot + configure + start.
    pub boot_timeout_secs: u64,
}

impl Default for FirecrackerRequest {
    fn default() -> Self {
        Self {
            binary: None,
            kernel_image: PathBuf::new(),
            rootfs_image: PathBuf::new(),
            runtime_dir: PathBuf::new(),
            vcpus: 2,
            memory_mib: 512,
            guest_cid: 3,
            boot_args: None,
            boot_timeout_secs: DEFAULT_BOOT_TIMEOUT_SECS,
        }
    }
}

impl FirecrackerRequest {
    pub fn validate(&self) -> Result<()> {
        for (label, p) in [
            ("kernel_image", &self.kernel_image),
            ("rootfs_image", &self.rootfs_image),
        ] {
            if p.as_os_str().is_empty() {
                return Err(anyhow!("firecracker {label} is not set"));
            }
            if !p.is_absolute() {
                return Err(anyhow!(
                    "firecracker {label} must be an absolute path: {}",
                    p.display()
                ));
            }
            if !p.exists() {
                return Err(anyhow!(
                    "firecracker {label} does not exist: {}",
                    p.display()
                ));
            }
        }
        if self.runtime_dir.as_os_str().is_empty() {
            return Err(anyhow!("firecracker runtime_dir is not set"));
        }
        if !self.runtime_dir.is_absolute() {
            return Err(anyhow!(
                "firecracker runtime_dir must be absolute: {}",
                self.runtime_dir.display()
            ));
        }
        if !(MIN_VCPUS..=MAX_VCPUS).contains(&self.vcpus) {
            return Err(anyhow!(
                "firecracker vcpus {} out of range [{MIN_VCPUS}, {MAX_VCPUS}]",
                self.vcpus
            ));
        }
        if !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(anyhow!(
                "firecracker memory_mib {} out of range [{MIN_MEMORY_MIB}, {MAX_MEMORY_MIB}]",
                self.memory_mib
            ));
        }
        if self.guest_cid < 3 {
            return Err(anyhow!(
                "firecracker guest_cid must be >= 3 (CID 0..2 are reserved): {}",
                self.guest_cid
            ));
        }
        if self.boot_timeout_secs == 0 || self.boot_timeout_secs > HARD_BOOT_TIMEOUT_SECS {
            return Err(anyhow!(
                "firecracker boot_timeout_secs {} out of range [1, {HARD_BOOT_TIMEOUT_SECS}]",
                self.boot_timeout_secs
            ));
        }
        if let Some(a) = &self.boot_args {
            if a.len() > MAX_BOOT_ARGS_BYTES {
                return Err(anyhow!("firecracker boot_args exceeds the API limit"));
            }
            if a.chars().any(|c| c.is_control() && c != ' ' && c != '\t') {
                return Err(anyhow!("firecracker boot_args contains control characters"));
            }
        }
        Ok(())
    }
}

// ============================================================================
// REQUEST
// ============================================================================

/// What the caller asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationRequest {
    pub tier: IsolationTier,
    pub workspace: PathBuf,
    pub writable_extra: Vec<PathBuf>,
    pub memory_limit_bytes: Option<u64>,
    pub process_limit: Option<u32>,
    /// Include toolchain directories (`CARGO_HOME`, `~/.rustup`, …)
    /// in the writable set. This is a real reduction in isolation; the
    /// resulting proof says so in its `toolchain_paths_included`
    /// mechanism detail.
    pub include_toolchain: bool,
    /// Whether a requested memory/process limit is a hard requirement.
    ///
    /// This distinction matters because limits are usually *defaulted*
    /// rather than *chosen*. The CLI ships `--sandbox-memory-mb 2048`
    /// and `--sandbox-max-pids 128`; treating those defaults as
    /// requirements would refuse every run on a host where cgroup v2
    /// is not delegated, which trains operators to disable the thing
    /// rather than to understand it. So:
    ///
    ///   * `true` — the operator named the limits (or asked for
    ///     `--sandbox strict`). A limit that was requested and did not
    ///     install makes the proof unverified and, under a fail-closed
    ///     policy, refuses the run.
    ///   * `false` — the limit is a default. A missing limit is still
    ///     recorded, still visible in the signed headline, and still
    ///     reported by `milo isolation`, but it does not decide the
    ///     verdict.
    pub require_limits: bool,
    /// Required when `tier.requires_microvm()`.
    pub microvm: Option<FirecrackerRequest>,
}

impl IsolationRequest {
    pub fn new(tier: IsolationTier, workspace: impl Into<PathBuf>) -> Self {
        Self {
            tier,
            workspace: workspace.into(),
            writable_extra: Vec::new(),
            memory_limit_bytes: None,
            process_limit: None,
            include_toolchain: false,
            require_limits: false,
            microvm: None,
        }
    }

    pub fn with_writable(mut self, p: impl Into<PathBuf>) -> Self {
        self.writable_extra.push(p.into());
        self
    }

    pub fn with_limits(mut self, memory_bytes: Option<u64>, processes: Option<u32>) -> Self {
        self.memory_limit_bytes = memory_bytes;
        self.process_limit = processes;
        self
    }

    /// Make the limits hard requirements. See the field doc for why
    /// this is not the default.
    pub fn requiring_limits(mut self, on: bool) -> Self {
        self.require_limits = on;
        self
    }

    pub fn with_toolchain(mut self, on: bool) -> Self {
        self.include_toolchain = on;
        self
    }

    pub fn with_microvm(mut self, m: FirecrackerRequest) -> Self {
        self.microvm = Some(m);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.workspace.as_os_str().is_empty() {
            return Err(anyhow!("isolation workspace is not set"));
        }
        if self.writable_extra.len() > MAX_WRITABLE_EXTRA {
            return Err(anyhow!(
                "isolation writable_extra has {} entries, max {MAX_WRITABLE_EXTRA}",
                self.writable_extra.len()
            ));
        }
        if self.tier.requires_microvm() {
            let Some(m) = self.microvm.as_ref() else {
                return Err(anyhow!(
                    "isolation tier '{}' requires a microvm configuration",
                    self.tier.label()
                ));
            };
            m.validate()?;
        }
        // Workspace + writable paths are validated by `SandboxConfig`
        // before any kernel call. Validating here too would mean two
        // copies of the same rules; the sandbox config is the single
        // authority, and it refuses a root, an uncanonicalizable path,
        // and a non-existent `writable_extra`.
        Ok(())
    }

    /// Build the `SandboxConfig` for this request.
    ///
    /// `strict` is a parameter, not a constant, and every production
    /// caller passes `false` on purpose: the enforcer wants the full
    /// report of what was and was not installed so it can make the
    /// fail-closed decision itself, in one place, with the complete
    /// detail in the error message.
    pub fn sandbox_config(&self, strict: bool) -> SandboxConfig {
        let mut cfg = SandboxConfig::for_workspace(self.workspace.clone());
        cfg.writable_extra = self.writable_extra.clone();
        cfg.memory_limit_bytes = self.memory_limit_bytes;
        cfg.process_limit = self.process_limit;
        cfg.include_toolchain = self.include_toolchain;
        cfg.strict = strict;
        cfg
    }
}

// ============================================================================
// MECHANISM
// ============================================================================

/// One enforced (or attempted-and-skipped) mechanism.
///
/// `required` is the distinction that makes the honesty rule workable.
/// It separates two facts that otherwise collapse into one boolean:
///
///   * **Required** — this platform and this tier are supposed to
///     install this, and did not. That is a gap in the isolation, it
///     makes the whole proof unverified, and it caps the signed
///     attestation at SLSA L2.
///   * **Informational** — a dimension nobody claimed to confine, and
///     the proof is careful to say so. "We did not attempt network
///     confinement inside a microVM" is not the same fact as "we
///     attempted network confinement and the kernel refused".
///     Collapsing the two would mean a Firecracker run can never be
///     called isolated, which is as dishonest in the pessimistic
///     direction as the old "verified: true with no sandbox" was in the
///     optimistic one.
///
/// Only required mechanisms become attestation claims, so
/// `derive_slsa_level`'s `all(|c| c.verified)` tests exactly the set
/// that was supposed to be in force. Informational facts travel inside
/// the headline claim's detail, which the signature covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mechanism {
    pub name: String,
    /// `true` only when the mechanism is actually in force.
    pub installed: bool,
    /// Whether the absence of this mechanism invalidates the proof.
    pub required: bool,
    pub detail: String,
}

impl Mechanism {
    /// A mechanism the tier was supposed to install, and did.
    pub fn required(name: &str, detail: impl Into<String>) -> Self {
        Self::built(name, true, true, detail)
    }

    /// A mechanism the tier was supposed to install, and did not.
    pub fn required_missing(name: &str, detail: impl Into<String>) -> Self {
        Self::built(name, false, true, detail)
    }

    /// A mechanism that is in force but is not load-bearing for the
    /// verdict (an extra hardening layer).
    pub fn installed(name: &str, detail: impl Into<String>) -> Self {
        Self::built(name, true, false, detail)
    }

    /// A dimension nobody claimed to confine. Recorded so the gap is
    /// explicit; does not invalidate the proof.
    pub fn skipped(name: &str, detail: impl Into<String>) -> Self {
        Self::built(name, false, false, detail)
    }

    fn built(name: &str, installed: bool, required: bool, detail: impl Into<String>) -> Self {
        Self {
            name: truncate_string(name.to_string(), MAX_MECHANISM_NAME_BYTES),
            installed,
            required,
            detail: truncate_string(detail.into(), MAX_MECHANISM_DETAIL_BYTES),
        }
    }
}

// ============================================================================
// VM RECEIPT
// ============================================================================

/// What a microVM backend reports back after a successful boot.
///
/// This is what turns "we used Firecracker" from a config flag into a
/// receipt: the VM id, the API socket, the resources actually granted,
/// and the client state after `InstanceStart`. Every field is
/// verifiable by a third party who re-derives `receipt_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmReceipt {
    /// Backend that booted it (`firecracker`, `qemu`, `container`).
    pub backend: String,
    pub vm_id: String,
    pub api_socket: String,
    pub vcpus: u32,
    pub memory_mib: u32,
    /// Firecracker client state after `InstanceStart` (`Running`).
    pub client_state: String,
    /// Content hash over every field above, plus this module's
    /// domain separator.
    pub receipt_hash: String,
}

impl VmReceipt {
    pub fn new(
        backend: impl Into<String>,
        vm_id: impl Into<String>,
        api_socket: impl Into<String>,
        vcpus: u32,
        memory_mib: u32,
        client_state: impl Into<String>,
    ) -> Self {
        let mut r = Self {
            backend: truncate_string(backend.into(), MAX_MECHANISM_NAME_BYTES),
            vm_id: truncate_string(vm_id.into(), MAX_MECHANISM_DETAIL_BYTES),
            api_socket: truncate_string(api_socket.into(), MAX_MECHANISM_DETAIL_BYTES),
            vcpus,
            memory_mib,
            client_state: truncate_string(client_state.into(), MAX_MECHANISM_NAME_BYTES),
            receipt_hash: String::new(),
        };
        r.receipt_hash = r.compute_hash();
        r
    }

    fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-vm-receipt-v1\x00");
        write_len(&mut h, self.backend.as_bytes());
        write_len(&mut h, self.vm_id.as_bytes());
        write_len(&mut h, self.api_socket.as_bytes());
        h.update(self.vcpus.to_le_bytes());
        h.update(self.memory_mib.to_le_bytes());
        write_len(&mut h, self.client_state.as_bytes());
        hex::encode(h.finalize())
    }

    pub fn verify_self(&self) -> bool {
        self.receipt_hash == self.compute_hash()
    }
}

// ============================================================================
// PROOF
// ============================================================================

/// The record of what isolation a run actually got.
///
/// Constructed only by `IsolationEnforcer::enforce`, and only through
/// `new`, which computes `proof_hash` from the content. `verify_self`
/// re-derives it. The hash covers every verdict-bearing field and
/// deliberately excludes `enforced_at_unix`, so two identical
/// enforcement runs on two machines produce the same hash — which is
/// what makes the proof comparable across hosts, and what lets a
/// verifier diff "what changed" without diffing timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationProof {
    pub schema: u32,
    pub requested_tier: IsolationTier,
    /// What was actually installed. Equal to `requested_tier` unless
    /// the policy permitted a degradation.
    pub applied_tier: IsolationTier,
    pub platform: String,
    pub mechanisms: Vec<Mechanism>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm: Option<VmReceipt>,
    pub degraded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degradation_reason: Option<String>,
    /// Excluded from `proof_hash` on purpose — see the type doc.
    pub enforced_at_unix: i64,
    pub proof_hash: String,
}

impl IsolationProof {
    /// Record what a tier application actually achieved.
    ///
    /// Public because the construction is *not* a trust boundary: the
    /// proof hash is computed from the arguments here, so a caller
    /// cannot produce a proof that claims something its own digest
    /// does not cover. What a caller *can* do is lie about which tier
    /// was requested and which was applied — so the only rule that
    /// matters is the one `IsolationEnforcer` follows: call this with
    /// what `sandbox::apply` / the microVM runtime returned, never with
    /// what was hoped for.
    ///
    /// `degraded` and `degradation_reason` are derived here, not
    /// accepted, so a proof can never claim to be at its requested tier
    /// while carrying a weaker one.
    pub fn record(
        requested_tier: IsolationTier,
        applied_tier: IsolationTier,
        platform: impl Into<String>,
        mechanisms: Vec<Mechanism>,
        vm: Option<VmReceipt>,
    ) -> Self {
        let mut mechanisms = mechanisms;
        mechanisms.truncate(MAX_MECHANISMS);
        let degraded = applied_tier.rank() < requested_tier.rank();
        let degradation_reason = if degraded {
            Some(truncate_string(
                format!(
                    "requested tier '{}' (rank {}) could not be established; \
                     applied '{}' (rank {})",
                    requested_tier.label(),
                    requested_tier.rank(),
                    applied_tier.label(),
                    applied_tier.rank(),
                ),
                MAX_REASON_BYTES,
            ))
        } else {
            None
        };
        let mut p = Self {
            schema: SCHEMA_VERSION,
            requested_tier,
            applied_tier,
            platform: truncate_string(platform.into(), MAX_MECHANISM_NAME_BYTES),
            mechanisms,
            vm,
            degraded,
            degradation_reason,
            enforced_at_unix: now_unix(),
            proof_hash: String::new(),
        };
        p.recompute_hash();
        p
    }

    fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(PROOF_HASH_DOMAIN);
        h.update(self.schema.to_le_bytes());
        h.update(self.requested_tier.rank().to_le_bytes());
        h.update(self.applied_tier.rank().to_le_bytes());
        write_len(&mut h, self.platform.as_bytes());
        h.update((self.mechanisms.len() as u64).to_le_bytes());
        for m in &self.mechanisms {
            write_len(&mut h, m.name.as_bytes());
            h.update([if m.installed { 1u8 } else { 0u8 }]);
            h.update([if m.required { 1u8 } else { 0u8 }]);
            write_len(&mut h, m.detail.as_bytes());
        }
        match &self.vm {
            Some(v) => {
                h.update([1u8]);
                write_len(&mut h, v.receipt_hash.as_bytes());
            }
            None => h.update([0u8]),
        }
        h.update([if self.degraded { 1u8 } else { 0u8 }]);
        match &self.degradation_reason {
            Some(r) => {
                h.update([1u8]);
                write_len(&mut h, r.as_bytes());
            }
            None => h.update([0u8]),
        }
        hex::encode(h.finalize())
    }

    /// Recompute `proof_hash` from the current content.
    ///
    /// Called by [`IsolationProof::record`], and by nothing else. Kept
    /// as a named method so the digest is derived in exactly one place
    /// and `verify_self` can never drift from it.
    pub(crate) fn recompute_hash(&mut self) {
        self.proof_hash = self.compute_hash();
    }

    /// Recompute and compare. Cheap enough to run on every load of a
    /// stored proof, and the only way a stored proof can be trusted.
    pub fn verify_self(&self) -> bool {
        self.proof_hash == self.compute_hash()
    }

    /// Whether the requested tier was met and every mechanism it was
    /// supposed to install really is in force.
    ///
    /// This is the single boolean that decides whether an attestation
    /// may say `verified: true`. A proof with a *required* mechanism
    /// missing is not "mostly verified"; it is unverified, and the
    /// attestation must say so. A proof that merely records an
    /// informational gap — "no network confinement was attempted here" —
    /// is not penalised, because no such confinement was ever claimed.
    ///
    /// A proof with **no required mechanisms at all** is unverified.
    /// "Nothing was required, therefore everything was fine" is the
    /// same shape of lie as "everything was fine, therefore nothing was
    /// required".
    pub fn is_verified(&self) -> bool {
        let required: Vec<&Mechanism> = self.mechanisms.iter().filter(|m| m.required).collect();
        !self.degraded && !required.is_empty() && required.iter().all(|m| m.installed)
    }

    pub fn mechanism(&self, name: &str) -> Option<&Mechanism> {
        self.mechanisms.iter().find(|m| m.name == name)
    }

    /// The mechanisms that decide the verdict.
    pub fn required_mechanisms(&self) -> impl Iterator<Item = &Mechanism> {
        self.mechanisms.iter().filter(|m| m.required)
    }

    /// The mechanisms that do not decide the verdict but are still
    /// recorded for the reader.
    pub fn informational_mechanisms(&self) -> impl Iterator<Item = &Mechanism> {
        self.mechanisms.iter().filter(|m| !m.required)
    }

    /// Whether filesystem confinement outside the workspace is
    /// actually in force. `false` on Windows at user privilege even
    /// when the job object installed cleanly — a job object bounds
    /// processes and memory, it does not confine the filesystem, and a
    /// proof that blurs those is worse than no proof.
    pub fn confines_filesystem(&self) -> bool {
        self.mechanism("filesystem_confinement")
            .map(|m| m.installed)
            .unwrap_or(false)
    }

    pub fn confines_network(&self) -> bool {
        self.mechanism("network_confinement")
            .map(|m| m.installed)
            .unwrap_or(false)
    }

    /// One-line human summary.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "isolation: requested={} applied={} platform={} verified={}",
            self.requested_tier.label(),
            self.applied_tier.label(),
            self.platform,
            self.is_verified()
        );
        let names: Vec<&str> = self
            .required_mechanisms()
            .filter(|m| m.installed)
            .map(|m| m.name.as_str())
            .collect();
        s.push_str(&format!(" layers=[{}]", names.join(",")));
        if let Some(r) = &self.degradation_reason {
            s.push_str(&format!(" degraded={r}"));
        }
        truncate_string(s, MAX_SUMMARY_BYTES)
    }

    /// Multi-line human render. Every mechanism, installed or not.
    #[expect(
        clippy::string_slice,
        reason = "the receipt hash is hex, so byte 16 is a char boundary"
    )]
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.summary());
        out.push('\n');
        for m in &self.mechanisms {
            out.push_str(&format!(
                "  [{}] {}{} — {}\n",
                if m.installed { "on " } else { "off" },
                m.name,
                if m.required { "" } else { " (informational)" },
                m.detail
            ));
        }
        if let Some(vm) = &self.vm {
            out.push_str(&format!(
                "  vm: backend={} id={} socket={} vcpus={} mem_mib={} state={} receipt={}\n",
                vm.backend,
                vm.vm_id,
                vm.api_socket,
                vm.vcpus,
                vm.memory_mib,
                vm.client_state,
                &vm.receipt_hash[..vm.receipt_hash.len().min(16)]
            ));
        }
        out.push_str(&format!("  proof_hash={}\n", self.proof_hash));
        out
    }

    // ------------------------------------------------------------------
    // ATTESTATION PROJECTION
    // ------------------------------------------------------------------

    /// The `IsolationClaim`s this proof contributes to a signed
    /// attestation.
    ///
    /// Three groups, in order:
    ///
    ///   1. `isolation_tier` — the headline. Its `detail` carries every
    ///      verdict-bearing fact: requested tier, applied tier,
    ///      platform, whether the filesystem and the network are
    ///      actually confined, the microVM receipt if any, and any
    ///      degradation. `verified` is `proof.is_verified()`.
    ///   2. One claim per **required** mechanism, `verified =
    ///      mechanism.installed`. `derive_slsa_level` requires *all*
    ///      claims verified for L3, so one missing required layer caps
    ///      the attestation at L2.
    ///   3. `isolation_proof` — the content hash, pinning the verdict
    ///      to the exact proof that produced it.
    ///
    /// Informational mechanisms deliberately produce **no** claim.
    /// They are not skipped, though — each one is folded into the
    /// headline detail as `name=not-enforced`, so the gap is inside the
    /// signature without being able to masquerade as a failed gate.
    pub fn as_claims(&self) -> Vec<IsolationClaim> {
        let mut out = Vec::with_capacity(self.required_mechanisms().count() + 2);

        let mut headline = format!(
            "requested={} applied={} platform={} filesystem_confined={} network_confined={}",
            self.requested_tier.label(),
            self.applied_tier.label(),
            self.platform,
            self.confines_filesystem(),
            self.confines_network(),
        );
        if let Some(r) = &self.degradation_reason {
            headline.push_str(&format!(" DEGRADED: {r}"));
        }
        if let Some(vm) = &self.vm {
            headline.push_str(&format!(
                " microvm_backend={} vm_id={} receipt={}",
                vm.backend, vm.vm_id, vm.receipt_hash
            ));
        }
        let informational: Vec<&Mechanism> = self.informational_mechanisms().collect();
        if !informational.is_empty() {
            let parts: Vec<String> = informational
                .iter()
                .map(|m| {
                    format!(
                        "{}={}",
                        m.name,
                        if m.installed {
                            "enforced"
                        } else {
                            "not-enforced"
                        }
                    )
                })
                .collect();
            headline.push_str(&format!(" additional=[{}]", parts.join(",")));
        }
        out.push(IsolationClaim::new(
            format!("isolation_tier:{}", self.applied_tier.label()),
            headline,
            self.is_verified(),
        ));

        for m in self.required_mechanisms() {
            out.push(IsolationClaim::new(
                format!("isolation_mechanism:{}", m.name),
                m.detail.clone(),
                m.installed,
            ));
        }

        out.push(IsolationClaim::new(
            "isolation_proof",
            format!(
                "sha256={} stored={} schema={} enforced_at_unix={} self_consistent={}",
                // The RECOMPUTED digest, not `self.proof_hash`.
                //
                // A proof whose stored hash no longer matches its
                // content has been edited. If the claim pinned the
                // stored value, the edit would be invisible to anything
                // that reads the attestation without first calling
                // `verify_self()`. Pinning the recomputed value means
                // the claim and the field disagree, and the two
                // together make the tamper unambiguous.
                self.compute_hash(),
                self.proof_hash,
                self.schema,
                self.enforced_at_unix,
                self.verify_self()
            ),
            self.is_verified(),
        ));

        out
    }

    // ------------------------------------------------------------------
    // EVIDENCE PROJECTION
    // ------------------------------------------------------------------

    /// The evidence entries this proof contributes to an
    /// `EvidenceStore`.
    ///
    /// Two entries, deliberately pointing in opposite directions when
    /// the proof is degraded: one `Supports` the claim that the
    /// applied tier was enforced, one `Refutes` the claim that the
    /// requested tier was enforced. Recording only the flattering half
    /// would let a degraded run reach `Supported` on the
    /// `isolation_enforced` claim and open the completion gate.
    ///
    /// `id_base` is the first evidence id; entries are numbered
    /// consecutively from it.
    pub fn as_evidence(&self, id_base: u64) -> Vec<Evidence> {
        let mut out = Vec::with_capacity(3);
        let mut next = id_base;

        let applied_ok = self.is_verified();

        out.push(
            Evidence::new(
                next,
                ClaimKind::IsolationEnforced,
                EVIDENCE_SUBJECT,
                EvidenceKind::PolicyCheck,
                EvidenceStrength::Authoritative,
                if applied_ok {
                    EvidenceDirection::Supports
                } else {
                    EvidenceDirection::Neutral
                },
                format!("isolation://proof/{}", self.proof_hash),
            )
            .with_content_hash(&self.proof_hash)
            .with_note(format!(
                "enforced isolation tier '{}' on {} (requested '{}')",
                self.applied_tier.label(),
                self.platform,
                self.requested_tier.label()
            ))
            .with_producer("milo::isolation", true),
        );
        next = next.saturating_add(1);

        if !applied_ok {
            out.push(
                Evidence::new(
                    next,
                    ClaimKind::IsolationEnforced,
                    EVIDENCE_SUBJECT,
                    EvidenceKind::SecurityScan,
                    EvidenceStrength::Authoritative,
                    EvidenceDirection::Refutes,
                    format!("isolation://degraded/{}", self.proof_hash),
                )
                .with_content_hash(&self.proof_hash)
                .with_note(
                    self.degradation_reason
                        .clone()
                        .unwrap_or_else(|| "isolation was not fully enforced".into()),
                )
                .with_producer("milo::isolation", true),
            );
        }

        out
    }
}

// ============================================================================
// POLICY
// ============================================================================

/// What the deployment requires.
///
/// This is the *policy* half of the decision. The enforcer answers
/// "what happened"; the policy answers "was that enough". Keeping them
/// separate is what makes `allow_degraded` an explicit, auditable
/// choice by the operator instead of an implicit consequence of which
/// platform backend happened to be compiled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationPolicy {
    /// The weakest tier that still satisfies the policy. A proof below
    /// this is rejected *even when* `allow_degraded` is set — "degrade
    /// but not below the floor" is the only coherent reading of the
    /// two flags together.
    pub minimum_tier: IsolationTier,
    /// Whether a run may proceed below `requested_tier` (but never
    /// below `minimum_tier`), recording the degradation in the proof
    /// and the attestation.
    pub allow_degraded: bool,
}

impl IsolationPolicy {
    /// Refuse anything below the requested tier. The production
    /// default.
    pub fn fail_closed(minimum_tier: IsolationTier) -> Self {
        Self {
            minimum_tier,
            allow_degraded: false,
        }
    }

    /// Permit a documented, attested degradation down to
    /// `minimum_tier`. Only for local development on a platform that
    /// cannot offer the requested tier — and even then the
    /// attestation carries `verified: false` and the run drops to
    /// SLSA L2.
    pub fn degraded_allowed(minimum_tier: IsolationTier) -> Self {
        Self {
            minimum_tier,
            allow_degraded: true,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.allow_degraded && self.minimum_tier == IsolationTier::Firecracker {
            return Err(anyhow!(
                "isolation policy cannot allow degradation below 'firecracker': \
                 a deployment that demands firecracker must fail closed"
            ));
        }
        Ok(())
    }
}

impl Default for IsolationPolicy {
    /// The shipped default: kernel-enforced OS sandbox, no
    /// degradation. `InProcess` alone is not an acceptable production
    /// posture, which is why it is not the default floor either.
    fn default() -> Self {
        Self::fail_closed(IsolationTier::OsSandbox)
    }
}

impl Default for IsolationEnforcer {
    fn default() -> Self {
        Self::new(IsolationPolicy::default())
    }
}

// ============================================================================
// MICROVM RUNTIME
// ============================================================================

/// The seam between the tier ladder and an actual hypervisor.
///
/// It exists for two reasons, and the second is the important one:
///
///   1. Testability. The enforcement path — including its fail-closed
///      branches — is exercised by tests that must run on a laptop
///      with no KVM.
///   2. Single caller. `FirecrackerRuntime` and any future backend are
///      reached from exactly one place, `enforce`, so a new backend
///      cannot acquire its own bypass path.
#[async_trait::async_trait]
pub trait MicroVmRuntime: Send + Sync {
    /// Stable name, recorded in the proof.
    fn name(&self) -> &'static str;

    /// Whether this runtime can boot right now. Must not lie in the
    /// optimistic direction: `Available` with a boot that then fails
    /// turns a clear configuration error into a run-time surprise.
    fn availability(&self) -> TierAvailability;

    /// Boot a microVM and return its receipt. `Err` means the tier was
    /// not established, with a reason fit to print.
    async fn boot(&self, req: &IsolationRequest) -> Result<VmReceipt>;
}

// ============================================================================
// ENFORCER
// ============================================================================

/// The one function in this workspace that applies isolation.
#[derive(Clone)]
pub struct IsolationEnforcer {
    policy: IsolationPolicy,
    runtime: std::sync::Arc<dyn MicroVmRuntime>,
}

impl std::fmt::Debug for IsolationEnforcer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IsolationEnforcer")
            .field("runtime", &self.runtime.name())
            .finish_non_exhaustive()
    }
}

impl IsolationEnforcer {
    pub fn new(policy: IsolationPolicy) -> Self {
        Self {
            policy,
            runtime: std::sync::Arc::new(FirecrackerRuntime::new()),
        }
    }

    pub fn policy(&self) -> &IsolationPolicy {
        &self.policy
    }

    /// Substitute the microVM runtime. Tests use this; production
    /// keeps the Firecracker runtime.
    pub fn with_runtime(mut self, runtime: std::sync::Arc<dyn MicroVmRuntime>) -> Self {
        self.runtime = runtime;
        self
    }

    /// Report which tiers this machine can reach, without applying
    /// anything. Powers `milo doctor --json` and the desktop
    /// isolation panel.
    pub fn ladder_report(&self) -> Vec<(IsolationTier, TierAvailability)> {
        IsolationTier::ladder()
            .iter()
            .map(|t| {
                let avail = match t {
                    IsolationTier::InProcess => TierAvailability::Available,
                    IsolationTier::OsSandbox => os_sandbox_availability(),
                    IsolationTier::Container
                    | IsolationTier::MicroVm
                    | IsolationTier::Firecracker => self.runtime.availability(),
                };
                (*t, avail)
            })
            .collect()
    }

    /// Enforce `req` under `self.policy`, applying every time it is
    /// called.
    ///
    /// Order of operations, and each step is a refusal point:
    ///
    ///   1. Kill switch. A globally engaged kill switch means "no new
    ///      work starts". Isolation is new work. Checked before the
    ///      kernel is touched.
    ///   2. Request and policy validation.
    ///   3. Tier application. The platform backend is always called in
    ///      NON-strict mode so this function receives a complete
    ///      report of every layer attempted, installed or skipped.
    ///   4. The decision (`decide`).
    pub async fn enforce(&self, req: &IsolationRequest) -> Result<IsolationProof> {
        self.guard(req)?;
        let proof = self.apply(req).await?;
        self.decide(req, proof)
    }

    /// Enforce `req` at most once per process.
    ///
    /// OS isolation is a **process-global** fact, not a per-run one:
    /// `sandbox::apply` installs Landlock/seccomp/Job Object on the
    /// current process and cannot be uninstalled. Applying it again
    /// for a second run in the same process is harmless but wasteful,
    /// and — more importantly — it means "what isolation is this
    /// process under?" has two answers instead of one, which is how a
    /// signed attestation ends up describing a state nobody can
    /// reproduce.
    ///
    /// So the proof is memoised process-wide and keyed on the exact
    /// request. A cached proof is still re-validated against the
    /// caller's policy (`decide`), so a stricter policy later in the
    /// same process cannot be satisfied by a laxer proof from earlier
    /// — it gets refused, which is the correct direction.
    pub async fn enforce_once(&self, req: &IsolationRequest) -> Result<IsolationProof> {
        self.guard(req)?;

        if let Some((cached_req, cached)) = process_isolation() {
            // The cache key is the WHOLE request, not just the tier.
            // Two runs in the same process can confine different
            // workspaces; handing the second one the first one's proof
            // would attest to a boundary that was never applied to it.
            if cached_req == *req && cached.verify_self() {
                return self.decide(req, cached);
            }
        }

        let proof = self.apply(req).await?;
        let decided = self.decide(req, proof.clone())?;
        store_process_isolation(req.clone(), decided.clone());
        Ok(decided)
    }

    /// Steps 1 and 2 of `enforce`: the refusal points that must hold
    /// before the kernel is touched.
    fn guard(&self, req: &IsolationRequest) -> Result<()> {
        crate::kill_switch::check().map_err(|engaged| {
            anyhow!(
                "isolation refused: kill switch engaged ({}): {}",
                engaged.level.label(),
                engaged.reason
            )
        })?;
        req.validate()?;
        self.policy.validate()?;
        Ok(())
    }

    /// Step 3: apply the requested tier and build the proof.
    async fn apply(&self, req: &IsolationRequest) -> Result<IsolationProof> {
        let (applied, mechanisms, vm) = match req.tier {
            IsolationTier::InProcess => {
                (IsolationTier::InProcess, in_process_mechanisms(req), None)
            }
            IsolationTier::OsSandbox => {
                let (tier, mechs) = apply_os_sandbox(req);
                (tier, mechs, None)
            }
            tier @ IsolationTier::Container
            | tier @ IsolationTier::MicroVm
            | tier @ IsolationTier::Firecracker => {
                // MicroVM tiers. Availability first, so the refusal
                // message names the actual blocker instead of a boot
                // failure three minutes later.
                let avail = self.runtime.availability();
                if !avail.is_available() {
                    return Err(anyhow!(
                        "isolation tier '{}' is unavailable: {}",
                        tier.label(),
                        avail.reason().unwrap_or("unknown reason")
                    ));
                }
                let receipt = self.runtime.boot(req).await.map_err(|e| {
                    anyhow!("isolation tier '{}' failed to boot: {:#}", tier.label(), e)
                })?;
                let mechs = microvm_mechanisms(tier, &receipt);
                (tier, mechs, Some(receipt))
            }
        };

        Ok(IsolationProof::record(
            req.tier,
            applied,
            sandbox::describe().platform,
            mechanisms,
            vm,
        ))
    }

    /// Step 4: the fail-closed decision, in one place.
    fn decide(&self, req: &IsolationRequest, proof: IsolationProof) -> Result<IsolationProof> {
        if proof.applied_tier.rank() < self.policy.minimum_tier.rank() {
            return Err(anyhow!(
                "isolation below policy floor: requested '{}' (rank {}), \
                 applied '{}' (rank {}), policy requires at least '{}' (rank {}). {}",
                req.tier.label(),
                req.tier.rank(),
                proof.applied_tier.label(),
                proof.applied_tier.rank(),
                self.policy.minimum_tier.label(),
                self.policy.minimum_tier.rank(),
                describe_missing(&proof.mechanisms)
            ));
        }

        if proof.degraded && !self.policy.allow_degraded {
            return Err(anyhow!(
                "isolation tier '{}' could not be established: {} \
                 (policy is fail-closed at minimum tier '{}')",
                proof.requested_tier.label(),
                proof
                    .degradation_reason
                    .as_deref()
                    .unwrap_or("unknown degradation"),
                self.policy.minimum_tier.label()
            ));
        }

        Ok(proof)
    }
}

// ============================================================================
// PROCESS-WIDE ISOLATION STATE
// ============================================================================

fn process_slot() -> &'static std::sync::Mutex<Option<(IsolationRequest, IsolationProof)>> {
    static SLOT: std::sync::OnceLock<std::sync::Mutex<Option<(IsolationRequest, IsolationProof)>>> =
        std::sync::OnceLock::new();
    SLOT.get_or_init(|| std::sync::Mutex::new(None))
}

fn process_isolation() -> Option<(IsolationRequest, IsolationProof)> {
    process_slot().lock().ok().and_then(|g| g.clone())
}

fn store_process_isolation(req: IsolationRequest, proof: IsolationProof) {
    if let Ok(mut g) = process_slot().lock() {
        *g = Some((req, proof));
    }
}

/// The proof memoised for this process, if any.
///
/// Public read-only view of the process-wide isolation state, for
/// `milo doctor` / `milo isolation` and the desktop status panel.
///
/// Only returns a proof that still verifies, so a hand-edited or
/// corrupt entry reads as "none" instead of as a forged verdict.
pub fn process_isolation_snapshot() -> Option<IsolationProof> {
    process_isolation()
        .map(|(_, p)| p)
        .filter(IsolationProof::verify_self)
}

/// Drop the memoised process isolation state.
///
/// Test-only. Isolation is installed by the kernel and cannot be
/// uninstalled, so a test that memoises an `InProcess` proof would
/// otherwise poison every later test in the same binary.
#[cfg(any(test, feature = "test-support"))]
pub fn reset_process_isolation() {
    if let Ok(mut g) = process_slot().lock() {
        *g = None;
    }
}

fn describe_missing(mechanisms: &[Mechanism]) -> String {
    let missing: Vec<&str> = mechanisms
        .iter()
        .filter(|m| !m.installed)
        .map(|m| m.name.as_str())
        .collect();
    if missing.is_empty() {
        String::from("no mechanism details recorded")
    } else {
        format!("not installed: {}", missing.join(", "))
    }
}

// ============================================================================
// TIER APPLICATION
// ============================================================================

fn in_process_mechanisms(req: &IsolationRequest) -> Vec<Mechanism> {
    vec![
        Mechanism::required(
            "workspace_confinement",
            format!(
                "tools::safe_join confines every relative path under {}",
                req.workspace.display()
            ),
        ),
        Mechanism::required(
            "ticketed_execution",
            "AuthorizedExecutor requires a live, in-scope, unexpired, non-revoked ExecutionTicket \
             for every workspace-mutating call",
        ),
        // Informational on purpose. `InProcess` never claimed kernel
        // confinement, so its absence is not a failed gate — it is the
        // whole definition of the tier, and the headline claim already
        // says `applied=in_process` with `filesystem_confined=false`.
        Mechanism::skipped(
            "filesystem_confinement",
            "InProcess applies no kernel confinement: a spawned subprocess can write anywhere \
             the user can",
        ),
        Mechanism::skipped(
            "network_confinement",
            "InProcess applies no kernel network confinement",
        ),
        Mechanism::skipped(
            "resource_limits",
            "InProcess applies no memory or process limit",
        ),
    ]
}

/// Availability of the OS sandbox on this machine, without applying it.
fn os_sandbox_availability() -> TierAvailability {
    let caps = sandbox::describe();
    if caps.backend == "none" {
        return TierAvailability::unavailable(format!(
            "no OS sandbox backend is compiled for platform '{}'",
            caps.platform
        ));
    }
    if !caps.supports_filesystem && !caps.supports_memory_limit {
        return TierAvailability::unavailable(format!(
            "the '{}' backend offers no filesystem and no resource confinement",
            caps.backend
        ));
    }
    TierAvailability::Available
}

/// Apply the OS sandbox and report what actually landed.
///
/// The backend runs with `strict = false` on purpose: this function
/// needs the full picture. Making the backends fail-closed themselves
/// would mean the reason for a refusal is printed from four different
/// places and lost whenever the layer that failed was the third of
/// four. `IsolationEnforcer::enforce` decides.
fn apply_os_sandbox(req: &IsolationRequest) -> (IsolationTier, Vec<Mechanism>) {
    let cfg = req.sandbox_config(false);
    let report = match sandbox::apply(&cfg) {
        Ok(r) => r,
        Err(e) => {
            // Non-strict mode has exactly one error path left: the
            // config itself failed to validate, which is a
            // programming error on the caller's side, not a platform
            // limitation. Surfacing it as "nothing installed" keeps
            // the shape uniform without inventing a tier.
            return (
                IsolationTier::InProcess,
                vec![Mechanism::skipped(
                    "os_sandbox",
                    format!("sandbox::apply rejected the configuration: {e:#}"),
                )],
            );
        }
    };
    let caps = sandbox::describe();

    let outcomes = report.effective_layers();
    let mut mechanisms: Vec<Mechanism> = outcomes
        .iter()
        .map(|l| {
            // A platform layer that was supposed to install and did not
            // is a failed gate.
            //
            // `job_object` counts: the caller asked for process and
            // memory limits and did not get them.
            //
            // `windows_fs_isolation` counts too, and that is a
            // deliberate, uncomfortable decision. Windows offers no
            // filesystem isolation at user privilege, so no
            // configuration on this platform can confine the
            // filesystem. Marking it required means a Windows run can
            // sign L2 and never L3 — which is the truth, and which
            // previously the shell papered over by claiming
            // `verified: true` for a claim that never mentioned it.
            // Operators who need L3 run the CLI on Linux or WSL.
            let required = matches!(
                l.name.as_str(),
                "landlock"
                    | "seccomp_blocklist"
                    | "sandbox_init"
                    | "job_object"
                    | "no_new_privs"
                    | "windows_fs_isolation"
            );
            Mechanism::built(
                &truncate_string(l.name.replace(['-', ' '], "_"), MAX_MECHANISM_NAME_BYTES),
                l.installed,
                required,
                l.detail.clone(),
            )
        })
        .collect();

    // Synthesise the two properties an attestation reader actually
    // cares about, so they are queryable instead of inferred from a
    // list of layer names.
    let fs_layer_installed = report
        .layer_outcomes
        .iter()
        .any(|l| matches!(l.name.as_str(), "landlock" | "sandbox_init") && l.installed);
    let net_layer_installed = report
        .layer_outcomes
        .iter()
        .any(|l| l.name == "sandbox_init_network" && l.installed);

    mechanisms.push(if fs_layer_installed {
        Mechanism::required(
            "filesystem_confinement",
            "kernel-enforced write confinement to the workspace and declared writable paths",
        )
    } else {
        Mechanism::required_missing(
            "filesystem_confinement",
            format!(
                "no filesystem confinement layer installed on '{}' (backend '{}')",
                report.platform, caps.backend
            ),
        )
    });

    mechanisms.push(if net_layer_installed {
        Mechanism::required(
            "network_confinement",
            "SBPL profile denies all network access",
        )
    } else {
        // Informational. macOS only denies the network when the
        // profile asks for it, and `auto` mode deliberately does not:
        // a run that needs the network should not be blocked by
        // default. The gap is stated in the signed headline claim.
        Mechanism::skipped(
            "network_confinement",
            "no network confinement layer installed; the run may open sockets",
        )
    });

    let limits_installed = report
        .layer_outcomes
        .iter()
        .any(|l| matches!(l.name.as_str(), "cgroups_v2" | "job_object") && l.installed);
    let limits_requested = req.memory_limit_bytes.is_some() || req.process_limit.is_some();
    // A limit the operator required and that is not in force is a
    // refusal, not a note. It is computed here, next to the mechanism
    // that carries the same fact, so the two cannot drift apart.
    let limits_required_but_missing = required_limits_missing(req, limits_installed);
    mechanisms.push(if limits_installed {
        Mechanism::required(
            "resource_limits",
            format!(
                "memory/process limits enforced (memory_limit_bytes={:?}, process_limit={:?})",
                req.memory_limit_bytes, req.process_limit
            ),
        )
    } else if limits_requested && req.require_limits {
        // The operator named these limits and did not get them. That is
        // a refusal, not a note.
        Mechanism::required_missing(
            "resource_limits",
            format!(
                "memory/process limits were REQUIRED (memory_limit_bytes={:?}, \
                 process_limit={:?}) but no limiting layer installed",
                req.memory_limit_bytes, req.process_limit
            ),
        )
    } else if limits_requested {
        // A default that did not land. Recorded, visible, and inside the
        // signed headline — but not a gate, because the operator did not
        // ask for it. See `IsolationRequest::require_limits`.
        Mechanism::skipped(
            "resource_limits",
            format!(
                "default memory/process limits were requested (memory_limit_bytes={:?}, \
                 process_limit={:?}) but not enforced; this host has no delegated cgroup v2. \
                 Pass --sandbox strict to make this a hard requirement",
                req.memory_limit_bytes, req.process_limit
            ),
        )
    } else {
        Mechanism::skipped(
            "resource_limits",
            "no memory or process limit requested, so none was installed",
        )
    });

    if req.include_toolchain {
        mechanisms.push(Mechanism::installed(
            "toolchain_paths_included",
            "toolchain directories (CARGO_HOME, RUSTUP_HOME, …) are inside the writable set; \
             isolation is reduced accordingly",
        ));
    }

    // The tier is established when at least one confinement layer of
    // the kind this platform offers is in force. A platform that
    // offers none (`backend == "none"`) never reaches OsSandbox.
    let established = os_sandbox_established(
        caps.backend,
        &mechanisms,
        fs_layer_installed,
        limits_installed,
        limits_required_but_missing,
    );

    let tier = if established {
        IsolationTier::OsSandbox
    } else {
        IsolationTier::InProcess
    };

    (tier, mechanisms)
}

/// Whether the operator's EXPLICITLY required limits are missing.
///
/// `--sandbox strict` is documented in the CLI as "enforce these
/// limits or refuse the run" (`crates/cli/src/lib.rs`). The limits are
/// *requested* here, and `require_limits` says the operator did not
/// leave the decision to the host. So all three of these hold: limits
/// were asked for, the operator made them a requirement, and the
/// platform did not enforce them.
///
/// A limit that was only a DEFAULT is deliberately not part of this.
/// On a host without delegated cgroup v2 a missing default is recorded
/// as unenforced and the run continues, because refusing every
/// invocation on such a host is how a hard gate gets switched off
/// wholesale. The difference between a default that did not land and a
/// requirement that did not land is the whole point of this function.
fn required_limits_missing(req: &IsolationRequest, limits_installed: bool) -> bool {
    let limits_requested = req.memory_limit_bytes.is_some() || req.process_limit.is_some();
    limits_requested && req.require_limits && !limits_installed
}

/// Whether the layers a backend reported actually establish the
/// `OsSandbox` tier, or whether the run actually ran at `InProcess`.
///
/// This is the fail-closed boundary of the OS-sandbox tier, so it is a
/// named pure function rather than an inline expression inside a function
/// that can only be reached by talking to the kernel. `apply_os_sandbox`
/// can only be exercised on a machine that really installs Landlock /
/// `sandbox_init` / Job Objects; the DECISION it makes is what has to be
/// pinned, and that part is testable everywhere.
///
/// Four conditions, all required:
///
///   1. A backend exists at all. `backend == "none"` (an unsupported
///      platform, as reported by `sandbox::describe()`) means nothing was
///      even attempted.
///   2. At least one mechanism is installed. An all-skipped report is
///      "nothing was requested", not "everything was granted".
///   3. At least one confinement layer of a kind the platform offers is
///      in force — filesystem (`landlock` / `sandbox_init`) or resource
///      limits (`cgroups_v2` / `job_object`). On Windows this is the
///      decisive one: a job object can be present and *still not enforce
///      what the caller asked for*, in which case `limits_installed` is
///      false and the tier must drop to `InProcess`.
///   4. A limit the operator EXPLICITLY required and that is not in
///      force means the sandbox did not deliver what was asked for,
///      whatever else is in force. Without this, condition 3 would let
///      a host with Landlock but no delegated cgroup v2 sign a
///      `--sandbox strict` run at `OsSandbox` while the limits the
///      operator demanded were never enforced — the run would not be
///      refused, only annotated.
fn os_sandbox_established(
    backend: &str,
    mechanisms: &[Mechanism],
    fs_layer_installed: bool,
    limits_installed: bool,
    required_limits_missing: bool,
) -> bool {
    backend != "none"
        && !mechanisms.iter().all(|m| !m.installed)
        && (fs_layer_installed || limits_installed)
        && !required_limits_missing
}

fn microvm_mechanisms(tier: IsolationTier, receipt: &VmReceipt) -> Vec<Mechanism> {
    vec![
        Mechanism::required(
            "microvm_boundary",
            format!(
                "{} backend booted vm '{}' (receipt {})",
                receipt.backend, receipt.vm_id, receipt.receipt_hash
            ),
        ),
        Mechanism::required(
            "filesystem_confinement",
            "the run executes inside the guest; the host filesystem is reachable only through \
             the declared drives",
        ),
        Mechanism::required(
            "resource_limits",
            format!(
                "guest resources fixed at {} vcpu / {} MiB",
                receipt.vcpus, receipt.memory_mib
            ),
        ),
        // Informational, and it must stay informational. Host-side
        // code configures the guest's interfaces; egress policy inside
        // the guest is the guest image's business. Recording it as a
        // required mechanism would mean a Firecracker run can never
        // reach SLSA L3 — which would teach operators to ignore the
        // level entirely. It is stated in the signed headline claim
        // instead, as `network_confinement=not-enforced`.
        Mechanism::skipped(
            "network_confinement",
            "egress policy inside the guest is the guest image's responsibility; the host \
             configures interfaces but does not police guest traffic",
        ),
        Mechanism::installed(
            "backend_receipt",
            format!(
                "tier '{}' receipt: backend={} client_state={} api_socket={}",
                tier.label(),
                receipt.backend,
                receipt.client_state,
                receipt.api_socket
            ),
        ),
    ]
}

// ============================================================================
// FIRECRACKER RUNTIME
// ============================================================================

/// The production `MicroVmRuntime`: boots a Firecracker microVM and
/// drives it through the Firecracker API.
///
/// This is what gives `microvm_firecracker` a production caller. The
/// orchestrator spawns the process; this runtime configures it through
/// the HTTP-over-UDS API (`PUT /boot-source`, `PUT /drives/root`,
/// `PUT /machine-config`, `PUT /actions InstanceStart`) and records
/// the client state it reached as part of the run's isolation receipt.
#[derive(Debug)]
pub struct FirecrackerRuntime {
    /// Boot budget ceiling. Kept as a field so a future embedding can
    /// lower it without touching the boot path; the default is the
    /// global hard cap, and `FirecrackerRequest::validate` already
    /// refuses anything above it.
    ///
    /// Unix-only: the Firecracker client is `#[cfg(unix)]`, so on other
    /// targets nothing reads this field and it would be dead weight.
    #[cfg(unix)]
    max_boot_secs: u64,
}

impl Default for FirecrackerRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl FirecrackerRuntime {
    pub fn new() -> Self {
        Self {
            #[cfg(unix)]
            max_boot_secs: HARD_BOOT_TIMEOUT_SECS,
        }
    }

    /// The effective boot budget for a request.
    #[cfg(unix)]
    fn boot_budget(&self, requested: u64) -> u64 {
        requested.clamp(1, self.max_boot_secs)
    }

    /// Resolve the Firecracker binary the same way the orchestrator
    /// does, so `availability` and the actual spawn cannot disagree.
    ///
    /// Linux-only: on every other target the runtime refuses before it
    /// ever looks at the filesystem, and a binary search that can only
    /// ever return "wrong platform" would be dead weight.
    #[cfg(target_os = "linux")]
    fn resolve_binary(explicit: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = explicit {
            return p.is_file().then(|| p.to_path_buf());
        }
        crate::microvm_orchestrator::BackendKind::Firecracker
            .default_binaries()
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
    }
}

#[async_trait::async_trait]
impl MicroVmRuntime for FirecrackerRuntime {
    fn name(&self) -> &'static str {
        "firecracker"
    }

    fn availability(&self) -> TierAvailability {
        #[cfg(not(target_os = "linux"))]
        {
            TierAvailability::unavailable(format!(
                "firecracker runs on Linux only; this host is '{}'",
                std::env::consts::OS
            ))
        }
        #[cfg(target_os = "linux")]
        {
            // KVM is the hypervisor interface. Without it Firecracker
            // cannot start at all, and saying so up front turns a
            // three-minute timeout into a one-line diagnosis.
            if !Path::new("/dev/kvm").exists() {
                return TierAvailability::unavailable(
                    "/dev/kvm is not present: firecracker needs KVM, which is unavailable here",
                );
            }
            match Self::resolve_binary(None) {
                Some(p) => TierAvailability::Available,
                None => TierAvailability::unavailable(
                    "no firecracker binary found at any of /usr/local/bin/firecracker, \
                     /usr/bin/firecracker",
                ),
            }
        }
    }

    async fn boot(&self, req: &IsolationRequest) -> Result<VmReceipt> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = req;
            Err(anyhow!(
                "the firecracker runtime is Linux-only; this host is '{}'",
                std::env::consts::OS
            ))
        }
        #[cfg(target_os = "linux")]
        {
            use crate::microvm_firecracker::{ClientState, FirecrackerClient};
            use crate::microvm_orchestrator::{BackendKind, VmPool, VmPoolConfig, VmSpec, VmState};

            let cfg = req.microvm.as_ref().ok_or_else(|| {
                anyhow!("firecracker tier requested without a microvm configuration")
            })?;

            let binary = Self::resolve_binary(cfg.binary.as_deref()).ok_or_else(|| {
                anyhow!(
                    "firecracker binary not found (explicit: {:?})",
                    cfg.binary.as_ref().map(|p| p.display().to_string())
                )
            })?;

            std::fs::create_dir_all(&cfg.runtime_dir).map_err(|e| {
                anyhow!(
                    "create firecracker runtime dir {}: {e:#}",
                    cfg.runtime_dir.display()
                )
            })?;

            let budget = self.boot_budget(cfg.boot_timeout_secs);

            let pool_cfg = VmPoolConfig::production(&cfg.runtime_dir)
                .with_start_timeout(budget)
                .with_ready_timeout(budget);
            let pool = VmPool::new(pool_cfg)?;

            let spec = VmSpec::new("milo-isolation", BackendKind::Firecracker)
                .with_binary(binary)
                .with_kernel_image(cfg.kernel_image.clone())
                .with_rootfs_image(cfg.rootfs_image.clone())
                .with_vcpus(cfg.vcpus)
                .with_memory(cfg.memory_mib)
                .with_ttl(budget.saturating_mul(10).max(60));

            let handle = pool.start(spec).await?;

            let api_socket = pool
                .config()
                .runtime_dir
                .join(format!("milo-isolation.firecracker.sock"));

            let mut client = FirecrackerClient::new(&api_socket)
                .with_connect_timeout(budget)
                .with_request_timeout(budget);
            client
                .set_boot_source(&cfg.kernel_image, cfg.boot_args.as_deref(), None)
                .await?;
            client
                .add_drive("root", &cfg.rootfs_image, true, true)
                .await?;
            client
                .set_machine_config(cfg.vcpus, cfg.memory_mib, None, None)
                .await?;
            client.start().await?;

            let state = client.state();
            if !matches!(state, ClientState::Running) {
                let _ = handle.destroy().await;
                return Err(anyhow!(
                    "firecracker client state is '{}' after InstanceStart, expected 'running'",
                    state.label()
                ));
            }
            if handle.state().await != VmState::Running {
                let _ = handle.destroy().await;
                return Err(anyhow!(
                    "firecracker process did not reach the running state"
                ));
            }

            Ok(VmReceipt::new(
                self.name(),
                handle.id(),
                api_socket.display().to_string(),
                cfg.vcpus,
                cfg.memory_mib,
                state.label(),
            ))
        }
    }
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
    use std::sync::Arc;
    use tempfile::tempdir;

    // ------------------------------------------------------------------
    // Test runtime
    // ------------------------------------------------------------------

    /// A `MicroVmRuntime` whose behaviour the test decides. Records
    /// every boot attempt so a test can assert the enforcement path
    /// really reached the runtime rather than short-circuiting.
    struct FakeRuntime {
        avail: TierAvailability,
        boot: std::sync::Mutex<Option<Result<VmReceipt>>>,
        boots: std::sync::atomic::AtomicUsize,
    }

    impl FakeRuntime {
        fn available() -> Arc<Self> {
            Arc::new(Self {
                avail: TierAvailability::Available,
                boot: std::sync::Mutex::new(None),
                boots: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        /// An available runtime whose boot fails with `err`.
        fn failing_boot(err: &str) -> Arc<Self> {
            Arc::new(Self {
                avail: TierAvailability::Available,
                boot: std::sync::Mutex::new(Some(Err(anyhow!(err.to_string())))),
                boots: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn unavailable(reason: &str) -> Arc<Self> {
            Arc::new(Self {
                avail: TierAvailability::unavailable(reason),
                boot: std::sync::Mutex::new(None),
                boots: std::sync::atomic::AtomicUsize::new(0),
            })
        }

        fn boots(&self) -> usize {
            self.boots.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl MicroVmRuntime for FakeRuntime {
        fn name(&self) -> &'static str {
            "fake"
        }

        fn availability(&self) -> TierAvailability {
            self.avail.clone()
        }

        async fn boot(&self, _req: &IsolationRequest) -> Result<VmReceipt> {
            self.boots.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match self.boot.lock().unwrap().take() {
                Some(r) => r,
                None => Ok(VmReceipt::new(
                    "fake",
                    "vm-1",
                    "/tmp/fake.sock",
                    2,
                    512,
                    "running",
                )),
            }
        }
    }

    fn firecracker_request(dir: &Path) -> FirecrackerRequest {
        let kernel = dir.join("vmlinux");
        let rootfs = dir.join("rootfs.ext4");
        std::fs::write(&kernel, b"kernel").unwrap();
        std::fs::write(&rootfs, b"rootfs").unwrap();
        FirecrackerRequest {
            binary: None,
            kernel_image: kernel,
            rootfs_image: rootfs,
            runtime_dir: dir.to_path_buf(),
            vcpus: 2,
            memory_mib: 512,
            guest_cid: 3,
            boot_args: None,
            boot_timeout_secs: 30,
        }
    }

    fn firecracker_isolation(tier: IsolationTier, dir: &Path) -> IsolationRequest {
        IsolationRequest::new(tier, dir).with_microvm(firecracker_request(dir))
    }

    // ------------------------------------------------------------------
    // Tier ordering
    // ------------------------------------------------------------------

    #[test]
    fn tier_ranks_are_a_total_order() {
        let ladder = IsolationTier::ladder();
        for w in ladder.windows(2) {
            assert!(w[0].rank() < w[1].rank(), "{:?} !< {:?}", w[0], w[1]);
            assert!(w[0] < w[1]);
        }
        assert_eq!(ladder.len(), 5);
    }

    #[test]
    fn tier_parse_round_trips_every_label() {
        for t in IsolationTier::ladder() {
            assert_eq!(IsolationTier::parse(t.label()), Some(*t), "{}", t.label());
        }
        assert_eq!(
            IsolationTier::parse("FIRECRACKER"),
            Some(IsolationTier::Firecracker)
        );
        assert_eq!(
            IsolationTier::parse("os-sandbox"),
            Some(IsolationTier::OsSandbox)
        );
        assert_eq!(IsolationTier::parse("nonsense"), None);
        assert_eq!(IsolationTier::parse(""), None);
    }

    #[test]
    fn only_in_process_is_not_kernel_enforced() {
        assert!(!IsolationTier::InProcess.is_kernel_enforced());
        for t in IsolationTier::ladder().iter().skip(1) {
            assert!(t.is_kernel_enforced(), "{:?} must be kernel enforced", t);
        }
    }

    // ------------------------------------------------------------------
    // Proof integrity
    // ------------------------------------------------------------------

    #[test]
    fn proof_hash_covers_content_and_verifies() {
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "test",
            vec![Mechanism::required("landlock", "ok")],
            None,
        );
        assert!(p.verify_self());
        assert_eq!(p.proof_hash.len(), 64);
    }

    #[test]
    fn proof_hash_ignores_timestamp_so_two_runs_compare_equal() {
        let mk = |t: i64| {
            let mut p = IsolationProof::record(
                IsolationTier::OsSandbox,
                IsolationTier::OsSandbox,
                "test",
                vec![Mechanism::required("landlock", "ok")],
                None,
            );
            p.enforced_at_unix = t;
            p.recompute_hash();
            p
        };
        // Deliberately different timestamps: the point of the
        // exclusion is that content, not wall clock, determines the
        // digest. Comparing two proofs built microseconds apart would
        // not prove anything — `now_unix` has one-second resolution,
        // so they would usually share a timestamp anyway.
        let a = mk(1_700_000_000);
        let b = mk(1_800_000_000);
        assert_ne!(a.enforced_at_unix, b.enforced_at_unix);
        assert_eq!(a.proof_hash, b.proof_hash);
        assert!(a.verify_self() && b.verify_self());
    }

    #[test]
    fn tampering_with_a_mechanism_breaks_verification() {
        let mut p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "test",
            vec![Mechanism::required("landlock", "ok")],
            None,
        );
        assert!(p.verify_self());
        p.mechanisms[0].installed = false;
        assert!(!p.verify_self(), "a hand-edited proof must not verify");
    }

    #[test]
    fn a_missing_required_mechanism_means_unverified() {
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "test",
            vec![
                Mechanism::required("landlock", "ok"),
                Mechanism::required_missing("seccomp_blocklist", "no_new_privs unavailable"),
            ],
            None,
        );
        assert!(!p.is_verified());
        assert!(
            !p.confines_filesystem(),
            "no filesystem_confinement mechanism recorded"
        );
    }

    #[test]
    fn a_proof_with_no_required_mechanisms_is_not_verified() {
        // The shape of the same lie, one level up: "nothing was
        // required, therefore everything was fine".
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "test",
            vec![Mechanism::skipped("network_confinement", "not attempted")],
            None,
        );
        assert!(!p.is_verified());
    }

    #[test]
    fn a_proof_with_no_mechanisms_is_not_verified() {
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "test",
            Vec::new(),
            None,
        );
        assert!(!p.is_verified(), "empty is not 'everything granted'");
    }

    #[test]
    fn degradation_is_recorded_with_a_reason() {
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::OsSandbox,
            "test",
            vec![Mechanism::required("landlock", "ok")],
            None,
        );
        assert!(p.degraded);
        assert!(!p.is_verified());
        let reason = p.degradation_reason.as_deref().unwrap();
        assert!(reason.contains("firecracker"), "{reason}");
        assert!(reason.contains("os_sandbox"), "{reason}");
    }

    #[test]
    fn mechanisms_are_bounded() {
        let many: Vec<Mechanism> = (0..200)
            .map(|i| Mechanism::required(&format!("m{i}"), "d"))
            .collect();
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "test",
            many,
            None,
        );
        assert_eq!(p.mechanisms.len(), MAX_MECHANISMS);
        assert!(p.verify_self());
    }

    #[test]
    fn long_strings_are_truncated_and_stay_verifiable() {
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "x".repeat(10_000),
            vec![Mechanism::required(&"y".repeat(10_000), "z".repeat(10_000))],
            None,
        );
        assert!(p.platform.len() <= MAX_MECHANISM_NAME_BYTES);
        assert!(p.mechanisms[0].name.len() <= MAX_MECHANISM_NAME_BYTES);
        assert!(p.mechanisms[0].detail.len() <= MAX_MECHANISM_DETAIL_BYTES);
        assert!(p.verify_self());
    }

    #[test]
    fn utf8_truncation_never_splits_a_code_point() {
        let s = "ü".repeat(1_000);
        let t = truncate_string(s, MAX_MECHANISM_NAME_BYTES);
        assert!(t.len() <= MAX_MECHANISM_NAME_BYTES);
        assert!(t.chars().all(|c| c == 'ü'));
    }

    // ------------------------------------------------------------------
    // Attestation projection
    // ------------------------------------------------------------------

    #[test]
    fn every_claim_reflects_a_real_mechanism_state() {
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "linux",
            vec![
                Mechanism::required("landlock", "ok"),
                Mechanism::required_missing("seccomp_blocklist", "seccomp unavailable"),
            ],
            None,
        );
        let claims = p.as_claims();
        assert_eq!(
            claims.len(),
            4,
            "headline + 2 required mechanisms + proof hash"
        );

        let seccomp = claims
            .iter()
            .find(|c| c.mechanism == "isolation_mechanism:seccomp_blocklist")
            .unwrap();
        assert!(
            !seccomp.verified,
            "a required layer that is not installed is not verified"
        );
        assert!(seccomp.details.contains("seccomp unavailable"));

        let headline = claims.first().unwrap();
        assert!(
            !headline.verified,
            "one missing required layer must un-verify the headline"
        );
        assert!(
            !headline.details.contains("DEGRADED"),
            "tier was met, just not cleanly"
        );
    }

    #[test]
    fn a_clean_proof_verifies_every_claim() {
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "linux",
            vec![Mechanism::required("landlock", "ok")],
            None,
        );
        assert!(p.as_claims().iter().all(|c| c.verified));
    }

    #[test]
    fn a_degraded_proof_names_the_degradation_in_the_headline() {
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::OsSandbox,
            "linux",
            vec![Mechanism::required("landlock", "ok")],
            None,
        );
        let claims = p.as_claims();
        let headline = claims.first().unwrap();
        assert!(!headline.verified);
        assert!(headline.details.contains("DEGRADED"));
    }

    #[test]
    fn a_degraded_proof_caps_slsa_at_l2() {
        // The reason `verified` is false: `derive_slsa_level` requires
        // every claim verified for L3. This test pins the coupling, so
        // a future edit to either side breaks here instead of silently
        // issuing L3 attestations for degraded runs.
        //
        // The attestation is SIGNED. An unsigned one is L1 no matter
        // what the claims say (`derive_slsa_level` returns L1 when
        // `signatures.is_empty()`), which would make this assertion
        // pass vacuously.
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::OsSandbox,
            "linux",
            vec![Mechanism::required("landlock", "ok")],
            None,
        );
        let mut b = crate::reproducibility_v2::AttestationBuilder::new("r", "t", "g")
            .with_prompt_hash("aa")
            .with_workspace_fingerprints("bb", "cc")
            .with_policy_hash("dd")
            .with_invariants_hash("ee");
        for c in p.as_claims() {
            b = b.with_isolation(c);
        }
        let mut att = b.build();
        att.sign(
            &crate::reproducibility_v2::SigningKey::generate(),
            crate::reproducibility_v2::SignerRole::Builder { id: "test".into() },
        )
        .unwrap();
        assert_eq!(
            att.slsa_level,
            crate::reproducibility_v2::SlsaLevel::L2,
            "a degraded isolation proof must not yield L3"
        );
    }

    #[test]
    fn a_clean_proof_reaches_l3_when_signed() {
        // The other half of the coupling. Without this, "caps at L2"
        // would be satisfied by a system that caps at L1 forever.
        let receipt = VmReceipt::new("firecracker", "vm-3", "/run/fc.sock", 2, 512, "running");
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::Firecracker,
            "linux",
            microvm_mechanisms(IsolationTier::Firecracker, &receipt),
            Some(receipt),
        );
        assert!(p.is_verified());

        let mut b = crate::reproducibility_v2::AttestationBuilder::new("r", "t", "g")
            .with_prompt_hash("aa")
            .with_workspace_fingerprints("bb", "cc")
            .with_policy_hash("dd")
            .with_invariants_hash("ee");
        for c in p.as_claims() {
            b = b.with_isolation(c);
        }
        let mut att = b.build();
        att.sign(
            &crate::reproducibility_v2::SigningKey::generate(),
            crate::reproducibility_v2::SignerRole::Builder { id: "test".into() },
        )
        .unwrap();
        assert_eq!(
            att.slsa_level,
            crate::reproducibility_v2::SlsaLevel::L3,
            "a fully-enforced microVM run must be able to reach L3"
        );
    }

    #[test]
    fn a_missing_required_mechanism_caps_slsa_at_l2() {
        // Windows at user privilege: the job object installs, the
        // filesystem confinement cannot. The attestation must say L2,
        // not L3.
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "windows",
            vec![
                Mechanism::required("job_object", "limits enforced"),
                Mechanism::required_missing(
                    "windows_fs_isolation",
                    "Windows offers no filesystem isolation at user privilege",
                ),
            ],
            None,
        );
        assert!(
            !p.is_verified(),
            "a missing required mechanism is unverified"
        );
        assert!(!p.confines_filesystem());

        let mut b = crate::reproducibility_v2::AttestationBuilder::new("r", "t", "g")
            .with_prompt_hash("aa")
            .with_workspace_fingerprints("bb", "cc")
            .with_policy_hash("dd")
            .with_invariants_hash("ee");
        for c in p.as_claims() {
            b = b.with_isolation(c);
        }
        let mut att = b.build();
        att.sign(
            &crate::reproducibility_v2::SigningKey::generate(),
            crate::reproducibility_v2::SignerRole::Builder { id: "test".into() },
        )
        .unwrap();
        assert_eq!(att.slsa_level, crate::reproducibility_v2::SlsaLevel::L2);
    }

    #[test]
    fn an_informational_gap_does_not_invalidate_the_proof() {
        // The counterpart. A dimension nobody claimed to confine must
        // not cost the run its verdict, or operators learn to ignore
        // the verdict. It still has to appear in the signed claim.
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::Firecracker,
            "linux",
            vec![
                Mechanism::required("microvm_boundary", "booted"),
                Mechanism::skipped("network_confinement", "guest image owns egress policy"),
            ],
            None,
        );
        assert!(p.is_verified());
        let claims = p.as_claims();
        assert!(claims.iter().all(|c| c.verified));
        assert!(
            claims[0]
                .details
                .contains("network_confinement=not-enforced"),
            "the gap must still be in the signed headline: {}",
            claims[0].details
        );
        assert!(
            claims
                .iter()
                .all(|c| c.mechanism != "isolation_mechanism:network_confinement"),
            "an informational mechanism must not become a gate claim"
        );
    }

    #[test]
    fn vm_receipt_is_embedded_and_verifiable() {
        let receipt = VmReceipt::new("firecracker", "vm-9", "/tmp/s.sock", 4, 1024, "running");
        assert!(receipt.verify_self());
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::Firecracker,
            "linux",
            vec![Mechanism::required("microvm_boundary", "ok")],
            Some(receipt.clone()),
        );
        assert!(p.verify_self());
        let claims = p.as_claims();
        let headline = claims.first().unwrap();
        assert!(headline.details.contains("vm_id=vm-9"));
        assert!(headline.details.contains(&receipt.receipt_hash));
    }

    #[test]
    fn a_tampered_receipt_breaks_its_own_verification() {
        let mut r = VmReceipt::new("firecracker", "vm-1", "/tmp/s.sock", 1, 64, "running");
        r.vcpus = 64;
        assert!(!r.verify_self());
    }

    // ------------------------------------------------------------------
    // Evidence projection
    // ------------------------------------------------------------------

    #[test]
    fn a_clean_proof_emits_only_supporting_evidence() {
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "linux",
            vec![Mechanism::required("landlock", "ok")],
            None,
        );
        let ev = p.as_evidence(1);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].claim_kind, ClaimKind::IsolationEnforced);
        assert_eq!(ev[0].direction, EvidenceDirection::Supports);
        assert!(ev[0].trusted);
        assert_eq!(ev[0].content_hash.as_deref(), Some(p.proof_hash.as_str()));
    }

    #[test]
    fn a_degraded_proof_also_emits_refuting_evidence() {
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::OsSandbox,
            "linux",
            vec![Mechanism::required("landlock", "ok")],
            None,
        );
        let ev = p.as_evidence(1);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[1].direction, EvidenceDirection::Refutes);
        assert_eq!(ev[1].claim_kind, ClaimKind::IsolationEnforced);
        assert!(ev[1].note.contains("firecracker"));
        assert_ne!(ev[0].id, ev[1].id);
    }

    #[test]
    fn isolation_is_a_hard_gate_claim() {
        assert!(ClaimKind::IsolationEnforced.must_be_supported());
        assert!(ClaimKind::all().contains(&ClaimKind::IsolationEnforced));
        assert_eq!(
            ClaimKind::IsolationEnforced.default_severity(),
            crate::evidence::ClaimSeverity::Critical
        );
    }

    // ------------------------------------------------------------------
    // Policy
    // ------------------------------------------------------------------

    #[test]
    fn a_policy_may_not_degrade_below_firecracker() {
        let p = IsolationPolicy::degraded_allowed(IsolationTier::Firecracker);
        assert!(p.validate().is_err());
        assert!(IsolationPolicy::degraded_allowed(IsolationTier::OsSandbox)
            .validate()
            .is_ok());
        assert!(IsolationPolicy::fail_closed(IsolationTier::Firecracker)
            .validate()
            .is_ok());
    }

    #[test]
    fn default_policy_is_fail_closed_at_os_sandbox() {
        let p = IsolationPolicy::default();
        assert_eq!(p.minimum_tier, IsolationTier::OsSandbox);
        assert!(!p.allow_degraded);
    }

    // ------------------------------------------------------------------
    // Request validation
    // ------------------------------------------------------------------

    #[test]
    fn a_microvm_tier_without_a_configuration_is_refused() {
        let dir = tempdir().unwrap();
        let req = IsolationRequest::new(IsolationTier::Firecracker, dir.path());
        assert!(req.validate().is_err());
    }

    #[test]
    fn a_firecracker_configuration_with_a_missing_image_is_refused() {
        let dir = tempdir().unwrap();
        let mut cfg = firecracker_request(dir.path());
        cfg.kernel_image = dir.path().join("absent-vmlinux");
        let req = IsolationRequest::new(IsolationTier::Firecracker, dir.path()).with_microvm(cfg);
        assert!(req.validate().is_err());
    }

    #[test]
    fn a_relative_firecracker_image_is_refused() {
        let dir = tempdir().unwrap();
        let mut cfg = firecracker_request(dir.path());
        cfg.rootfs_image = PathBuf::from("relative/rootfs");
        let req = IsolationRequest::new(IsolationTier::Firecracker, dir.path()).with_microvm(cfg);
        assert!(req.validate().is_err());
    }

    #[test]
    fn a_reserved_guest_cid_is_refused() {
        let dir = tempdir().unwrap();
        let mut cfg = firecracker_request(dir.path());
        cfg.guest_cid = 2;
        let req = IsolationRequest::new(IsolationTier::Firecracker, dir.path()).with_microvm(cfg);
        let e = req.validate().unwrap_err().to_string();
        assert!(e.contains("guest_cid"), "{e}");
    }

    #[test]
    fn out_of_range_vm_resources_are_refused() {
        let dir = tempdir().unwrap();
        for bad in [(0u32, 512u32), (257, 512), (2, 32), (2, 2_000_000)] {
            let mut cfg = firecracker_request(dir.path());
            cfg.vcpus = bad.0;
            cfg.memory_mib = bad.1;
            let req = IsolationRequest::new(IsolationTier::MicroVm, dir.path()).with_microvm(cfg);
            assert!(
                req.validate().is_err(),
                "vcpus={} mem={} must be refused",
                bad.0,
                bad.1
            );
        }
    }

    #[test]
    fn a_workspace_must_be_set() {
        let req = IsolationRequest::new(IsolationTier::InProcess, PathBuf::new());
        assert!(req.validate().is_err());
    }

    #[test]
    fn writable_extra_is_bounded() {
        let dir = tempdir().unwrap();
        let mut req = IsolationRequest::new(IsolationTier::InProcess, dir.path());
        for _ in 0..(MAX_WRITABLE_EXTRA + 1) {
            req = req.with_writable(dir.path());
        }
        assert!(req.validate().is_err());
    }

    #[test]
    fn the_sandbox_config_carries_the_request_faithfully() {
        let dir = tempdir().unwrap();
        let extra = tempdir().unwrap();
        let req = IsolationRequest::new(IsolationTier::OsSandbox, dir.path())
            .with_writable(extra.path())
            .with_limits(Some(256 * 1024 * 1024), Some(64))
            .with_toolchain(true);
        let cfg = req.sandbox_config(false);
        assert_eq!(cfg.workspace, dir.path());
        assert_eq!(cfg.writable_extra, vec![extra.path().to_path_buf()]);
        assert_eq!(cfg.memory_limit_bytes, Some(256 * 1024 * 1024));
        assert_eq!(cfg.process_limit, Some(64));
        assert!(cfg.include_toolchain);
        assert!(!cfg.strict, "the enforcer owns the fail-closed decision");
        cfg.validate().unwrap();
    }

    // ------------------------------------------------------------------
    // The fail-closed boundary of the OS-sandbox tier
    // ------------------------------------------------------------------

    /// Positive: Landlock installed, nothing else. The OS sandbox tier is
    /// established — a job object is not required for that.
    #[test]
    fn os_sandbox_is_established_by_a_filesystem_layer_alone() {
        let mechs = vec![
            Mechanism::required("filesystem_confinement", "landlock"),
            Mechanism::skipped("resource_limits", "no cgroup v2 delegated"),
        ];
        assert!(os_sandbox_established(
            "landlock", &mechs, true, false, false
        ));
    }

    /// Positive: Windows shape — a job object IS installed. `established`
    /// is true, which is why a Windows run reaches `OsSandbox` at all
    /// even though it has no filesystem confinement.
    #[test]
    fn os_sandbox_is_established_by_a_job_object() {
        let mechs = vec![
            Mechanism::required("job_object", "installed"),
            Mechanism::required_missing("filesystem_confinement", "windows has none"),
        ];
        assert!(os_sandbox_established(
            "job-object",
            &mechs,
            false,
            true,
            false
        ));
    }

    /// THE regression test (negative).
    ///
    /// This is the input the cached-job fix produces: a job object is
    /// present for the process, but it enforces a DIFFERENT limit set than
    /// this caller requested, so `sandbox::windows` records `job_object`
    /// as not installed and `limits_installed` is false. Windows has no
    /// filesystem layer, so there is nothing left to establish the tier
    /// with and the run has NOT reached `OsSandbox`.
    ///
    /// Before the fix the cached path reported `job_object: installed`
    /// regardless of the limits, so `limits_installed` was true, the tier
    /// stayed `OsSandbox`, the proof was not degraded, and a fail-closed
    /// policy signed a `resource_limits` claim naming limits the kernel
    /// never applied.
    #[test]
    fn a_job_object_that_does_not_enforce_the_requested_limits_establishes_nothing() {
        let mechs = vec![
            // A layer IS present (the earlier, wrong answer kept this true).
            Mechanism::installed("job_object", "a job object exists"),
            // ...but the required filesystem layer is missing, as always on
            // Windows.
            Mechanism::required_missing("filesystem_confinement", "windows has none"),
        ];
        assert!(
            !os_sandbox_established(
                "job-object",
                &mechs,
                false,
                /* limits_installed */ false,
                /* required_limits_missing */ false
            ),
            "a job object that does not enforce the caller's limits must not establish the \
             OS-sandbox tier"
        );
    }

    /// THE regression test for the fail-open (EB-008).
    ///
    /// The Linux shape: Landlock is in force, so a filesystem layer
    /// exists, but there is no delegated cgroup v2, so the limits the
    /// operator demanded are not enforced. Before the fix, condition 3
    /// ("a filesystem layer OR resource limits is in force") was
    /// satisfied by Landlock alone, the tier stayed `OsSandbox`, the
    /// proof was not degraded, and `decide()` returned `Ok` - the run
    /// continued with `--sandbox strict` while the required limits were
    /// never applied. The `resource_limits` mechanism was recorded as
    /// `required_missing`, but nothing consumed that flag.
    #[test]
    fn a_required_limit_that_did_not_install_establishes_nothing() {
        let mechs = vec![
            Mechanism::required("filesystem_confinement", "landlock"),
            Mechanism::required_missing(
                "resource_limits",
                "memory/process limits were REQUIRED (memory_limit_bytes=Some(2147483648), \
                 process_limit=Some(128)) but no limiting layer installed",
            ),
        ];
        assert!(
            !os_sandbox_established("landlock", &mechs, true, false, true),
            "a limit the operator required and that was not enforced must not establish the \
             OS-sandbox tier"
        );
    }

    /// Negative control for the test above: the OLD rule (three
    /// conditions, no `required_limits_missing` term) reaches the
    /// OPPOSITE verdict on exactly this input. If this ever stops
    /// holding, the regression test above no longer proves anything -
    /// it would also pass if the function simply never established the
    /// tier.
    #[test]
    fn negative_control_old_rule_would_have_established_the_tier() {
        fn old_rule(
            backend: &str,
            mechanisms: &[Mechanism],
            fs_layer_installed: bool,
            limits_installed: bool,
        ) -> bool {
            backend != "none"
                && !mechanisms.iter().all(|m| !m.installed)
                && (fs_layer_installed || limits_installed)
        }

        let mechs = vec![
            Mechanism::required("filesystem_confinement", "landlock"),
            Mechanism::required_missing(
                "resource_limits",
                "memory/process limits were REQUIRED but no limiting layer installed",
            ),
        ];

        assert!(
            old_rule("landlock", &mechs, true, false),
            "the old rule is what let the run proceed; if this stops holding, the negative \
             control no longer demonstrates the defect"
        );
        assert!(
            !os_sandbox_established("landlock", &mechs, true, false, true),
            "the fixed rule must disagree with the old one on this input"
        );
    }

    /// Negative control for the test above: the SAME missing limit, but
    /// as a default the operator did not name. The filesystem layer is
    /// in force, so the tier IS established and the gap is recorded as
    /// informational. Without this, the test above would also pass if
    /// the function simply never established the tier.
    #[test]
    fn a_default_limit_that_did_not_install_still_establishes_the_tier() {
        let mechs = vec![
            Mechanism::required("filesystem_confinement", "landlock"),
            Mechanism::skipped(
                "resource_limits",
                "default memory/process limits were requested (memory_limit_bytes=Some(2147483648), \
                 process_limit=Some(128)) but not enforced; this host has no delegated cgroup v2",
            ),
        ];
        assert!(
            os_sandbox_established("landlock", &mechs, true, false, false),
            "a default that did not land is informational, not a refusal"
        );
    }

    /// The wiring: the flag is true only when the operator NAMED the
    /// limits AND the platform did not enforce them. Each case rules out
    /// one of the three terms.
    #[test]
    fn required_limits_missing_is_only_true_when_the_operator_asked_for_them() {
        let dir = tempdir().unwrap();
        let base = IsolationRequest::new(IsolationTier::OsSandbox, dir.path());

        // No limits requested at all: nothing can be missing.
        assert!(
            !required_limits_missing(&base, false),
            "a request without limits cannot miss limits"
        );

        // Limits requested, but only as defaults: a default that did not
        // land is informational.
        let default = base
            .clone()
            .with_limits(Some(2 * 1024 * 1024 * 1024), Some(128));
        assert!(
            !required_limits_missing(&default, false),
            "a default limit that did not land is not a refusal"
        );

        // Limits requested AND required, but not installed: the refusal.
        let strict = default.clone().requiring_limits(true);
        assert!(
            required_limits_missing(&strict, false),
            "a required limit that did not land is a refusal"
        );

        // Required and installed: nothing is missing.
        assert!(
            !required_limits_missing(&strict, true),
            "an enforced required limit is not missing"
        );
    }

    /// The end-to-end consequence, pinned at the `decide` boundary so it
    /// holds on every platform: a run whose REQUIRED limits were not
    /// enforced is refused by a fail-closed policy, exactly like a tier
    /// drop. This is what the CLI turns into `EXIT_SANDBOX`.
    #[test]
    fn a_run_whose_required_limits_were_not_enforced_is_refused() {
        let dir = tempdir().unwrap();

        // What `apply_os_sandbox` produces on a host with Landlock but
        // without delegated cgroup v2, when the operator required the
        // limits: the tier drops to `InProcess`.
        let proof = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::InProcess,
            "linux",
            vec![
                Mechanism::required("filesystem_confinement", "landlock"),
                Mechanism::required_missing(
                    "resource_limits",
                    "memory/process limits were REQUIRED (memory_limit_bytes=Some(2147483648), \
                     process_limit=Some(128)) but no limiting layer installed",
                ),
            ],
            None,
        );
        assert!(proof.degraded, "a tier drop must be recorded as degraded");
        assert!(
            !proof.is_verified(),
            "a required mechanism that is missing must make the proof unverified"
        );

        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::OsSandbox));
        let err = enf
            .decide(
                &IsolationRequest::new(IsolationTier::OsSandbox, dir.path()),
                proof,
            )
            .expect_err(
                "a fail-closed policy must refuse a run whose required limits were not enforced",
            );
        let msg = format!("{err:#}");
        assert!(
            msg.contains("below policy floor"),
            "the refusal must name the reason: {msg}"
        );
    }

    /// The end-to-end consequence: the tier drops to `InProcess`, which
    /// makes the proof degraded, which makes a fail-closed policy refuse.
    ///
    /// Pinned at the `decide` boundary rather than at the kernel, so it
    /// holds on every platform.
    #[test]
    fn dropping_the_tier_to_in_process_makes_a_fail_closed_policy_refuse() {
        let dir = tempdir().unwrap();

        // What `apply_os_sandbox` hands to `record` when the backend could
        // not deliver the requested tier.
        let proof = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::InProcess,
            "windows",
            vec![
                Mechanism::installed("job_object", "a job object exists"),
                Mechanism::required_missing(
                    "filesystem_confinement",
                    "windows has none at user privilege",
                ),
            ],
            None,
        );

        assert!(proof.degraded, "a tier drop must be recorded as degraded");
        assert!(
            !proof.is_verified(),
            "a required mechanism that is missing must make the proof unverified"
        );

        // The policy that would have signed it.
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::OsSandbox));
        let err = enf
            .decide(
                &IsolationRequest::new(IsolationTier::OsSandbox, dir.path()),
                proof,
            )
            .expect_err("a fail-closed policy must refuse a proof that fell below its tier");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("below policy floor"),
            "the refusal must name the reason: {msg}"
        );
    }

    /// Negative control for the boundary: the same proof IS accepted when
    /// the tier did not drop. Without this, "always refuse" would pass
    /// every test above while refusing every real run.
    #[test]
    fn the_same_policy_accepts_a_proof_that_stayed_at_its_tier() {
        let dir = tempdir().unwrap();
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::OsSandbox));
        let proof = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "test",
            vec![
                Mechanism::required("job_object", "installed with the requested limits"),
                Mechanism::required_missing("filesystem_confinement", "windows has none"),
            ],
            None,
        );
        assert!(!proof.degraded);
        enf.decide(
            &IsolationRequest::new(IsolationTier::OsSandbox, dir.path()),
            proof,
        )
        .expect("a proof that stayed at its tier must be accepted");
    }

    /// An empty report must never count as protection. "Nothing was
    /// requested" and "everything was granted" are different answers.
    #[test]
    fn an_empty_report_establishes_nothing() {
        assert!(!os_sandbox_established(
            "landlock",
            &[],
            false,
            false,
            false
        ));
        assert!(!os_sandbox_established("none", &[], false, false, false));
    }

    /// A backend that offers nothing can never establish the tier, even
    /// if some other layer claims to be installed.
    #[test]
    fn a_none_backend_never_establishes_the_tier() {
        let mechs = vec![Mechanism::required("job_object", "installed")];
        assert!(
            !os_sandbox_established("none", &mechs, true, true, false),
            "a platform with no backend must not reach OsSandbox"
        );
    }

    // ------------------------------------------------------------------
    // Enforcement
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn in_process_is_enforced_without_any_kernel_mechanism() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::InProcess));
        let proof = enf
            .enforce(&IsolationRequest::new(IsolationTier::InProcess, dir.path()))
            .await
            .unwrap();
        assert_eq!(proof.applied_tier, IsolationTier::InProcess);
        assert_eq!(proof.requested_tier, IsolationTier::InProcess);
        assert!(!proof.degraded);
        assert!(proof.verify_self());
        // Every kernel-level mechanism must be recorded as NOT
        // installed. `InProcess` is the tier people mis-claim.
        assert!(!proof.confines_filesystem());
        assert!(!proof.confines_network());
        assert_eq!(proof.mechanism("resource_limits").unwrap().installed, false);
    }

    #[tokio::test]
    async fn a_microvm_tier_reaches_the_runtime_and_records_the_receipt() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let rt = FakeRuntime::available();
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
            .with_runtime(rt.clone());
        let proof = enf
            .enforce(&firecracker_isolation(
                IsolationTier::Firecracker,
                dir.path(),
            ))
            .await
            .unwrap();
        assert_eq!(proof.applied_tier, IsolationTier::Firecracker);
        assert!(!proof.degraded);
        assert!(proof.is_verified());
        assert_eq!(rt.boots(), 1, "the enforcement path must really boot a vm");
        let vm = proof.vm.as_ref().expect("receipt must be recorded");
        assert_eq!(vm.backend, "fake");
        assert!(vm.verify_self());
    }

    #[tokio::test]
    async fn an_unavailable_tier_fails_closed_and_never_boots() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let rt = FakeRuntime::unavailable("/dev/kvm is not present");
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
            .with_runtime(rt.clone());
        let e = enf
            .enforce(&firecracker_isolation(
                IsolationTier::Firecracker,
                dir.path(),
            ))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("unavailable"), "{e}");
        assert!(e.contains("/dev/kvm is not present"), "{e}");
        assert_eq!(rt.boots(), 0, "an unavailable tier must not attempt a boot");
    }

    #[tokio::test]
    async fn a_failed_boot_fails_closed() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let rt = FakeRuntime::failing_boot("no root device");
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
            .with_runtime(rt);
        let e = enf
            .enforce(&firecracker_isolation(
                IsolationTier::Firecracker,
                dir.path(),
            ))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("failed to boot"), "{e}");
        assert!(e.contains("no root device"), "{e}");
    }

    #[tokio::test]
    async fn a_boot_that_reports_a_lower_tier_still_respects_the_policy_floor() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        // The runtime answers `Firecracker` availability, but returns a
        // receipt whose backend says otherwise. The floor check is
        // what catches the mismatch.
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::InProcess))
            .with_runtime(FakeRuntime::available());
        let proof = enf
            .enforce(&firecracker_isolation(
                IsolationTier::Firecracker,
                dir.path(),
            ))
            .await
            .unwrap();
        // The runtime honoured the contract, so this is not degraded.
        assert_eq!(proof.applied_tier, IsolationTier::Firecracker);
        assert!(!proof.degraded);
    }

    #[tokio::test]
    async fn a_degradation_below_the_floor_is_refused_even_when_allowed() {
        let g = crate::kill_switch::test_guard();
        reset_process_isolation();
        let dir = tempdir().unwrap();

        // `allow_degraded = true` with a floor at `OsSandbox` permits
        // an `OsSandbox` request to come back as `InProcess`. It does
        // NOT permit a `Firecracker` request to come back at anything
        // lower: that is below the floor, and the floor is the one
        // rule degradation cannot cross.
        let enf =
            IsolationEnforcer::new(IsolationPolicy::degraded_allowed(IsolationTier::OsSandbox))
                .with_runtime(FakeRuntime::unavailable("no kvm on this host"));

        let e = enf
            .enforce(&firecracker_isolation(
                IsolationTier::Firecracker,
                dir.path(),
            ))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("unavailable") || e.contains("below policy floor"),
            "a tier below the floor must be refused even with degradation allowed: {e}"
        );
        assert!(
            e.contains("firecracker"),
            "the refusal must name the requested tier: {e}"
        );

        drop(g);
        reset_process_isolation();
    }

    #[tokio::test]
    async fn the_engage_kill_switch_refuses_before_the_kernel_is_touched() {
        let g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let rt = FakeRuntime::available();
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
            .with_runtime(rt.clone());

        crate::kill_switch::engage_hard("isolation test");
        let e = enf
            .enforce(&firecracker_isolation(
                IsolationTier::Firecracker,
                dir.path(),
            ))
            .await
            .unwrap_err()
            .to_string();
        drop(g);

        assert!(e.contains("kill switch engaged"), "{e}");
        assert_eq!(
            rt.boots(),
            0,
            "no work may start while the switch is engaged"
        );
    }

    #[tokio::test]
    async fn os_sandbox_enforcement_never_exceeds_what_it_measured() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let enf =
            IsolationEnforcer::new(IsolationPolicy::degraded_allowed(IsolationTier::InProcess));
        let proof = enf
            .enforce(&IsolationRequest::new(IsolationTier::OsSandbox, dir.path()))
            .await
            .expect("the floor is InProcess, so any outcome is admissible");
        assert!(proof.verify_self());
        assert_eq!(
            proof.applied_tier.rank() <= IsolationTier::OsSandbox.rank(),
            true
        );
        // Whatever happened, the synthesised properties must agree with
        // the recorded mechanisms.
        assert_eq!(
            proof.confines_filesystem(),
            proof
                .mechanism("filesystem_confinement")
                .map(|m| m.installed)
                .unwrap_or(false)
        );
        if proof.degraded {
            assert!(!proof.is_verified(), "a degraded proof is never verified");
            assert!(proof.degradation_reason.is_some());
        }
    }

    #[test]
    fn the_os_sandbox_tier_is_reported_unavailable_where_there_is_no_backend() {
        // Whatever this host offers, the report must name a tier and a
        // reason, never a bare false.
        let enf = IsolationEnforcer::default();
        let report = enf.ladder_report();
        assert_eq!(report.len(), IsolationTier::ladder().len());
        for (tier, avail) in report {
            assert!(!tier.label().is_empty());
            match avail {
                TierAvailability::Available => {}
                TierAvailability::Unavailable { reason } => {
                    assert!(!reason.trim().is_empty(), "unavailable needs a reason");
                }
            }
        }
    }

    #[test]
    fn the_firecracker_runtime_is_honest_about_this_host() {
        let rt = FirecrackerRuntime::new();
        let avail = rt.availability();
        if avail.is_available() {
            // Only plausible on Linux with /dev/kvm and a binary.
            assert_eq!(std::env::consts::OS, "linux");
            assert!(Path::new("/dev/kvm").exists());
        } else {
            assert!(!avail.reason().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn the_firecracker_runtime_refuses_to_boot_off_linux() {
        if std::env::consts::OS == "linux" {
            return; // covered by the availability test
        }
        let dir = tempdir().unwrap();
        let rt = FirecrackerRuntime::new();
        assert!(!rt.availability().is_available());
        let err = rt
            .boot(&firecracker_isolation(
                IsolationTier::Firecracker,
                dir.path(),
            ))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Linux"), "{err}");
    }

    #[test]
    fn a_default_limit_that_did_not_install_is_not_a_gate() {
        // The CLI ships `--sandbox-memory-mb 2048` as a default. If a
        // missing default were a hard requirement, every run on a host
        // without delegated cgroup v2 would fail — and the fix
        // operators actually apply is `--sandbox off`, which is the
        // exact outcome this work package exists to prevent.
        let dir = tempdir().unwrap();
        let mut cfg = IsolationRequest::new(IsolationTier::OsSandbox, dir.path())
            .with_limits(Some(2 * 1024 * 1024 * 1024), Some(128));
        let (tier, mechs) = apply_os_sandbox(&cfg);
        let limits = mechs
            .iter()
            .find(|m| m.name == "resource_limits")
            .expect("resource_limits must always be recorded");
        if limits.installed {
            // The host enforced the limits (Windows: the job object).
            // An enforced limit is a SATISFIED gate, and it is what
            // establishes the tier here.
            assert!(
                limits.required,
                "an enforced limit is a satisfied gate, not an open one"
            );
            assert_eq!(tier, IsolationTier::OsSandbox);
        } else {
            // The host did not enforce them. A DEFAULT that did not land
            // is informational: recorded, visible, and not a gate.
            assert!(
                !limits.required,
                "a default limit that did not install is informational, not a gate"
            );
            assert!(limits.detail.contains("default"), "{}", limits.detail);
        }

        // The same request under `strict` IS a gate. On a host that
        // cannot enforce the limits, the run must not be signed as an
        // `OsSandbox` run at all - that is the refusal the strict
        // posture promises (`--sandbox strict` = "enforce these limits
        // or refuse the run"). The decision is pinned portably in
        // `a_required_limit_that_did_not_install_establishes_nothing`.
        cfg = cfg.requiring_limits(true);
        let (strict_tier, mechs) = apply_os_sandbox(&cfg);
        let limits = mechs
            .iter()
            .find(|m| m.name == "resource_limits")
            .expect("resource_limits must always be recorded");
        assert!(limits.required, "an explicitly required limit is a gate");
        if !limits.installed {
            assert!(limits.detail.contains("REQUIRED"), "{}", limits.detail);
            assert_eq!(
                strict_tier,
                IsolationTier::InProcess,
                "a required limit that was not enforced must drop the tier, so the policy refuses"
            );
        }
    }

    #[test]
    fn the_request_carries_the_limits_requirement() {
        let dir = tempdir().unwrap();
        let req = IsolationRequest::new(IsolationTier::OsSandbox, dir.path())
            .with_limits(Some(1024 * 1024 * 1024), Some(8));
        assert!(!req.require_limits, "defaults are not requirements");
        let req = req.requiring_limits(true);
        assert!(req.require_limits);
        assert_eq!(req.memory_limit_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(req.process_limit, Some(8));
    }

    // ------------------------------------------------------------------
    // Process-wide memoisation
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn enforce_once_applies_at_most_once_per_process() {
        let g = crate::kill_switch::test_guard();
        reset_process_isolation();
        let dir = tempdir().unwrap();
        let rt = FakeRuntime::available();
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
            .with_runtime(rt.clone());
        let req = firecracker_isolation(IsolationTier::Firecracker, dir.path());

        let a = enf.enforce_once(&req).await.unwrap();
        let b = enf.enforce_once(&req).await.unwrap();
        let c = enf.enforce_once(&req).await.unwrap();

        assert_eq!(
            rt.boots(),
            1,
            "a second run must reuse the process's isolation"
        );
        assert_eq!(a.proof_hash, b.proof_hash);
        assert_eq!(b.proof_hash, c.proof_hash);
        drop(g);
        reset_process_isolation();
    }

    #[tokio::test]
    async fn enforce_always_reapplies_by_design() {
        let g = crate::kill_switch::test_guard();
        reset_process_isolation();
        let dir = tempdir().unwrap();
        let rt = FakeRuntime::available();
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
            .with_runtime(rt.clone());
        let req = firecracker_isolation(IsolationTier::Firecracker, dir.path());
        enf.enforce(&req).await.unwrap();
        enf.enforce(&req).await.unwrap();
        assert_eq!(
            rt.boots(),
            2,
            "the primitive is explicit; the cache is opt-in"
        );
        drop(g);
        reset_process_isolation();
    }

    #[tokio::test]
    async fn a_cached_proof_cannot_satisfy_a_stricter_policy() {
        let g = crate::kill_switch::test_guard();
        reset_process_isolation();
        let dir = tempdir().unwrap();
        let req = firecracker_isolation(IsolationTier::Firecracker, dir.path());

        // Establish the proof under a permissive policy.
        let lax = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::InProcess))
            .with_runtime(FakeRuntime::available());
        lax.enforce_once(&req).await.unwrap();

        // A different workspace must not be answered from the cache.
        let other = tempdir().unwrap();
        let other_req = firecracker_isolation(IsolationTier::Firecracker, other.path());
        let strict =
            IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
                .with_runtime(FakeRuntime::unavailable("no kvm here"));
        let e = strict
            .enforce_once(&other_req)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("no kvm here"), "{e}");

        drop(g);
        reset_process_isolation();
    }

    #[tokio::test]
    async fn a_refusal_is_never_cached_as_a_success() {
        let g = crate::kill_switch::test_guard();
        reset_process_isolation();
        let dir = tempdir().unwrap();
        let rt = FakeRuntime::unavailable("no kvm");
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
            .with_runtime(rt);
        let req = firecracker_isolation(IsolationTier::Firecracker, dir.path());
        assert!(enf.enforce_once(&req).await.is_err());
        assert!(enf.enforce_once(&req).await.is_err());
        assert!(
            process_isolation().is_none(),
            "a refusal must leave no proof"
        );
        drop(g);
        reset_process_isolation();
    }

    #[tokio::test]
    async fn a_second_workspace_never_inherits_the_first_workspaces_proof() {
        // THE regression test. The cache is process-global and the key
        // was the tier alone, so a second run against a DIFFERENT
        // workspace was handed the first run's proof — an attestation
        // naming a boundary that was never applied to that workspace.
        let g = crate::kill_switch::test_guard();
        reset_process_isolation();
        let a = tempdir().unwrap();
        let b = tempdir().unwrap();

        let rt_a = FakeRuntime::available();
        let enf_a =
            IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
                .with_runtime(rt_a.clone());
        enf_a
            .enforce_once(&firecracker_isolation(IsolationTier::Firecracker, a.path()))
            .await
            .unwrap();
        assert_eq!(rt_a.boots(), 1);

        // Same tier, different workspace, runtime that cannot boot.
        // If the cache keyed on the tier alone this would succeed.
        let enf_b =
            IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
                .with_runtime(FakeRuntime::unavailable("no kvm for workspace b"));
        let e = enf_b
            .enforce_once(&firecracker_isolation(IsolationTier::Firecracker, b.path()))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("no kvm for workspace b"), "{e}");

        drop(g);
        reset_process_isolation();
    }

    #[tokio::test]
    async fn the_same_workspace_does_reuse_the_proof() {
        // The complement of the regression test above: identical
        // requests must still hit the cache, or "memoised" is a lie.
        let g = crate::kill_switch::test_guard();
        reset_process_isolation();
        let dir = tempdir().unwrap();
        let rt = FakeRuntime::available();
        let enf = IsolationEnforcer::new(IsolationPolicy::fail_closed(IsolationTier::Firecracker))
            .with_runtime(rt.clone());
        let req = firecracker_isolation(IsolationTier::Firecracker, dir.path());
        enf.enforce_once(&req).await.unwrap();
        enf.enforce_once(&req.clone()).await.unwrap();
        enf.enforce_once(&req).await.unwrap();
        assert_eq!(rt.boots(), 1);
        drop(g);
        reset_process_isolation();
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    #[test]
    fn summary_is_bounded_and_names_both_tiers() {
        let mut mechs = Vec::new();
        for i in 0..200 {
            mechs.push(Mechanism::required(
                &format!("mechanism_with_a_long_name_{i}"),
                "detail",
            ));
        }
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::OsSandbox,
            "linux",
            mechs,
            None,
        );
        let s = p.summary();
        assert!(s.len() <= MAX_SUMMARY_BYTES);
        assert!(s.contains("requested=firecracker"));
        assert!(s.contains("applied=os_sandbox"));
        assert!(s.contains("degraded="));
    }

    #[test]
    fn render_lists_every_mechanism_including_skipped_ones() {
        let p = IsolationProof::record(
            IsolationTier::OsSandbox,
            IsolationTier::OsSandbox,
            "linux",
            vec![
                Mechanism::required("landlock", "ruleset fully enforced"),
                Mechanism::required_missing("seccomp_blocklist", "no_new_privs denied"),
            ],
            None,
        );
        let r = p.render();
        assert!(r.contains("[on ] landlock"), "{r}");
        assert!(r.contains("[off] seccomp_blocklist"), "{r}");
        assert!(r.contains(&p.proof_hash));
    }

    #[test]
    fn render_includes_the_vm_receipt() {
        let receipt = VmReceipt::new("firecracker", "vm-42", "/run/fc.sock", 2, 256, "running");
        let p = IsolationProof::record(
            IsolationTier::Firecracker,
            IsolationTier::Firecracker,
            "linux",
            microvm_mechanisms(IsolationTier::Firecracker, &receipt),
            Some(receipt),
        );
        let r = p.render();
        assert!(r.contains("id=vm-42"), "{r}");
        assert!(r.contains("state=running"), "{r}");
    }
}
