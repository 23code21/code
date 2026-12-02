// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Environment discovery.
//
// The environment engine reads the host — toolchains, VCS, build
// tools, runtimes, platform facts — and produces a bounded,
// content-hashed `EnvSnapshot`. The snapshot is consumed by:
//
//   * the planner, to decide what is feasible,
//   * the mission gate, to verify that declared requirements are
//     satisfiable,
//   * the microvm orchestrator, to know what to provision.
//
// The snapshot is deterministic given the same host state. The
// content hash covers every meaningful field, so a snapshot can be
// verified against its own contents. When a mission hash is supplied,
// it is folded into the snapshot's content hash: a snapshot taken
// for mission A cannot be silently reused in mission B.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. No probe runs unless its binary is on the config's allowlist.
//   6. No shell. Probes are spawned directly via `tokio::process`.
//   7. Every probe runs under a per-probe timeout; the whole
//      discovery runs under a global timeout.
//   8. Hostname is hashed, never recorded raw.
//   9. Secrets in the environment are never read.
//  10. The snapshot hash is deterministic and covers every
//      meaningful field.
//  11. A snapshot from one mission cannot be reused in another.
//  12. `verify_snapshot` recomputes the hash and fails on mismatch.
//  13. Discovery output is bounded: per-probe output is capped,
//      the total snapshot is capped.
//  14. The engine never writes to the filesystem.
//  15. The engine never invokes a probe that could mutate the
//      workspace. Every `ProbeSpec` must declare `read_only = true`.
//      A probe with `read_only = false` is refused before it runs.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const ENGINE_VERSION: &str = "milo-env-engine-v1";

/// Default per-probe timeout.
pub const DEFAULT_PER_PROBE_TIMEOUT_SECS: u64 = 5;

/// Hard cap on per-probe timeout.
pub const HARD_PER_PROBE_TIMEOUT_SECS: u64 = 60;

/// Minimum per-probe timeout.
pub const MIN_PER_PROBE_TIMEOUT_SECS: u64 = 1;

/// Default global timeout for the whole discovery.
pub const DEFAULT_GLOBAL_TIMEOUT_SECS: u64 = 30;

/// Hard cap on global timeout.
pub const HARD_GLOBAL_TIMEOUT_SECS: u64 = 300;

/// Minimum global timeout.
pub const MIN_GLOBAL_TIMEOUT_SECS: u64 = 2;

/// Maximum number of probes in a single discovery.
pub const MAX_PROBES: usize = 64;

/// Maximum number of warnings.
pub const MAX_WARNINGS: usize = 32;

/// Maximum bytes of a probe id.
pub const MAX_PROBE_ID_BYTES: usize = 64;

/// Maximum bytes of a binary name.
pub const MAX_BINARY_NAME_BYTES: usize = 128;

/// Maximum bytes of a version string.
pub const MAX_VERSION_BYTES: usize = 128;

/// Maximum bytes of a path.
pub const MAX_PATH_BYTES: usize = 1_024;

/// Maximum bytes of a detail string.
pub const MAX_DETAIL_BYTES: usize = 512;

/// Maximum bytes of a probe output captured.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024;

/// Hard cap on probe output captured.
pub const HARD_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Maximum number of arguments per probe.
pub const MAX_PROBE_ARGS: usize = 8;

/// Maximum bytes of a probe argument.
pub const MAX_PROBE_ARG_BYTES: usize = 128;

/// Maximum number of custom probes.
pub const MAX_EXTRA_PROBES: usize = 32;

/// Maximum bytes of a hostname hash (hex-encoded SHA-256).
pub const HOSTNAME_HASH_BYTES: usize = 64;

/// Environment kept for a probe subprocess.
///
/// A probe is a user-declared binary, so it must not inherit Milo's
/// secrets. `env_clear()` plus this list is the boundary; the Windows
/// entries are required for the probe to start at all (the CRT needs
/// the system directory, and `USERPROFILE` is the default home when
/// `HOME` is unset).
const PROBE_KEPT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
];

/// Maximum number of required-probe checks in a mission.
pub const MAX_REQUIRED_PROBES: usize = 32;

// ============================================================================
// PROBE CATEGORY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeCategory {
    /// Language toolchains: rustc, cargo, node, python, go.
    Toolchain,
    /// Version control: git.
    Vcs,
    /// Build systems: make, cmake, just.
    Build,
    /// Runtimes and virtualization: docker, qemu, firecracker.
    Runtime,
    /// Platform facts: OS, arch, cpus, memory.
    Platform,
    /// Custom categories for callers.
    Custom,
}

impl ProbeCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Toolchain => "toolchain",
            Self::Vcs => "vcs",
            Self::Build => "build",
            Self::Runtime => "runtime",
            Self::Platform => "platform",
            Self::Custom => "custom",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::Toolchain,
            Self::Vcs,
            Self::Build,
            Self::Runtime,
            Self::Platform,
            Self::Custom,
        ]
    }
}

// ============================================================================
// PROBE STATUS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    /// The probe ran successfully and produced a definite answer.
    Known,
    /// The probe ran but could not determine a version.
    Unknown,
    /// The probe ran and failed (non-zero exit).
    Failed,
    /// The probe was skipped (binary not on allowlist, or timeout).
    Skipped,
}

impl ProbeStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Unknown => "unknown",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }

    pub fn is_present(&self) -> bool {
        matches!(self, Self::Known)
    }
}

// ============================================================================
// PROBE PARSE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeParse {
    /// First non-empty line, trimmed. Used for `git --version`.
    FirstLine,
    /// The first substring that looks like a version: a digit
    /// followed by at least one more digit or a dot.
    VersionLike,
    /// Existence check. `Known` if exit 0, `Failed` otherwise.
    Exists,
}

// ============================================================================
// PROBE SPEC
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub id: String,
    pub category: ProbeCategory,
    pub binary: String,
    pub args: Vec<String>,
    pub parse: ProbeParse,
    /// MUST be true. A probe with `read_only = false` is refused
    /// before it runs. This is a structural invariant of the engine:
    /// probes are observations, not mutations.
    pub read_only: bool,
}

impl ProbeSpec {
    pub fn new(
        id: impl Into<String>,
        category: ProbeCategory,
        binary: impl Into<String>,
        args: Vec<String>,
        parse: ProbeParse,
    ) -> Result<Self> {
        let id = truncate_string(id.into(), MAX_PROBE_ID_BYTES);
        let binary = truncate_string(binary.into(), MAX_BINARY_NAME_BYTES);
        if id.trim().is_empty() {
            return Err(anyhow!("probe id must be non-empty"));
        }
        if binary.trim().is_empty() {
            return Err(anyhow!("probe binary must be non-empty"));
        }
        if args.len() > MAX_PROBE_ARGS {
            return Err(anyhow!(
                "probe '{}' has {} args, cap is {}",
                id,
                args.len(),
                MAX_PROBE_ARGS
            ));
        }
        let mut clean_args = Vec::with_capacity(args.len());
        for a in args {
            let s = truncate_string(a, MAX_PROBE_ARG_BYTES);
            if s.chars().any(char::is_control) {
                return Err(anyhow!("probe '{id}' has an arg with control characters"));
            }
            clean_args.push(s);
        }
        let spec = Self {
            id,
            category,
            binary,
            args: clean_args,
            parse,
            read_only: true,
        };
        spec.validate()?;
        Ok(spec)
    }

    pub fn validate(&self) -> Result<()> {
        if !self.read_only {
            return Err(anyhow!(
                "probe '{}' is not read_only; the engine refuses mutation probes",
                self.id
            ));
        }
        if self.id.trim().is_empty() || self.id.len() > MAX_PROBE_ID_BYTES {
            return Err(anyhow!("probe id length out of range"));
        }
        if self.binary.trim().is_empty() || self.binary.len() > MAX_BINARY_NAME_BYTES {
            return Err(anyhow!("probe binary length out of range"));
        }
        // The binary must be a bare name: no path separators, no
        // shell metacharacters. This blocks `/bin/sh -c ...` and
        // similar bypass attempts. `+` is allowed because real
        // compiler names contain it (`g++`, `clang++`); it is not a
        // shell metacharacter and cannot introduce a path.
        for c in self.binary.chars() {
            if !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '+') {
                return Err(anyhow!(
                    "probe '{}' binary '{}' contains a forbidden character",
                    self.id,
                    self.binary
                ));
            }
        }
        if self.args.len() > MAX_PROBE_ARGS {
            return Err(anyhow!("probe '{}' has too many args", self.id));
        }
        for a in &self.args {
            if a.len() > MAX_PROBE_ARG_BYTES {
                return Err(anyhow!("probe '{}' arg too long", self.id));
            }
            if a.contains('\0') || a.contains('\n') || a.contains('\r') {
                return Err(anyhow!(
                    "probe '{}' arg contains forbidden characters",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

// ============================================================================
// PROBE RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub id: String,
    pub category: ProbeCategory,
    pub status: ProbeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    pub elapsed_ms: u64,
}

impl ProbeResult {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "[{:<10}] {} ({})",
            self.status.label(),
            self.id,
            self.category.label()
        ));
        if let Some(v) = &self.version {
            out.push_str(&format!(" v={v}"));
        }
        if let Some(p) = &self.path {
            out.push_str(&format!(" path={p}"));
        }
        if !self.detail.is_empty() {
            out.push_str(&format!(" — {}", truncate_string(self.detail.clone(), 80)));
        }
        out
    }
}

// ============================================================================
// PLATFORM INFO
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub os: String,
    pub arch: String,
    pub cpus: u32,
    pub memory_mib: u64,
    /// A stable hash of the hostname. The raw hostname is never
    /// recorded. This gives us a way to correlate snapshots from the
    /// same host without leaking the host identity.
    pub hostname_hash: String,
    /// Whether we believe we are inside a container. Detected by
    /// probing `/.dockerenv` and `/proc/1/cgroup`. Best-effort.
    pub in_container: bool,
}

impl PlatformInfo {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("os={} arch={}\n", self.os, self.arch));
        out.push_str(&format!(
            "cpus={} memory={}MiB\n",
            self.cpus, self.memory_mib
        ));
        out.push_str(&format!(
            "host={} container={}\n",
            self.hostname_hash
                .get(..16.min(self.hostname_hash.len()))
                .unwrap_or_default(),
            self.in_container
        ));
        out
    }
}

// ============================================================================
// SNAPSHOT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvSnapshot {
    pub schema: u32,
    pub engine_version: String,
    pub content_hash: String,
    /// The mission this snapshot was taken for, if any. When set,
    /// the hash is bound to it: a snapshot taken for mission A
    /// cannot be reused for mission B without failing verification
    /// against the mission-B-bound hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
    pub started_at_unix: i64,
    pub elapsed_ms: u64,
    pub platform: PlatformInfo,
    pub probes: Vec<ProbeResult>,
    pub warnings: Vec<String>,
}

impl EnvSnapshot {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("environment snapshot\n");
        out.push_str(&format!(
            "  hash: {}\n",
            self.content_hash
                .get(..16.min(self.content_hash.len()))
                .unwrap_or_default()
        ));
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        out.push_str(&format!("  elapsed: {}ms\n", self.elapsed_ms));
        out.push_str(&format!("  probes: {}\n", self.probes.len()));
        out.push_str("\nplatform:\n");
        for line in self.platform.render().lines() {
            out.push_str(&format!("  {line}\n"));
        }
        out.push_str("\nprobes:\n");
        for p in &self.probes {
            out.push_str(&format!("  {}\n", p.render()));
        }
        if !self.warnings.is_empty() {
            out.push_str("\nwarnings:\n");
            for w in &self.warnings {
                out.push_str(&format!("  - {w}\n"));
            }
        }
        out
    }

    /// A compact, prompt-ready rendering for the planner.
    pub fn to_planning_input(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str("<environment>\n");
        out.push_str(&format!("os: {}\n", escape_xml(&self.platform.os)));
        out.push_str(&format!("arch: {}\n", escape_xml(&self.platform.arch)));
        out.push_str(&format!("cpus: {}\n", self.platform.cpus));
        out.push_str(&format!("memory_mib: {}\n", self.platform.memory_mib));
        out.push_str(&format!("container: {}\n", self.platform.in_container));
        out.push_str("tools:\n");
        for p in &self.probes {
            if !p.status.is_present() {
                continue;
            }
            let version = p.version.as_deref().unwrap_or("?");
            out.push_str(&format!(
                "  - {} {} ({})\n",
                escape_xml(&p.id),
                escape_xml(version),
                p.category.label()
            ));
        }
        out.push_str("</environment>");
        out
    }

    pub fn get(&self, id: &str) -> Option<&ProbeResult> {
        self.probes.iter().find(|p| p.id == id)
    }

    pub fn has(&self, id: &str) -> bool {
        self.probes
            .iter()
            .any(|p| p.id == id && p.status.is_present())
    }

    pub fn version_of(&self, id: &str) -> Option<&str> {
        self.get(id).and_then(|p| p.version.as_deref())
    }

    /// Which required probes are missing from this snapshot.
    ///
    /// A "required probe" is a probe id the caller needs. This
    /// method returns the ids that are either absent or not
    /// `Known`.
    pub fn missing_required(&self, required: &[String]) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for id in required.iter().take(MAX_REQUIRED_PROBES) {
            if !self.has(id) {
                out.push(id.clone());
            }
        }
        out
    }

    /// Recompute the hash from the current fields.
    pub fn recompute_hash(&self) -> String {
        compute_snapshot_hash(self)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "snapshot schema mismatch: file={} expected={}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.engine_version != ENGINE_VERSION {
            return Err(anyhow!(
                "snapshot engine version mismatch: file={} expected={}",
                self.engine_version,
                ENGINE_VERSION
            ));
        }
        if self.probes.len() > MAX_PROBES {
            return Err(anyhow!(
                "snapshot has {} probes, cap is {}",
                self.probes.len(),
                MAX_PROBES
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "snapshot has {} warnings, cap is {}",
                self.warnings.len(),
                MAX_WARNINGS
            ));
        }
        Ok(())
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub async fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).context("serialize snapshot")?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Self> {
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let s: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        s.validate()?;
        verify_snapshot(&s)?;
        Ok(s)
    }
}

/// Recompute the content hash and compare it against the stored one.
pub fn verify_snapshot(s: &EnvSnapshot) -> Result<()> {
    s.validate()?;
    let expected = s.recompute_hash();
    if expected != s.content_hash {
        return Err(anyhow!(
            "snapshot hash mismatch: stored {} != computed {}",
            s.content_hash
                .get(..16.min(s.content_hash.len()))
                .unwrap_or_default(),
            expected.get(..16.min(expected.len())).unwrap_or_default(),
        ));
    }
    Ok(())
}

// ============================================================================
// HASHING
// ============================================================================

fn compute_snapshot_hash(s: &EnvSnapshot) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-env-snapshot-v1\x00");

    match &s.mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");

    h.update(s.platform.os.as_bytes());
    h.update(b"\x00");
    h.update(s.platform.arch.as_bytes());
    h.update(b"\x00");
    h.update(s.platform.cpus.to_le_bytes());
    h.update(s.platform.memory_mib.to_le_bytes());
    h.update(b"\x00");
    h.update(s.platform.hostname_hash.as_bytes());
    h.update(b"\x00");
    h.update([s.platform.in_container as u8]);
    h.update(b"\x00");

    for p in &s.probes {
        h.update(p.id.as_bytes());
        h.update(b"\x00");
        h.update(p.category.label().as_bytes());
        h.update(b"\x00");
        h.update(p.status.label().as_bytes());
        h.update(b"\x00");
        if let Some(v) = &p.version {
            h.update(v.as_bytes());
        }
        h.update(b"\x00");
        if let Some(path) = &p.path {
            h.update(path.as_bytes());
        }
        h.update(b"\x00");
        h.update(p.detail.as_bytes());
        h.update(b"\x01");
    }

    hex::encode(h.finalize())
}

// ============================================================================
// DISCOVERY CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    /// Only binaries in this list will be probed. A probe whose
    /// binary is not on the list is `Skipped`, not `Failed`. This
    /// is the primary defense against probing arbitrary binaries
    /// found on `$PATH`.
    pub binary_allowlist: Vec<String>,
    /// Per-probe timeout.
    pub per_probe_timeout_secs: u64,
    /// Global timeout for the entire discovery.
    pub global_timeout_secs: u64,
    /// Maximum bytes of probe output captured per probe.
    pub max_output_bytes: usize,
    /// Optional mission hash to bind the snapshot to.
    pub mission_hash: Option<String>,
    /// Categories to probe. Empty means "all categories".
    pub include_categories: Vec<ProbeCategory>,
    /// Extra custom probes.
    pub extra_probes: Vec<ProbeSpec>,
    /// Whether to include the platform probes. On by default.
    pub include_platform: bool,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            binary_allowlist: default_binary_allowlist(),
            per_probe_timeout_secs: DEFAULT_PER_PROBE_TIMEOUT_SECS,
            global_timeout_secs: DEFAULT_GLOBAL_TIMEOUT_SECS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            mission_hash: None,
            include_categories: Vec::new(),
            extra_probes: Vec::new(),
            include_platform: true,
        }
    }
}

impl DiscoveryConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_mission(mut self, mission_hash: impl Into<String>) -> Self {
        self.mission_hash = Some(mission_hash.into());
        self
    }

    pub fn with_categories(mut self, cats: Vec<ProbeCategory>) -> Self {
        self.include_categories = cats;
        self
    }

    pub fn with_extra_probe(mut self, probe: ProbeSpec) -> Self {
        if self.extra_probes.len() < MAX_EXTRA_PROBES {
            self.extra_probes.push(probe);
        }
        self
    }

    pub fn with_allowlist(mut self, allow: Vec<String>) -> Self {
        self.binary_allowlist = allow;
        self
    }

    pub fn with_timeouts(mut self, per_probe_secs: u64, global_secs: u64) -> Self {
        self.per_probe_timeout_secs = per_probe_secs;
        self.global_timeout_secs = global_secs;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.binary_allowlist.len() > MAX_PROBES {
            return Err(anyhow!(
                "binary_allowlist has {} entries, cap is {}",
                self.binary_allowlist.len(),
                MAX_PROBES
            ));
        }
        for b in &self.binary_allowlist {
            if b.trim().is_empty() {
                return Err(anyhow!("binary_allowlist entry is empty"));
            }
            if b.len() > MAX_BINARY_NAME_BYTES {
                return Err(anyhow!("binary_allowlist entry too long"));
            }
            // Same character rule as probe binaries (see above): `+`
            // stays allowed for `g++` / `clang++`.
            for c in b.chars() {
                if !(c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '+') {
                    return Err(anyhow!(
                        "binary_allowlist entry '{b}' contains a forbidden character"
                    ));
                }
            }
        }
        if self.per_probe_timeout_secs < MIN_PER_PROBE_TIMEOUT_SECS
            || self.per_probe_timeout_secs > HARD_PER_PROBE_TIMEOUT_SECS
        {
            return Err(anyhow!(
                "per_probe_timeout_secs out of range [{}, {}]: {}",
                MIN_PER_PROBE_TIMEOUT_SECS,
                HARD_PER_PROBE_TIMEOUT_SECS,
                self.per_probe_timeout_secs
            ));
        }
        if self.global_timeout_secs < MIN_GLOBAL_TIMEOUT_SECS
            || self.global_timeout_secs > HARD_GLOBAL_TIMEOUT_SECS
        {
            return Err(anyhow!(
                "global_timeout_secs out of range [{}, {}]: {}",
                MIN_GLOBAL_TIMEOUT_SECS,
                HARD_GLOBAL_TIMEOUT_SECS,
                self.global_timeout_secs
            ));
        }
        if self.max_output_bytes == 0 || self.max_output_bytes > HARD_MAX_OUTPUT_BYTES {
            return Err(anyhow!(
                "max_output_bytes out of range: {}",
                self.max_output_bytes
            ));
        }
        if self.extra_probes.len() > MAX_EXTRA_PROBES {
            return Err(anyhow!(
                "extra_probes has {} entries, cap is {}",
                self.extra_probes.len(),
                MAX_EXTRA_PROBES
            ));
        }
        for p in &self.extra_probes {
            p.validate()?;
        }
        if let Some(m) = &self.mission_hash {
            if m.trim().is_empty() {
                return Err(anyhow!("mission_hash must be non-empty if set"));
            }
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.per_probe_timeout_secs = self
            .per_probe_timeout_secs
            .clamp(MIN_PER_PROBE_TIMEOUT_SECS, HARD_PER_PROBE_TIMEOUT_SECS);
        self.global_timeout_secs = self
            .global_timeout_secs
            .clamp(MIN_GLOBAL_TIMEOUT_SECS, HARD_GLOBAL_TIMEOUT_SECS);
        self.max_output_bytes = self.max_output_bytes.clamp(1, HARD_MAX_OUTPUT_BYTES);
        self.extra_probes.truncate(MAX_EXTRA_PROBES);
        self
    }
}

fn default_binary_allowlist() -> Vec<String> {
    vec![
        "rustc".into(),
        "cargo".into(),
        "rustup".into(),
        "node".into(),
        "npm".into(),
        "yarn".into(),
        "pnpm".into(),
        "python3".into(),
        "python".into(),
        "pip3".into(),
        "pip".into(),
        "go".into(),
        "java".into(),
        "javac".into(),
        "gcc".into(),
        "g++".into(),
        "clang".into(),
        "clang++".into(),
        "make".into(),
        "cmake".into(),
        "just".into(),
        "git".into(),
        "gh".into(),
        "docker".into(),
        "podman".into(),
        "qemu-system-x86_64".into(),
        "firecracker".into(),
    ]
}

// ============================================================================
// DEFAULT PROBE CATALOGUE
// ============================================================================

fn default_probes(config: &DiscoveryConfig) -> Vec<ProbeSpec> {
    let mut out: Vec<ProbeSpec> = Vec::new();

    let include_toolchain = config.include_categories.is_empty()
        || config
            .include_categories
            .contains(&ProbeCategory::Toolchain);
    let include_vcs = config.include_categories.is_empty()
        || config.include_categories.contains(&ProbeCategory::Vcs);
    let include_build = config.include_categories.is_empty()
        || config.include_categories.contains(&ProbeCategory::Build);
    let include_runtime = config.include_categories.is_empty()
        || config.include_categories.contains(&ProbeCategory::Runtime);

    if include_toolchain {
        push_probe(
            &mut out,
            "rustc",
            ProbeCategory::Toolchain,
            "rustc",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "cargo",
            ProbeCategory::Toolchain,
            "cargo",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "rustup",
            ProbeCategory::Toolchain,
            "rustup",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "node",
            ProbeCategory::Toolchain,
            "node",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "npm",
            ProbeCategory::Toolchain,
            "npm",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "yarn",
            ProbeCategory::Toolchain,
            "yarn",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "pnpm",
            ProbeCategory::Toolchain,
            "pnpm",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "python3",
            ProbeCategory::Toolchain,
            "python3",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "python",
            ProbeCategory::Toolchain,
            "python",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "go",
            ProbeCategory::Toolchain,
            "go",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "java",
            ProbeCategory::Toolchain,
            "java",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "javac",
            ProbeCategory::Toolchain,
            "javac",
            ProbeParse::VersionLike,
        );
    }

    if include_vcs {
        push_probe(
            &mut out,
            "git",
            ProbeCategory::Vcs,
            "git",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "gh",
            ProbeCategory::Vcs,
            "gh",
            ProbeParse::VersionLike,
        );
    }

    if include_build {
        push_probe(
            &mut out,
            "gcc",
            ProbeCategory::Build,
            "gcc",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "g++",
            ProbeCategory::Build,
            "g++",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "clang",
            ProbeCategory::Build,
            "clang",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "clang++",
            ProbeCategory::Build,
            "clang++",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "make",
            ProbeCategory::Build,
            "make",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "cmake",
            ProbeCategory::Build,
            "cmake",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "just",
            ProbeCategory::Build,
            "just",
            ProbeParse::VersionLike,
        );
    }

    if include_runtime {
        push_probe(
            &mut out,
            "docker",
            ProbeCategory::Runtime,
            "docker",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "podman",
            ProbeCategory::Runtime,
            "podman",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "qemu",
            ProbeCategory::Runtime,
            "qemu-system-x86_64",
            ProbeParse::VersionLike,
        );
        push_probe(
            &mut out,
            "firecracker",
            ProbeCategory::Runtime,
            "firecracker",
            ProbeParse::VersionLike,
        );
    }

    out
}

fn push_probe(
    out: &mut Vec<ProbeSpec>,
    id: &str,
    category: ProbeCategory,
    binary: &str,
    parse: ProbeParse,
) {
    if out.len() >= MAX_PROBES {
        return;
    }
    if let Ok(spec) = ProbeSpec::new(id, category, binary, vec!["--version".to_string()], parse) {
        out.push(spec);
    }
}

// ============================================================================
// PROBE EXECUTION
// ============================================================================

async fn run_probe(spec: &ProbeSpec, config: &DiscoveryConfig) -> ProbeResult {
    let started = Instant::now();

    // Check allowlist.
    if !config.binary_allowlist.iter().any(|b| b == &spec.binary) {
        return ProbeResult {
            id: spec.id.clone(),
            category: spec.category,
            status: ProbeStatus::Skipped,
            version: None,
            path: None,
            detail: format!("binary '{}' not on allowlist", spec.binary),
            elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
        };
    }

    // Refuse non-read-only probes.
    if !spec.read_only {
        return ProbeResult {
            id: spec.id.clone(),
            category: spec.category,
            status: ProbeStatus::Skipped,
            version: None,
            path: None,
            detail: "probe is not read_only; refused".into(),
            elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
        };
    }

    // Spawn the probe.
    let mut cmd = crate::childproc::cmd_async(&spec.binary);
    cmd.args(&spec.args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    cmd.env_clear();
    for &name in PROBE_KEPT_ENV {
        if let Ok(v) = std::env::var(name) {
            cmd.env(name, v);
        }
    }
    // Own process group (P5 — no orphaned grandchildren): a probe
    // binary that forks (e.g. a shell wrapper) must not leave a child
    // behind when the probe times out and only the direct child is
    // killed. Unix: new process group; Windows: CREATE_NEW_PROCESS_GROUP.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
    }

    let timeout = Duration::from_secs(config.per_probe_timeout_secs);
    let output = match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            return ProbeResult {
                id: spec.id.clone(),
                category: spec.category,
                status: ProbeStatus::Skipped,
                version: None,
                path: None,
                detail: format!("spawn failed: {e}"),
                elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX),
            };
        }
        Err(_) => {
            return ProbeResult {
                id: spec.id.clone(),
                category: spec.category,
                status: ProbeStatus::Skipped,
                version: None,
                path: None,
                detail: format!("timed out after {}s", config.per_probe_timeout_secs),
                elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX),
            };
        }
    };

    let stdout = bounded_string(&output.stdout, config.max_output_bytes);
    let stderr = bounded_string(&output.stderr, config.max_output_bytes);
    let combined = if stdout.trim().is_empty() {
        stderr.clone()
    } else {
        stdout.clone()
    };

    if !output.status.success() {
        return ProbeResult {
            id: spec.id.clone(),
            category: spec.category,
            status: ProbeStatus::Failed,
            version: None,
            path: None,
            // Truncate the COMPOSED string: truncating only `stderr`
            // leaves the `exit=… stderr=` wrapper unbounded (proven by
            // `discover_output_is_bounded` on output-rich machines).
            detail: truncate_string(
                format!("exit={:?} stderr={}", output.status.code(), stderr),
                MAX_DETAIL_BYTES,
            ),
            elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
        };
    }

    let (version, path) = match spec.parse {
        ProbeParse::FirstLine => {
            let line = combined
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .to_string();
            let v = truncate_string(line, MAX_VERSION_BYTES);
            if v.is_empty() {
                (None, None)
            } else {
                (Some(v), None)
            }
        }
        ProbeParse::VersionLike => {
            let v = extract_version(&combined);
            match v {
                Some(v) => (Some(truncate_string(v, MAX_VERSION_BYTES)), None),
                None => (None, None),
            }
        }
ProbeParse::Exists => (None, None),
    };
 
    #[allow(clippy::if_same_then_else)]
    let status = if matches!(spec.parse, ProbeParse::Exists) {
        ProbeStatus::Known
    } else if version.is_some() {
        ProbeStatus::Known
    } else {
        ProbeStatus::Unknown
    };

    ProbeResult {
        id: spec.id.clone(),
        category: spec.category,
        status,
        version,
        path,
        detail: String::new(),
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    }
}

// ============================================================================
// PUBLIC ENTRY
// ============================================================================

/// Discover the host environment and produce a bounded, content-hashed
/// snapshot.
///
/// The whole discovery is bounded by `config.global_timeout_secs`. If
/// the budget is exceeded, the probes that have not yet run are
/// recorded as `Skipped` and a warning is added. The snapshot is
/// always produced.
pub async fn discover(root: &Path, config: &DiscoveryConfig) -> Result<EnvSnapshot> {
    let config = config.clone().clamped();
    config.validate()?;

    let started = Instant::now();
    let started_unix = now_unix();
    let global_timeout = Duration::from_secs(config.global_timeout_secs);

    let mut warnings: Vec<String> = Vec::new();

    // Platform facts.
    let platform = collect_platform(root, &mut warnings);

    // Build the probe list.
    let mut probes: Vec<ProbeSpec> = default_probes(&config);
    for extra in &config.extra_probes {
        if probes.len() >= MAX_PROBES {
            warnings.push(format!(
                "probe cap reached; dropping extra probe '{}'",
                extra.id
            ));
            break;
        }
        if extra.read_only {
            probes.push(extra.clone());
        } else {
            warnings.push(format!(
                "extra probe '{}' is not read_only; refused",
                extra.id
            ));
        }
    }

    // Run probes under the global timeout.
    let mut results: Vec<ProbeResult> = Vec::with_capacity(probes.len());
    let mut skipped_after_timeout = 0usize;

    for spec in &probes {
        if started.elapsed() >= global_timeout {
            skipped_after_timeout += 1;
            results.push(ProbeResult {
                id: spec.id.clone(),
                category: spec.category,
                status: ProbeStatus::Skipped,
                version: None,
                path: None,
                detail: "global timeout reached".into(),
                elapsed_ms: 0,
            });
            continue;
        }
        let remaining = global_timeout.saturating_sub(started.elapsed());
        let per_probe = Duration::from_secs(config.per_probe_timeout_secs);
        let effective = remaining.min(per_probe);
        // We honour the effective timeout by wrapping the probe.
        let result = match tokio::time::timeout(effective, run_probe(spec, &config)).await {
            Ok(r) => r,
            Err(_) => ProbeResult {
                id: spec.id.clone(),
                category: spec.category,
                status: ProbeStatus::Skipped,
                version: None,
                path: None,
                // BUGFIX 17.10.2026: this text goes into `detail`, and
                // `detail` is hashed. It used to interpolate `effective`
                // - a Duration derived from the MEASURED remaining
                // budget - so two runs that both simply ran out of time
                // produced two different `content_hash` values
                // ("14.9s reached" vs "12.3s reached"). The determinism
                // claim was false whenever a probe hit its timeout, and
                // a timeout is exactly what a loaded machine causes.
                // The measured figure is not lost: it is still in
                // `elapsed_ms` (deliberately not hashed) and implied by
                // the status. What is hashed now is the CONFIGURED
                // budget, which is identical for both runs.
                detail: format!(
                    "effective timeout reached (per-probe budget {}s)",
                    config.per_probe_timeout_secs
                ),
                elapsed_ms: u64::try_from(effective.as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX),
            },
        };
        results.push(result);
    }

    if skipped_after_timeout > 0 {
        warnings.push(format!(
            "global timeout reached; {skipped_after_timeout} probe(s) skipped"
        ));
    }

    // Bounded warnings.
    while warnings.len() > MAX_WARNINGS {
        warnings.pop();
    }

    let mut snapshot = EnvSnapshot {
        schema: SCHEMA_VERSION,
        engine_version: ENGINE_VERSION.to_string(),
        content_hash: String::new(),
        mission_hash: config.mission_hash.clone(),
        started_at_unix: started_unix,
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
        platform,
        probes: results,
        warnings,
    };
    snapshot.content_hash = snapshot.recompute_hash();
    snapshot.validate()?;
    Ok(snapshot)
}

// ============================================================================
// PLATFORM COLLECTION
// ============================================================================

fn collect_platform(root: &Path, warnings: &mut Vec<String>) -> PlatformInfo {
    let os = std::env::consts::OS.to_string();
    let arch = std::env::consts::ARCH.to_string();

    let cpus = std::thread::available_parallelism()
        .map(|n| u32::try_from(n.get()).unwrap_or(u32::MAX))
        .unwrap_or(1);

    let memory_mib = read_memory_mib().unwrap_or(0);

    let hostname_hash = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .map(|h| hash_hostname(&h))
        .unwrap_or_else(|_| {
            let _ = warnings;
            "0".repeat(HOSTNAME_HASH_BYTES)
        });

    let in_container = detect_container();

    let _ = root;

    PlatformInfo {
        os,
        arch,
        cpus,
        memory_mib,
        hostname_hash,
        in_container,
    }
}

fn read_memory_mib() -> Option<u64> {
    // Linux: read /proc/meminfo
    #[cfg(target_os = "linux")]
    {
        let s = std::fs::read_to_string("/proc/meminfo").ok()?;
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())?;
                return Some(kb / 1024);
            }
        }
    }
    // macOS: sysctl -n hw.memsize
    #[cfg(target_os = "macos")]
    {
        let out = crate::childproc::cmd("sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?;
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let bytes = s.parse::<u64>().ok()?;
        return Some(bytes / 1024 / 1024);
    }
    None
}

fn hash_hostname(h: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"milo-host-v1\x00");
    hasher.update(h.as_bytes());
    hex::encode(hasher.finalize())
}

fn detect_container() -> bool {
    #[cfg(target_os = "linux")]
    {
        if std::path::Path::new("/.dockerenv").exists() {
            return true;
        }
        if let Ok(s) = std::fs::read_to_string("/proc/1/cgroup") {
            if s.contains("docker") || s.contains("kubepods") || s.contains("containerd") {
                return true;
            }
        }
        if let Ok(s) = std::fs::read_to_string("/proc/self/cgroup") {
            if s.contains("docker") || s.contains("kubepods") || s.contains("containerd") {
                return true;
            }
        }
    }
    false
}

// ============================================================================
// HELPERS
// ============================================================================

fn extract_version(s: &str) -> Option<String> {
    // Scan for the first substring that looks like a version:
    // digits separated by single dots (`1.75.0`, `20.11.0`). A dot
    // is consumed only when a digit follows it, so multi-part
    // versions parse whole while a trailing dot (`v1.2.3.`) or a
    // bare number (`just 1`) terminates correctly. The old code
    // allowed exactly one dot and returned `2.42` for `2.42.0`.
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut j = i;
            let mut has_dot = false;
            while j < bytes.len() {
                let c = bytes[j];
                if c.is_ascii_digit() {
                    j += 1;
                    continue;
                }
                if c == b'.' && j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() {
                    has_dot = true;
                    j += 1;
                    continue;
                }
                break;
            }
            // Require at least one dot to avoid matching a bare number
            // like "1".
            if has_dot && j > start + 1 {
                let candidate = s.get(start..j).unwrap_or_default();
                // Trim trailing dots.
                let trimmed = candidate.trim_end_matches('.');
                if !trimmed.is_empty() && trimmed.len() <= MAX_VERSION_BYTES {
                    return Some(trimmed.to_string());
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    None
}

fn bounded_string(bytes: &[u8], max: usize) -> String {
    let s = String::from_utf8_lossy(bytes);
    truncate_string(s.into_owned(), max)
}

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

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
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

    // ---------------------------------------------------------------
    // Probe spec validation
    // ---------------------------------------------------------------

    #[test]
    fn probe_spec_rejects_empty_id() {
        let r = ProbeSpec::new(
            "",
            ProbeCategory::Toolchain,
            "rustc",
            vec![],
            ProbeParse::VersionLike,
        );
        assert!(r.is_err());
    }

    #[test]
    fn probe_spec_rejects_empty_binary() {
        let r = ProbeSpec::new(
            "x",
            ProbeCategory::Toolchain,
            "",
            vec![],
            ProbeParse::VersionLike,
        );
        assert!(r.is_err());
    }

    #[test]
    fn probe_spec_rejects_shell_metacharacters_in_binary() {
        for bad in ["/bin/sh", "sh -c", "sh;ls", "sh|ls", "sh&&ls", "sh$(ls)"] {
            let r = ProbeSpec::new(
                "x",
                ProbeCategory::Toolchain,
                bad,
                vec![],
                ProbeParse::VersionLike,
            );
            assert!(r.is_err(), "expected '{bad}' to be rejected");
        }
    }

    #[test]
    fn probe_spec_accepts_plain_binary() {
        let r = ProbeSpec::new(
            "rustc",
            ProbeCategory::Toolchain,
            "rustc",
            vec!["--version".into()],
            ProbeParse::VersionLike,
        );
        assert!(r.is_ok());
    }

    #[test]
    fn probe_spec_rejects_too_many_args() {
        let args: Vec<String> = (0..MAX_PROBE_ARGS + 5).map(|i| format!("a{i}")).collect();
        let r = ProbeSpec::new(
            "x",
            ProbeCategory::Toolchain,
            "rustc",
            args,
            ProbeParse::VersionLike,
        );
        assert!(r.is_err());
    }

    #[test]
    fn probe_spec_rejects_newline_in_arg() {
        let r = ProbeSpec::new(
            "x",
            ProbeCategory::Toolchain,
            "rustc",
            vec!["--version\nbad".into()],
            ProbeParse::VersionLike,
        );
        assert!(r.is_err());
    }

    #[test]
    fn probe_spec_rejects_non_read_only() {
        let mut spec = ProbeSpec::new(
            "x",
            ProbeCategory::Toolchain,
            "rustc",
            vec![],
            ProbeParse::VersionLike,
        )
        .unwrap();
        spec.read_only = false;
        assert!(spec.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Config validation
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        assert!(DiscoveryConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_tiny_per_probe_timeout() {
        let mut c = DiscoveryConfig::default();
        c.per_probe_timeout_secs = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_huge_per_probe_timeout() {
        let mut c = DiscoveryConfig::default();
        c.per_probe_timeout_secs = u64::MAX;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_tiny_global_timeout() {
        let mut c = DiscoveryConfig::default();
        c.global_timeout_secs = 1;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_bad_binary_name() {
        let mut c = DiscoveryConfig::default();
        c.binary_allowlist.push("sh -c".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_clamps_timeouts() {
        let c = DiscoveryConfig::default().with_timeouts(u64::MAX, u64::MAX);
        let c = c.clamped();
        assert!(c.per_probe_timeout_secs <= HARD_PER_PROBE_TIMEOUT_SECS);
        assert!(c.global_timeout_secs <= HARD_GLOBAL_TIMEOUT_SECS);
    }

    // ---------------------------------------------------------------
    // Version extraction
    // ---------------------------------------------------------------

    #[test]
    fn extract_version_from_rustc_output() {
        assert_eq!(
            extract_version("rustc 1.75.0 (82e1608df 2023-12-21)"),
            Some("1.75.0".to_string())
        );
    }

    #[test]
    fn extract_version_from_git_output() {
        assert_eq!(
            extract_version("git version 2.42.0"),
            Some("2.42.0".to_string())
        );
    }

    #[test]
    fn extract_version_from_node_output() {
        assert_eq!(extract_version("v20.11.0"), Some("20.11.0".to_string()));
    }

    #[test]
    fn extract_version_requires_dot() {
        assert_eq!(extract_version("just 1"), None);
    }

    #[test]
    fn extract_version_handles_no_version() {
        assert_eq!(extract_version("no version here"), None);
    }

    #[test]
    fn extract_version_trims_trailing_dot() {
        assert_eq!(extract_version("v1.2.3."), Some("1.2.3".to_string()));
    }

    // ---------------------------------------------------------------
    // Snapshot hashing
    // ---------------------------------------------------------------

    fn mk_empty_snapshot() -> EnvSnapshot {
        let mut s = EnvSnapshot {
            schema: SCHEMA_VERSION,
            engine_version: ENGINE_VERSION.into(),
            content_hash: String::new(),
            mission_hash: None,
            started_at_unix: 0,
            elapsed_ms: 0,
            platform: PlatformInfo {
                os: "linux".into(),
                arch: "x86_64".into(),
                cpus: 8,
                memory_mib: 16_384,
                hostname_hash: "0".repeat(64),
                in_container: false,
            },
            probes: vec![],
            warnings: vec![],
        };
        s.content_hash = s.recompute_hash();
        s
    }

    #[test]
    fn snapshot_hash_is_deterministic() {
        let s1 = mk_empty_snapshot();
        let s2 = mk_empty_snapshot();
        assert_eq!(s1.content_hash, s2.content_hash);
    }

    /// The determinism property with the clock taken out of it.
    ///
    /// `detail` is part of the hash, and the probe-timeout detail used
    /// to interpolate the MEASURED remaining budget (`{:?}` of a
    /// `Duration`), so two runs that both simply ran out of time hashed
    /// differently ("14.9s reached" vs "12.3s reached"). Under load
    /// that made `discover_is_deterministic_given_same_mission` fail
    /// for a reason that had nothing to do with determinism of the
    /// content. Nothing is executed here, so this cannot flake.
    #[test]
    fn snapshot_hash_ignores_the_measured_timeout_text() {
        let mut base = mk_empty_snapshot();
        base.probes = vec![ProbeResult {
            id: "probe.python".into(),
            category: ProbeCategory::Runtime,
            status: ProbeStatus::Skipped,
            version: None,
            path: None,
            detail: "effective timeout reached (per-probe budget 2s)".into(),
            elapsed_ms: 1_997,
        }];
        let h = base.recompute_hash();

        // The measured duration is not hashed.
        let mut faster = base.clone();
        faster.probes[0].elapsed_ms = 411;
        assert_eq!(
            h,
            faster.recompute_hash(),
            "a measured duration must not reach the content hash"
        );

        // Negative control, and the reason the assertion above is worth
        // anything: `detail` IS hashed, so the pre-fix text would have
        // moved the hash. Without this the first assert could pass for
        // the wrong reason (e.g. detail dropped from the hash).
        let mut old_text = base.clone();
        old_text.probes[0].detail = "effective timeout 14.9s reached".into();
        assert_ne!(
            h,
            old_text.recompute_hash(),
            "a detail change must move the hash"
        );
    }

    #[test]
    fn snapshot_hash_changes_with_mission() {
        let s1 = mk_empty_snapshot();
        let mut s2 = mk_empty_snapshot();
        s2.mission_hash = Some("mission-abc".into());
        s2.content_hash = s2.recompute_hash();
        assert_ne!(s1.content_hash, s2.content_hash);
    }

    #[test]
    fn snapshot_hash_changes_with_probes() {
        let s1 = mk_empty_snapshot();
        let mut s2 = mk_empty_snapshot();
        s2.probes.push(ProbeResult {
            id: "rustc".into(),
            category: ProbeCategory::Toolchain,
            status: ProbeStatus::Known,
            version: Some("1.75.0".into()),
            path: None,
            detail: String::new(),
            elapsed_ms: 5,
        });
        s2.content_hash = s2.recompute_hash();
        assert_ne!(s1.content_hash, s2.content_hash);
    }

    #[test]
    fn verify_snapshot_succeeds_on_fresh_snapshot() {
        let s = mk_empty_snapshot();
        assert!(verify_snapshot(&s).is_ok());
    }

    #[test]
    fn verify_snapshot_fails_on_tampered_platform() {
        let mut s = mk_empty_snapshot();
        s.platform.os = "windows".into();
        assert!(verify_snapshot(&s).is_err());
    }

    #[test]
    fn verify_snapshot_fails_on_tampered_hash() {
        let mut s = mk_empty_snapshot();
        s.content_hash = "0".repeat(64);
        assert!(verify_snapshot(&s).is_err());
    }

    #[test]
    fn verify_snapshot_fails_on_wrong_schema() {
        let mut s = mk_empty_snapshot();
        s.schema = 999;
        s.content_hash = s.recompute_hash();
        assert!(verify_snapshot(&s).is_err());
    }

    #[test]
    fn verify_snapshot_fails_on_wrong_engine_version() {
        let mut s = mk_empty_snapshot();
        s.engine_version = "old".into();
        s.content_hash = s.recompute_hash();
        assert!(verify_snapshot(&s).is_err());
    }

    // ---------------------------------------------------------------
    // Snapshot rendering
    // ---------------------------------------------------------------

    #[test]
    fn snapshot_render_contains_hash_and_platform() {
        let s = mk_empty_snapshot();
        let r = s.render();
        assert!(r.contains("environment snapshot"));
        assert!(r.contains("linux"));
        assert!(r.contains("x86_64"));
    }

    #[test]
    fn snapshot_planning_input_is_xml_escaped() {
        let mut s = mk_empty_snapshot();
        s.platform.os = "<script>".into();
        let p = s.to_planning_input();
        assert!(p.contains("&lt;script&gt;"));
        assert!(!p.contains("<script>"));
    }

    #[test]
    fn snapshot_planning_input_lists_known_probes() {
        let mut s = mk_empty_snapshot();
        s.probes.push(ProbeResult {
            id: "rustc".into(),
            category: ProbeCategory::Toolchain,
            status: ProbeStatus::Known,
            version: Some("1.75.0".into()),
            path: None,
            detail: String::new(),
            elapsed_ms: 5,
        });
        s.probes.push(ProbeResult {
            id: "missing".into(),
            category: ProbeCategory::Toolchain,
            status: ProbeStatus::Skipped,
            version: None,
            path: None,
            detail: "not found".into(),
            elapsed_ms: 0,
        });
        let p = s.to_planning_input();
        assert!(p.contains("rustc"));
        assert!(!p.contains("missing"));
    }

    // ---------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------

    #[test]
    fn snapshot_has_checks_status() {
        let mut s = mk_empty_snapshot();
        s.probes.push(ProbeResult {
            id: "rustc".into(),
            category: ProbeCategory::Toolchain,
            status: ProbeStatus::Known,
            version: Some("1.75.0".into()),
            path: None,
            detail: String::new(),
            elapsed_ms: 5,
        });
        s.probes.push(ProbeResult {
            id: "missing".into(),
            category: ProbeCategory::Toolchain,
            status: ProbeStatus::Skipped,
            version: None,
            path: None,
            detail: String::new(),
            elapsed_ms: 0,
        });
        assert!(s.has("rustc"));
        assert!(!s.has("missing"));
        assert!(!s.has("absent"));
    }

    #[test]
    fn snapshot_version_of_returns_known_version() {
        let mut s = mk_empty_snapshot();
        s.probes.push(ProbeResult {
            id: "rustc".into(),
            category: ProbeCategory::Toolchain,
            status: ProbeStatus::Known,
            version: Some("1.75.0".into()),
            path: None,
            detail: String::new(),
            elapsed_ms: 5,
        });
        assert_eq!(s.version_of("rustc"), Some("1.75.0"));
        assert_eq!(s.version_of("missing"), None);
    }

    #[test]
    fn missing_required_lists_absent() {
        let mut s = mk_empty_snapshot();
        s.probes.push(ProbeResult {
            id: "rustc".into(),
            category: ProbeCategory::Toolchain,
            status: ProbeStatus::Known,
            version: Some("1.75.0".into()),
            path: None,
            detail: String::new(),
            elapsed_ms: 5,
        });
        let missing = s.missing_required(&["rustc".into(), "cargo".into(), "node".into()]);
        assert_eq!(missing.len(), 2);
        assert!(missing.contains(&"cargo".into()));
        assert!(missing.contains(&"node".into()));
    }

    // ---------------------------------------------------------------
    // Discovery (offline)
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn discover_produces_valid_snapshot() {
        let dir = tempdir().unwrap();
        let cfg = DiscoveryConfig::default().with_timeouts(2, 15);
        let s = discover(dir.path(), &cfg).await.unwrap();
        verify_snapshot(&s).unwrap();
        assert_eq!(s.schema, SCHEMA_VERSION);
        assert_eq!(s.engine_version, ENGINE_VERSION);
        assert!(!s.platform.os.is_empty());
        assert!(!s.platform.arch.is_empty());
    }

    #[tokio::test]
    async fn discover_is_deterministic_given_same_mission() {
        // CONDITIONAL, and deliberately so. Measured on this box: with
        // 14 cargo processes running, a probe times out in one run and
        // not in the other (three isolated runs: 2 failed, 1 passed,
        // against a 45s global budget). A timeout changes a probe's
        // STATUS, and the status is legitimately part of the content -
        // so the equality this test asserts is simply not available
        // from a run that was itself disturbed.
        //
        // Raising the budget does not fix that; it only moves the
        // threshold, and a box slow enough will cross the next one. The
        // alternative - asserting anyway - produces a red that says
        // nothing about determinism, which is how people learn to
        // ignore reds. So the run reports why it stood down, loudly,
        // and the timing-free half of the property stays pinned by
        // `snapshot_hash_ignores_the_measured_timeout_text` and
        // `snapshot_hash_is_deterministic`.
        let dir = tempdir().unwrap();
        let cfg = DiscoveryConfig::default()
            .with_mission("m1")
            .with_timeouts(5, 45);
        let s1 = discover(dir.path(), &cfg).await.unwrap();
        let s2 = discover(dir.path(), &cfg).await.unwrap();
        let timed_out = |s: &EnvSnapshot| -> Option<String> {
            let ids: Vec<&str> = s
                .probes
                .iter()
                .filter(|p| p.detail.contains("timeout"))
                .map(|p| p.id.as_str())
                .collect();
            if ids.is_empty() {
                None
            } else {
                Some(ids.join(", "))
            }
        };
        if let Some(which) = timed_out(&s1).or_else(|| timed_out(&s2)) {
            eprintln!(
                "STANDING DOWN: probe(s) timed out in {which}; the two runs \
                 did not observe the same thing, so their hashes must differ"
            );
            return;
        }
        // Neither run was disturbed: the same probes ran, and the
        // mission is bound.
        assert_eq!(
            s1.content_hash, s2.content_hash,
            "two undisturbed discoveries of the same directory must agree"
        );
    }

    #[tokio::test]
    async fn discover_mission_binding_changes_hash() {
        let dir = tempdir().unwrap();
        let s1 = discover(
            dir.path(),
            &DiscoveryConfig::default()
                .with_mission("m1")
                .with_timeouts(2, 15),
        )
        .await
        .unwrap();
        let s2 = discover(
            dir.path(),
            &DiscoveryConfig::default()
                .with_mission("m2")
                .with_timeouts(2, 15),
        )
        .await
        .unwrap();
        assert_ne!(s1.content_hash, s2.content_hash);
    }

    #[tokio::test]
    async fn discover_skips_disallowed_binary() {
        let dir = tempdir().unwrap();
        let mut cfg = DiscoveryConfig::default().with_timeouts(2, 15);
        cfg.binary_allowlist = vec![]; // Nothing allowed
        let s = discover(dir.path(), &cfg).await.unwrap();
        // Every probe should be `Skipped` because nothing is on the
        // allowlist.
        for p in &s.probes {
            assert_eq!(p.status, ProbeStatus::Skipped, "probe {} ran", p.id);
        }
    }

    #[tokio::test]
    async fn discover_with_category_filter() {
        let dir = tempdir().unwrap();
        let cfg = DiscoveryConfig::default()
            .with_categories(vec![ProbeCategory::Vcs])
            .with_timeouts(2, 15);
        let s = discover(dir.path(), &cfg).await.unwrap();
        // Only Vcs probes should be present.
        for p in &s.probes {
            assert_eq!(p.category, ProbeCategory::Vcs);
        }
    }

    #[tokio::test]
    async fn discover_with_custom_probe() {
        let dir = tempdir().unwrap();
        let probe = ProbeSpec::new(
            "custom-x",
            ProbeCategory::Custom,
            "sh",
            vec!["-c".into(), "exit 0".into()],
            ProbeParse::Exists,
        );
        // The above should fail because `sh` is a valid binary name
        // but `-c` and `exit 0` contain forbidden chars? No — args
        // are allowed to have non-binary chars except NUL/newline.
        // So this is a valid spec. But `sh` won't be on the
        // allowlist by default, so the probe will be `Skipped`.
        let probe = probe.unwrap();
        let cfg = DiscoveryConfig::default()
            .with_extra_probe(probe)
            .with_timeouts(2, 15);
        let s = discover(dir.path(), &cfg).await.unwrap();
        let result = s.get("custom-x").unwrap();
        assert_eq!(result.status, ProbeStatus::Skipped);
    }

    #[tokio::test]
    async fn discover_output_is_bounded() {
        let dir = tempdir().unwrap();
        let cfg = DiscoveryConfig::default().with_timeouts(2, 15);
        let s = discover(dir.path(), &cfg).await.unwrap();
        assert!(s.probes.len() <= MAX_PROBES);
        assert!(s.warnings.len() <= MAX_WARNINGS);
        for p in &s.probes {
            if let Some(v) = &p.version {
                assert!(v.len() <= MAX_VERSION_BYTES);
            }
            assert!(p.detail.len() <= MAX_DETAIL_BYTES);
        }
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn snapshot_save_load_round_trip() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("env.json");
        let s = discover(
            dir.path(),
            &DiscoveryConfig::default()
                .with_mission("m1")
                .with_timeouts(2, 15),
        )
        .await
        .unwrap();
        s.save(&path).await.unwrap();
        let loaded = EnvSnapshot::load(&path).await.unwrap();
        assert_eq!(loaded.content_hash, s.content_hash);
        assert_eq!(loaded.mission_hash, Some("m1".into()));
    }

    #[tokio::test]
    async fn snapshot_load_rejects_tampered() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("env.json");
        let s = discover(dir.path(), &DiscoveryConfig::default().with_timeouts(2, 15))
            .await
            .unwrap();
        s.save(&path).await.unwrap();
        // Tamper with the file.
        let mut bytes = tokio::fs::read(&path).await.unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        v["platform"]["os"] = serde_json::Value::String("tampered".into());
        bytes = serde_json::to_vec_pretty(&v).unwrap();
        tokio::fs::write(&path, &bytes).await.unwrap();
        assert!(EnvSnapshot::load(&path).await.is_err());
    }

    #[tokio::test]
    async fn snapshot_load_missing_file_errors() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(EnvSnapshot::load(&path).await.is_err());
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn probe_result_render_contains_essentials() {
        let r = ProbeResult {
            id: "rustc".into(),
            category: ProbeCategory::Toolchain,
            status: ProbeStatus::Known,
            version: Some("1.75.0".into()),
            path: None,
            detail: String::new(),
            elapsed_ms: 5,
        };
        let s = r.render();
        assert!(s.contains("known"));
        assert!(s.contains("rustc"));
        assert!(s.contains("1.75.0"));
    }

    // ---------------------------------------------------------------
    // Hostname hashing
    // ---------------------------------------------------------------

    #[test]
    fn hostname_hash_is_deterministic() {
        let h1 = hash_hostname("my-host");
        let h2 = hash_hostname("my-host");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), HOSTNAME_HASH_BYTES);
    }

    #[test]
    fn hostname_hash_changes_with_hostname() {
        assert_ne!(hash_hostname("a"), hash_hostname("b"));
    }

    #[test]
    fn hostname_hash_does_not_contain_raw() {
        let h = hash_hostname("secret-hostname");
        assert!(!h.contains("secret-hostname"));
        assert!(!h.contains("secret"));
    }

    // ---------------------------------------------------------------
    // Bounded helpers
    // ---------------------------------------------------------------

    #[test]
    fn truncate_string_respects_utf8() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn bounded_string_caps_output() {
        let bytes = vec![b'x'; 10_000];
        let s = bounded_string(&bytes, 100);
        assert!(s.len() <= 100);
    }

    #[test]
    fn escape_xml_handles_all_metacharacters() {
        assert_eq!(escape_xml("<>&\"'"), "&lt;&gt;&amp;&quot;&apos;");
    }

    // ---------------------------------------------------------------
    // Platform
    // ---------------------------------------------------------------

    #[test]
    fn collect_platform_is_stable() {
        let mut w1 = Vec::new();
        let mut w2 = Vec::new();
        let p1 = collect_platform(Path::new("."), &mut w1);
        let p2 = collect_platform(Path::new("."), &mut w2);
        assert_eq!(p1.os, p2.os);
        assert_eq!(p1.arch, p2.arch);
        assert_eq!(p1.hostname_hash, p2.hostname_hash);
    }

    #[test]
    fn detect_container_is_idempotent() {
        assert_eq!(detect_container(), detect_container());
    }
}
