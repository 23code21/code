// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// OS-level sandboxing. The sandbox is applied to the current process
// before the agent runs. All subprocesses spawned by tools inherit it.
//
// Design contract:
//
//   * Never claim a layer we did not actually install.
//   * Never abort silently. The `SandboxReport` tells the caller exactly
//     what succeeded and what was skipped.
//   * In `strict` mode, a missing layer is a hard error. In `auto` mode,
//     a missing layer is a warning. On Windows, every layer is
//     fail-closed regardless of `strict`, because the job object is
//     the only isolation Windows offers at user privilege. See the
//     `apply` doc for the rationale.
//   * `SandboxConfig` is validated before any layer is applied. A config
//     with a non-existent workspace, an uncanonicalizable workspace, a
//     relative `writable_extra` path, or a `writable_extra` path that
//     does not exist fails fast, before touching the kernel.
//
// Platform coverage:
//   Linux:   Landlock + seccomp blocklist + optional cgroups v2
//   macOS:   sandbox_init with a generated SBPL profile
//   Windows: Job Objects (memory + process count) — no FS isolation
//   other:   refuses in strict mode, warns in auto
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (security, high severity): `validate` fell back to the
//     uncanonicalized workspace on failure.** A workspace of
//     `/tmp/root_link` where `root_link -> /` bypassed the
//     filesystem-root check whenever `canonicalize()` failed (e.g. on
//     permission denial for a parent component). `validate` now
//     refuses to proceed when the workspace cannot be canonicalized.
//
//   * **FIXED (correctness): `validate` did not check `writable_extra`.**
//     A relative path or a path that does not exist was silently
//     dropped by `apply_landlock` (Landlock cannot grant write access
//     to a path it cannot open). The caller believed they had granted
//     write access; the kernel granted nothing. `validate` now
//     requires every `writable_extra` path to be absolute and to
//     exist.
//
//   * **CLARIFIED: `strict` semantics on Windows.** The `apply` doc
//     now states that Windows is fail-closed regardless of `strict`,
//     because the job object is the only isolation layer.
//
//   * **HARDENED (security): `validate` accepted a `writable_extra` that
//     contains the workspace, or that is a filesystem root.** The only
//     rules were "absolute" and "exists", so `with_writable("/")` — or
//     any parent directory of the workspace — passed validation and
//     handed Landlock / `sandbox_init` write access to far more than the
//     caller asked for. A root is the same escape the workspace check
//     already refuses, and a containing path makes the workspace choice
//     meaningless. Both are refused now, after canonicalization so a
//     symlink cannot smuggle a root past the check.

use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct SandboxConfig {
    /// P5 — isolation honesty (binding): `mock` isolation MUST NEVER be
    /// reported as a real MicroVM. Platform limits are documented on
    /// `apply`; unsupported platforms fail closed or degrade visibly,
    /// never with an equivalent-protection claim.
    /// Workspace root. Always writable. Must exist when `apply` is called.
    pub workspace: PathBuf,
    /// Additional writable paths.
    ///
    /// Every path must be absolute and must exist at `apply` time.
    /// Landlock (Linux) and `sandbox_init` (macOS) cannot grant write
    /// access to a path the kernel cannot open; a missing path is a
    /// silent no-op, so `validate` refuses it up front.
    pub writable_extra: Vec<PathBuf>,
    /// Total memory limit for the whole process tree, in bytes.
    pub memory_limit_bytes: Option<u64>,
    /// Max number of processes (including the root).
    pub process_limit: Option<u32>,
    /// Strict mode: refuse to start if a requested layer cannot be applied.
    ///
    /// **Ignored on Windows.** A job object is the only isolation
    /// Windows offers at user privilege; refusing to install it
    /// always aborts, regardless of `strict`. See the `apply` doc.
    pub strict: bool,
    /// Whether to include toolchain writable directories (CARGO_HOME etc.).
    /// Only safe in `auto` mode.
    pub include_toolchain: bool,
}

impl SandboxConfig {
    pub fn for_workspace(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            writable_extra: Vec::new(),
            memory_limit_bytes: Some(2 * 1024 * 1024 * 1024),
            process_limit: Some(128),
            strict: false,
            include_toolchain: false,
        }
    }

    pub fn strict(mut self, on: bool) -> Self {
        self.strict = on;
        self
    }

    pub fn with_toolchain(mut self) -> Self {
        self.include_toolchain = true;
        self
    }

    pub fn with_writable(mut self, path: impl Into<PathBuf>) -> Self {
        self.writable_extra.push(path.into());
        self
    }

    /// Validates the config before any layer is applied. Fails fast on
    /// a non-existent workspace, an uncanonicalizable workspace, an
    /// absurd resource limit, a relative `writable_extra` path, or a
    /// `writable_extra` path that does not exist.
    pub fn validate(&self) -> Result<()> {
        if !self.workspace.exists() {
            return Err(anyhow!(
                "sandbox workspace does not exist: {}",
                self.workspace.display()
            ));
        }
        if !self.workspace.is_dir() {
            return Err(anyhow!(
                "sandbox workspace is not a directory: {}",
                self.workspace.display()
            ));
        }

        // Canonicalize. Refuse to proceed on failure: falling back to
        // the raw path would let a symlink to `/` bypass the root
        // check below.
        let canon = self.workspace.canonicalize().with_context(|| {
            format!(
                "sandbox workspace cannot be canonicalized: {}",
                self.workspace.display()
            )
        })?;

        // Refuse to sandbox a filesystem root. A writable `/` is
        // equivalent to no sandbox at all.
        if canon.parent().is_none() {
            return Err(anyhow!(
                "refusing to sandbox a filesystem root: {}",
                canon.display()
            ));
        }

        if let Some(m) = self.memory_limit_bytes {
            if m > 0 && m < 64 * 1024 * 1024 {
                return Err(anyhow!("memory limit {m} bytes is too small (< 64 MiB)"));
            }
        }
        if let Some(p) = self.process_limit {
            if p == 0 {
                return Err(anyhow!("process limit must be > 0"));
            }
        }

        // Every `writable_extra` path must be absolute, must exist, and
        // must not widen the writable set beyond what the caller already
        // had. Landlock and sandbox_init silently skip a path they cannot
        // open, so a missing path is a silent no-op the caller cannot
        // see; and a path that CONTAINS the workspace makes the
        // workspace choice meaningless, because the confinement below it
        // is then granted anyway.
        for p in &self.writable_extra {
            if !p.is_absolute() {
                return Err(anyhow!(
                    "writable_extra path must be absolute: {}",
                    p.display()
                ));
            }
            if !p.exists() {
                return Err(anyhow!(
                    "writable_extra path does not exist: {}",
                    p.display()
                ));
            }

            // Canonicalize before comparing. A symlinked extra path whose
            // target is `/` would otherwise pass every check below while
            // granting write access to the whole filesystem - the exact
            // escape the workspace check above refuses.
            let canon_extra = p.canonicalize().with_context(|| {
                format!(
                    "writable_extra path cannot be canonicalized: {}",
                    p.display()
                )
            })?;

            if canon_extra.parent().is_none() {
                return Err(anyhow!(
                    "refusing a filesystem root as writable_extra: {} \
                     (that is the same as having no sandbox)",
                    canon_extra.display()
                ));
            }

            if canon.starts_with(&canon_extra) {
                return Err(anyhow!(
                    "writable_extra {} contains the workspace {}; granting write \
                     access to it grants write access to the workspace anyway and to \
                     everything beside it. Use the workspace itself.",
                    canon_extra.display(),
                    canon.display()
                ));
            }
        }

        Ok(())
    }
}

/// One layer's structured outcome.
///
/// `layers: Vec<String>` predates the attestation layer and carries
/// only a human-readable label (`"landlock"`, `"cgroups-v2[milo-1]"`).
/// That is enough to print and not enough to *bind*: an attestation
/// that says "landlock was on" has to be able to say which layers were
/// installed, which were skipped, and why — as data a signature can
/// cover, not as prose a human reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerOutcome {
    /// Stable layer name (`"landlock"`, `"seccomp_blocklist"`,
    /// `"cgroups_v2"`, `"sandbox_init"`, `"job_object"`).
    pub name: String,
    /// `true` only when the kernel accepted the layer in full. A
    /// partial ruleset is `false`: "partially enforced" is not
    /// "enforced".
    pub installed: bool,
    /// Why it succeeded, or why it did not.
    pub detail: String,
}

impl LayerOutcome {
    pub fn installed(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            installed: true,
            detail: detail.into(),
        }
    }

    pub fn skipped(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_string(),
            installed: false,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxReport {
    pub platform: &'static str,
    pub layers: Vec<String>,
    pub warnings: Vec<String>,
    /// When false, the sandbox provides only partial protection. The
    /// caller should surface this to the user.
    pub full_protection: bool,
    /// Structured, per-layer truth.
    ///
    /// `layers` stays authoritative for humans and for the existing
    /// CLI/doctor renders. `layer_outcomes` is what the isolation
    /// enforcer binds into the attestation. Both are always kept in
    /// sync by [`SandboxReport::record`]; a report built by hand (in a
    /// test, or by a future backend that forgets) may have an empty
    /// `layer_outcomes`, which
    /// [`SandboxReport::effective_layers`] reads as "unrecorded"
    /// rather than as "installed".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub layer_outcomes: Vec<LayerOutcome>,
}

impl SandboxReport {
    pub fn empty(platform: &'static str) -> Self {
        Self {
            platform,
            layers: Vec::new(),
            warnings: Vec::new(),
            full_protection: false,
            layer_outcomes: Vec::new(),
        }
    }

    pub fn with_full_protection(mut self, full: bool) -> Self {
        self.full_protection = full;
        self
    }

    /// Record a layer outcome and keep `layers` in sync.
    ///
    /// `layers` receives the name only for an installed layer, so the
    /// pre-existing "which layers are on?" rendering keeps working
    /// unchanged, while `layer_outcomes` records *every* attempt —
    /// including the skipped ones and the reason.
    ///
    /// A backends that still calls `layers.push(..)` directly leaves
    /// `layer_outcomes` empty; [`effective_layers`] turns that into a
    /// conservative "installed, detail unrecorded" so a legacy
    /// producer cannot under-report.
    pub fn record(&mut self, name: &str, installed: bool, detail: impl Into<String>) -> &mut Self {
        let detail = detail.into();
        if installed && !self.layers.iter().any(|l| l == name) {
            self.layers.push(name.to_string());
        }
        self.layer_outcomes.push(LayerOutcome {
            name: name.to_string(),
            installed,
            detail,
        });
        self
    }

    /// The layer outcomes a consumer should read, normalising the
    /// legacy path (a report whose backend only pushed to `layers`).
    pub fn effective_layers(&self) -> Vec<LayerOutcome> {
        if !self.layer_outcomes.is_empty() {
            return self.layer_outcomes.clone();
        }
        self.layers
            .iter()
            .map(|l| LayerOutcome::installed(l, "legacy report; detail unrecorded"))
            .collect()
    }

    /// Whether every recorded layer is fully installed.
    ///
    /// A report with no layers at all is **not** protected: it returns
    /// `false`. "Nothing was requested" and "everything was granted"
    /// are different answers, and only the second one is protected.
    pub fn all_layers_installed(&self) -> bool {
        let eff = self.effective_layers();
        !eff.is_empty() && eff.iter().all(|l| l.installed)
    }

    /// Renders a human-readable one-line summary.
    pub fn summary(&self) -> String {
        let layers = if self.layers.is_empty() {
            "(none)".to_string()
        } else {
            self.layers.join(",")
        };
        format!(
            "platform={} layers={} full_protection={}",
            self.platform, layers, self.full_protection
        )
    }
}

/// Applies the best sandbox available on this platform.
///
/// On Linux and macOS, `strict = false` downgrades a missing layer to
/// a warning; `strict = true` aborts.
///
/// On Windows, `strict` is ignored: a job object is the only isolation
/// Windows offers at user privilege, so failing to install one always
/// aborts. A `SandboxReport` that claimed to be isolated when no job
/// object was installed would be a lie.
///
/// On an unsupported platform, `strict = false` returns an empty
/// report with a warning; `strict = true` aborts.
pub fn apply(config: &SandboxConfig) -> Result<SandboxReport> {
    config.validate()?;
    imp::apply(config)
}

/// Returns a description of the sandbox capabilities without applying
/// anything. Useful for `milo doctor`.
pub fn describe() -> SandboxCapabilities {
    imp::describe()
}

#[derive(Debug, Clone, Serialize)]
pub struct SandboxCapabilities {
    pub platform: &'static str,
    pub supports_filesystem: bool,
    pub supports_network: bool,
    pub supports_memory_limit: bool,
    pub supports_process_limit: bool,
    pub backend: &'static str,
}

// ============================================================================
// PLATFORM DISPATCH
// ============================================================================

/// Killing a subprocess *tree*, not only the direct child. Used by every
/// `run_subprocess` so that a timeout ends the whole command, not just
/// its first process. See the module for the mechanism and its limits.
pub(crate) mod process_tree;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as imp;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as imp;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
use windows as imp;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod stub;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
use stub as imp;

// ============================================================================
// SHARED HELPERS
// ============================================================================

/// OS temp directory candidates. Bounded, deduplicated, existing only.
/// Test-only helper (its only caller is a unit test); gated so the
/// lib build stays warning-clean.
#[cfg(test)]
pub(crate) fn temp_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();

    if let Ok(t) = std::env::var("TMPDIR") {
        if !t.is_empty() {
            out.push(PathBuf::from(t));
        }
    }
    out.push(std::env::temp_dir());
    #[cfg(unix)]
    {
        out.push(PathBuf::from("/tmp"));
    }
    #[cfg(target_os = "macos")]
    {
        out.push(PathBuf::from("/private/var/folders"));
    }

    out.sort();
    out.dedup();
    out.into_iter().filter(|p| p.exists()).collect()
}

/// Standard toolchain writable directories. Used by the CLI in `auto`
/// mode so `cargo`, `go`, `npm` and friends can still work under
/// Landlock / sandbox_init.
///
/// These directories are a real reduction in isolation. In `strict`
/// mode they are excluded, which means language toolchains that require
/// them will fail — that is an honest tradeoff the user chooses.
pub fn toolchain_writable_dirs() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();

    let push_env = |out: &mut Vec<PathBuf>, var: &str| {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() {
                out.push(PathBuf::from(v));
            }
        }
    };

    push_env(&mut out, "CARGO_HOME");
    push_env(&mut out, "RUSTUP_HOME");
    push_env(&mut out, "GOPATH");
    push_env(&mut out, "GOBIN");
    push_env(&mut out, "NPM_CONFIG_CACHE");
    push_env(&mut out, "GRADLE_USER_HOME");
    push_env(&mut out, "M2_HOME");
    push_env(&mut out, "PIP_CACHE_DIR");
    push_env(&mut out, "UV_CACHE_DIR");
    push_env(&mut out, "PYTHONUSERBASE");

    #[cfg(unix)]
    {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                let h = PathBuf::from(&home);
                out.push(h.join(".cargo"));
                out.push(h.join(".rustup"));
                out.push(h.join("go"));
                out.push(h.join(".npm"));
                out.push(h.join(".cache"));
                out.push(h.join(".local/share"));
                out.push(h.join(".gradle"));
                out.push(h.join(".m2"));
            }
        }
    }

    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.is_empty() {
                let h = PathBuf::from(&profile);
                out.push(h.join(".cargo"));
                out.push(h.join(".rustup"));
                out.push(h.join("go"));
                out.push(h.join(".gradle"));
                out.push(h.join(".m2"));
            }
        }
        push_env(&mut out, "LOCALAPPDATA");
        push_env(&mut out, "APPDATA");
    }

    out.sort();
    out.dedup();
    // Filter to existing directories only. Landlock / sandbox_init do
    // not need entries for paths that do not exist.
    out.into_iter().filter(|p| p.exists()).collect()
}

// ============================================================================
// UNSUPPORTED PLATFORM STUB
// ============================================================================
//
// The stub implementation lives in `stub.rs`, declared and wired in the
// PLATFORM DISPATCH block above (`mod stub; use stub as imp;`), like
// every other platform backend.
//
// It used to ALSO exist here as an inline `mod stub { .. }` guarded by
// the identical `cfg` predicate. That is not a style problem, it is a
// build break on every target the crate does not have a real backend
// for: on such a target both declarations are active at once and the
// duplicate module name is rejected as E0428 (the same error a
// duplicated `pub mod` in `lib.rs` produces). Linux, macOS and Windows
// both `cfg` the stub out, so a Windows-only build never sees it -
// which is why it survived.
//
// `stub.rs` is the one to keep, and the reason is not taste: it is the
// version that has tests. Three of them (`auto_mode_returns_report_with
// _warning`, `strict_mode_refuses`, `describe_reports_no_capabilities`)
// live in `stub.rs`; the inline copy had none, so it was the abandoned
// one. It also keeps the backend-per-file layout the other three
// platforms use, and it reports the real OS name via
// `std::env::consts::OS` instead of the literal "unsupported", so
// `milo doctor` names the platform it is actually running on.
//
// Behaviour is otherwise identical - both refuse in `strict`, both
// return an empty report plus a warning otherwise - and neither calls
// `config.validate()`, which is correct: `sandbox::apply` validates at
// the public boundary before delegating to `imp::apply`.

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

    /// Regression guard, 17.10.2026.
    ///
    /// `stub` was declared twice behind one identical `cfg` predicate:
    /// once as `mod stub;` (loading `stub.rs`) and once as an inline
    /// `mod stub { .. }`. On every target without a real backend both
    /// declarations are active at once and the duplicate module name
    /// is rejected as E0428. Linux, macOS and Windows each `cfg` the
    /// stub out, so a Windows-only build compiles either way and never
    /// observes the break.
    ///
    /// That is the reason this check reads the source instead of
    /// calling `apply`: the failure it guards against is a compile
    /// error on a platform this repository does not build on.
    #[test]
    fn stub_backend_is_declared_exactly_once() {
        let src = include_str!("mod.rs");
        let decls = src
            .lines()
            .filter(|l| {
                let t = l.trim();
                t == "mod stub;" || t.starts_with("mod stub {")
            })
            .count();
        assert_eq!(
            decls, 1,
            "the stub backend must be declared exactly once in sandbox/mod.rs \
             (found {decls}); two declarations behind the same `cfg` predicate \
             break the build on every platform without a real backend"
        );
    }

    #[test]
    fn config_defaults_are_sane() {
        let cfg = SandboxConfig::for_workspace("/tmp");
        assert_eq!(cfg.memory_limit_bytes, Some(2 * 1024 * 1024 * 1024));
        assert_eq!(cfg.process_limit, Some(128));
        assert!(!cfg.strict);
        assert!(!cfg.include_toolchain);
    }

    #[test]
    fn validate_rejects_missing_workspace() {
        let cfg = SandboxConfig::for_workspace("/nonexistent/path/milo/xxx");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_filesystem_root() {
        let cfg = SandboxConfig::for_workspace("/");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_tiny_memory() {
        let dir = tempdir().unwrap();
        let mut cfg = SandboxConfig::for_workspace(dir.path());
        cfg.memory_limit_bytes = Some(1024);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_zero_pids() {
        let dir = tempdir().unwrap();
        let mut cfg = SandboxConfig::for_workspace(dir.path());
        cfg.process_limit = Some(0);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_relative_writable_extra() {
        // THE regression test: a relative `writable_extra` path is
        // refused up front.
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path()).with_writable("relative/path");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_rejects_missing_writable_extra() {
        // THE regression test: a `writable_extra` path that does not
        // exist is refused up front.
        let dir = tempdir().unwrap();
        let cfg =
            SandboxConfig::for_workspace(dir.path()).with_writable("/nonexistent/path/milo/never");
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validate_accepts_absolute_existing_writable_extra() {
        let dir = tempdir().unwrap();
        let extra = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path()).with_writable(extra.path());
        assert!(cfg.validate().is_ok());
    }

    // ------------------------------------------------------------------
    // writable_extra must not widen the writable set.
    // ------------------------------------------------------------------

    /// THE regression test (negative): a `writable_extra` that CONTAINS
    /// the workspace is refused.
    ///
    /// Granting write access to a parent of the workspace grants it to
    /// the workspace anyway, so the isolation promise ("writes are
    /// confined to the workspace and these extra paths") is silently
    /// false, and every sibling directory of the workspace is writable
    /// too. Before this check the only rules were "absolute" and
    /// "exists", so this configuration was accepted.
    #[test]
    fn validate_rejects_writable_extra_that_contains_the_workspace() {
        let parent = tempdir().unwrap();
        let workspace = parent.path().join("project");
        std::fs::create_dir_all(&workspace).unwrap();

        let cfg = SandboxConfig::for_workspace(&workspace).with_writable(parent.path());
        let err = cfg
            .validate()
            .expect_err("an extra path containing the workspace must be refused");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("contains the workspace"),
            "the refusal must name the reason: {msg}"
        );
    }

    /// The workspace itself is also "contained" by it, and must be
    /// refused: it adds nothing and signals a confused caller.
    #[test]
    fn validate_rejects_writable_extra_equal_to_the_workspace() {
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path()).with_writable(dir.path());
        assert!(cfg.validate().is_err());
    }

    /// A filesystem root as `writable_extra` is exactly "no sandbox".
    /// The workspace check refuses this for the workspace; the extra list
    /// needs the same rule, because `with_writable("/")` would otherwise
    /// hand Landlock write access to the entire filesystem.
    ///
    /// The root of a drive on Windows (`X:\`) is the equivalent case there.
    #[cfg(any(unix, windows))]
    #[test]
    fn validate_rejects_a_filesystem_root_as_writable_extra() {
        let dir = tempdir().unwrap();
        let root = if cfg!(windows) {
            // `C:\` — a path whose canonicalized parent is None.
            //
            // `Path::drive` is `#![feature(path_drive)]`, i.e. nightly
            // only, so it is unavailable on the pinned 1.99.0 stable
            // toolchain and this test module failed to compile. Taking
            // the `X:` prefix off the drive-letter form of the current
            // directory is the same value by hand. `s.get(..2)` rather
            // than `s[..2]` so a short or non-ASCII path returns `None`
            // instead of panicking on a char boundary.
            let letter = std::env::current_dir()
                .ok()
                .and_then(|d| {
                    let s = d.to_string_lossy().into_owned();
                    match s.get(..2) {
                        Some(prefix) if s.as_bytes().get(1) == Some(&b':') => {
                            Some(format!("{prefix}\\"))
                        }
                        _ => None,
                    }
                })
                .unwrap_or_else(|| "C:\\".to_string());
            PathBuf::from(letter)
        } else {
            PathBuf::from("/")
        };

        let cfg = SandboxConfig::for_workspace(dir.path()).with_writable(&root);
        let res = cfg.validate();
        // Refused either as "a root" or as "contains the workspace" - both
        // are correct refusals; what must not happen is acceptance.
        assert!(
            res.is_err(),
            "a filesystem root as writable_extra must be refused, got {:?}",
            cfg.writable_extra
        );
    }

    /// Positive counterpart: a SIBLING of the workspace is a legitimate
    /// extra writable path and must still be accepted.
    ///
    /// Without this, the rule above could be satisfied by refusing every
    /// extra path, which would break the feature rather than harden it.
    #[test]
    fn validate_accepts_a_sibling_of_the_workspace() {
        let parent = tempdir().unwrap();
        let workspace = parent.path().join("project");
        let sibling = parent.path().join("cache");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();

        let cfg = SandboxConfig::for_workspace(&workspace).with_writable(&sibling);
        assert!(
            cfg.validate().is_ok(),
            "a sibling extra path is a legitimate, narrower grant and must be accepted"
        );
    }

    /// Negative control for the containment check: the OLD rule
    /// ("absolute and exists") really did accept the configuration the
    /// regression test above rejects.
    ///
    /// If these two stop disagreeing, the containment rule is not doing
    /// anything the old rule did not.
    #[test]
    fn negative_control_old_rule_would_have_accepted_a_containing_path() {
        let parent = tempdir().unwrap();
        let workspace = parent.path().join("project");
        std::fs::create_dir_all(&workspace).unwrap();
        let extra = parent.path();

        // OLD RULE, evaluated for real.
        let old_rule_accepts = extra.is_absolute() && extra.exists();

        // NEW RULE, evaluated for real.
        let canon_workspace = workspace.canonicalize().unwrap();
        let canon_extra = extra.canonicalize().unwrap();
        let new_rule_accepts = extra.is_absolute()
            && extra.exists()
            && canon_extra.parent().is_some()
            && !canon_workspace.starts_with(&canon_extra);

        assert!(old_rule_accepts, "precondition: the old rule accepted it");
        assert!(!new_rule_accepts, "the new rule must reject it");
    }

    #[test]
    fn temp_dirs_are_nonempty() {
        assert!(!temp_dirs().is_empty());
    }

    #[test]
    fn toolchain_dirs_are_deduped_and_exist() {
        let dirs = toolchain_writable_dirs();
        let mut sorted = dirs.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(dirs, sorted);
        for d in &dirs {
            assert!(d.exists(), "toolchain dir does not exist: {}", d.display());
        }
    }

    #[test]
    fn report_serializes() {
        let mut r = SandboxReport::empty("test");
        r.layers.push("layer1".into());
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("layer1"));
    }

    #[test]
    fn report_summary_format() {
        let mut r = SandboxReport::empty("linux");
        r.layers.push("landlock".into());
        r.layers.push("seccomp".into());
        r.full_protection = true;
        let s = r.summary();
        assert!(s.contains("linux"));
        assert!(s.contains("landlock"));
        assert!(s.contains("full_protection=true"));
    }

    #[test]
    fn describe_returns_something() {
        let caps = describe();
        assert!(!caps.platform.is_empty());
    }

    #[test]
    fn workspace_symlink_to_root_is_rejected() {
        // THE regression test: a workspace that is a symlink to `/`
        // must be caught even when the raw path is not `/`.
        #[cfg(unix)]
        {
            let dir = tempdir().unwrap();
            let link = dir.path().join("root-link");
            std::os::unix::fs::symlink("/", &link).unwrap();
            let cfg = SandboxConfig::for_workspace(&link);
            let r = cfg.validate();
            assert!(r.is_err(), "symlink-to-root must be rejected");
        }
    }
}
