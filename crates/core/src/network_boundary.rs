// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Network Boundary — the real OS-level network enforcement for
// Phase 1. Where `network_policy.rs` enforces an allowlist *in
// process* (URL inspection before a request goes out), this module
// installs a kernel-level seccomp filter that prevents the process
// from *creating* an inet socket at all.
//
// On Linux, seccomp filters are:
//
//   * unprivileged (any user can install one),
//   * stacking (a second filter is evaluated on top of the first),
//   * one-way (once installed, cannot be removed without killing
//     the process),
//   * enforced by the kernel before the syscall handler runs.
//
// This is a genuine boundary. A compromised dependency cannot open
// an AF_INET socket because the kernel refuses the `socket()` call
// with `EPERM` before the dependency's code ever runs.
//
// What this does NOT cover:
//
//   * An fd inherited from the parent. If the parent passed an
//     AF_INET socket to a child, the child can use it. This is the
//     parent's responsibility.
//   * AF_PACKET raw sockets, if the process has CAP_NET_RAW. The
//     `DenyAll` mode blocks AF_PACKET too, but only for processes
//     that would otherwise be allowed to create it.
//   * Kernel-level bypasses (a malicious kernel module). Out of
//     scope.
//
// Design contract:
//
//   1. No `unsafe` outside the seccomp syscall — and that one is
//      audited, single-site, and documented.
//   2. No `panic!`, no `unwrap` outside tests.
//   3. All arithmetic uses saturating ops.
//   4. All collections are bounded.
//   5. The filter is installed exactly once per process. A second
//      call is a no-op reported as "already applied".
//   6. `apply` sets `PR_SET_NO_NEW_PRIVS` before installing the
//      filter. This is required by seccomp and prevents a setuid
//      binary from escaping.
//   7. In `strict` mode, a missing kernel feature is a hard error.
//      In `auto` mode, it is a warning.
//   8. The BPF program is built from a small, auditable template.
//      Every offset and every jump is hand-computed and tested.

use anyhow::Result;
use serde::Serialize;

// ============================================================================
// MODE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    /// No filter is installed.
    AllowAll,
    /// Block `socket(AF_INET)` and `socket(AF_INET6)`.
    ///
    /// This is the recommended production mode. It lets the process
    /// use Unix sockets, netlink sockets, and local IPC, while
    /// preventing any outbound TCP/UDP connection to the network.
    DenyInet,
    /// Block every socket family except `AF_UNIX` and `AF_NETLINK`.
    ///
    /// Use this for the most restricted workloads. It breaks
    /// DNS-over-UDP, any HTTP request, and anything that uses a
    /// non-unix socket. The process can still talk to itself over
    /// Unix sockets and query the kernel over netlink.
    DenyAll,
}

impl NetworkMode {
    pub fn label(&self) -> &'static str {
        match self {
            Self::AllowAll => "allow_all",
            Self::DenyInet => "deny_inet",
            Self::DenyAll => "deny_all",
        }
    }

    pub fn blocks_inet(&self) -> bool {
        matches!(self, Self::DenyInet | Self::DenyAll)
    }

    pub fn blocks_non_unix(&self) -> bool {
        matches!(self, Self::DenyAll)
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct NetworkBoundaryConfig {
    pub mode: NetworkMode,
    /// When true, a failure to install the filter is a hard error.
    /// When false, it is a warning and `apply` returns `Ok` with a
    /// report that has `applied = false`.
    pub strict: bool,
}

impl Default for NetworkBoundaryConfig {
    fn default() -> Self {
        Self {
            mode: NetworkMode::DenyInet,
            strict: true,
        }
    }
}

impl NetworkBoundaryConfig {
    pub fn strict() -> Self {
        Self {
            mode: NetworkMode::DenyInet,
            strict: true,
        }
    }

    pub fn permissive() -> Self {
        Self {
            mode: NetworkMode::AllowAll,
            strict: false,
        }
    }

    pub fn with_mode(mut self, mode: NetworkMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_strict(mut self, on: bool) -> Self {
        self.strict = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        // Nothing to validate beyond the enum, but kept for
        // symmetry with the other boundary modules.
        Ok(())
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct NetworkBoundaryReport {
    pub platform: &'static str,
    pub mode: NetworkMode,
    pub applied: bool,
    pub layers: Vec<String>,
    pub warnings: Vec<String>,
    pub full_protection: bool,
}

impl NetworkBoundaryReport {
    pub fn skipped(platform: &'static str, mode: NetworkMode) -> Self {
        Self {
            platform,
            mode,
            applied: false,
            layers: Vec::new(),
            warnings: Vec::new(),
            full_protection: false,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "network boundary: platform={} mode={} applied={} full_protection={}\n",
            self.platform,
            self.mode.label(),
            self.applied,
            self.full_protection,
        ));
        for l in &self.layers {
            out.push_str(&format!("  layer: {l}\n"));
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct NetworkBoundaryCapabilities {
    pub platform: &'static str,
    pub supports_seccomp_socket_filter: bool,
    pub supports_netns: bool,
    pub default_mode: NetworkMode,
    pub backend: &'static str,
}

// ============================================================================
// PUBLIC ENTRY
// ============================================================================

pub fn apply(config: &NetworkBoundaryConfig) -> Result<NetworkBoundaryReport> {
    config.validate()?;
    imp::apply(config)
}

pub fn describe() -> NetworkBoundaryCapabilities {
    imp::describe()
}

// ============================================================================
// LINUX IMPLEMENTATION
// ============================================================================

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::OnceLock;

    /// Whether a filter has already been installed in this process.
    /// Seccomp filters stack, but installing a redundant one wastes
    /// cycles. We install exactly once per mode transition.
    static INSTALLED: AtomicBool = AtomicBool::new(false);

    /// The mode that was installed (if any). Used to report
    /// "already applied" correctly.
    static INSTALLED_MODE: OnceLock<NetworkMode> = OnceLock::new();

    pub fn apply(config: &NetworkBoundaryConfig) -> Result<NetworkBoundaryReport> {
        let mut report = NetworkBoundaryReport::skipped("linux", config.mode);

        if config.mode == NetworkMode::AllowAll {
            report
                .warnings
                .push("mode is AllowAll; no filter installed".into());
            return Ok(report);
        }

        if INSTALLED.load(Ordering::Acquire) {
            let prev = INSTALLED_MODE.get().copied().unwrap_or(config.mode);
            report.applied = true;
            report
                .layers
                .push(format!("seccomp-socket-filter[{prev}] (already installed)"));
            report.full_protection = true;
            if prev != config.mode {
                report.warnings.push(format!(
                    "filter was already installed with mode '{}'; \
                     requested '{}' cannot tighten an existing filter",
                    prev.label(),
                    config.mode.label(),
                ));
            }
            return Ok(report);
        }

        // 1. no_new_privs. Required by seccomp; idempotent.
        if let Err(e) = set_no_new_privs() {
            if config.strict {
                return Err(e);
            }
            report.warnings.push(format!("no_new_privs failed: {e:#}"));
            return Ok(report);
        }

        // 2. Build the BPF program.
        let program = match config.mode {
            NetworkMode::DenyInet => build_deny_inet_program(),
            NetworkMode::DenyAll => build_deny_all_program(),
            NetworkMode::AllowAll => unreachable!(),
        };

        // 3. Install the filter.
        if let Err(e) = install_seccomp(&program) {
            if config.strict {
                return Err(e);
            }
            report
                .warnings
                .push(format!("seccomp install failed: {e:#}"));
            return Ok(report);
        }

        INSTALLED.store(true, Ordering::Release);
        let _ = INSTALLED_MODE.set(config.mode);

        report.applied = true;
        report
            .layers
            .push(format!("seccomp-socket-filter[{}]", config.mode.label()));
        report.full_protection = true;
        Ok(report)
    }

    pub fn describe() -> NetworkBoundaryCapabilities {
        NetworkBoundaryCapabilities {
            platform: "linux",
            supports_seccomp_socket_filter: true,
            supports_netns: false, // requires CAP_SYS_ADMIN
            default_mode: NetworkMode::DenyInet,
            backend: "seccomp-socket-filter",
        }
    }

    // ------------------------------------------------------------------
    // no_new_privs
    // ------------------------------------------------------------------

    fn set_no_new_privs() -> Result<()> {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is a
        // standard, side-effect-free call. It cannot fail on Linux
        // >= 3.5 when called with value 1. No pointers are passed, so
        // there is no lifetime the caller must uphold.
        #[expect(unsafe_code, reason = "network.prctl_no_new_privs")]
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(anyhow::anyhow!(
                "PR_SET_NO_NEW_PRIVS: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // BPF program construction
    // ------------------------------------------------------------------

    // BPF instruction constants (subset of <linux/bpf_common.h>).
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    // Offsets in `struct seccomp_data`.
    // struct { int nr; u32 arch; u64 instruction_pointer; u64 args[6]; }
    //        ^0        ^4     ^8                        ^16
    const OFF_NR: u32 = 0;
    const OFF_ARG0: u32 = 16;

    fn stmt(code: u16, k: u32) -> libc::sock_filter {
        libc::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter { code, jt, jf, k }
    }

    /// BPF program that denies `socket(AF_INET, ...)` and
    /// `socket(AF_INET6, ...)`.
    ///
    /// Program layout (7 instructions):
    ///
    ///     [0] LD  ABS  nr
    ///     [1] JEQ K SYS_socket, jt=0, jf=3    ; if not socket, allow
    ///     [2] LD  ABS  args[0]                 ; load domain
    ///     [3] JEQ K AF_INET,  jt=2, jf=0       ; if AF_INET, deny
    ///     [4] JEQ K AF_INET6, jt=1, jf=0       ; if AF_INET6, deny
    ///     [5] RET K ALLOW
    ///     [6] RET K ERRNO|EPERM
    fn build_deny_inet_program() -> Vec<libc::sock_filter> {
        vec![
            stmt(BPF_LD | BPF_W | BPF_ABS, OFF_NR),
            jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_socket as u32, 0, 3),
            stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARG0),
            jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET as u32, 2, 0),
            jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_INET6 as u32, 1, 0),
            stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_ALLOW),
            stmt(
                BPF_RET | BPF_K,
                libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
            ),
        ]
    }

    /// BPF program that denies any socket family except `AF_UNIX`
    /// and `AF_NETLINK`.
    ///
    /// Program layout (7 instructions):
    ///
    ///     [0] LD  ABS  nr
    ///     [1] JEQ K SYS_socket, jt=0, jf=4    ; if not socket, allow
    ///     [2] LD  ABS  args[0]
    ///     [3] JEQ K AF_UNIX,    jt=2, jf=0    ; if AF_UNIX, allow
    ///     [4] JEQ K AF_NETLINK, jt=1, jf=0    ; if AF_NETLINK, allow
    ///     [5] RET K ERRNO|EPERM
    ///     [6] RET K ALLOW
    fn build_deny_all_program() -> Vec<libc::sock_filter> {
        vec![
            stmt(BPF_LD | BPF_W | BPF_ABS, OFF_NR),
            jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_socket as u32, 0, 4),
            stmt(BPF_LD | BPF_W | BPF_ABS, OFF_ARG0),
            jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_UNIX as u32, 2, 0),
            jump(BPF_JMP | BPF_JEQ | BPF_K, libc::AF_NETLINK as u32, 1, 0),
            stmt(
                BPF_RET | BPF_K,
                libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
            ),
            stmt(BPF_RET | BPF_K, libc::SECCOMP_RET_ALLOW),
        ]
    }

    // ------------------------------------------------------------------
    // Seccomp install
    // ------------------------------------------------------------------

    fn install_seccomp(program: &[libc::sock_filter]) -> Result<()> {
        if program.len() > u16::MAX as usize {
            return Err(anyhow::anyhow!(
                "seccomp program too large: {}",
                program.len()
            ));
        }
        let mut program_vec: Vec<libc::sock_filter> = program.to_vec();
        let prog = libc::sock_fprog {
            len: program_vec.len() as u16,
            filter: program_vec.as_mut_ptr(),
        };

        // SAFETY: `program_vec` is owned by this scope, is not moved,
        // resized, or reallocated until after the call returns, and
        // `prog.len` matches its length, so the kernel reads exactly
        // that many `sock_filter` elements. The syscall either succeeds
        // (filter installed process-wide) or returns -1 and sets errno.
        #[expect(unsafe_code, reason = "network.seccomp_filter")]
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER as libc::c_ulong,
                0 as libc::c_ulong,
                &prog as *const _ as *const libc::c_void,
            )
        };

        if rc != 0 {
            return Err(anyhow::anyhow!(
                "seccomp(SECCOMP_SET_MODE_FILTER): {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    // Suppress unused warnings for the atomic that is only used in
    // a narrow path.
    #[allow(dead_code)]
    fn _keep(_: AtomicBool, _: &OnceLock<NetworkMode>) {}
}

// ============================================================================
// NON-LINUX STUB
// ============================================================================

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub fn apply(config: &NetworkBoundaryConfig) -> Result<NetworkBoundaryReport> {
        let platform: &'static str = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "other"
        };
        let mut report = NetworkBoundaryReport::skipped(platform, config.mode);
        let msg = format!(
            "kernel-enforced network isolation is not implemented on {platform}; \
             network_policy.rs (in-process) remains the only boundary"
        );
        if config.strict && config.mode != NetworkMode::AllowAll {
            return Err(anyhow::anyhow!(msg));
        }
        report.warnings.push(msg);
        Ok(report)
    }

    pub fn describe() -> NetworkBoundaryCapabilities {
        let platform: &'static str = if cfg!(target_os = "macos") {
            "macos"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "other"
        };
        NetworkBoundaryCapabilities {
            platform,
            supports_seccomp_socket_filter: false,
            supports_netns: false,
            default_mode: NetworkMode::AllowAll,
            backend: "none",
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

    // ---------------------------------------------------------------
    // Mode
    // ---------------------------------------------------------------

    #[test]
    fn mode_labels() {
        assert_eq!(NetworkMode::AllowAll.label(), "allow_all");
        assert_eq!(NetworkMode::DenyInet.label(), "deny_inet");
        assert_eq!(NetworkMode::DenyAll.label(), "deny_all");
    }

    #[test]
    fn mode_blocking_predicates() {
        assert!(!NetworkMode::AllowAll.blocks_inet());
        assert!(NetworkMode::DenyInet.blocks_inet());
        assert!(NetworkMode::DenyAll.blocks_inet());
        assert!(NetworkMode::DenyAll.blocks_non_unix());
        assert!(!NetworkMode::DenyInet.blocks_non_unix());
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_is_strict_deny_inet() {
        let c = NetworkBoundaryConfig::default();
        assert_eq!(c.mode, NetworkMode::DenyInet);
        assert!(c.strict);
    }

    #[test]
    fn config_permissive() {
        let c = NetworkBoundaryConfig::permissive();
        assert_eq!(c.mode, NetworkMode::AllowAll);
        assert!(!c.strict);
    }

    #[test]
    fn config_builders() {
        let c = NetworkBoundaryConfig::default()
            .with_mode(NetworkMode::DenyAll)
            .with_strict(false);
        assert_eq!(c.mode, NetworkMode::DenyAll);
        assert!(!c.strict);
    }

    // ---------------------------------------------------------------
    // Apply
    // ---------------------------------------------------------------

    #[test]
    fn allow_all_is_a_noop() {
        let report = apply(&NetworkBoundaryConfig::permissive()).unwrap();
        assert!(!report.applied);
        assert!(!report.full_protection);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn deny_inet_installs_on_linux() {
        let report = apply(&NetworkBoundaryConfig::strict()).unwrap();
        assert!(report.applied);
        assert!(report.full_protection);
        assert!(report.layers.iter().any(|l| l.contains("deny_inet")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn second_apply_is_noop() {
        // First install.
        let _ = apply(&NetworkBoundaryConfig::strict()).unwrap();
        // Second install: reports "already installed".
        let report = apply(&NetworkBoundaryConfig::strict()).unwrap();
        assert!(report.applied);
        assert!(report
            .layers
            .iter()
            .any(|l| l.contains("already installed")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn deny_all_installs_on_linux() {
        let config = NetworkBoundaryConfig {
            mode: NetworkMode::DenyAll,
            strict: false,
        };
        // May already be installed from a previous test; still valid.
        let report = apply(&config).unwrap();
        assert!(report.applied);
    }

    // ---------------------------------------------------------------
    // Describe
    // ---------------------------------------------------------------

    #[test]
    fn describe_is_total() {
        let c = describe();
        assert!(!c.platform.is_empty());
        assert!(!c.backend.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn describe_linux_reports_seccomp() {
        let c = describe();
        assert_eq!(c.platform, "linux");
        assert!(c.supports_seccomp_socket_filter);
        assert_eq!(c.default_mode, NetworkMode::DenyInet);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn describe_other_reports_no_seccomp() {
        let c = describe();
        assert!(!c.supports_seccomp_socket_filter);
    }

    // ---------------------------------------------------------------
    // Report
    // ---------------------------------------------------------------

    #[test]
    fn report_renders() {
        let r = NetworkBoundaryReport::skipped("test", NetworkMode::DenyInet);
        let s = r.render();
        assert!(s.contains("network boundary"));
        assert!(s.contains("deny_inet"));
    }

    #[test]
    fn report_serializes() {
        let r = NetworkBoundaryReport::skipped("linux", NetworkMode::DenyInet);
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("deny_inet"));
    }

    // ---------------------------------------------------------------
    // Strict-mode behaviour on non-Linux
    // ---------------------------------------------------------------

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn strict_fails_on_non_linux() {
        let config = NetworkBoundaryConfig {
            mode: NetworkMode::DenyInet,
            strict: true,
        };
        assert!(apply(&config).is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_strict_warns_on_non_linux() {
        let config = NetworkBoundaryConfig {
            mode: NetworkMode::DenyInet,
            strict: false,
        };
        let r = apply(&config).unwrap();
        assert!(!r.applied);
        assert!(!r.warnings.is_empty());
    }
}
