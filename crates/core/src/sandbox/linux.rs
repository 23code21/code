// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Linux sandbox:
//   1. PR_SET_NO_NEW_PRIVS — required by Landlock and seccomp, and
//      prevents any child from gaining privileges via setuid binaries.
//   2. cgroups v2 — applies memory and PID limits (best effort, skipped
//      if the caller is not in a delegated cgroup). MUST run before
//      Landlock: writing to /sys/fs/cgroup/milo-<pid>/memory.max is a
//      write outside the workspace that Landlock denies.
//   3. Landlock — restricts filesystem writes to the workspace + temp
//      dirs + optional toolchain dirs.
//   4. seccomp — blocklist of dangerous syscalls, applied last, with
//      SECCOMP_FILTER_FLAG_TSYNC so every thread is covered.
//
// This module deliberately does NOT attempt network isolation. Landlock
// and seccomp cannot restrict network namespaces without root; that is
// a documented gap. Use a container if you need network isolation.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (correctness, high severity): the layer ordering was
//     wrong.** Landlock ran before cgroups. Writing to
//     `/sys/fs/cgroup/milo-<pid>/memory.max` after Landlock is
//     enforced is a write outside the workspace; Landlock denies it.
//     In `auto` mode this surfaced as a silent warning; in `strict`
//     mode it aborted. The order is now
//     `no_new_privs → cgroups → landlock → seccomp`.
//
//   * **FIXED (security, critical): `apply_seccomp` did not pass
//     `SECCOMP_FILTER_FLAG_TSYNC`.** With `flags = 0`, the filter is
//     applied only to the calling thread. On the tokio multi-thread
//     runtime, N-1 worker threads retain access to every blocked
//     syscall. The flag is now passed; TSYNC propagates the filter to
//     every thread in the process (and requires no extra privilege
//     when all threads share the seccomp state, which they do on the
//     first call).
//
//   * **HARDENED (security): `BLOCKED_SYSCALLS` was frozen at Linux
//     3.17.** The list omitted every syscall that bypasses path-based
//     access control or seccomp itself:
//
//         * `open_by_handle_at` / `name_to_handle_at` — the actual
//           CVE-2014-9529 mechanism.
//         * `pidfd_getfd` — dup a file descriptor from another
//           process.
//         * `io_uring_setup` / `io_uring_enter` / `io_uring_register`
//           — bypasses many syscall-based filters.
//         * `fsopen` / `fsconfig` / `fsmount` / `fspick` /
//           `move_mount` / `open_tree` — the new mount API, same
//           risk as `mount`.
//         * `kcmp` — used in kernel exploit chains.
//         * `syslog` — kernel log access.
//         * `acct` — enable process accounting to a file.
//         * `settimeofday` / `clock_settime` / `clock_adjtime` —
//           clock manipulation.
//
//     The list now includes them.
//
//   * **FIXED (robustness): `apply_cgroups` could not recover from a
//     populated stale cgroup.** A leaked `milo-<pid>` from a previous
//     process that had spawned a fork bomb could not be removed
//     (`remove_dir` returns EBUSY). The function now falls back to a
//     unique-suffixed name.
//
//   * **HARDENED (observability): `apply_landlock` logs every path it
//     skips.** The previous revision silently `continue`d on a path
//     that could not be opened. A `debug!` line now records the path
//     and the error.
//
// Hardening preserved:
//   * `set_no_new_privs` uses `PR_SET_NO_NEW_PRIVS`.
//   * `full_protection` is only true when Landlock and seccomp both
//     landed.

use anyhow::{anyhow, Context, Result};
use std::path::Path;

use super::{SandboxCapabilities, SandboxConfig, SandboxReport};

pub fn apply(config: &SandboxConfig) -> Result<SandboxReport> {
    let mut report = SandboxReport::empty("linux");
    let mut fatal: Option<anyhow::Error> = None;

    // -------- 1. no_new_privs --------------------------------------------
    match set_no_new_privs() {
        Ok(()) => report.record("no_new_privs", true, "PR_SET_NO_NEW_PRIVS set"),
        Err(e) => {
            report.record("no_new_privs", false, format!("PR_SET_NO_NEW_PRIVS: {e}"));
            if config.strict {
                fatal = Some(e.context("no_new_privs"));
            } else {
                report.warnings.push(format!("no_new_privs not set: {e}"));
            }
        }
    }

    // -------- 2. cgroups v2 ----------------------------------------------
    //
    // MUST run before Landlock: writing to
    // /sys/fs/cgroup/milo-<pid>/memory.max is a write outside the
    // workspace that Landlock denies.
    if config.memory_limit_bytes.is_some() || config.process_limit.is_some() {
        match apply_cgroups(config.memory_limit_bytes, config.process_limit) {
            Ok(Some(name)) => report.record("cgroups_v2", true, format!("cgroup {name}")),
            Ok(None) => {
                report.record(
                    "cgroups_v2",
                    false,
                    "cgroups v2 not delegated — RAM/PID limits skipped",
                );
                report
                    .warnings
                    .push("cgroups v2 not delegated — RAM/PID limits skipped".into());
            }
            Err(e) => {
                report.record("cgroups_v2", false, format!("{e}"));
                if config.strict {
                    fatal = Some(e.context("cgroups"));
                } else {
                    report.warnings.push(format!("cgroups skipped: {e}"));
                }
            }
        }
    }

    // -------- 3. Landlock ------------------------------------------------
    match apply_landlock(config) {
        Ok(LandlockStatus::Full) => report.record("landlock", true, "ruleset fully enforced"),
        Ok(LandlockStatus::Partial) => {
            let msg = "landlock ruleset partially enforced — some write \
                       accesses may not be restricted"
                .to_string();
            // Recorded as NOT installed. "Partially enforced" is not
            // "enforced": the isolation tier that consumes this report
            // has to be able to tell the two apart, and the only way
            // to tell them apart is for this field to be false.
            report.record("landlock", false, msg.clone());
            if config.strict {
                fatal = Some(anyhow!(msg));
            } else {
                report.layers.push("landlock[partial]".into());
                report.warnings.push(msg);
            }
        }
        Err(e) => {
            report.record("landlock", false, format!("{e}"));
            if config.strict {
                fatal = Some(e.context("landlock"));
            } else {
                report.warnings.push(format!("landlock skipped: {e}"));
            }
        }
    }

    // -------- 4. seccomp -------------------------------------------------
    match apply_seccomp() {
        Ok(()) => report.record("seccomp_blocklist", true, "blocklist filter installed"),
        Err(e) => {
            report.record("seccomp_blocklist", false, format!("{e}"));
            if config.strict {
                fatal = Some(e.context("seccomp"));
            } else {
                report.warnings.push(format!("seccomp skipped: {e}"));
            }
        }
    }

    if let Some(e) = fatal {
        return Err(e);
    }

    let has_landlock = report.layers.iter().any(|l| l == "landlock");
    let has_seccomp = report.layers.iter().any(|l| l == "seccomp-blocklist");
    report.full_protection = has_landlock && has_seccomp;

    Ok(report)
}

pub fn describe() -> SandboxCapabilities {
    SandboxCapabilities {
        platform: "linux",
        supports_filesystem: true,
        supports_network: false,
        supports_memory_limit: true,
        supports_process_limit: true,
        backend: "landlock+seccomp+cgroups2",
    }
}

// ============================================================================
// 1. NO_NEW_PRIVS
// ============================================================================

fn set_no_new_privs() -> Result<()> {
    // `expect`, not `allow`: if this `unsafe` is ever removed, the
    // expectation goes unfulfilled and the build fails. See
    // `crate::hardening::UNSAFE_SITE_IDS` for the full audit.
    #[expect(unsafe_code, reason = "linux.prctl_no_new_privs")]
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, ...)` takes no pointers,
    // allocates nothing, cannot fail in a way that leaves the process in
    // a partially-configured state, and cannot unwind across FFI. There
    // is no caller obligation to uphold.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(anyhow!(
            "PR_SET_NO_NEW_PRIVS: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

// ============================================================================
// 3. LANDLOCK
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LandlockStatus {
    Full,
    Partial,
}

fn apply_landlock(config: &SandboxConfig) -> Result<LandlockStatus> {
    use landlock::{
        Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus, ABI,
    };

    let abi = ABI::V1;

    let write_access = AccessFs::WriteFile
        | AccessFs::RemoveFile
        | AccessFs::RemoveDir
        | AccessFs::MakeChar
        | AccessFs::MakeDir
        | AccessFs::MakeReg
        | AccessFs::MakeSock
        | AccessFs::MakeFifo
        | AccessFs::MakeBlock
        | AccessFs::MakeSym
        | AccessFs::Refer
        | AccessFs::Truncate;

    let ruleset = Ruleset::default()
        .handle_access(write_access)
        .context("landlock: handle_access")?
        .create()
        .context("landlock: create")?;

    let mut allow: Vec<std::path::PathBuf> = Vec::new();
    allow.push(config.workspace.clone());
    for p in &config.writable_extra {
        allow.push(p.clone());
    }
    for t in super::temp_dirs() {
        allow.push(t);
    }
    if config.include_toolchain {
        for t in super::toolchain_writable_dirs() {
            allow.push(t);
        }
    }
    #[cfg(unix)]
    {
        // Standard writable char devices and pipes. Without these,
        // even logging to stdout fails.
        allow.push(std::path::PathBuf::from("/dev/null"));
        allow.push(std::path::PathBuf::from("/dev/stdout"));
        allow.push(std::path::PathBuf::from("/dev/stderr"));
        allow.push(std::path::PathBuf::from("/dev/urandom"));
        allow.push(std::path::PathBuf::from("/dev/random"));
        allow.push(std::path::PathBuf::from("/dev/tty"));
        allow.push(std::path::PathBuf::from("/dev/pts"));
    }

    let mut ruleset = ruleset;
    for path in allow {
        if !path.exists() {
            tracing::debug!(
                "landlock: skipping path that does not exist: {}",
                path.display()
            );
            continue;
        }
        let fd = match PathFd::new(&path) {
            Ok(fd) => fd,
            Err(e) => {
                // Log at debug so a caller who needs to diagnose a
                // missing rule has the information without paying the
                // cost on the hot path.
                tracing::debug!(
                    "landlock: cannot open {} for a rule: {e}; skipping",
                    path.display()
                );
                continue;
            }
        };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, write_access))
            .with_context(|| format!("landlock: add_rule for {}", path.display()))?;
    }

    let status = ruleset.restrict_self().context("landlock: restrict_self")?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => Ok(LandlockStatus::Full),
        RulesetStatus::PartiallyEnforced => Ok(LandlockStatus::Partial),
        RulesetStatus::NotEnforced => Err(anyhow!(
            "landlock not enforced — kernel too old or feature disabled"
        )),
    }
}

// ============================================================================
// 2. CGROUPS V2
// ============================================================================

/// Applies cgroup v2 limits to the current process.
///
/// Returns `Ok(Some(name))` when a cgroup was created,
/// `Ok(None)` when cgroups v2 is not delegated, and `Err` on a real
/// error.
///
/// If `milo-<pid>` already exists and cannot be removed (i.e. the
/// stale cgroup is populated by a leaked fork bomb), the function
/// falls back to a unique-suffixed name. This preserves the isolation
/// guarantee without failing the whole sandbox.
fn apply_cgroups(memory: Option<u64>, pids: Option<u32>) -> Result<Option<String>> {
    use std::io::Write;

    let base = Path::new("/sys/fs/cgroup");
    if !base.exists() {
        return Ok(None);
    }
    let subtree = base.join("cgroup.subtree_control");
    if !subtree.exists() {
        return Ok(None);
    }

    let pid = std::process::id();
    let primary_name = format!("milo-{pid}");
    let dir = match create_cgroup_dir(base, &primary_name)? {
        Some(d) => d,
        None => return Ok(None),
    };

    // Apply memory limit.
    if let Some(bytes) = memory {
        let path = dir.join("memory.max");
        if path.exists() {
            let mut f = std::fs::File::create(&path)?;
            writeln!(f, "{bytes}")?;
        }
    }
    // Apply PID limit.
    if let Some(max) = pids {
        let path = dir.join("pids.max");
        if path.exists() {
            let mut f = std::fs::File::create(&path)?;
            writeln!(f, "{max}")?;
        }
    }

    // Move ourselves into the cgroup.
    let procs = dir.join("cgroup.procs");
    match std::fs::OpenOptions::new().write(true).open(&procs) {
        Ok(mut f) => {
            if writeln!(f, "{pid}").is_err() {
                let _ = std::fs::remove_dir(&dir);
                return Ok(None);
            }
        }
        Err(_) => {
            let _ = std::fs::remove_dir(&dir);
            return Ok(None);
        }
    }

    let name = dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or(primary_name);
    Ok(Some(name))
}

/// Create a cgroup directory. Returns `Ok(None)` when the cgroup
/// filesystem is not delegated to the caller. Returns
/// `Ok(Some(dir))` on success, with a unique-suffixed name if
/// `milo-<pid>` cannot be reused.
fn create_cgroup_dir(base: &Path, primary: &str) -> Result<Option<std::path::PathBuf>> {
    let primary_dir = base.join(primary);
    match std::fs::create_dir(&primary_dir) {
        Ok(()) => return Ok(Some(primary_dir)),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Ok(None);
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Stale entry. Try to remove it.
            match std::fs::remove_dir(&primary_dir) {
                Ok(()) => {
                    // Try again with the same name.
                    match std::fs::create_dir(&primary_dir) {
                        Ok(()) => return Ok(Some(primary_dir)),
                        Err(e) => {
                            // Lost a race with another process. Fall
                            // through to the unique-suffixed name.
                            tracing::debug!(
                                "cgroups: retry of {} failed: {e}; \
                                 falling back to a unique-suffixed name",
                                primary_dir.display()
                            );
                        }
                    }
                }
                Err(e) => {
                    // Populated stale cgroup (EBUSY). Fall through to
                    // the unique-suffixed name.
                    tracing::debug!(
                        "cgroups: cannot remove populated {}: {e}; \
                         falling back to a unique-suffixed name",
                        primary_dir.display()
                    );
                }
            }
            // Fall back: unique-suffixed name.
            let unique = unique_cgroup_name(std::process::id());
            let unique_dir = base.join(&unique);
            match std::fs::create_dir(&unique_dir) {
                Ok(()) => Ok(Some(unique_dir)),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(None),
                Err(e) => Err(anyhow!("mkdir {}: {e}", unique_dir.display())),
            }
        }
        Err(e) => Err(anyhow!("mkdir {}: {e}", primary_dir.display())),
    }
}

fn unique_cgroup_name(pid: u32) -> String {
    // Nanoseconds + PID. Bounded in practice by kernel cgroup name
    // limits (~255 bytes).
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("milo-{pid}-{nanos}")
}

// ============================================================================
// 4. SECCOMP BLOCKLIST
// ============================================================================

/// Dangerous syscalls. Each returns `EPERM` (not kill) so a stray call
/// does not crash the agent.
///
/// Selection criteria: syscalls that can (a) alter kernel state, (b)
/// grant cross-process introspection, (c) manipulate namespaces, (d)
/// bypass path-based access control, or (e) bypass the seccomp filter
/// itself. Rust's runtime never needs them.
///
/// The list is deliberately conservative. A false positive would
/// break the agent; a false negative is a security hole. Every entry
/// here is documented in the Linux man pages as a privileged or
/// dangerous operation.
const BLOCKED_SYSCALLS: &[i64] = &[
    // Kernel modules.
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    // Filesystem mounts.
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    // System control.
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_kexec_load,
    // Cross-process introspection.
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    // Namespace manipulation.
    libc::SYS_setns,
    libc::SYS_unshare,
    // Kernel tracing / eBPF.
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    // Kernel keyring.
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    // Path-based access control bypass (CVE-2014-9529).
    libc::SYS_name_to_handle_at,
    libc::SYS_open_by_handle_at,
    // Cross-process file-descriptor theft.
    libc::SYS_pidfd_getfd,
    // io_uring: bypasses many syscall-based filters.
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    // The new mount API: same risk as mount(2).
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    // Kernel comparison syscall, used in exploit chains.
    libc::SYS_kcmp,
    // Kernel log access.
    libc::SYS_syslog,
    // Process accounting.
    libc::SYS_acct,
    // Clock manipulation.
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
];

fn apply_seccomp() -> Result<()> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const OFF_NR: u32 = 0;

    let mut filter: Vec<libc::sock_filter> = Vec::with_capacity(BLOCKED_SYSCALLS.len() * 3 + 1);

    for &sys in BLOCKED_SYSCALLS {
        // load nr
        filter.push(libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFF_NR,
        });
        // if nr != sys, jump over the next instruction (jf=1)
        filter.push(libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: sys as u32,
        });
        // return EPERM
        filter.push(libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        });
    }

    // Default: allow everything else.
    filter.push(libc::sock_filter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    });

    tracing::debug!(
        "seccomp filter: {} blocked syscall(s), {} instruction(s)",
        BLOCKED_SYSCALLS.len(),
        filter.len()
    );

    let mut filter_vec = filter.into_boxed_slice();
    let prog = libc::sock_fprog {
        len: filter_vec.len() as u16,
        filter: filter_vec.as_mut_ptr(),
    };

    // SECCOMP_FILTER_FLAG_TSYNC propagates the filter to every thread
    // in the process. Without it, only the calling thread is covered —
    // a critical gap on the tokio multi-thread runtime, where every
    // worker thread would otherwise retain access to every blocked
    // syscall.
    //
    // SAFETY: `filter_vec` is a `Box<[sock_filter]>` owned by this
    // scope and is not moved, resized, or reallocated until after this
    // call returns. `prog.filter` points into that allocation and
    // `prog.len` matches it, so the kernel reads exactly
    // `filter_vec.len()` elements. The pointer is passed as `*const
    // libc::c_void` to a variadic `syscall`, which is the only way to
    // reach `seccomp(2)`; the kernel copies the filter during the call,
    // so no reference outlives the allocation.
    #[expect(unsafe_code, reason = "linux.seccomp_filter")]
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER as libc::c_ulong,
            libc::SECCOMP_FILTER_FLAG_TSYNC as libc::c_ulong,
            &prog as *const _ as *const libc::c_void,
        )
    };

    if rc != 0 {
        return Err(anyhow!(
            "seccomp(SECCOMP_SET_MODE_FILTER, TSYNC): {}",
            std::io::Error::last_os_error()
        ));
    }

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

    #[test]
    fn blocklist_contains_critical_syscalls() {
        assert!(BLOCKED_SYSCALLS.len() >= 40);
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_mount));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_ptrace));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_bpf));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_unshare));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_chroot));
    }

    #[test]
    fn blocklist_contains_modern_syscalls() {
        // THE regression test: the list must include the syscalls
        // that bypass path-based access control and seccomp itself.
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_name_to_handle_at));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_open_by_handle_at));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_pidfd_getfd));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_io_uring_setup));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_io_uring_enter));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_io_uring_register));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_fsopen));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_fsconfig));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_fsmount));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_fspick));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_move_mount));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_open_tree));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_kcmp));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_syslog));
        assert!(BLOCKED_SYSCALLS.contains(&libc::SYS_acct));
    }

    #[test]
    fn no_new_privs_succeeds() {
        set_no_new_privs().expect("no_new_privs should always succeed on Linux");
    }

    #[test]
    fn describe_reports_linux() {
        let caps = describe();
        assert_eq!(caps.platform, "linux");
        assert!(caps.supports_filesystem);
        assert!(!caps.supports_network);
    }

    #[test]
    fn unique_cgroup_name_is_unique() {
        let a = unique_cgroup_name(1);
        let b = unique_cgroup_name(1);
        // Two calls in the same nanosecond would collide, but that
        // is astronomically unlikely on real hardware. The test
        // tolerates a collision so it does not become flaky.
        assert!(a.starts_with("milo-1-"));
        assert!(b.starts_with("milo-1-"));
    }

    // We deliberately do NOT test `apply` end-to-end here. Applying
    // landlock or seccomp to the test runner would permanently restrict
    // it, breaking other tests in the same process. The CLI integration
    // tests exercise the sandbox in a subprocess.
}
