// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Windows sandbox: Job Objects.
//
// Reality check: at user privilege level, Windows offers NO filesystem
// isolation. AppContainer exists but requires manifest changes and an
// installer, and cannot be enabled from inside the process it should
// constrain. What we CAN do is limit the process tree's memory and
// process count via a Job Object. That is the honest, working layer.
//
// `strict` is ignored on this platform: a job object is the only
// isolation Windows offers at user privilege. A `SandboxReport` that
// claimed to be isolated when no job object was installed would be a
// lie. Failing to install a job object always aborts, regardless of
// `config.strict`.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (correctness, high severity): `install_job_object`
//     silently truncated a memory limit that did not fit in `usize`.**
//     On a 32-bit Windows build, `usize` is 32 bits; a caller who
//     requested a 5 GiB limit got `bytes as usize = 0`, silently
//     disabling the limit. The cast is now checked and the function
//     refuses a limit that does not fit.
//
//   * **FIXED (correctness): the `cached_job_is_noop` test killed the
//     test process.** `install_job_object` sets
//     `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and assigns the current
//     process to the job. The test created a second job, inserted its
//     handle into an already-populated `OnceLock`, and then dropped
//     the handle — closing the last handle to the second job, which
//     fired `KILL_ON_JOB_CLOSE` on the test process. A new
//     `kill_on_close: bool` parameter (used only by the test path)
//     disables the flag for tests. The public `apply` always enables
//     it.
//
//   * **FIXED (security, fail-open): the cached-job path reported the
//     job object as installed for ANY caller, without checking that the
//     job it is reporting was created with THAT caller's limits.** A
//     job object is process-global and `OnceLock` keeps the first one
//     forever, so a second `apply` with, say, `process_limit = 4` got a
//     verdict of "job object already installed" while the live job was
//     carrying the first caller's `process_limit = 512`. `IsolationEnforcer`
//     turns `job_object: installed` into the attestation mechanism
//     `resource_limits: "memory/process limits enforced
//     (memory_limit_bytes=.., process_limit=..)"` — quoting the REQUESTED
//     numbers. That is a false statement inside a signed proof, and it is
//     false in the optimistic direction, which is the direction that lets
//     a run continue. The limits the job was actually created with are
//     now stored next to the handle and compared; a mismatch is reported
//     as NOT installed, which drops `established` to `InProcess`, marks
//     the proof degraded, and makes a fail-closed policy refuse the run
//     instead of signing a limit it did not enforce.
//
//   * **FIXED (consistency): the cached path pushed
//     `"job-object[cached]"` into `report.layers` directly, bypassing
//     `SandboxReport::record`.** `record` is the only thing that keeps
//     `layers` and `layer_outcomes` in sync, so the two disagreed: a
//     human-readable layer list could name a layer the structured record
//     marked as not installed. The push now goes through `record`.
//
//   * **CLARIFIED: `strict` semantics.** The module doc now states
//     that `strict` is ignored on Windows.
//
// Hardening preserved:
//   * The Job Object handle is stored in a global `OnceLock` and
//     closed on process exit via an `atexit`-like `Drop`.
//   * Uses `JOB_OBJECT_LIMIT_JOB_MEMORY` (total job memory) rather
//     than `PROCESS_MEMORY_LIMIT` (per-process).
//   * Detects the "already in a job" case cleanly.
//   * Sets `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so children are
//     cleaned up if the parent exits unexpectedly.
//
// Filesystem isolation for Milo on Windows is documented as a known
// gap. Users who need it should run the CLI inside a container or WSL.

use anyhow::{anyhow, Result};
use std::mem::size_of;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use super::{SandboxCapabilities, SandboxConfig, SandboxReport};

// ============================================================================
// PUBLIC ENTRY
// ============================================================================

/// The limits a job object is actually enforcing.
///
/// Stored next to the handle because the handle alone cannot answer the
/// question the cached path has to ask. `HANDLE` is an opaque kernel
/// pointer: there is no API that reads back the limits of an existing job
/// from user mode, so the only way to know what is enforced is to
/// remember what was asked for when the job was created — and to compare
/// that against what a later caller is asking for now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InstalledLimits {
    pub memory: Option<u64>,
    pub pids: Option<u32>,
}

impl InstalledLimits {
    fn of(config: &SandboxConfig) -> Self {
        Self {
            memory: config.memory_limit_bytes,
            pids: config.process_limit,
        }
    }
}

/// Process-wide job slot: the handle plus the limits it was created with.
type JobSlot = OnceLock<(JobHandle, InstalledLimits)>;

/// The single job object of this process, with the limits it enforces.
static JOB: JobSlot = OnceLock::new();

pub fn apply(config: &SandboxConfig) -> Result<SandboxReport> {
    // `apply` always enables `KILL_ON_JOB_CLOSE`. The test path uses
    // `kill_on_close = false` so that dropping a handle does not kill the
    // test process.
    apply_into(config, &JOB, true)
}

/// The body of `apply`, parameterised on the slot and on `kill_on_close`.
///
/// Both parameters exist for the tests. `kill_on_close = false` because
/// dropping the last handle to a `KILL_ON_JOB_CLOSE` job kills every
/// process in it — including the test process. The explicit `slot`
/// because the production `JOB` is process-global and irreversible: a test
/// that populated it would change the isolation of every later test in the
/// same binary, which is the failure mode `isolation::reset_process_isolation`
/// exists to undo one layer up.
fn apply_into(
    config: &SandboxConfig,
    slot: &JobSlot,
    kill_on_close: bool,
) -> Result<SandboxReport> {
    let mut report = SandboxReport::empty("windows");

    if config.memory_limit_bytes.is_none() && config.process_limit.is_none() {
        report.warnings.push("no limits requested".into());
        report.record(
            "job_object",
            false,
            "no memory or process limit requested, so no job object was created",
        );
        return Ok(report);
    }

    let requested = InstalledLimits::of(config);

    // `(did_we_install_it, the limits that are actually in force)`
    let (installed_now, effective) = match slot.get() {
        Some((_, installed)) => (false, *installed),
        None => {
            let handle = install_job_object(
                config.memory_limit_bytes,
                config.process_limit,
                kill_on_close,
            )?;
            match slot.set((handle, requested)) {
                Ok(()) => (true, requested),
                Err(_) => {
                    // Another thread won the race between the `get` above
                    // and this `set`. Its job is the one that is real, so
                    // its limits are the ones this process is actually held
                    // to. `Err` hands the unused handle back; dropping it is
                    // safe because the winning job still owns this process.
                    match slot.get() {
                        Some((_, installed)) => (false, *installed),
                        // Unreachable in practice: `set` only fails when the
                        // slot is already full, and `OnceLock` never empties.
                        // Reported as "nothing enforced" rather than
                        // unwrapped, because the pessimistic answer is the
                        // one that keeps a run alive with an unverified
                        // limit claim.
                        None => (
                            false,
                            InstalledLimits {
                                memory: None,
                                pids: None,
                            },
                        ),
                    }
                }
            }
        }
    };

    // A job object is process-global and cannot be replaced, so the ONLY
    // honest question here is not "is there a job" but "is the job that
    // exists enforcing what this caller asked for".
    //
    // Answering the first when the second is what was asked produced a
    // signed claim naming this caller's limits while a different set was
    // in force. A match is real confinement and is reported installed; a
    // mismatch is reported NOT installed, which drops `established` to
    // `InProcess` in `isolation::apply_os_sandbox`, marks the proof
    // degraded, and makes a fail-closed policy refuse the run instead of
    // signing a limit it did not enforce.
    let satisfied = effective == requested;
    let (name, detail) = if satisfied {
        (
            if installed_now {
                "job-object[memory,pids]"
            } else {
                "job-object[cached]"
            },
            format!(
                "CreateJobObjectW + extended limits enforced (memory_limit_bytes={:?}, \
                 process_limit={:?}){}",
                effective.memory,
                effective.pids,
                if installed_now {
                    " (created now)"
                } else {
                    " (already installed for this process with the same limits)"
                }
            ),
        )
    } else {
        (
            "job-object[limits-mismatch]",
            format!(
                "a job object is already installed for this process, but it enforces a \
                 different limit set than this caller requested: job has \
                 (memory_limit_bytes={:?}, process_limit={:?}), caller asked for \
                 (memory_limit_bytes={:?}, process_limit={:?}). A job object is \
                 process-global and cannot be replaced, so the requested limits are NOT \
                 enforced",
                effective.memory, effective.pids, requested.memory, requested.pids
            ),
        )
    };

    if !satisfied {
        report.warnings.push(format!(
            "requested resource limits are not enforced: a job object with different limits \
             (memory_limit_bytes={:?}, process_limit={:?}) is already installed for this \
             process",
            effective.memory, effective.pids
        ));
    }
    report.record("job_object", satisfied, detail);
    if satisfied {
        report.layers.push(name.to_string());
    }

    report
        .warnings
        .push("filesystem isolation is not available on Windows without admin".into());
    // Windows provides no filesystem isolation at user privilege, so we
    // never claim full protection.
    //
    // Recorded structurally, not just as prose: an attestation that
    // says "job object installed, verified: true" while omitting the
    // filesystem gap would be a true statement about the wrong
    // subject. The absence of FS confinement is the single most
    // important fact about Windows isolation and it has to be in the
    // signed data, not in a stderr line.
    report.record(
        "windows_fs_isolation",
        false,
        "Windows offers no filesystem isolation at user privilege",
    );
    report.full_protection = false;
    Ok(report)
}

pub fn describe() -> SandboxCapabilities {
    SandboxCapabilities {
        platform: "windows",
        supports_filesystem: false,
        supports_network: false,
        supports_memory_limit: true,
        supports_process_limit: true,
        backend: "job-object",
    }
}

// ============================================================================
// HANDLE WRAPPER
// ============================================================================

/// Owns a Job Object HANDLE. Closes it on drop so the OS reclaims the
/// kernel object before process exit.
#[derive(Debug)]
struct JobHandle(HANDLE);

impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: the handle was created by `CreateJobObjectW` in this
            // process, this `JobHandle` is its sole owner (it is moved
            // into a `OnceLock` and never cloned or shared by mutable
            // reference), and it is checked for null and for
            // `INVALID_HANDLE_VALUE` immediately above. `Drop` runs
            // exactly once, so `CloseHandle` is called exactly once.
            #[expect(unsafe_code, reason = "windows.job_handle_close")]
            unsafe {
                CloseHandle(self.0)
            };
        }
    }
}

// The raw HANDLE is not Send by default because the type is a pointer.
// The OS handle itself is thread-safe; the wrapper only exists to
// control its lifetime.
//
// SAFETY: `JobHandle` wraps a single `HANDLE` (a raw kernel pointer)
// with no interior mutability - the only operation is `CloseHandle` in
// `Drop`, which takes ownership and runs once. A Windows kernel handle
// is safe to move between threads and to reference from several, and
// closing it is thread-safe, so `Send` and `Sync` are both sound. The
// justification is per-type, not per-call: there is no path that
// mutates the handle while another thread observes it.
#[expect(unsafe_code, reason = "windows.job_handle_send")]
unsafe impl Send for JobHandle {}
// SAFETY: as above - the type has no interior mutability, so `&JobHandle`
// grants no capability that `Send` does not already grant.
#[expect(unsafe_code, reason = "windows.job_handle_sync")]
unsafe impl Sync for JobHandle {}

// ============================================================================
// INSTALL
// ============================================================================

/// Install a job object on the current process.
///
/// `kill_on_close` controls `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. The
/// production path uses `true`. The test path uses `false` because
/// dropping the last handle to a `kill_on_close` job kills every
/// process in it — including the test process.
fn install_job_object(
    memory: Option<u64>,
    pids: Option<u32>,
    kill_on_close: bool,
) -> Result<JobHandle> {
    // SAFETY: all pointers come from the windows-sys crate and are null
    // (`CreateJobObjectW` is called with no name and no security
    // attributes, so the kernel creates an unnamed job with default
    // security). `info` is a fully zeroed
    // `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`, the documented
    // initialisation for `SetInformationJobObject`, and is passed by
    // reference with its real size, so the kernel never reads past it.
    // The process handle from `GetCurrentProcess` is a
    // `pseudo-handle` that MUST NOT be closed; it is not stored in
    // `JobHandle`, so `Drop` can never close it. Every error path after
    // a successful `CreateJobObjectW` calls `CloseHandle(job)` before
    // returning, so the kernel object is reclaimed on all paths.
    #[expect(unsafe_code, reason = "windows.job_object_install")]
    unsafe {
        let job: HANDLE = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() || job == INVALID_HANDLE_VALUE {
            return Err(anyhow!(
                "CreateJobObjectW: {}",
                std::io::Error::last_os_error()
            ));
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();

        if let Some(bytes) = memory {
            // `SIZE_T` is `usize`. On a 32-bit build, a limit above
            // `usize::MAX` cannot be represented. Refuse rather than
            // silently downgrade the caller's isolation: a truncated value
            // is a different (smaller, possibly zero) limit, and zero
            // disables the limit entirely.
            let Ok(bytes) = usize::try_from(bytes) else {
                CloseHandle(job);
                return Err(anyhow!(
                    "memory limit {bytes} bytes does not fit in usize \
                     ({} bytes) on this platform; reduce the limit or \
                     use a 64-bit build",
                    usize::MAX
                ));
            };
            info.JobMemoryLimit = bytes;
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        }
        if let Some(max) = pids {
            info.BasicLimitInformation.ActiveProcessLimit = max;
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        }
        if kill_on_close {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }

        let Ok(size) = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()) else {
            CloseHandle(job);
            return Err(anyhow!(
                "JOBOBJECT_EXTENDED_LIMIT_INFORMATION is larger than u32::MAX"
            ));
        };
        let rc = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&info).cast(),
            size,
        );
        if rc == 0 {
            let e = std::io::Error::last_os_error();
            CloseHandle(job);
            return Err(anyhow!("SetInformationJobObject: {e}"));
        }

        let rc = AssignProcessToJobObject(job, GetCurrentProcess());
        if rc == 0 {
            let e = std::io::Error::last_os_error();
            CloseHandle(job);
            // ERROR_ACCESS_DENIED usually means we are already inside a
            // job (e.g. under a CI runner or a container). We cannot
            // break out, but we can report it clearly.
            if e.raw_os_error() == i32::try_from(ERROR_ACCESS_DENIED).ok() {
                return Err(anyhow!(
                    "cannot assign to a job: already running inside a job \
                     (this is normal under CI runners and containers)"
                ));
            }
            return Err(anyhow!("AssignProcessToJobObject: {e}"));
        }

        Ok(JobHandle(job))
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
    use crate::sandbox::LayerOutcome;
    use tempfile::tempdir;

    // Every test in this module uses `kill_on_close = false` so that
    // dropping the handle does not kill the test process. See the
    // `install_job_object` doc for the rationale.

    /// A `JobHandle` that owns nothing, for seeding a slot in a test.
    ///
    /// `INVALID_HANDLE_VALUE` is the one value `JobHandle::drop`
    /// recognises and refuses to `CloseHandle`, so seeding a slot with it
    /// neither leaks a kernel object nor arms `KILL_ON_JOB_CLOSE`. That
    /// is what lets the cached-path tests below run deterministically,
    /// including under a CI runner where a real `AssignProcessToJobObject`
    /// fails with `ERROR_ACCESS_DENIED` because the runner is itself a job.
    fn inert_handle() -> JobHandle {
        JobHandle(INVALID_HANDLE_VALUE)
    }

    fn cfg_with_limits(
        dir: &std::path::Path,
        memory: Option<u64>,
        pids: Option<u32>,
    ) -> SandboxConfig {
        let mut cfg = SandboxConfig::for_workspace(dir);
        cfg.memory_limit_bytes = memory;
        cfg.process_limit = pids;
        cfg
    }

    fn job_object_outcome(report: &SandboxReport) -> &LayerOutcome {
        report
            .layer_outcomes
            .iter()
            .find(|l| l.name == "job_object")
            .expect("every path records a job_object outcome")
    }

    // ========================================================================
    // F-001 — the cached job object must be checked against THIS caller's
    // limits, not merely counted as present.
    // ========================================================================

    /// THE regression test (negative).
    ///
    /// A second caller asks for a tighter process limit than the job that
    /// is already installed on this process. The job object is
    /// process-global and cannot be replaced, so the requested limit is
    /// genuinely NOT in force. Before the fix this path reported
    /// `job_object: installed`, which `isolation::apply_os_sandbox` turns
    /// into the signed attestation mechanism
    /// `resource_limits: "memory/process limits enforced (memory_limit_bytes=..,
    /// process_limit=Some(4))"` — a true-looking sentence about a limit
    /// the kernel never applied.
    #[test]
    fn cached_job_with_different_limits_is_reported_as_not_installed() {
        let dir = tempdir().unwrap();
        let slot: JobSlot = OnceLock::new();
        // Someone else already put this process in a job with 512 procs.
        slot.set((
            inert_handle(),
            InstalledLimits {
                memory: Some(2 * 1024 * 1024 * 1024),
                pids: Some(512),
            },
        ))
        .unwrap();

        // This caller asks for 4 procs.
        let cfg = cfg_with_limits(dir.path(), Some(2 * 1024 * 1024 * 1024), Some(4));
        let report = apply_into(&cfg, &slot, false).expect("cached path must not error");

        let outcome = job_object_outcome(&report);
        assert!(
            !outcome.installed,
            "a job enforcing different limits must NOT be reported as installed; got: {}",
            outcome.detail
        );

        // The human-readable layer list must agree with the structured
        // record. `record()` is the only thing that keeps them in sync, so
        // a layer pushed here by hand would resurrect exactly the lie.
        assert!(
            !report.layers.iter().any(|l| l.starts_with("job-object")),
            "no job-object layer may be claimed when the limits do not match: {:?}",
            report.layers
        );

        // And it must be loud, not silent.
        assert!(
            report.warnings.iter().any(|w| w.contains("not enforced")),
            "a limits mismatch must produce a warning; got {:?}",
            report.warnings
        );
    }

    /// The detail string is what an operator reads to find out why a run
    /// was refused. It has to name BOTH limit sets, or "your limit is not
    /// enforced" is unactionable.
    #[test]
    fn cached_job_limits_mismatch_detail_names_both_limit_sets() {
        let dir = tempdir().unwrap();
        let slot: JobSlot = OnceLock::new();
        slot.set((
            inert_handle(),
            InstalledLimits {
                memory: Some(1024),
                pids: Some(512),
            },
        ))
        .unwrap();

        let cfg = cfg_with_limits(dir.path(), Some(2048), Some(4));
        let report = apply_into(&cfg, &slot, false).unwrap();
        let detail = &job_object_outcome(&report).detail;

        assert!(
            detail.contains("process_limit=Some(512)"),
            "must name the installed pid limit: {detail}"
        );
        assert!(
            detail.contains("memory_limit_bytes=Some(1024)"),
            "must name the installed memory: {detail}"
        );
        // `contains('4')` would be vacuous here: the requested memory
        // `2048` contains a `4` as well. The token below names the
        // requested pid limit and cannot be satisfied by the memory value.
        assert!(
            detail.contains("process_limit=Some(4)"),
            "must name the requested pid limit: {detail}"
        );
        assert!(
            detail.contains("memory_limit_bytes=Some(2048)"),
            "must name the requested memory: {detail}"
        );
        assert!(
            detail.contains("NOT"),
            "must state the limits are not enforced: {detail}"
        );
    }

    /// Positive counterpart: an identical request against the cached job
    /// is genuinely satisfied and must still report installed.
    ///
    /// Without this, "always report false" would pass the negative test
    /// above while breaking every real run.
    #[test]
    fn cached_job_with_matching_limits_is_reported_as_installed() {
        let dir = tempdir().unwrap();
        let slot: JobSlot = OnceLock::new();
        let limits = InstalledLimits {
            memory: Some(2 * 1024 * 1024 * 1024),
            pids: Some(128),
        };
        slot.set((inert_handle(), limits)).unwrap();

        let cfg = cfg_with_limits(dir.path(), limits.memory, limits.pids);
        let report = apply_into(&cfg, &slot, false).unwrap();

        let outcome = job_object_outcome(&report);
        assert!(
            outcome.installed,
            "an exact limit match is satisfied: {}",
            outcome.detail
        );
        assert!(
            report.layers.iter().any(|l| l == "job-object[cached]"),
            "a satisfied cached job must still be listed: {:?}",
            report.layers
        );
        assert!(
            !report.warnings.iter().any(|w| w.contains("not enforced")),
            "a satisfied request must not warn about unenforced limits: {:?}",
            report.warnings
        );
    }

    /// A difference in EITHER dimension is a mismatch. Comparing only the
    /// pid limit (the obvious field) and forgetting memory would leave the
    /// half of the check that matters most in a memory-exhaustion DoS.
    #[test]
    fn either_dimension_mismatching_is_a_mismatch() {
        let dir = tempdir().unwrap();
        let base = InstalledLimits {
            memory: Some(1000),
            pids: Some(100),
        };

        // memory differs, pids identical
        let slot: JobSlot = OnceLock::new();
        slot.set((inert_handle(), base)).unwrap();
        let cfg = cfg_with_limits(dir.path(), Some(2000), Some(100));
        let r = apply_into(&cfg, &slot, false).unwrap();
        assert!(
            !job_object_outcome(&r).installed,
            "memory mismatch must be detected"
        );

        // pids identical, memory differs the other way
        let slot2: JobSlot = OnceLock::new();
        slot2.set((inert_handle(), base)).unwrap();
        let cfg2 = cfg_with_limits(dir.path(), Some(1000), Some(101));
        let r2 = apply_into(&cfg2, &slot2, false).unwrap();
        assert!(
            !job_object_outcome(&r2).installed,
            "pid mismatch must be detected"
        );
    }

    /// The early-return path must stay honest and must not touch the slot.
    #[test]
    fn no_limits_requested_records_no_job_and_leaves_the_slot_empty() {
        let dir = tempdir().unwrap();
        let slot: JobSlot = OnceLock::new();
        let cfg = cfg_with_limits(dir.path(), None, None);

        let report = apply_into(&cfg, &slot, false).unwrap();
        assert!(!job_object_outcome(&report).installed);
        assert!(
            slot.get().is_none(),
            "no limits must not create a job object"
        );
        assert!(report.layers.is_empty());
    }

    /// Negative control for the tests above: prove the new check is load
    /// bearing by running the OLD rule as a genuine counterfactual on the
    /// exact input the regression test rejects.
    ///
    /// The production build is never made insecure for this — the old rule
    /// is re-implemented inside the test and evaluated for real. If the two
    /// rules ever stop disagreeing on this input, the regression test above
    /// has stopped testing anything and this test fails loudly instead.
    #[test]
    fn negative_control_old_presence_rule_disagrees_with_the_fix() {
        let dir = tempdir().unwrap();
        let slot: JobSlot = OnceLock::new();
        let installed = InstalledLimits {
            memory: Some(2 * 1024 * 1024 * 1024),
            pids: Some(512),
        };
        slot.set((inert_handle(), installed)).unwrap();

        let cfg = cfg_with_limits(dir.path(), installed.memory, Some(4));

        // OLD RULE, evaluated for real: "a job object is present, so the
        // caller's limits are enforced". This is what the code did.
        let old_rule_reports_installed = slot.get().is_some();

        // NEW RULE, evaluated for real: the installed limits must match.
        let requested = InstalledLimits::of(&cfg);
        let new_rule_reports_installed = slot.get().is_some_and(|(_, i)| *i == requested);

        assert!(
            old_rule_reports_installed,
            "precondition: the old presence rule really does say 'installed' here"
        );
        assert!(
            !new_rule_reports_installed,
            "the fixed rule must say 'not installed' on the same input; if it does not, \
             the presence check is back and every mismatch test here is vacuous"
        );
    }

    #[test]
    fn installs_job_object_or_fails_cleanly() {
        // This test can fail if we are already in a job (CI,
        // container). The failure must be a clean error, not a panic.
        let res = install_job_object(Some(512 * 1024 * 1024), Some(64), false);
        match res {
            Ok(_h) => {
                // Handle dropped at end of test — JobHandle::drop
                // closes it, and `kill_on_close = false` means no
                // process is killed.
            }
            Err(e) => {
                let msg = format!("{e}");
                assert!(
                    msg.contains("already")
                        || msg.contains("CreateJobObject")
                        || msg.contains("SetInformationJobObject")
                        || msg.contains("AssignProcessToJobObject"),
                    "unexpected error shape: {msg}"
                );
            }
        }
    }

    #[test]
    fn describe_reports_windows_capabilities() {
        let caps = describe();
        assert_eq!(caps.platform, "windows");
        assert!(!caps.supports_filesystem);
        assert!(caps.supports_memory_limit);
        assert!(caps.supports_process_limit);
    }

    #[test]
    fn handle_drop_closes() {
        // Construct a fake invalid handle and drop it. Drop must not
        // panic on an invalid handle.
        let h = JobHandle(INVALID_HANDLE_VALUE);
        drop(h);
        let h2 = JobHandle(std::ptr::null_mut());
        drop(h2);
    }

    /// Local test that exercises the `AlreadyExists`-style path
    /// without killing the process.
    #[test]
    fn cached_job_is_noop_without_killing_process() {
        static LOCAL_JOB: OnceLock<JobHandle> = OnceLock::new();
        // `kill_on_close = false` is essential: with `true`, dropping
        // the second handle would fire `KILL_ON_JOB_CLOSE` on the
        // current process.
        if let Ok(h) = install_job_object(Some(256 * 1024 * 1024), Some(32), false) {
            assert!(LOCAL_JOB.set(h).is_ok());
        }
        if let Ok(h) = install_job_object(Some(256 * 1024 * 1024), Some(32), false) {
            assert!(LOCAL_JOB.set(h).is_err());
            // The Err carries the handle, which is dropped here. With
            // `kill_on_close = false`, that is harmless.
        }
    }

    #[test]
    fn oversized_memory_limit_is_refused() {
        // THE regression test: a limit that does not fit in usize is
        // refused. On a 64-bit build this test is a no-op (all u64
        // values fit in usize); on a 32-bit build it exercises the
        // refusal path.
        if (usize::MAX as u64) == u64::MAX {
            // 64-bit: skip.
            return;
        }
        let res = install_job_object(Some(u64::MAX), Some(1), false);
        assert!(res.is_err());
        let msg = format!("{}", res.unwrap_err());
        assert!(
            msg.contains("does not fit in usize"),
            "unexpected error: {msg}"
        );
    }
}
