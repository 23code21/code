// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Killing a subprocess TREE, not only the direct child.
//
// WHY THIS EXISTS
//
// A timeout is a security boundary: after it, the command must not run
// any more. `Child::kill()`, `Child::start_kill()` and
// `kill_on_drop(true)` all signal the DIRECT child only:
//
//   * Unix:    `kill(pid, SIGKILL)` — a pid, not `-pgid`.
//   * Windows: `TerminateProcess(child_handle, …)` — one handle.
//
// A tool command that spawns children (`make`, `npm`, `cargo test`
// runners, shell wrappers) leaves grandchildren behind. Those keep file
// handles, keep the workspace lock, keep burning CPU past the timeout,
// and — inside a sandboxed workspace — keep writing after the sandbox
// session was reported as finished.
//
// THE MECHANISM, PER PLATFORM
//
//   * Windows: a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
//     The child is assigned to it; closing the last handle to the job
//     terminates every process in it, recursively.
//   * Unix: a process group. The child is spawned as a group leader
//     (`CommandExt::process_group(0)`), and the group is signalled with
//     `kill(-pgid, SIGKILL)`.
//
// FAIL-CLOSED
//
// `attach` returns an error when the construct cannot be established.
// The caller must then NOT run the command: a command whose descendants
// cannot be stopped is exactly what the timeout exists to prevent.
// There is no "run it anyway, but log a warning" path.
//
// KNOWN RESIDUAL RACES (honest, not hidden)
//
//   * Windows: the child is assigned to the job AFTER it was spawned,
//     because `tokio::process::Child` does not expose the process handle
//     that `CreateProcessW` returned. A child that spawns a
//     grandchild inside that window would place the grandchild outside
//     the job. The window is the time between `spawn()` returning and
//     `AttachProcessToJobObject` returning — microseconds — against a
//     grandchild that needs a full `exec` plus runtime start-up.
//     Closing this window completely needs `PROC_THREAD_ATTRIBUTE_JOB_LIST`
//     (job list at creation time), which `std`/`tokio` do not expose.
//   * Windows: the handle is opened by pid, so a *recycled* pid could
//     name an unrelated process. The creation time of the opened
//     process is compared against the moment this command started; a
//     process that is older than that is refused.
//   * Unix: `kill(-pgid, SIGKILL)` signals the group. A descendant that
//     called `setsid()` left the group and is not reached.

use anyhow::Result;

/// A spawned child, bound to a construct that can be killed as a whole.
///
/// See the module comment for what this is for and what it does not
/// cover.
pub(crate) struct TreeGuard {
    inner: imp::Guard,
}

impl TreeGuard {
    /// Prepare the platform construct. Call this BEFORE spawning the
    /// child: the Windows implementation needs a timestamp from before
    /// the spawn to recognise the child's process handle later.
    pub(crate) fn prepare() -> Result<Self> {
        Ok(Self {
            inner: imp::Guard::prepare()?,
        })
    }

    /// Put a freshly spawned child into the construct.
    ///
    /// Fails closed: an error here means the tree cannot be bounded, and
    /// the caller must not run the command.
    pub(crate) fn attach(&mut self, child: &tokio::process::Child) -> Result<()> {
        self.inner.attach(child)
    }

    /// Kill the whole tree now: the child and every descendant that is
    /// still inside the construct.
    pub(crate) fn kill_tree(&mut self) -> Result<()> {
        self.inner.kill_tree()
    }

    /// The command finished on its own. Leave its descendants alone —
    /// a tool may legitimately start something that outlives it.
    pub(crate) fn disarm(&mut self) {
        self.inner.disarm();
    }
}

// ============================================================================
// WINDOWS
// ============================================================================

#[cfg(windows)]
mod imp {
    use anyhow::{anyhow, Result};
    use std::mem::size_of;
    use std::time::{SystemTime, UNIX_EPOCH};
    use windows_sys::Win32::Foundation::{
        CloseHandle, FALSE, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    /// The current time in Windows FILETIME units: 100-nanosecond
    /// intervals since 1601-01-01.
    fn now_filetime() -> u64 {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Seconds between 1601-01-01 and 1970-01-01.
        (secs + 11_644_473_600) * 10_000_000
    }

    pub(crate) struct Guard {
        /// The kill-on-close job. `None` once the handle was closed.
        job: Option<HANDLE>,
        /// The child must have been created at or after this moment. A
        /// process that is older means the pid was recycled, and
        /// putting it under a kill-on-close job would let our own
        /// teardown kill an unrelated process.
        not_older_than: u64,
        /// Whether dropping this guard still kills the tree.
        armed: bool,
    }

    impl Guard {
        pub(crate) fn prepare() -> Result<Self> {
            // SAFETY: `CreateJobObjectW` is called with no name and no
            // security attributes, so the kernel creates an unnamed job
            // with default security. `info` is a fully zeroed
            // `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` — the documented
            // initialisation for `SetInformationJobObject` — and is
            // passed by reference with its real size, so the kernel
            // never reads past it. Every error path after a successful
            // `CreateJobObjectW` closes the handle before returning.
            #[expect(unsafe_code, reason = "windows.job_object_tree")]
            unsafe {
                let job: HANDLE = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() || job == INVALID_HANDLE_VALUE {
                    return Err(anyhow!(
                        "CreateJobObjectW: {}",
                        std::io::Error::last_os_error()
                    ));
                }

                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let Ok(size) = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                else {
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
                    return Err(anyhow!("SetInformationJobObject (kill-on-close): {e}"));
                }

                Ok(Self {
                    job: Some(job),
                    not_older_than: now_filetime(),
                    armed: true,
                })
            }
        }

        pub(crate) fn attach(&mut self, child: &tokio::process::Child) -> Result<()> {
            let Some(pid) = child.id() else {
                return Err(anyhow!(
                    "the child has no process id; its tree cannot be bounded"
                ));
            };
            let Some(job) = self.job else {
                return Err(anyhow!("the kill-on-close job is already closed"));
            };

            // SAFETY: `OpenProcess` is asked for exactly the two rights
            // `AssignProcessToJobObject` requires, and the handle is
            // closed on every path below. `GetProcessTimes` writes into
            // zeroed `FILETIME` structs through references to them.
            #[expect(unsafe_code, reason = "windows.job_object_tree")]
            unsafe {
                let handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, pid);
                if handle.is_null() {
                    let e = std::io::Error::last_os_error();
                    return Err(anyhow!("OpenProcess({pid}) for the kill-on-close job: {e}"));
                }

                // Recycled-pid guard: the process behind this handle has
                // to be younger than this command.
                let mut creation: FILETIME = std::mem::zeroed();
                let mut exit: FILETIME = std::mem::zeroed();
                let mut kernel: FILETIME = std::mem::zeroed();
                let mut user: FILETIME = std::mem::zeroed();
                let got_times =
                    GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
                let created =
                    ((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64;
                let recycled = got_times != 0 && created < self.not_older_than;
                if recycled {
                    CloseHandle(handle);
                    return Err(anyhow!(
                        "process {pid} was created before this command started; refusing to \
                         put an unrelated process under a kill-on-close job"
                    ));
                }

                let rc = AssignProcessToJobObject(job, handle);
                CloseHandle(handle);
                if rc == 0 {
                    let e = std::io::Error::last_os_error();
                    return Err(anyhow!("AssignProcessToJobObject({pid}): {e}"));
                }
            }
            Ok(())
        }

        pub(crate) fn kill_tree(&mut self) -> Result<()> {
            if let Some(job) = self.job.take() {
                // SAFETY: `CloseHandle` on a handle this guard owns. The
                // job carries `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so
                // the kernel terminates every process in it.
                #[expect(unsafe_code, reason = "windows.job_object_tree")]
                unsafe {
                    CloseHandle(job);
                }
            }
            self.armed = false;
            Ok(())
        }

        pub(crate) fn disarm(&mut self) {
            if let Some(job) = self.job.take() {
                // SAFETY: clearing the limit flag and closing the handle
                // destroys the job object but leaves the processes in it
                // running — that is what "the command finished on its
                // own" is supposed to mean.
                //
                // If clearing the flag FAILS, the job still carries
                // `KILL_ON_JOB_CLOSE` and closing the handle kills the
                // tree after all. That is the conservative direction:
                // a tree that was meant to survive gets killed rather
                // than a tree that was meant to die surviving. The
                // return value of `SetInformationJobObject` is
                // therefore not checked on purpose.
                // The size is computed OUTSIDE the unsafe block: the cast
                // is the one place where a truncation would be
                // silent, and it must be checked, not assumed.
                //
                // If the conversion ever failed, the job object is NOT
                // going to be disarmed: the handle is already taken, so
                // returning closes it, and the job still carries
                // KILL_ON_JOB_CLOSE. That is the conservative direction
                // this function's own comment names - a tree that was
                // meant to survive gets killed rather than a tree that
                // was meant to die surviving.
                let Ok(size) = u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                else {
                    return;
                };
                #[expect(unsafe_code, reason = "windows.job_object_tree")]
                unsafe {
                    let info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                    SetInformationJobObject(
                        job,
                        JobObjectExtendedLimitInformation,
                        std::ptr::from_ref(&info).cast(),
                        size,
                    );
                    CloseHandle(job);
                }
            }
            self.armed = false;
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            if self.armed {
                // The command did not finish cleanly (an early return, a
                // panic, a cancelled task). The tree is killed, because
                // the guarantee we promised was "the command does not
                // run past this point".
                let _ = self.kill_tree();
            }
        }
    }

    // The guard owns the handle and only ever uses it from one thread at
    // a time. Moving the guard between threads moves that ownership —
    // which is exactly what `Send` means. The handle is never shared,
    // so `Sync` is deliberately NOT implemented.
    #[expect(unsafe_code, reason = "windows.job_object_tree")]
    unsafe impl Send for Guard {}
}

// ============================================================================
// UNIX
// ============================================================================

#[cfg(unix)]
mod imp {
    use anyhow::{anyhow, Result};

    pub(crate) struct Guard {
        /// The process group of the child. The child is its leader, so
        /// this is also its pid.
        pgid: libc::pid_t,
        /// Whether dropping this guard still kills the group.
        armed: bool,
    }

    impl Guard {
        pub(crate) fn prepare() -> Result<Self> {
            Ok(Guard {
                pgid: 0,
                armed: false,
            })
        }

        pub(crate) fn attach(&mut self, child: &tokio::process::Child) -> Result<()> {
            let Some(pid) = child.id() else {
                return Err(anyhow!(
                    "the child has no process id; its tree cannot be bounded"
                ));
            };
            let pid = pid as libc::pid_t;

            // SAFETY: `getpgid` takes a pid and returns the process group
            // of that process, or -1 with ESRCH when the process is
            // gone. It has no side effects.
            #[expect(unsafe_code, reason = "unix.process_group_kill")]
            let pgid = unsafe { libc::getpgid(pid) };
            if pgid < 0 {
                // The child is already gone. There is no group of ours
                // left to signal.
                self.armed = false;
                return Ok(());
            }
            if pgid != pid {
                // The caller did not spawn the child as a group leader
                // (`CommandExt::process_group(0)`). Signalling that
                // group would signal somebody else's processes — ours
                // included. Refuse instead.
                return Err(anyhow!(
                    "child {pid} is not a process-group leader (pgid {pgid}); refusing to \
                     signal a group that is not the child's own"
                ));
            }
            self.pgid = pid;
            self.armed = true;
            Ok(())
        }

        pub(crate) fn kill_tree(&mut self) -> Result<()> {
            if self.armed {
                // SAFETY: `kill` with a negative pid signals the process
                // group `pgid`. The group is the child's own, verified
                // in `attach`.
                #[expect(unsafe_code, reason = "unix.process_group_kill")]
                unsafe {
                    libc::kill(-self.pgid, libc::SIGKILL);
                }
            }
            Ok(())
        }

        pub(crate) fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            if self.armed {
                let _ = self.kill_tree();
            }
        }
    }
}

// ============================================================================
// PLATFORMS WITHOUT A MECHANISM
// ============================================================================

#[cfg(not(any(unix, windows)))]
mod imp {
    use anyhow::{anyhow, Result};

    pub(crate) struct Guard;

    impl Guard {
        pub(crate) fn prepare() -> Result<Self> {
            Ok(Guard)
        }

        pub(crate) fn attach(&mut self, _child: &tokio::process::Child) -> Result<()> {
            Err(anyhow!(
                "this platform has no way to kill a subprocess tree; the command is refused"
            ))
        }

        pub(crate) fn kill_tree(&mut self) -> Result<()> {
            Ok(())
        }

        pub(crate) fn disarm(&mut self) {}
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
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    /// How long the grandchild sleeps before it writes the marker. The
    /// kill happens well before that, so a surviving grandchild is
    /// unambiguous.
    const GRANDCHILD_SLEEP: Duration = Duration::from_secs(2);

    fn marker_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("milo-tree-{}-{tag}.txt", std::process::id()))
    }

    fn marker_exists(marker: &Path) -> bool {
        std::fs::metadata(marker).is_ok()
    }

    /// A child that spawns a GRANDCHILD. The grandchild announces
    /// itself with `started`, waits, and then writes `survived`.
    ///
    /// The two markers make the test **deterministic** instead of
    /// time-based: the test waits for `started` before it acts, so it
    /// never depends on how long the machine needed to start `cmd` and
    /// `powershell`. A test that sleeps a fixed second and then acts
    /// is a test that fails on a loaded machine for the wrong reason —
    /// and a test that fails for the wrong reason teaches you to
    /// ignore it.
    fn spawn_two_levels(started: &Path, survived: &Path) -> tokio::process::Child {
        let mut c = crate::childproc::cmd_async("cmd");
        #[cfg(windows)]
        {
            let script = format!(
                "Set-Content -Path '{}' -Value started; Start-Sleep -Seconds {}; \
                 Set-Content -Path '{}' -Value survived",
                started.display(),
                GRANDCHILD_SLEEP.as_secs(),
                survived.display()
            );
            c.arg("/c")
                .arg("powershell")
                .arg("-NoProfile")
                .arg("-NonInteractive")
                .arg("-Command")
                .arg(&script);
        }
        #[cfg(unix)]
        {
            let script = format!(
                "printf started > '{}'; sleep {}; printf survived > '{}'",
                started.display(),
                GRANDCHILD_SLEEP.as_secs(),
                survived.display()
            );
            c.arg("/c").arg("sh").arg("-c").arg(&script);
        }
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        c.spawn().expect("spawn the child")
    }

    /// Wait until the marker appears, or the deadline passes.
    async fn wait_for_marker(marker: &Path, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if marker_exists(marker) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        marker_exists(marker)
    }

    /// Wait until the grandchild has announced itself.
    ///
    /// Failing here means the harness is broken (the grandchild never
    /// started) — that is a different failure from the one the test is
    /// about, and it must not be reported as one.
    async fn wait_for_grandchild(started: &Path) {
        assert!(
            wait_for_marker(started, Duration::from_secs(60)).await,
            "the grandchild never announced itself; the harness is broken, not the tree"
        );
    }

    /// NEGATIVE CONTROL for the test below.
    ///
    /// Killing only the direct child leaves the grandchild running —
    /// this is the defect, and it is what the tree guard exists to
    /// prevent. If this test ever stopped holding, the test below would
    /// prove nothing: "no marker" could simply mean "the harness is
    /// broken".
    #[tokio::test]
    async fn killing_only_the_direct_child_lets_the_grandchild_survive() {
        let started = marker_path("control-started");
        let survived = marker_path("control-survived");
        let _ = std::fs::remove_file(&started);
        let _ = std::fs::remove_file(&survived);
        let mut child = spawn_two_levels(&started, &survived);
        wait_for_grandchild(&started).await;
        let _ = child.start_kill();
        assert!(
            wait_for_marker(&survived, Duration::from_secs(20)).await,
            "the grandchild must outlive a direct-child kill; if it does not, this control \
             proves nothing and the tree test below is meaningless"
        );
        let _ = std::fs::remove_file(&started);
        let _ = std::fs::remove_file(&survived);
    }

    /// The fix: the tree guard reaches the grandchild.
    #[tokio::test]
    async fn the_tree_guard_stops_the_grandchild() {
        let started = marker_path("guard-started");
        let survived = marker_path("guard-survived");
        let _ = std::fs::remove_file(&started);
        let _ = std::fs::remove_file(&survived);
        let mut guard = TreeGuard::prepare().expect("prepare the tree guard");
        let mut child = spawn_two_levels(&started, &survived);
        guard.attach(&child).expect("attach the child to the tree");
        wait_for_grandchild(&started).await;
        guard.kill_tree().expect("kill the tree");
        let _ = child.start_kill();
        assert!(
            !wait_for_marker(&survived, Duration::from_secs(20)).await,
            "the grandchild must NOT survive the tree kill"
        );
        let _ = std::fs::remove_file(&started);
        let _ = std::fs::remove_file(&survived);
    }

    /// A disarmed guard leaves the tree alone: the command finished on
    /// its own, and something it started may legitimately outlive it.
    #[tokio::test]
    async fn a_disarmed_guard_leaves_the_tree_alone() {
        let started = marker_path("disarm-started");
        let survived = marker_path("disarm-survived");
        let _ = std::fs::remove_file(&started);
        let _ = std::fs::remove_file(&survived);
        let mut guard = TreeGuard::prepare().expect("prepare the tree guard");
        let mut child = spawn_two_levels(&started, &survived);
        guard.attach(&child).expect("attach the child to the tree");
        wait_for_grandchild(&started).await;
        guard.disarm();
        let _ = child.start_kill();
        assert!(
            wait_for_marker(&survived, Duration::from_secs(20)).await,
            "a disarmed guard must not kill what the command started"
        );
        let _ = std::fs::remove_file(&started);
        let _ = std::fs::remove_file(&survived);
    }
}
