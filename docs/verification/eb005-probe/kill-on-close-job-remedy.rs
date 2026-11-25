// PoC of the EB-005 remedy.
//
// THE DEFECT (proven separately in ../eb005-probe):
// tools.rs, deployment.rs, real_pipeline.rs and phase1_e2e_proof.rs all
// put the child in its own process group (or set
// CREATE_NEW_PROCESS_GROUP) and then only ever kill the DIRECT child.
// Grandchildren survive. The process group is created but never
// signalled, and because the child left the parent's group, nothing else
// can reach it either.
//
// THE REMEDY on Windows is a Job Object with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, created per subprocess and assigned
// to the child IMMEDIATELY after spawn. When the handle is closed - or
// when the supervisor process exits for any reason - the kernel kills
// every process in the job, at any depth. No enumeration, no racing
// `taskkill`, no cooperation from the child.
//
// This program demonstrates exactly that against the same two-level
// child (cmd.exe -> powershell.exe) used in the defect probe.
//
// Cases:
//   A  no job object, kill the direct child      -> marker APPEARS  (defect)
//   B  job object, close the job handle          -> marker ABSENT   (remedy)
//   C  job object, supervisor gone, job closed   -> marker ABSENT   (remedy)
//
// exit 0 when the remedy holds in every case that can be exercised here.

use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
};

const NEW_PROCESS_GROUP: u32 = 0x0000_0200;

fn marker(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("f005fix-{}-{tag}.txt", std::process::id()))
}

fn spawn_two_levels(m: &std::path::Path) -> Child {
    let script = format!(
        "Start-Sleep -Seconds 5; Set-Content -Path '{}' -Value survived",
        m.display()
    );
    Command::new("cmd")
        .arg("/c")
        .arg("powershell")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-Command")
        .arg(&script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(NEW_PROCESS_GROUP) // same flag the crate sets
        .spawn()
        .expect("spawn")
}

/// Create a kill-on-close job, assign `child` to it, and return the handle.
/// The caller must keep the handle alive for as long as the tree should live.
fn put_in_kill_job(child: &Child) -> std::io::Result<HANDLE> {
    unsafe {
        let job = CreateJobObjectW(ptr::null(), ptr::null());
        if job.is_null() {
            return Err(std::io::Error::last_os_error());
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            CloseHandle(job);
            return Err(e);
        }

        // std's Child exposes a pseudo-handle for the process; that is NOT
        // usable with AssignProcessToJobObject on every Windows build, so
        // open a real handle by pid with exactly the rights the job needs.
        let pid = child.id();
        let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
        if proc_handle.is_null() {
            let e = std::io::Error::last_os_error();
            CloseHandle(job);
            return Err(e);
        }

        let assigned = AssignProcessToJobObject(job, proc_handle);
        CloseHandle(proc_handle);
        if assigned == 0 {
            let e = std::io::Error::last_os_error();
            CloseHandle(job);
            return Err(e);
        }
        Ok(job)
    }
}

fn survived(m: &std::path::Path, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if std::fs::metadata(m).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    std::fs::metadata(m).is_ok()
}

fn main() {
    let mut failures = 0;

    // ---------------- A: the defect ----------------
    println!("CASE A (defect): kill the direct child, no job object.");
    let ma = marker("a");
    let _ = std::fs::remove_file(&ma);
    let mut ca = spawn_two_levels(&ma);
    std::thread::sleep(Duration::from_millis(1200));
    let _ = ca.kill();
    let a = survived(&ma, Duration::from_secs(9));
    println!("  marker appears after the parent was killed: {a}");
    if !a {
        println!("  UNEXPECTED: the defect did not reproduce. Aborting - the");
        println!("  remedy below would then be proving nothing.");
        std::process::exit(1);
    }
    println!("  => defect reproduced (matches ../eb005-probe).");
    let _ = ca.wait();
    let _ = std::fs::remove_file(&ma);

    // ---------------- B: the remedy ----------------
    println!("\nCASE B (remedy): assign the child to a KILL_ON_JOB_CLOSE job,");
    println!("        then close the job handle instead of killing the child.");
    let mb = marker("b");
    let _ = std::fs::remove_file(&mb);
    let mut cb = spawn_two_levels(&mb);
    let job = match put_in_kill_job(&cb) {
        Ok(h) => h,
        Err(e) => {
            println!("  could not install the job object: {e}");
            println!("  => remedy NOT PROVEN on this machine.");
            std::process::exit(1);
        }
    };
    println!("  job object installed and child assigned");
    std::thread::sleep(Duration::from_millis(1200));
    unsafe { CloseHandle(job) }; // this is the whole kill
    let b = survived(&mb, Duration::from_secs(9));
    println!("  marker appears after the job handle was closed: {b}");
    if b {
        println!("  FAIL: closing the job did not kill the tree.");
        failures += 1;
    } else {
        println!("  => PROVEN: closing one handle killed a 2-level tree.");
    }
    let _ = cb.wait();
    let _ = std::fs::remove_file(&mb);

    // ---------------- C: drop-in shape, as the crate would use it ----------------
    println!("\nCASE C (drop-in): keep the job handle in a guard struct and");
    println!("        drop the guard - no explicit kill call at all.");
    println!("        NOTE: do NOT wait() before dropping. `cmd /c powershell`");
    println!("        makes cmd WAIT for powershell, so wait() would block until");
    println!("        the whole tree has finished and the drop would prove nothing.");
    let mc = marker("c");
    let _ = std::fs::remove_file(&mc);
    {
        let cc = spawn_two_levels(&mc);
        struct JobGuard(HANDLE);
        impl Drop for JobGuard {
            fn drop(&mut self) {
                unsafe { CloseHandle(self.0) };
            }
        }
        let _guard = put_in_kill_job(&cc).map(JobGuard).expect("job");
        std::thread::sleep(Duration::from_millis(1200));
        // The guard drops here, exactly as it would when a tool call returns.
    }
    let c = survived(&mc, Duration::from_secs(9));
    println!("  marker appears after the guard was dropped: {c}");
    if c {
        println!("  FAIL: the guard did not kill the tree.");
        failures += 1;
    } else {
        println!("  => PROVEN: RAII drop killed the tree. This is the shape");
        println!("     the crate needs - one field, no call-site changes.");
    }
    let _ = std::fs::remove_file(&mc);

    println!("\n---------------------------------------------");
    if failures == 0 {
        println!("RESULT: defect reproduced, remedy proven in both shapes.");
        std::process::exit(0);
    }
    println!("RESULT: {failures} case(s) wrong.");
    std::process::exit(1);
}
