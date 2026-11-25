// Standalone proof for EB-005: killing the direct child does NOT kill the
// grandchildren, and CREATE_NEW_PROCESS_GROUP does not change that.
//
// This mirrors `run_subprocess` in crates/core/src/tools.rs:
//
//     command.kill_on_drop(true);
//     #[cfg(windows)] command.creation_flags(0x0000_0200); // NEW_PROCESS_GROUP
//     let mut child = command.spawn()?;
//     // ... on timeout:
//     let _ = child.start_kill();
//
// The comment above the creation flag claims "A dedicated group lets the
// whole tree be signalled at once". `start_kill` / `kill` signal the direct
// child only. Nothing in the file ever signals the group.
//
// The probe spawns a process that itself spawns a process. The grandchild
// sleeps, then writes a file. If the file appears AFTER the parent was
// killed, the grandchild outlived the kill.
//
// Three cases:
//   1 CONTROL  - do not kill; the file must appear (the harness works)
//   2 KILL     - kill the direct child; does the file still appear?
//   3 KILL+GRP - same, with CREATE_NEW_PROCESS_GROUP, i.e. exactly what
//                tools.rs does on Windows
//
// exit 0 when every case behaved as the EB-005 claim predicts.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const NEW_PROCESS_GROUP: u32 = 0x0000_0200;

fn marker_path(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("f005-{}-{tag}.txt", std::process::id()))
}

// cmd.exe spawns powershell.exe; powershell is the GRANDCHILD of this
// process. The grandchild sleeps, then writes the marker.
fn spawn_two_levels(marker: &std::path::Path, new_group: bool) -> std::process::Child {
    let script = format!(
        "Start-Sleep -Seconds 5; Set-Content -Path '{}' -Value survived",
        marker.display()
    );
    let mut c = Command::new("cmd");
    c.arg("/c")
        .arg("powershell")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-Command")
        .arg(&script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if new_group {
        #[cfg(windows)]
        c.creation_flags(NEW_PROCESS_GROUP);
    }
    c.spawn().expect("spawn cmd")
}

fn refresh(marker: &std::path::Path) -> bool {
    // `exists` is cached by nothing here; this is just a fresh stat each call.
    std::fs::metadata(marker).is_ok()
}

fn main() {
    let mut failures = 0;

    // ---------------- case 1: control ----------------
    println!("CASE 1 (control): spawn, do NOT kill, expect the marker.");
    let m1 = marker_path("control");
    let _ = std::fs::remove_file(&m1);
    let mut c1 = spawn_two_levels(&m1, false);
    let _ = c1.wait();
    // The direct child exits when cmd is done; the grandchild may still be
    // running. Poll for up to 20 s.
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && !refresh(&m1) {
        std::thread::sleep(Duration::from_millis(250));
    }
    let appeared = refresh(&m1);
    println!("  marker appears: {appeared}");
    if !appeared {
        println!("  FAIL - the harness itself does not work; cases 2/3 prove nothing.");
        std::process::exit(1);
    }
    let _ = std::fs::remove_file(&m1);

    // ---------------- case 2: kill the direct child ----------------
    println!("\nCASE 2: spawn, kill the DIRECT CHILD, expect the grandchild to survive.");
    let m2 = marker_path("kill");
    let _ = std::fs::remove_file(&m2);
    let mut c2 = spawn_two_levels(&m2, false);
    std::thread::sleep(Duration::from_millis(1200)); // let cmd start powershell
    match c2.kill() {
        Ok(()) => println!("  direct child killed: ok"),
        Err(e) => println!("  direct child kill FAILED: {e}"),
    }
    // Wait past the grandchild's 5 s sleep.
    std::thread::sleep(Duration::from_secs(9));
    let survived = refresh(&m2);
    println!("  marker appears AFTER the parent was killed: {survived}");
    if survived {
        println!("  => PROVEN: the grandchild outlived the direct-child kill.");
        println!("     Everything the comment promised about the process group is false.");
    } else {
        println!("  => the grandchild did NOT survive (EB-005 not reproduced on this build).");
    }
    let _ = c2.wait();
    let _ = std::fs::remove_file(&m2);

    // ---------------- case 3: kill, with CREATE_NEW_PROCESS_GROUP ----------------
    println!("\nCASE 3: same, but with CREATE_NEW_PROCESS_GROUP (exactly tools.rs).");
    let m3 = marker_path("group");
    let _ = std::fs::remove_file(&m3);
    let mut c3 = spawn_two_levels(&m3, true);
    std::thread::sleep(Duration::from_millis(1200));
    let _ = c3.kill();
    std::thread::sleep(Duration::from_secs(9));
    let survived_group = refresh(&m3);
    println!("  marker appears AFTER the parent was killed: {survived_group}");
    if survived_group {
        println!("  => PROVEN: the flag does not make the kill reach the tree.");
    } else {
        println!("  => the flag DID help on this build (unexpected; re-measure).");
        failures += 1;
    }
    let _ = c3.wait();
    let _ = std::fs::remove_file(&m3);

    println!("\n---------------------------------------------");
    if failures == 0 && survived {
        println!("RESULT: EB-005 reproduced. Child-only kill; grandchildren survive.");
        std::process::exit(0);
    }
    println!("RESULT: {failures} unexpected outcome(s).");
    std::process::exit(1);
}
