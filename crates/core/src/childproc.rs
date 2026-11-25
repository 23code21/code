// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// CHILD PROCESSES THAT NOBODY SEES
// ============================================================================
//
// MYLO's desktop shell is a GUI application: it has no console of its own.
// On Windows, a console program started from a process that has no console
// is given a console OF ITS OWN — a black box that flashes up over the app
// and is gone a moment later. The child still runs, still writes to its
// pipes and still reports its exit code; it just draws where the user did
// not ask for it.
//
// `CREATE_NO_WINDOW` is the flag that stops it. `CREATE_NEW_PROCESS_GROUP`
// is what the code already used, and it does something else entirely: it
// keeps Ctrl+C in the parent from reaching the child. Neither of them
// hides anything on its own, so a spawn that set only the group flag
// showed a console window all the same.
//
// The two helpers below exist so that every spawn in the system asks the
// same question the same way:
//
//     let mut cmd = childproc::cmd("git");
//     cmd.arg("status");
//     let out = cmd.output()?;
//
// A spawn that forgets is a window the user did not ask for, and the
// person who has to explain it to a customer is never the person who
// forgot.

/// `CREATE_NEW_PROCESS_GROUP` — the child does not share the parent's
/// console input, so Ctrl+C in the parent does not kill it.
pub const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// `creation_flags` is a method of this trait, not an inherent one.
#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// `CREATE_NO_WINDOW` — a console program is started with a console that
/// has no window of its own.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The flags every child process gets on Windows.
pub const WINDOWS_HIDDEN: u32 = CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW;

/// A child process that nobody sees.
///
/// The flags are Windows-only; the `cfg` keeps the call site the same on
/// every platform, so a spawn is never "Windows-correct" in one place
/// and bare in another.
pub fn cmd(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    let mut c = std::process::Command::new(program);
    #[cfg(windows)]
    c.creation_flags(WINDOWS_HIDDEN);
    c
}

/// The asynchronous twin of [`cmd`]. `tokio::process::Command` carries its
/// own `creation_flags`, so no trait import is needed here.
pub fn cmd_async(program: impl AsRef<std::ffi::OsStr>) -> tokio::process::Command {
    let mut c = tokio::process::Command::new(program);
    #[cfg(windows)]
    c.creation_flags(WINDOWS_HIDDEN);
    c
}

/// Hide a command that was built elsewhere.
#[cfg(windows)]
pub fn hide(cmd: &mut std::process::Command) -> &mut std::process::Command {
    cmd.creation_flags(WINDOWS_HIDDEN)
}

/// Hide a command that was built elsewhere.
#[cfg(not(windows))]
pub fn hide(cmd: &mut std::process::Command) -> &mut std::process::Command {
    cmd
}

/// Hide an asynchronous command that was built elsewhere.
#[cfg(windows)]
pub fn hide_async(cmd: &mut tokio::process::Command) -> &mut tokio::process::Command {
    cmd.creation_flags(WINDOWS_HIDDEN)
}

/// Hide an asynchronous command that was built elsewhere.
#[cfg(not(windows))]
pub fn hide_async(cmd: &mut tokio::process::Command) -> &mut tokio::process::Command {
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hidden_flags_carry_both_bits() {
        // CREATE_NO_WINDOW is the one that hides. The group flag is the
        // one the code already used. Both must be there: a spawn that
        // lost the first shows a window, one that lost the second dies
        // with the parent.
        assert_eq!(WINDOWS_HIDDEN & CREATE_NO_WINDOW, CREATE_NO_WINDOW);
        assert_eq!(
            WINDOWS_HIDDEN & CREATE_NEW_PROCESS_GROUP,
            CREATE_NEW_PROCESS_GROUP
        );
    }

    #[test]
    fn a_command_built_here_still_runs() {
        // The flags must not stop the child from working: the whole
        // point is an invisible process, not a broken one.
        let out = cmd(if cfg!(windows) { "cmd" } else { "sh" })
            .args(if cfg!(windows) {
                vec!["/C", "echo", "milo"]
            } else {
                vec!["-c", "echo milo"]
            })
            .output()
            .expect("the shell runs");
        assert!(out.status.success(), "the child ran: {:?}", out.status);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains("milo"),
            "the child said what it was told: {text:?}"
        );
    }
}
