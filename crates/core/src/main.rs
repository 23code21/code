// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// The CLI binary entry point.
//
// VESTIGIAL-BINARY NOTE (§2.2, 16.10.2026): retired from the build
// graph via `autobins = false` + explicit `[[bin]] phase1_gate` in
// `crates/core/Cargo.toml` — Cargo no longer builds this file, while
// the CI-critical `phase1_gate` binary is untouched. The file itself
// is retained (no deletion without VCS); the served CLI remains
// `milo` from `crates/cli`. Revert = delete those manifest lines.
// Proof: `cargo check -p milo-core --bin milo-core` must fail with
// "no bin target", `--bin phase1_gate` must pass.
//
// This file is intentionally thin. All parsing and dispatch live in
// `milo_core::cli`. The binary:
//
//   1. Collects argv (skipping argv[0]).
//   2. Hands the arguments to `cli::run`.
//   3. Maps the returned exit code into a `std::process::ExitCode`.
//   4. Maps any error into exit code 2 with a clear message.
//
// Exit codes are stable:
//
//     0   — success
//     1   — the command ran but failed
//     2   — an internal error prevented the command from running

use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    match milo_core::cli::run(&args).await {
        Ok(code) => ExitCode::from(clamp_exit(code)),
        Err(e) => {
            // `{e:#}` prints the full anyhow chain, including
            // context, on a single line. No trailing newline is
            // added by `eprintln!` if the message already has one.
            eprintln!("milo: {e:#}");
            ExitCode::from(2)
        }
    }
}

/// Clamp an exit code into `[0, 255]`, which is the only range
/// `std::process::ExitCode::from(u8)` can represent.
fn clamp_exit(code: i32) -> u8 {
    if code < 0 {
        2
    } else if code > 255 {
        255
    } else {
        code as u8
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

    #[test]
    fn clamp_exit_preserves_zero() {
        assert_eq!(clamp_exit(0), 0);
    }

    #[test]
    fn clamp_exit_preserves_one() {
        assert_eq!(clamp_exit(1), 1);
    }

    #[test]
    fn clamp_exit_preserves_two() {
        assert_eq!(clamp_exit(2), 2);
    }

    #[test]
    fn clamp_exit_preserves_255() {
        assert_eq!(clamp_exit(255), 255);
    }

    #[test]
    fn clamp_exit_rejects_negative() {
        assert_eq!(clamp_exit(-1), 2);
        assert_eq!(clamp_exit(i32::MIN), 2);
    }

    #[test]
    fn clamp_exit_caps_at_255() {
        assert_eq!(clamp_exit(256), 255);
        assert_eq!(clamp_exit(i32::MAX), 255);
    }
}
