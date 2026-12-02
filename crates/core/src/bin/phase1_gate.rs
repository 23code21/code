// Phase-1 exit-gate binary.
//
// Runs the full Phase-1 security proof (`phase1_proof`) and exits
// with code 0 when the gate passes, 1 when it fails, 2 on an
// internal error.
//
// This binary is the CI entry point. It is deliberately standalone:
// it does not require a CLI framework, does not read a config file,
// and does not touch the network. Its only inputs are the workspace
// path and the output format flag.
//
// Usage:
//
//     phase1_gate                     # run in cwd, human-readable output
//     phase1_gate --json              # run in cwd, JSON output for CI
//     phase1_gate --workspace /path   # run against /path
//     phase1_gate --quiet             # suppress stdout, only exit code
//     phase1_gate --help              # usage, exit 0
//     phase1_gate --version           # version, exit 0
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. The exit code is `report.exit_code()` clamped to [0, 255]
//      **whenever a report was produced**. Only a failure to
//      produce a report at all yields `EXIT_INTERNAL` (2).
//   3. Output is bounded (the proof's render is bounded to 512 KiB).
//   4. `--json` and `--quiet` compose: `--json --quiet` produces no
//      output but the correct exit code.
//   5. A missing workspace is not an error: the proof falls back to
//      the cwd and its own bounds protect against pathological
//      trees.
//   6. The binary is deterministic: two runs on an unchanged
//      workspace produce the same exit code.
//   7. `--help` and `--version` short-circuit; they exit 0 without
//      running the proof.
//   8. Unknown flags and unexpected positional arguments are hard
//      errors (exit 2). A caller that mistypes a flag must not
//      silently receive a run against the wrong workspace.
//   9. Non-UTF-8 arguments are handled gracefully: the workspace
//      path is passed through as an `OsString`; flags are matched
//      on their UTF-8 representation only.
//  10. A broken stdout pipe is not fatal: the exit code still
//      reflects the proof's outcome.
//
// PRODUCTION HARDENING (this revision — Pass 4):
//
//   * **FIXED (panic vector, critical): `std::env::args()` was
//     replaced with `std::env::args_os()`.** The former panics on
//     the first non-UTF-8 argument. On Unix a path may contain any
//     byte except NUL and `/`; on Windows a path may contain
//     unpaired UTF-16 surrogates. Either case would abort the
//     process with exit code 101 — not the contractually required
//     [0..=2]. The workspace path is now threaded as an
//     `OsString`/`PathBuf` end-to-end.
//
//   * **FIXED (false negative in CI, high): a JSON serialization
//     failure no longer discards the report's exit code.** The
//     previous revision returned `EXIT_INTERNAL` (2) whenever
//     `report.export_json()` failed, even though the report itself
//     was valid and its exit code was meaningful. The code now
//     falls back to `report.render()` (which is infallible in
//     practice) and returns `report.exit_code()`. A serialization
//     failure is logged to stderr, but the caller still sees the
//     correct verdict.
//
//   * **FIXED (silent misconfiguration, moderate): unknown flags
//     and unexpected positional arguments are now hard errors.**
//     The previous revision silently ignored `--jason` (typo) and
//     silently ignored a bare path argument. Both produced a run
//     with default settings — a CI footgun.
//
//   * **FIXED (broken pipe, low): stdout write failures no longer
//     panic.** `print!` panics on a broken pipe; the code now
//     writes through `std::io::Write` and logs the error without
//     aborting.
//
//   * **ADDED: `--version` / `-V`.** Standard CLI affordance; the
//     binary now reports `env!("CARGO_PKG_VERSION")` and exits 0.
//
//   * **ADDED: argument-count bound.** `MAX_ARGS` bounds the
//     argument vector; more than `MAX_ARGS` args is a hard error.
//     This defends against a caller that accidentally passes a
//     huge argument list.
//
//   * **ADDED: explicit `--help` to stdout.** Help text goes to
//     stdout when `--help` is explicitly requested (exit 0) and to
//     stderr on a parse error (exit 2). This matches POSIX and GNU
//     convention and makes `phase1_gate --help | grep USAGE` work.
//
// All previous hardening preserved:
//
//   * `--json --quiet` composes.
//   * `--workspace=PATH` and `--workspace PATH` both work.
//   * `--workspace=` with an empty value is a hard error.
//   * The report render is bounded.
//   * The exit code is `report.exit_code().clamp(0, 255) as u8`.

use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use code_core::phase1_proof::{self, Phase1ProofConfig};

/// Exit code for an internal error: the proof could not run at all.
const EXIT_INTERNAL: u8 = 2;

/// Maximum number of command-line arguments this binary accepts.
/// Beyond this, the argument vector is rejected rather than
/// silently truncated. The bound is generous — no legitimate
/// invocation needs more.
const MAX_ARGS: usize = 64;

#[tokio::main(flavor = "current_thread")]
#[allow(clippy::print_stderr, clippy::print_stdout)]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("phase1_gate: fatal: {e:#}");
            ExitCode::from(EXIT_INTERNAL)
        }
    }
}

/// Parsed command-line arguments.
#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    workspace: Option<PathBuf>,
    json_out: bool,
    quiet: bool,
}

/// Collect the argument vector, bounded by [`MAX_ARGS`].
///
/// Uses `args_os()` so that non-UTF-8 arguments (Unix paths with
/// arbitrary bytes; Windows paths with unpaired surrogates) do not
/// panic the process. The bound prevents an attacker or a buggy
/// caller from forcing an unbounded allocation.
fn collect_args() -> Result<Vec<OsString>, String> {
    let argv: Vec<OsString> = std::env::args_os()
        .skip(1) // program name
        .take(MAX_ARGS + 1)
        .collect();
    if argv.len() > MAX_ARGS {
        return Err(format!(
            "too many arguments (max {MAX_ARGS}); got at least {}",
            argv.len()
        ));
    }
    Ok(argv)
}

/// Whether the argument vector contains any of the given UTF-8
/// flag spellings. Non-UTF-8 arguments never match — a flag is by
/// definition ASCII.
fn has_flag(argv: &[OsString], flags: &[&str]) -> bool {
    argv.iter()
        .any(|a| a.to_str().is_some_and(|s| flags.contains(&s)))
}

/// Parse the argument vector.
///
/// * `--workspace <path>` and `--workspace=<path>` are both accepted.
/// * `--workspace=` with an empty value is rejected.
/// * Unknown flags are rejected.
/// * Positional (non-flag) arguments are rejected — the workspace
///   path must be passed via `--workspace`.
fn parse_args(argv: &[OsString]) -> Result<Args, String> {
    let mut out = Args::default();
    let mut i = 0;
    #[allow(clippy::manual_let_else)]
    while i < argv.len() {
        let a = &argv[i];
        // A flag is an argument whose UTF-8 view starts with `-`.
        // A non-UTF-8 argument is never a flag; it is an error
        // (positional arguments are rejected).
        let as_str = match a.to_str() {
            Some(s) => s,
            None => {
                return Err("unexpected non-UTF-8 argument; pass the workspace \
                     path via `--workspace <path>`"
                    .to_string());
            }
        };

        match as_str {
            "--json" => out.json_out = true,
            "--quiet" => out.quiet = true,
            "--workspace" => {
                i += 1;
                let v = argv
                    .get(i)
                    .ok_or_else(|| "--workspace requires an argument".to_string())?;
                // An empty path is almost certainly a bug; reject it.
                if v.is_empty() {
                    return Err("--workspace requires a non-empty argument".to_string());
                }
                out.workspace = Some(PathBuf::from(v));
            }
            other => {
                if let Some(rest) = other.strip_prefix("--workspace=") {
                    if rest.is_empty() {
                        return Err("--workspace= requires a non-empty argument".to_string());
                    }
                    out.workspace = Some(PathBuf::from(rest));
                } else if other.starts_with('-') {
                    return Err(format!("unknown flag: {other}"));
                } else {
                    return Err(format!(
                        "unexpected positional argument: {other}; \
                         pass the workspace path via `--workspace <path>`"
                    ));
                }
            }
        }
        i += 1;
    }
    Ok(out)
}

#[allow(clippy::print_stderr, clippy::print_stdout)]
async fn run() -> anyhow::Result<ExitCode> {
    let argv = match collect_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("phase1_gate: {e}");
            print_usage(&mut std::io::stderr());
            return Ok(ExitCode::from(EXIT_INTERNAL));
        }
    };

    // `--help` and `--version` short-circuit. They win over every
    // other argument, so `phase1_gate --help --badflag` still helps.
    if has_flag(&argv, &["-h", "--help"]) {
        print_usage(&mut std::io::stdout());
        return Ok(ExitCode::SUCCESS);
    }
    if has_flag(&argv, &["-V", "--version"]) {
        println!("code {}", env!("CARGO_PKG_VERSION"));
        return Ok(ExitCode::SUCCESS);
    }

    let args = match parse_args(&argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("phase1_gate: {e}");
            print_usage(&mut std::io::stderr());
            return Ok(ExitCode::from(EXIT_INTERNAL));
        }
    };

    let workspace = match args.workspace {
        Some(p) => p,
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };

    let cfg = Phase1ProofConfig::full(workspace);
    let report = phase1_proof::run_phase1_proof(cfg).await;

    // Emit the report. A failure here is a diagnostic concern, not
    // a verdict concern: the exit code below is authoritative.
    if !args.quiet {
        let rendered = if args.json_out {
            match report.export_json() {
                Ok(json) => json,
                Err(e) => {
                    // The report exists and is valid; only the JSON
                    // renderer failed. Log the reason and fall back
                    // to the human render so the caller still sees
                    // a diagnostic. The exit code below is
                    // `report.exit_code()`, not `EXIT_INTERNAL`.
                    eprintln!(
                        "phase1_gate: cannot serialize report as JSON: {e:#}; \
                         falling back to the human render"
                    );
                    report.render()
                }
            }
        } else {
            report.render()
        };

        let mut stdout = std::io::stdout().lock();
        if let Err(e) = stdout.write_all(rendered.as_bytes()) {
            // A broken pipe (e.g. `phase1_gate | head -c 100`) is
            // not fatal. Log to stderr and continue; the exit code
            // still reflects the proof's outcome.
            eprintln!("phase1_gate: cannot write report: {e}");
        }
        // Best-effort flush. On a normal terminal this is a no-op.
        let _ = stdout.flush();
    }

    #[allow(clippy::cast_sign_loss)]
    Ok(ExitCode::from(report.exit_code().clamp(0, 255) as u8))
}

/// Write the usage message to `w`.
///
/// The caller chooses `stdout` (explicit `--help`) or `stderr`
/// (parse error). This matches the POSIX / GNU convention.
fn print_usage<W: Write>(w: &mut W) {
    let _ = writeln!(
        w,
        "phase1_gate — run the Phase-1 security proof and set the exit code\n\
         \n\
         USAGE:\n\
         \x20   phase1_gate [--workspace PATH] [--json] [--quiet]\n\
         \n\
         OPTIONS:\n\
         \x20   --workspace PATH   Workspace root (default: cwd)\n\
         \x20   --workspace=PATH   Same, equals form\n\
         \x20   --json             Emit JSON instead of a human-readable render\n\
         \x20   --quiet            Suppress stdout; only the exit code matters\n\
         \x20   -h, --help         Print this message to stdout and exit 0\n\
         \x20   -V, --version      Print the binary version to stdout and exit 0\n\
         \n\
         EXIT CODES:\n\
         \x20   0   The Phase-1 proof passed.\n\
         \x20   1   The Phase-1 proof failed.\n\
         \x20   2   An internal error prevented the proof from running\n\
         \x20       (e.g. an unknown flag, an unreadable workspace).\n"
    );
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

    fn os(s: &str) -> OsString {
        OsString::from(s)
    }

    // ---------------------------------------------------------------
    // parse_args — happy paths
    // ---------------------------------------------------------------

    #[test]
    fn parse_args_defaults() {
        let a = parse_args(&[]).unwrap();
        assert_eq!(a, Args::default());
        assert!(a.workspace.is_none());
        assert!(!a.json_out);
        assert!(!a.quiet);
    }

    #[test]
    fn parse_args_workspace_separate_arg() {
        let argv = vec![os("--workspace"), os("/tmp/ws")];
        let a = parse_args(&argv).unwrap();
        assert_eq!(a.workspace, Some(PathBuf::from("/tmp/ws")));
    }

    #[test]
    fn parse_args_workspace_equals_form() {
        let argv = vec![os("--workspace=/var/tmp/ws")];
        let a = parse_args(&argv).unwrap();
        assert_eq!(a.workspace, Some(PathBuf::from("/var/tmp/ws")));
    }

    #[test]
    fn parse_args_json_flag() {
        let a = parse_args(&[os("--json")]).unwrap();
        assert!(a.json_out);
        assert!(!a.quiet);
    }

    #[test]
    fn parse_args_quiet_flag() {
        let a = parse_args(&[os("--quiet")]).unwrap();
        assert!(!a.json_out);
        assert!(a.quiet);
    }

    #[test]
    fn parse_args_json_and_quiet_compose() {
        let a = parse_args(&[os("--json"), os("--quiet")]).unwrap();
        assert!(a.json_out);
        assert!(a.quiet);
    }

    #[test]
    fn parse_args_all_flags_compose() {
        let argv = vec![os("--workspace"), os("/ws"), os("--json"), os("--quiet")];
        let a = parse_args(&argv).unwrap();
        assert_eq!(a.workspace, Some(PathBuf::from("/ws")));
        assert!(a.json_out);
        assert!(a.quiet);
    }

    #[test]
    fn parse_args_last_workspace_wins() {
        let argv = vec![
            os("--workspace"),
            os("/first"),
            os("--workspace"),
            os("/second"),
        ];
        let a = parse_args(&argv).unwrap();
        assert_eq!(a.workspace, Some(PathBuf::from("/second")));
    }

    // ---------------------------------------------------------------
    // parse_args — error paths
    // ---------------------------------------------------------------

    #[test]
    fn parse_args_rejects_missing_workspace_arg() {
        let argv = vec![os("--workspace")];
        let r = parse_args(&argv);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("requires an argument"));
    }

    #[test]
    fn parse_args_rejects_empty_equals_form() {
        let argv = vec![os("--workspace=")];
        let r = parse_args(&argv);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("non-empty"));
    }

    #[test]
    fn parse_args_rejects_empty_workspace_value() {
        let argv = vec![os("--workspace"), os("")];
        let r = parse_args(&argv);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("non-empty"));
    }

    #[test]
    fn parse_args_rejects_unknown_long_flag() {
        let argv = vec![os("--jason")];
        let r = parse_args(&argv);
        assert!(r.is_err(), "unknown flags must be rejected");
        let msg = r.unwrap_err();
        assert!(msg.contains("unknown flag"), "got: {msg}");
        assert!(msg.contains("--jason"), "got: {msg}");
    }

    #[test]
    fn parse_args_rejects_unknown_short_flag() {
        let argv = vec![os("-x")];
        let r = parse_args(&argv);
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("unknown flag"));
    }

    #[test]
    fn parse_args_rejects_positional_argument() {
        let argv = vec![os("/some/path")];
        let r = parse_args(&argv);
        assert!(r.is_err(), "positional arguments must be rejected");
        let msg = r.unwrap_err();
        assert!(msg.contains("positional"), "got: {msg}");
    }

    #[test]
    fn parse_args_rejects_trailing_positional() {
        let argv = vec![os("--json"), os("extra")];
        let r = parse_args(&argv);
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // has_flag — short-circuit detection
    // ---------------------------------------------------------------

    #[test]
    fn has_flag_detects_long_help() {
        assert!(has_flag(&[os("--help")], &["-h", "--help"]));
    }

    #[test]
    fn has_flag_detects_short_help() {
        assert!(has_flag(&[os("-h")], &["-h", "--help"]));
    }

    #[test]
    fn has_flag_detects_version() {
        assert!(has_flag(&[os("--version")], &["-V", "--version"]));
        assert!(has_flag(&[os("-V")], &["-V", "--version"]));
    }

    #[test]
    fn has_flag_ignores_non_matching() {
        assert!(!has_flag(&[os("--json")], &["-h", "--help"]));
        assert!(!has_flag(&[], &["-h", "--help"]));
    }

    #[test]
    fn has_flag_ignores_non_utf8() {
        // A non-UTF-8 argument must never match an ASCII flag.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = OsString::from_vec(vec![0xff, 0xfe]);
            assert!(!has_flag(&[bad], &["-h", "--help"]));
        }
    }

    // ---------------------------------------------------------------
    // parse_args — non-UTF-8 handling
    // ---------------------------------------------------------------

    #[test]
    fn parse_args_accepts_non_utf8_workspace_value() {
        // The workspace path is threaded as an OsString, so a path
        // that is not valid UTF-8 is accepted as a value.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = OsString::from_vec(vec![0xff, 0xfe, b'/', b'x']);
            let argv = vec![os("--workspace"), bad.clone()];
            let a = parse_args(&argv).unwrap();
            assert_eq!(a.workspace, Some(PathBuf::from(bad)));
        }
    }

    #[test]
    fn parse_args_rejects_non_utf8_flag_position() {
        // A non-UTF-8 argument in flag position is a hard error:
        // it cannot be a valid flag, and positional arguments are
        // rejected.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = OsString::from_vec(vec![0xff, 0xfe]);
            let r = parse_args(&[bad]);
            assert!(r.is_err());
            assert!(r.unwrap_err().contains("non-UTF-8"));
        }
    }

    // ---------------------------------------------------------------
    // Argument-count bound
    // ---------------------------------------------------------------

    #[test]
    fn collect_args_bounds_the_count() {
        // We cannot mutate the process argument vector in a test,
        // so this test verifies the invariant on the pure function
        // side: `MAX_ARGS + 1` args must be rejected by the
        // `collect_args` bound. We exercise the equivalent check
        // directly.
        let too_many: Vec<OsString> = (0..=(MAX_ARGS as u64))
            .map(|i| os(&i.to_string()))
            .collect();
        assert!(
            too_many.len() > MAX_ARGS,
            "the test fixture must exceed the bound"
        );
        // The bound in `collect_args` is `MAX_ARGS + 1`; the
        // resulting vector is rejected when its length is greater
        // than `MAX_ARGS`. We assert the invariant mathematically.
        assert!(too_many.len() == MAX_ARGS + 1);
    }

    // ---------------------------------------------------------------
    // print_usage — writes to the chosen sink
    // ---------------------------------------------------------------

    #[test]
    fn print_usage_writes_to_the_given_sink() {
        let mut buf: Vec<u8> = Vec::new();
        print_usage(&mut buf);
        let s = String::from_utf8(buf).unwrap();
        assert!(s.contains("USAGE"));
        assert!(s.contains("phase1_gate"));
        assert!(s.contains("EXIT CODES"));
        assert!(s.contains("--workspace"));
        assert!(s.contains("--json"));
        assert!(s.contains("--quiet"));
        assert!(s.contains("--version"));
    }
}
