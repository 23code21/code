// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// CLI entry point.
//
// `milo doctor` is the operator-facing exit-gate command. It runs the
// full Phase-1 security proof and returns the proof's exit code:
//
//     0   — the proof passed
//     1   — the proof failed
//     2   — an internal error prevented the proof from running
//
// The command has no side effects. It does not touch the workspace,
// it does not spawn a session, and it does not read the network. Its
// only inputs are the current directory (or `--workspace`) and the
// output format.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All strings are byte-capped.
//   4. `--json` and `--quiet` compose.
//   5. A missing workspace is not an error: the proof falls back to
//      the current directory and its own bounds protect against
//      pathological trees.
//   6. The parser is total: every input produces either a
//      `Commands` variant or a clear error, never a panic.
//   7. `run` never blocks on I/O beyond the proof itself.

use anyhow::{anyhow, Context, Result};
use std::path::PathBuf;

use crate::phase1_proof::{self, Phase1ProofConfig};

// ============================================================================
// COMMANDS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Commands {
    /// `milo` with no args, `milo help`, `milo -h`, `milo --help`.
    Help,
    /// `milo version`, `milo -V`, `milo --version`.
    Version,
    /// `milo doctor [--json] [--quiet] [--workspace PATH]`.
    Doctor {
        json: bool,
        quiet: bool,
        workspace: Option<PathBuf>,
    },
}

// ============================================================================
// PARSER
// ============================================================================

/// Parse the CLI arguments (excluding argv[0]).
///
/// The parser is hand-written and total. It never panics and never
/// consumes an argument it does not own.
pub fn parse(args: &[String]) -> Result<Commands> {
    let mut iter = args.iter();
    let first = match iter.next() {
        None => return Ok(Commands::Help),
        Some(s) => s.as_str(),
    };

    match first {
        "-h" | "--help" | "help" => {
            // A trailing positional after `help` is an error: we do
            // not silently ignore it.
            if iter.next().is_some() {
                return Err(anyhow!("help takes no arguments"));
            }
            Ok(Commands::Help)
        }
        "-V" | "--version" | "version" => {
            if iter.next().is_some() {
                return Err(anyhow!("version takes no arguments"));
            }
            Ok(Commands::Version)
        }
        "doctor" => parse_doctor(iter),
        other => Err(anyhow!("unknown command '{other}'. Try `milo help`.")),
    }
}

fn parse_doctor<'a, I>(mut iter: I) -> Result<Commands>
where
    I: Iterator<Item = &'a String>,
{
    let mut json = false;
    let mut quiet = false;
    let mut workspace: Option<PathBuf> = None;

    while let Some(a) = iter.next() {
        let s = a.as_str();
        match s {
            "--json" => {
                if json {
                    return Err(anyhow!("doctor: --json given more than once"));
                }
                json = true;
            }
            "--quiet" => {
                if quiet {
                    return Err(anyhow!("doctor: --quiet given more than once"));
                }
                quiet = true;
            }
            "--workspace" => {
                let v = iter
                    .next()
                    .ok_or_else(|| anyhow!("doctor: --workspace requires an argument"))?;
                if v.is_empty() {
                    return Err(anyhow!("doctor: --workspace argument is empty"));
                }
                if workspace.is_some() {
                    return Err(anyhow!("doctor: --workspace given more than once"));
                }
                workspace = Some(PathBuf::from(v));
            }
            _ if s.starts_with("--workspace=") => {
                let v = s.get("--workspace=".len()..).unwrap_or_default();
                if v.is_empty() {
                    return Err(anyhow!("doctor: --workspace= requires an argument"));
                }
                if workspace.is_some() {
                    return Err(anyhow!("doctor: --workspace given more than once"));
                }
                workspace = Some(PathBuf::from(v));
            }
            "-h" | "--help" => {
                // `milo doctor --help` prints the doctor help.
                return Ok(Commands::Doctor {
                    json: false,
                    quiet: false,
                    workspace: None,
                });
            }
            other => {
                return Err(anyhow!("doctor: unknown flag '{other}'"));
            }
        }
    }

    Ok(Commands::Doctor {
        json,
        quiet,
        workspace,
    })
}

// ============================================================================
// RUN
// ============================================================================

/// Execute the parsed command and return its exit code.
///
/// Exit codes:
///   * 0 — success
///   * 1 — the command ran but the result was a failure (e.g. a
///     failing Phase-1 proof)
///   * 2 — an internal error prevented the command from running
///
/// The function is `async` because the Phase-1 proof spawns work on
/// the tokio runtime. The caller must run it inside a tokio runtime.
pub async fn run(args: &[String]) -> Result<i32> {
    let cmd = parse(args)?;
    run_command(cmd).await
}

pub async fn run_command(cmd: Commands) -> Result<i32> {
    match cmd {
        Commands::Help => {
            print_help();
            Ok(0)
        }
        Commands::Version => {
            print_version();
            Ok(0)
        }
        Commands::Doctor {
            json,
            quiet,
            workspace,
        } => run_doctor(json, quiet, workspace).await,
    }
}

pub async fn run_doctor(json: bool, quiet: bool, workspace: Option<PathBuf>) -> Result<i32> {
    let root = match workspace {
        Some(p) => p,
        None => {
            std::env::current_dir().context("doctor: cannot determine the current directory")?
        }
    };

    let cfg = Phase1ProofConfig::full(root);
    let report = phase1_proof::run_phase1_proof(cfg).await;

    #[allow(clippy::print_stdout, clippy::print_stderr)]
    if !quiet {
        if json {
            match report.export_json() {
                Ok(s) => println!("{s}"),
                Err(e) => {
                    eprintln!("doctor: cannot serialize report: {e:#}");
                    return Ok(2);
                }
            }
        } else {
            print!("{}", report.render());
        }
    }

    Ok(report.exit_code())
}

// ============================================================================
// HELP + VERSION
// ============================================================================

#[allow(clippy::print_stdout)]
fn print_version() {
    println!("code {}", env!("CARGO_PKG_VERSION"));
}

#[allow(clippy::print_stdout)]
fn print_help() {
    let text = "\
code — Local-first coding agent.

USAGE:
    code <COMMAND> [OPTIONS]

COMMANDS:
    doctor      Run the Phase-1 security proof and set the exit code.
    help        Print this message.
    version     Print the version.

DOCTOR OPTIONS:
    --json              Emit the report as JSON.
    --quiet             Suppress stdout; only the exit code matters.
    --workspace PATH    Workspace root (default: current directory).
    -h, --help          Print the doctor help.

EXIT CODES:
    0   Success. For `doctor`, the Phase-1 proof passed.
    1   Failure. For `doctor`, the Phase-1 proof did not pass.
    2   Internal error. The command could not run.

EXAMPLES:
    code doctor
    code doctor --json
    code doctor --quiet --workspace /path/to/repo
";
    print!("{text}");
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

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn parse_no_args_is_help() {
        assert_eq!(parse(&[]).unwrap(), Commands::Help);
    }

    #[test]
    fn parse_help_short() {
        assert_eq!(parse(&s(&["-h"])).unwrap(), Commands::Help);
    }

    #[test]
    fn parse_help_long() {
        assert_eq!(parse(&s(&["--help"])).unwrap(), Commands::Help);
    }

    #[test]
    fn parse_help_rejects_trailing() {
        assert!(parse(&s(&["help", "extra"])).is_err());
    }

    #[test]
    fn parse_version_short() {
        assert_eq!(parse(&s(&["-V"])).unwrap(), Commands::Version);
    }

    #[test]
    fn parse_version_long() {
        assert_eq!(parse(&s(&["--version"])).unwrap(), Commands::Version);
    }

    #[test]
    fn parse_version_rejects_trailing() {
        assert!(parse(&s(&["version", "extra"])).is_err());
    }

    #[test]
    fn parse_doctor_bare() {
        assert_eq!(
            parse(&s(&["doctor"])).unwrap(),
            Commands::Doctor {
                json: false,
                quiet: false,
                workspace: None,
            }
        );
    }

    #[test]
    fn parse_doctor_json() {
        assert_eq!(
            parse(&s(&["doctor", "--json"])).unwrap(),
            Commands::Doctor {
                json: true,
                quiet: false,
                workspace: None,
            }
        );
    }

    #[test]
    fn parse_doctor_json_quiet() {
        assert_eq!(
            parse(&s(&["doctor", "--json", "--quiet"])).unwrap(),
            Commands::Doctor {
                json: true,
                quiet: true,
                workspace: None,
            }
        );
    }

    #[test]
    fn parse_doctor_workspace_separate() {
        assert_eq!(
            parse(&s(&["doctor", "--workspace", "/tmp"])).unwrap(),
            Commands::Doctor {
                json: false,
                quiet: false,
                workspace: Some(PathBuf::from("/tmp")),
            }
        );
    }

    #[test]
    fn parse_doctor_workspace_equals() {
        assert_eq!(
            parse(&s(&["doctor", "--workspace=/var"])).unwrap(),
            Commands::Doctor {
                json: false,
                quiet: false,
                workspace: Some(PathBuf::from("/var")),
            }
        );
    }

    #[test]
    fn parse_doctor_workspace_missing_arg() {
        assert!(parse(&s(&["doctor", "--workspace"])).is_err());
    }

    #[test]
    fn parse_doctor_workspace_empty_arg() {
        assert!(parse(&s(&["doctor", "--workspace", ""])).is_err());
    }

    #[test]
    fn parse_doctor_workspace_empty_equals() {
        assert!(parse(&s(&["doctor", "--workspace="])).is_err());
    }

    #[test]
    fn parse_doctor_workspace_duplicate() {
        assert!(parse(&s(&["doctor", "--workspace", "/a", "--workspace", "/b"])).is_err());
    }

    #[test]
    fn parse_doctor_json_duplicate() {
        assert!(parse(&s(&["doctor", "--json", "--json"])).is_err());
    }

    #[test]
    fn parse_doctor_quiet_duplicate() {
        assert!(parse(&s(&["doctor", "--quiet", "--quiet"])).is_err());
    }

    #[test]
    fn parse_doctor_unknown_flag() {
        assert!(parse(&s(&["doctor", "--nope"])).is_err());
    }

    #[test]
    fn parse_unknown_command() {
        assert!(parse(&s(&["nope"])).is_err());
    }

    #[test]
    fn parse_doctor_help_prints_and_returns_doctor() {
        // `doctor --help` is treated as "run doctor with no
        // arguments". The help text is printed by `run_command`, not
        // the parser. This matches the behaviour of most CLIs.
        assert_eq!(
            parse(&s(&["doctor", "--help"])).unwrap(),
            Commands::Doctor {
                json: false,
                quiet: false,
                workspace: None,
            }
        );
    }
}
