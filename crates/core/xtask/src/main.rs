//! xtask — Milo build tooling.
//!
//! Standalone crate. Not a workspace member. Runs development
//! commands the main workspace cannot run because the main
//! workspace may not compile.
//!
//! Subcommands:
//!
//!     cargo run -p xtask -- reconcile [--output <path>]
//!     cargo run -p xtask -- preflight [--output <path>]
//!
//! `reconcile` runs `cargo check --workspace --all-targets
//! --message-format=json`, parses the diagnostics, groups them by
//! file, and prints a compact report.
//!
//! `preflight` verifies the workspace structure without invoking the
//! compiler. It checks that every member exists, that every member
//! has a `Cargo.toml`, that `xtask` is not a member, and that every
//! module declaration in a member's `src/lib.rs` resolves to a file.
//!
//! Both subcommands write a markdown report. Both accept
//! `--output <path>` to also write the report to disk.
//!
//! Contract:
//!
//!   1. No `unsafe`, no `panic!`, no `unwrap` on the happy path.
//!   2. Streams the subprocess output. A check that produces 100 MB
//!      of diagnostics does not consume 100 MB of memory.
//!   3. Ignores a malformed cargo JSON line and counts it. Never
//!      crashes on a cargo schema change.
//!   4. Bounded. Every cap is a `const`, and a cap that fires is
//!      reported.
//!   5. Deterministic. Two runs produce byte-identical reports.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

mod preflight;

// ============================================================================
// Constants
// ============================================================================

const MAX_FILES_REPORTED: usize = 64;
const MAX_ERRORS_PER_FILE: usize = 8;
const MAX_MESSAGE_BYTES: usize = 400;
const MAX_PATH_BYTES: usize = 240;
const MAX_CODE_BYTES: usize = 32;

const EXIT_OK: i32 = 0;
const EXIT_ERRORS: i32 = 1;
const EXIT_USAGE: i32 = 2;

// ============================================================================
// Diagnostic
// ============================================================================

#[derive(Debug, Clone)]
struct Diagnostic {
    file: String,
    line: u64,
    column: u64,
    level: String,
    code: Option<String>,
    message: String,
}

impl Diagnostic {
    fn summary(&self) -> String {
        let code = self
            .code
            .as_deref()
            .map(|c| format!(" [{c}]"))
            .unwrap_or_default();
        format!(
            "`{}:{}:{}`{} {}",
            truncate(&self.file, MAX_PATH_BYTES),
            self.line,
            self.column,
            code,
            truncate(&self.message, MAX_MESSAGE_BYTES),
        )
    }
}

// ============================================================================
// ReconcileReport
// ============================================================================

#[derive(Debug, Default)]
struct ReconcileReport {
    errors: BTreeMap<String, Vec<Diagnostic>>,
    warnings: BTreeMap<String, Vec<Diagnostic>>,
    total_errors: u64,
    total_warnings: u64,
    total_malformed_lines: u64,
    total_diagnostic_lines: u64,
    truncated: bool,
}

impl ReconcileReport {
    fn add_error(&mut self, d: Diagnostic) {
        self.total_errors = self.total_errors.saturating_add(1);
        self.errors.entry(d.file.clone()).or_default().push(d);
    }

    fn add_warning(&mut self, d: Diagnostic) {
        self.total_warnings = self.total_warnings.saturating_add(1);
        self.warnings.entry(d.file.clone()).or_default().push(d);
    }

    fn render(&self) -> String {
        let mut out = String::with_capacity(8 * 1024);
        out.push_str("# milo reconcile report\n\n");
        out.push_str(&format!(
            "- Errors: **{}**\n- Warnings: **{}**\n- Files with errors: **{}**\n- Files with warnings: **{}**\n",
            self.total_errors,
            self.total_warnings,
            self.errors.len(),
            self.warnings.len(),
        ));
        if self.total_malformed_lines > 0 {
            out.push_str(&format!(
                "- Malformed cargo JSON lines (skipped): **{}**\n",
                self.total_malformed_lines
            ));
        }
        if self.truncated {
            out.push_str(
                "- **Report truncated.** Raise the caps in `xtask/src/main.rs` \
                 if you need more.\n",
            );
        }
        out.push('\n');

        let mut error_files: Vec<(&String, &Vec<Diagnostic>)> =
            self.errors.iter().collect();
        error_files.sort_by(|a, b| {
            b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0))
        });

        if !error_files.is_empty() {
            out.push_str("## Files with errors\n\n");
            for (i, (file, diags)) in error_files.iter().enumerate() {
                if i >= MAX_FILES_REPORTED {
                    out.push_str(&format!(
                        "\n_…and {} more file(s) with errors_\n",
                        error_files.len() - MAX_FILES_REPORTED
                    ));
                    break;
                }
                out.push_str(&format!(
                    "### `{}` — {} error(s)\n\n",
                    truncate(file, MAX_PATH_BYTES),
                    diags.len(),
                ));
                for (j, d) in diags.iter().enumerate() {
                    if j >= MAX_ERRORS_PER_FILE {
                        out.push_str(&format!(
                            "- _…and {} more error(s) in this file_\n",
                            diags.len() - MAX_ERRORS_PER_FILE
                        ));
                        break;
                    }
                    out.push_str(&format!("- {}\n", d.summary()));
                }
                out.push('\n');
            }
        }

        if !self.warnings.is_empty() {
            let mut warning_files: Vec<(&String, &Vec<Diagnostic>)> =
                self.warnings.iter().collect();
            warning_files.sort_by(|a, b| {
                b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0))
            });
            out.push_str("## Files with warnings\n\n");
            for (i, (file, diags)) in warning_files.iter().enumerate() {
                if i >= MAX_FILES_REPORTED {
                    out.push_str(&format!(
                        "\n_…and {} more file(s) with warnings_\n",
                        warning_files.len() - MAX_FILES_REPORTED
                    ));
                    break;
                }
                out.push_str(&format!(
                    "- `{}` — {} warning(s)\n",
                    truncate(file, MAX_PATH_BYTES),
                    diags.len(),
                ));
            }
            out.push('\n');
        }

        out.push_str("---\n\n");
        out.push_str(
            "Generated by `cargo run -p xtask -- reconcile`. \
             Errors are grouped by file and sorted by count. \
             Fix the highest-count files first.\n",
        );
        out
    }

    fn exit_code(&self) -> i32 {
        if self.total_errors > 0 {
            EXIT_ERRORS
        } else {
            EXIT_OK
        }
    }
}

// ============================================================================
// main
// ============================================================================

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        std::process::exit(if args.is_empty() { EXIT_USAGE } else { EXIT_OK });
    }
    match args[0].as_str() {
        "reconcile" => {
            let output = parse_output_flag(&args[1..]);
            let code = run_reconcile(output.as_deref());
            std::process::exit(code);
        }
        "preflight" => {
            let output = parse_output_flag(&args[1..]);
            let root = find_workspace_root();
            let report = preflight::run(&root);
            let rendered = report.render();
            write_output(output.as_deref(), &rendered);
            let code = report.exit_code();
            std::process::exit(code);
        }
        other => {
            eprintln!("xtask: unknown subcommand '{}'", other);
            print_usage();
            std::process::exit(EXIT_USAGE);
        }
    }
}

fn parse_output_flag(rest: &[String]) -> Option<String> {
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--output" | "-o" => {
                return rest.get(i + 1).cloned();
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn write_output(path: Option<&str>, rendered: &str) {
    if let Some(p) = path {
        if let Err(e) = std::fs::write(p, rendered) {
            eprintln!("xtask: cannot write {}: {e}", p);
        } else {
            eprintln!("xtask: report written to {}", p);
        }
    }
    print!("{}", rendered);
    let _ = std::io::stdout().flush();
}

/// Walk up from the current directory to find the workspace root.
///
/// The workspace root is the directory whose `Cargo.toml` contains
/// both `[workspace]` and a `members` list. The `xtask` crate's own
/// `Cargo.toml` has `[workspace]` but no `members`, so it is not
/// mistaken for the root.
fn find_workspace_root() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut dir: &Path = &cwd;
    loop {
        let cargo = dir.join("Cargo.toml");
        if cargo.is_file() {
            if let Ok(s) = std::fs::read_to_string(&cargo) {
                if s.contains("[workspace]") && s.contains("members") {
                    return dir.to_path_buf();
                }
            }
        }
        match dir.parent() {
            Some(p) => dir = p,
            None => break,
        }
    }
    cwd
}

fn print_usage() {
    println!("xtask — Milo build tooling");
    println!();
    println!("USAGE:");
    println!("    cargo run -p xtask -- reconcile [--output <path>]");
    println!("    cargo run -p xtask -- preflight [--output <path>]");
    println!();
    println!("COMMANDS:");
    println!("    reconcile    Run `cargo check --workspace --all-targets`");
    println!("                 and print a compact report grouped by file.");
    println!("    preflight    Verify the workspace structure without");
    println!("                 invoking the compiler. Checks that every");
    println!("                 member exists, has a Cargo.toml, and that");
    println!("                 `xtask` is standalone. Also verifies that");
    println!("                 every module in every member's `src/lib.rs`");
    println!("                 resolves to a file.");
    println!();
    println!("OPTIONS:");
    println!("    --output <path>   Also write the report to `<path>`.");
    println!();
    println!("EXIT CODES:");
    println!("    0   no problems");
    println!("    1   problems found (the report is on stdout)");
    println!("    2   usage error");
}

// ============================================================================
// reconcile
// ============================================================================

fn run_reconcile(output_path: Option<&str>) -> i32 {
    let cargo = env!("CARGO");
    let mut cmd = Command::new(cargo);
    cmd.args([
        "check",
        "--workspace",
        "--all-targets",
        "--message-format=json",
        "--quiet",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xtask: cannot spawn `cargo check`: {e}\nCARGO was set to: {cargo}");
            return EXIT_USAGE;
        }
    };

    let stdout = match child.stdout.take() {
        Some(s) => s,
        None => {
            eprintln!("xtask: cargo check has no stdout pipe");
            return EXIT_USAGE;
        }
    };

    let mut report = ReconcileReport::default();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let reader = BufReader::new(stdout);
    for line in reader.lines() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                eprintln!("xtask: read error from cargo: {e}");
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        report.total_diagnostic_lines = report.total_diagnostic_lines.saturating_add(1);
        match parse_diagnostic_line(&line) {
            Some(Some(d)) => {
                let key = format!("{}:{}:{}:{}", d.file, d.line, d.column, d.level);
                if !seen.insert(key) {
                    continue;
                }
                if d.level == "error" {
                    report.add_error(d);
                } else if d.level == "warning" {
                    report.add_warning(d);
                }
            }
            Some(None) => {}
            None => {
                report.total_malformed_lines =
                    report.total_malformed_lines.saturating_add(1);
            }
        }
    }

    if let Err(e) = child.wait() {
        eprintln!("xtask: wait for cargo failed: {e}");
        return EXIT_USAGE;
    }

    let rendered = report.render();
    write_output(output_path, &rendered);
    report.exit_code()
}

fn parse_diagnostic_line(line: &str) -> Option<Option<Diagnostic>> {
    let v: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(_) => return None,
    };
    let reason = v.get("reason").and_then(|r| r.as_str())?;
    if reason != "compiler-message" {
        return Some(None);
    }
    let message = v.get("message")?;
    let level = message
        .get("level")
        .and_then(|l| l.as_str())
        .unwrap_or("unknown")
        .to_string();
    if level != "error" && level != "warning" {
        return Some(None);
    }
    let code = message
        .get("code")
        .and_then(|c| c.get("code"))
        .and_then(|c| c.as_str())
        .map(|s| truncate(s, MAX_CODE_BYTES));
    let text = message
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .to_string();
    let spans = message.get("spans").and_then(|s| s.as_array())?;
    let primary = spans
        .iter()
        .find(|s| {
            s.get("is_primary")
                .and_then(|p| p.as_bool())
                .unwrap_or(false)
        })
        .or_else(|| spans.first())?;
    let file = primary
        .get("file_name")
        .and_then(|f| f.as_str())
        .unwrap_or("<unknown>")
        .to_string();
    let line_start = primary
        .get("line_start")
        .and_then(|l| l.as_u64())
        .unwrap_or(0);
    let column_start = primary
        .get("column_start")
        .and_then(|c| c.as_u64())
        .unwrap_or(0);

    Some(Some(Diagnostic {
        file,
        line: line_start,
        column: column_start,
        level,
        code,
        message: text,
    }))
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max.saturating_sub(1);
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &s[..cut])
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_respects_boundary() {
        let s = "grüß dich";
        let t = truncate(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
        assert!(t.ends_with('…'));
    }

    #[test]
    fn truncate_passthrough() {
        assert_eq!(truncate("hi", 100), "hi");
    }

    #[test]
    fn parse_ignores_non_compiler_message() {
        let line = r#"{"reason":"build-finished","success":false}"#;
        assert!(matches!(parse_diagnostic_line(line), Some(None)));
    }

    #[test]
    fn parse_rejects_malformed_json() {
        assert!(parse_diagnostic_line("not json at all").is_none());
    }

    #[test]
    fn parse_extracts_a_compiler_error() {
        let line = r#"{
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "code": {"code": "E0432", "explanation": null},
                "message": "unresolved import `crate::foo`",
                "spans": [
                    {
                        "file_name": "src/lib.rs",
                        "line_start": 10,
                        "column_start": 5,
                        "is_primary": true
                    }
                ]
            }
        }"#;
        match parse_diagnostic_line(line) {
            Some(Some(d)) => {
                assert_eq!(d.level, "error");
                assert_eq!(d.code.as_deref(), Some("E0432"));
                assert_eq!(d.file, "src/lib.rs");
                assert_eq!(d.line, 10);
                assert_eq!(d.column, 5);
                assert!(d.message.contains("unresolved import"));
            }
            other => panic!("expected Some(Some(_)), got {other:?}"),
        }
    }

    #[test]
    fn parse_ignores_note_level() {
        let line = r#"{
            "reason": "compiler-message",
            "message": {
                "level": "note",
                "message": "a note",
                "spans": [
                    {"file_name": "a", "line_start": 1, "column_start": 1, "is_primary": true}
                ]
            }
        }"#;
        assert!(matches!(parse_diagnostic_line(line), Some(None)));
    }

    #[test]
    fn parse_falls_back_to_first_span_when_none_is_primary() {
        let line = r#"{
            "reason": "compiler-message",
            "message": {
                "level": "error",
                "message": "x",
                "spans": [
                    {"file_name": "a.rs", "line_start": 1, "column_start": 1}
                ]
            }
        }"#;
        match parse_diagnostic_line(line) {
            Some(Some(d)) => assert_eq!(d.file, "a.rs"),
            other => panic!("expected Some(Some(_)), got {other:?}"),
        }
    }

    #[test]
    fn report_groups_by_file() {
        let mut r = ReconcileReport::default();
        for i in 0..3 {
            r.add_error(Diagnostic {
                file: "a.rs".into(),
                line: i,
                column: 1,
                level: "error".into(),
                code: Some("E0432".into()),
                message: "x".into(),
            });
        }
        r.add_error(Diagnostic {
            file: "b.rs".into(),
            line: 1,
            column: 1,
            level: "error".into(),
            code: Some("E0433".into()),
            message: "y".into(),
        });
        assert_eq!(r.total_errors, 4);
        assert_eq!(r.errors.len(), 2);
        assert_eq!(r.errors["a.rs"].len(), 3);
        assert_eq!(r.errors["b.rs"].len(), 1);
    }

    #[test]
    fn report_render_sorts_by_count_descending() {
        let mut r = ReconcileReport::default();
        for _ in 0..2 {
            r.add_error(Diagnostic {
                file: "small.rs".into(),
                line: 1,
                column: 1,
                level: "error".into(),
                code: None,
                message: "x".into(),
            });
        }
        for _ in 0..5 {
            r.add_error(Diagnostic {
                file: "big.rs".into(),
                line: 1,
                column: 1,
                level: "error".into(),
                code: None,
                message: "y".into(),
            });
        }
        let s = r.render();
        let big_pos = s.find("big.rs").expect("big.rs in report");
        let small_pos = s.find("small.rs").expect("small.rs in report");
        assert!(
            big_pos < small_pos,
            "the higher-count file must appear first"
        );
    }

    #[test]
    fn report_exit_code_reflects_errors() {
        let mut r = ReconcileReport::default();
        assert_eq!(r.exit_code(), EXIT_OK);
        r.add_error(Diagnostic {
            file: "a".into(),
            line: 1,
            column: 1,
            level: "error".into(),
            code: None,
            message: "x".into(),
        });
        assert_eq!(r.exit_code(), EXIT_ERRORS);
    }

    #[test]
    fn diagnostic_summary_is_one_line() {
        let d = Diagnostic {
            file: "src/lib.rs".into(),
            line: 10,
            column: 5,
            level: "error".into(),
            code: Some("E0432".into()),
            message: "unresolved import".into(),
        };
        let s = d.summary();
        assert!(!s.contains('\n'));
        assert!(s.contains("E0432"));
        assert!(s.contains("src/lib.rs:10:5"));
    }

    #[test]
    fn find_workspace_root_falls_back_to_cwd() {
        // This test does not assert a specific root; it asserts the
        // function does not panic and returns a path.
        let r = find_workspace_root();
        assert!(r.is_absolute() || r.as_os_str().len() > 0);
    }
}