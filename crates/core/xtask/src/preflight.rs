//! Preflight: verify the workspace structure without invoking the
//! compiler.
//!
//! The subcommand answers six questions before `cargo check` runs:
//!
//!   1. Does the root `Cargo.toml` exist and declare a workspace?
//!   2. Is the `members` list non-empty?
//!   3. Does every member directory exist?
//!   4. Does every member have its own `Cargo.toml`?
//!   5. Is `xtask` correctly NOT a member (it must be standalone)?
//!   6. Does every `pub mod X;` and `mod X;` in a member's
//!      `src/lib.rs` resolve to a file (`X.rs` or `X/mod.rs`)?
//!
//! Check 6 is the highest-signal check. A module declaration without
//! a file is exactly the class of error that `cargo check` reports as
//! `E0583`, and every other error in the file is then moot. Catching
//! it before the compiler runs lets the operator fix the file set
//! first.
//!
//! The tool is a heuristic: it reads source as text, not as a
//! token stream. A module declaration that spans multiple lines, or
//! one that a macro generates, will not be found. The heuristic errs
//! on the side of *missing* a declaration, never on the side of
//! reporting a false positive.
//!
//! Contract:
//!
//!   1. No `unsafe`, no `panic!`, no `unwrap`.
//!   2. Reads only `Cargo.toml` and `src/lib.rs` files. Never reads
//!      any other file.
//!   3. Bounded. Every list is capped at a declared constant.
//!   4. Deterministic. Two runs against the same tree produce
//!      byte-identical output.
//!   5. The report never claims to be authoritative. It is a
//!      preflight, not a substitute for `cargo check`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

// ============================================================================
// Constants
// ============================================================================

/// Maximum number of members the parser will read. Above this, the
/// workspace manifest is almost certainly wrong.
pub const MAX_MEMBERS: usize = 256;

/// Maximum number of module declarations per `lib.rs`.
pub const MAX_MODULE_DECLS: usize = 4_096;

/// Maximum number of problems the report will retain.
pub const MAX_PROBLEMS: usize = 128;

/// Maximum number of warnings the report will retain.
pub const MAX_WARNINGS: usize = 128;

/// The name of the standalone tooling crate. Must not be a member.
pub const XTASK_DIR: &str = "xtask";

// ============================================================================
// Report types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    fn tag(&self) -> &'static str {
        match self {
            CheckStatus::Ok => "OK",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreflightCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct PreflightReport {
    pub checks: Vec<PreflightCheck>,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
}

impl PreflightReport {
    pub fn new() -> Self {
        Self::default()
    }

    fn add_check(
        &mut self,
        name: impl Into<String>,
        status: CheckStatus,
        detail: impl Into<String>,
    ) {
        self.checks.push(PreflightCheck {
            name: name.into(),
            status,
            detail: detail.into(),
        });
    }

    fn add_problem(&mut self, msg: impl Into<String>) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(msg.into());
        }
    }

    fn add_warning(&mut self, msg: impl Into<String>) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(msg.into());
        }
    }

    pub fn exit_code(&self) -> i32 {
        if self.problems.is_empty() {
            0
        } else {
            1
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(4 * 1024);
        out.push_str("# milo preflight report\n\n");
        let ok = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Ok)
            .count();
        let warn = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count();
        let fail = self
            .checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count();
        out.push_str(&format!(
            "- Checks: **{}** ({} ok, {} warn, {} fail)\n",
            self.checks.len(),
            ok,
            warn,
            fail,
        ));
        out.push_str(&format!("- Problems: **{}**\n", self.problems.len()));
        out.push_str(&format!("- Warnings: **{}**\n\n", self.warnings.len()));

        out.push_str("## Checks\n\n");
        for c in &self.checks {
            out.push_str(&format!(
                "- **{}** `{}` — {}\n",
                c.status.tag(),
                c.name,
                c.detail
            ));
        }
        out.push('\n');

        if !self.problems.is_empty() {
            out.push_str("## Problems\n\n");
            for p in &self.problems {
                out.push_str(&format!("- {p}\n"));
            }
            out.push('\n');
        }

        if !self.warnings.is_empty() {
            out.push_str("## Warnings\n\n");
            for w in &self.warnings {
                out.push_str(&format!("- {w}\n"));
            }
            out.push('\n');
        }

        out.push_str("---\n\n");
        out.push_str(
            "Preflight is a heuristic check on the workspace structure. \
             It does not replace `cargo check`.\n",
        );
        out
    }
}

// ============================================================================
// Entry point
// ============================================================================

/// Run every preflight check against the workspace rooted at `root`.
pub fn run(root: &Path) -> PreflightReport {
    let mut report = PreflightReport::new();

    // ----- Check 1: root Cargo.toml -----
    let root_cargo = root.join("Cargo.toml");
    if !root_cargo.is_file() {
        report.add_problem(format!(
            "root Cargo.toml is missing: {}",
            root_cargo.display()
        ));
        report.add_check("root Cargo.toml", CheckStatus::Fail, "missing");
        return report;
    }
    let contents = match fs::read_to_string(&root_cargo) {
        Ok(c) => c,
        Err(e) => {
            report.add_problem(format!("cannot read {}: {e}", root_cargo.display()));
            report.add_check("root Cargo.toml", CheckStatus::Fail, format!("read: {e}"));
            return report;
        }
    };
    if !contents.contains("[workspace]") {
        report.add_problem("root Cargo.toml has no [workspace] section".into());
        report.add_check("root Cargo.toml", CheckStatus::Fail, "no [workspace]");
        return report;
    }
    report.add_check(
        "root Cargo.toml",
        CheckStatus::Ok,
        root_cargo.display().to_string(),
    );

    // ----- Check 2: members list -----
    let members = parse_members(&contents);
    if members.is_empty() {
        report.add_problem("workspace `members` list is empty".into());
        report.add_check("workspace members", CheckStatus::Fail, "empty");
        return report;
    }
    report.add_check(
        "workspace members",
        CheckStatus::Ok,
        format!("{} member(s)", members.len()),
    );

    // ----- Check 3 & 4: each member exists and has a Cargo.toml -----
    for m in &members {
        let m_dir: PathBuf = root.join(m);
        let m_cargo = m_dir.join("Cargo.toml");
        if !m_dir.is_dir() {
            report.add_problem(format!("member directory does not exist: {m}"));
            report.add_check(&format!("member `{m}`"), CheckStatus::Fail, "missing dir");
            continue;
        }
        if !m_cargo.is_file() {
            report.add_problem(format!("member has no Cargo.toml: {m}"));
            report.add_check(&format!("member `{m}`"), CheckStatus::Fail, "no Cargo.toml");
            continue;
        }
        report.add_check(&format!("member `{m}`"), CheckStatus::Ok, "present");
    }

    // ----- Check 5: xtask is NOT a member -----
    if members.iter().any(|m| m == XTASK_DIR) {
        report.add_problem(format!(
            "`{XTASK_DIR}` must NOT be a workspace member; \
             it has its own [workspace] table and must build standalone"
        ));
        report.add_check(
            "xtask standalone",
            CheckStatus::Fail,
            "xtask is a member",
        );
    } else {
        report.add_check("xtask standalone", CheckStatus::Ok, "not a member");
    }

    // ----- Check 6: each member's lib.rs module declarations -----
    for m in &members {
        let lib = root.join(m).join("src").join("lib.rs");
        if !lib.is_file() {
            // A binary-only member (like the CLI) has no lib.rs. That
            // is fine.
            continue;
        }
        let src_dir = match lib.parent() {
            Some(d) => d.to_path_buf(),
            None => continue,
        };
        let decls = parse_module_declarations(&lib);
        if decls.len() > MAX_MODULE_DECLS {
            report.add_warning(format!(
                "{m}::lib declares more than {MAX_MODULE_DECLS} modules"
            ));
        }
        let mut missing: Vec<String> = Vec::new();
        for name in &decls {
            let direct = src_dir.join(format!("{name}.rs"));
            let folder = src_dir.join(name).join("mod.rs");
            if !direct.is_file() && !folder.is_file() {
                missing.push(name.clone());
            }
        }
        if missing.is_empty() {
            report.add_check(
                &format!("{m}::lib modules"),
                CheckStatus::Ok,
                format!("{} declaration(s) resolve", decls.len()),
            );
        } else {
            report.add_problem(format!(
                "{m}::lib has {} module declaration(s) with no file: {}",
                missing.len(),
                missing
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            let sample = missing
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            report.add_check(
                &format!("{m}::lib modules"),
                CheckStatus::Fail,
                format!("{} missing file(s): {sample}", missing.len()),
            );
        }
    }

    report
}

// ============================================================================
// Parsing: workspace members
// ============================================================================

/// Extract the `members` list from a `Cargo.toml`.
///
/// The parser handles both the one-line form
/// `members = ["a", "b"]` and the multi-line form:
///
/// ```toml
/// members = [
///     "a",
///     "b",
/// ]
/// ```
///
/// The parser is deliberately not a full TOML parser. It reads only
/// the workspace members list, which has a fixed, simple shape. A
/// member that appears inside a string literal (e.g. in a comment)
/// could confuse it; the shape of the file makes that unlikely.
pub fn parse_members(toml: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_workspace = false;
    let mut in_members = false;
    let mut pending: String = String::new();

    for line in toml.lines() {
        let trimmed = line.trim();

        // A section header ends the previous section.
        if trimmed.starts_with('[') {
            if trimmed == "[workspace]" {
                in_workspace = true;
                in_members = false;
                pending.clear();
            } else {
                in_workspace = false;
                in_members = false;
                pending.clear();
            }
            continue;
        }

        if !in_workspace {
            continue;
        }

        // Inside `[workspace]`, look for the `members` key.
        if !in_members {
            // A `members = ...` line starts the list. A `members`
            // line that continues on the next line (a bare
            // `members` followed by `[` on the next line) is not
            // valid TOML, so we do not handle it.
            if let Some(rest) = trimmed.strip_prefix("members") {
                let rest = rest.trim_start();
                let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
                in_members = true;
                pending.push_str(rest);
                pending.push(' ');
                if rest.contains(']') {
                    // Whole list on one line.
                    extract_quoted(&pending, &mut out);
                    in_members = false;
                    pending.clear();
                }
                continue;
            }
        } else {
            // Mid-list: append this line and check for the closer.
            pending.push_str(trimmed);
            pending.push(' ');
            if trimmed.contains(']') {
                extract_quoted(&pending, &mut out);
                in_members = false;
                pending.clear();
            }
        }
    }

    out.truncate(MAX_MEMBERS);
    out
}

/// Extract every double-quoted string from `s` and push it to `out`.
fn extract_quoted(s: &str, out: &mut Vec<String>) {
    let mut rest = s;
    while let Some(start) = rest.find('"') {
        rest = &rest[start + 1..];
        match rest.find('"') {
            Some(end) => {
                let v = &rest[..end];
                if !v.is_empty() && !out.iter().any(|x| x == v) {
                    out.push(v.to_string());
                }
                rest = &rest[end + 1..];
            }
            None => break,
        }
    }
}

// ============================================================================
// Parsing: module declarations
// ============================================================================

/// Extract every `pub mod X;` and `mod X;` from a `lib.rs`.
///
/// The parser is line-oriented. It skips a line that begins with
/// `//`. It reads the identifier after `pub mod ` or `mod ` up to the
/// next `;`. It accepts identifiers composed of ASCII alphanumerics
/// and underscores. Anything else is skipped.
///
/// The parser does not track `#[cfg]` attributes, `macro_rules!`
/// expansions, or multi-line module declarations. A declaration the
/// parser misses is a declaration the preflight does not check; the
/// compiler still catches it.
pub fn parse_module_declarations(lib: &Path) -> Vec<String> {
    let contents = match fs::read_to_string(lib) {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };
    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let rest = match trimmed
            .strip_prefix("pub mod ")
            .or_else(|| trimmed.strip_prefix("mod "))
        {
            Some(r) => r,
            None => continue,
        };
        let end = match rest.find(';') {
            Some(e) => e,
            None => continue,
        };
        let name = rest[..end].trim();
        if name.is_empty() {
            continue;
        }
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        if !name.chars().next().map(|c| c.is_ascii_alphabetic() || c == '_').unwrap_or(false) {
            continue;
        }
        if seen.insert(name.to_string()) {
            out.push(name.to_string());
            if out.len() >= MAX_MODULE_DECLS {
                break;
            }
        }
    }

    out
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------------------------------------------------------
    // Members parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_members_one_line() {
        let toml = r#"
[workspace]
members = ["crates/core", "crates/cli"]
"#;
        let m = parse_members(toml);
        assert_eq!(m, vec!["crates/core", "crates/cli"]);
    }

    #[test]
    fn parse_members_multi_line() {
        let toml = r#"
[workspace]
members = [
    "crates/core",
    "crates/cli",
    "apps/desktop/src-tauri",
]
"#;
        let m = parse_members(toml);
        assert_eq!(
            m,
            vec!["crates/core", "crates/cli", "apps/desktop/src-tauri"]
        );
    }

    #[test]
    fn parse_members_ignores_other_sections() {
        let toml = r#"
[workspace]
members = ["a"]

[workspace.dependencies]
tokio = "1"
"#;
        let m = parse_members(toml);
        assert_eq!(m, vec!["a"]);
    }

    #[test]
    fn parse_members_deduplicates() {
        let toml = r#"
[workspace]
members = ["a", "a", "b"]
"#;
        let m = parse_members(toml);
        assert_eq!(m, vec!["a", "b"]);
    }

    #[test]
    fn parse_members_empty_when_no_workspace() {
        let toml = r#"
[package]
name = "x"
"#;
        assert!(parse_members(toml).is_empty());
    }

    #[test]
    fn parse_members_empty_list() {
        let toml = r#"
[workspace]
members = []
"#;
        assert!(parse_members(toml).is_empty());
    }

    // ---------------------------------------------------------------
    // Module declarations parsing
    // ---------------------------------------------------------------

    fn write_temp(tag: &str, content: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let p = std::env::temp_dir().join(format!(
            "milo-preflight-{tag}-{}-{nanos}.rs",
            std::process::id()
        ));
        fs::write(&p, content).expect("write temp file");
        p
    }

    #[test]
    fn parse_module_declarations_basic() {
        let p = write_temp("basic", "pub mod foo;\nmod bar;\n");
        let d = parse_module_declarations(&p);
        assert_eq!(d, vec!["foo", "bar"]);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn parse_module_declarations_ignores_comments() {
        let p = write_temp("comments", "// pub mod hidden;\npub mod visible;\n");
        let d = parse_module_declarations(&p);
        assert_eq!(d, vec!["visible"]);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn parse_module_declarations_deduplicates() {
        let p = write_temp("dups", "pub mod x;\npub mod x;\n");
        let d = parse_module_declarations(&p);
        assert_eq!(d, vec!["x"]);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn parse_module_declarations_rejects_odd_names() {
        let p = write_temp(
            "odd",
            "pub mod ok_name;\npub mod with-hyphen;\npub mod with space;\n",
        );
        let d = parse_module_declarations(&p);
        assert_eq!(d, vec!["ok_name"]);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn parse_module_declarations_missing_file_returns_empty() {
        let p = std::env::temp_dir().join("definitely-not-here-milo-preflight.rs");
        assert!(parse_module_declarations(&p).is_empty());
    }

    // ---------------------------------------------------------------
    // End-to-end preflight on a temporary workspace
    // ---------------------------------------------------------------

    fn make_workspace(
        tag: &str,
        root_cargo: &str,
        members: &[(&str, &str)],
    ) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "milo-preflight-ws-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).expect("mkdir root");
        fs::write(root.join("Cargo.toml"), root_cargo).expect("write root cargo");
        for (path, cargo) in members {
            let m_dir = root.join(path);
            fs::create_dir_all(m_dir.join("src")).expect("mkdir member src");
            fs::write(m_dir.join("Cargo.toml"), cargo).expect("write member cargo");
        }
        root
    }

    #[test]
    fn preflight_passes_on_a_minimal_workspace() {
        let root = make_workspace(
            "ok",
            "[workspace]\nmembers = [\"crates/core\"]\n",
            &[("crates/core", "[package]\nname = \"c\"\n")],
        );
        // Add a lib.rs with a module declaration that resolves.
        let lib = root.join("crates/core/src/lib.rs");
        fs::write(&lib, "pub mod foo;\n").unwrap();
        fs::write(root.join("crates/core/src/foo.rs"), "").unwrap();

        let report = run(&root);
        assert_eq!(report.exit_code(), 0, "{}", report.render());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn preflight_fails_when_a_member_is_missing() {
        let root = make_workspace(
            "missing",
            "[workspace]\nmembers = [\"crates/core\", \"crates/missing\"]\n",
            &[("crates/core", "[package]\nname = \"c\"\n")],
        );
        let report = run(&root);
        assert_eq!(report.exit_code(), 1);
        assert!(report
            .problems
            .iter()
            .any(|p| p.contains("crates/missing")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn preflight_fails_when_a_module_has_no_file() {
        let root = make_workspace(
            "missingmod",
            "[workspace]\nmembers = [\"crates/core\"]\n",
            &[("crates/core", "[package]\nname = \"c\"\n")],
        );
        let lib = root.join("crates/core/src/lib.rs");
        fs::write(&lib, "pub mod foo;\npub mod bar;\n").unwrap();
        // Only `foo.rs` exists.
        fs::write(root.join("crates/core/src/foo.rs"), "").unwrap();

        let report = run(&root);
        assert_eq!(report.exit_code(), 1);
        assert!(report
            .problems
            .iter()
            .any(|p| p.contains("bar") && p.contains("no file")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn preflight_fails_when_xtask_is_a_member() {
        let root = make_workspace(
            "xtask-member",
            "[workspace]\nmembers = [\"xtask\"]\n",
            &[("xtask", "[package]\nname = \"xtask\"\n")],
        );
        let report = run(&root);
        assert_eq!(report.exit_code(), 1);
        assert!(report
            .problems
            .iter()
            .any(|p| p.contains("must NOT be a workspace member")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn preflight_accepts_folder_modules() {
        let root = make_workspace(
            "folder",
            "[workspace]\nmembers = [\"crates/core\"]\n",
            &[("crates/core", "[package]\nname = \"c\"\n")],
        );
        let lib = root.join("crates/core/src/lib.rs");
        fs::write(&lib, "pub mod nested;\n").unwrap();
        // A folder module: `nested/mod.rs`.
        fs::create_dir_all(root.join("crates/core/src/nested")).unwrap();
        fs::write(root.join("crates/core/src/nested/mod.rs"), "").unwrap();

        let report = run(&root);
        assert_eq!(report.exit_code(), 0, "{}", report.render());
        let _ = fs::remove_dir_all(&root);
    }

    // ---------------------------------------------------------------
    // Render
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_essentials() {
        let report = PreflightReport {
            checks: vec![PreflightCheck {
                name: "root Cargo.toml".into(),
                status: CheckStatus::Ok,
                detail: "present".into(),
            }],
            problems: vec![],
            warnings: vec![],
        };
        let s = report.render();
        assert!(s.contains("# milo preflight report"));
        assert!(s.contains("Checks:"));
        assert!(s.contains("`root Cargo.toml`"));
    }
}