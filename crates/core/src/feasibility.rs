// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Feasibility preflight — check BEFORE the first edit (Epic C06).
//
// A planner that starts editing without knowing the build system,
// the test runner, or whether the tree is dirty is guessing. This
// module answers those questions from local facts only: manifest
// filenames, git status, file presence. No model calls, no network,
// no subprocesses outside the `git2` library the tree already links.
//
// Scope honesty: this is detection, not verification. A present
// `Cargo.toml` proves a manifest exists, not that `cargo test`
// passes; a discovered `pytest` proves a config file exists, not
// that the suite is green. Proving is the verifier's job.
// A dirty tree is a NOTE, not a blocker: repair loops legitimately
// work on dirty trees ("never mutate without policy" is the
// operator's policy decision, enforced at the ticket layer, not
// here). Only a missing build system blocks.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Synchronous: every check is a fast metadata read.
//   3. All collections bounded; all strings byte-capped.
//   4. Deterministic: fixed table order, sorted outputs.
//   5. Serialization is versioned (`deny_unknown_fields`).

use serde::{Deserialize, Serialize};
use std::path::Path;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version of preflight reports.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum build systems / test runners reported.
pub const MAX_ENTRIES: usize = 16;

/// Maximum blockers / notes reported.
pub const MAX_FINDINGS: usize = 32;

/// Maximum bytes of one finding string.
pub const MAX_FINDING_BYTES: usize = 256;

// ============================================================================
// DETECTION TABLE
// ============================================================================

/// (manifest file, build system label, test runner label).
/// Order is priority: the first match is the primary system.
const BUILD_TABLE: &[(&str, &str, &str)] = &[
    ("Cargo.toml", "cargo", "cargo test"),
    ("package.json", "node", "npm test"),
    ("go.mod", "go", "go test ./..."),
    ("pyproject.toml", "python", "pytest"),
    ("setup.py", "python", "pytest"),
    ("CMakeLists.txt", "cmake", "ctest"),
    ("Makefile", "make", "make test"),
];

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightReport {
    pub schema: u32,
    pub build_systems: Vec<String>,
    pub test_runners: Vec<String>,
    pub in_git_repo: bool,
    /// True when there is no repo (nothing to dirty) or the tree
    /// is clean. A dirty tree is reported, not refused.
    pub clean_tree: bool,
    pub blockers: Vec<String>,
    pub notes: Vec<String>,
}

impl PreflightReport {
    /// True when nothing blocks starting work.
    pub fn ok(&self) -> bool {
        self.blockers.is_empty()
    }

    /// The primary build system (first table match), if any.
    pub fn primary_build_system(&self) -> Option<&str> {
        self.build_systems.first().map(String::as_str)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "preflight: {} ({} blocker(s))\n",
            if self.ok() { "ready" } else { "BLOCKED" },
            self.blockers.len()
        ));
        out.push_str(&format!(
            "  build: {}\n",
            if self.build_systems.is_empty() {
                "none detected".to_string()
            } else {
                self.build_systems.join(", ")
            }
        ));
        out.push_str(&format!(
            "  test: {}\n",
            if self.test_runners.is_empty() {
                "none detected".to_string()
            } else {
                self.test_runners.join(", ")
            }
        ));
        out.push_str(&format!(
            "  git: {}\n",
            if !self.in_git_repo {
                "no repo".to_string()
            } else if self.clean_tree {
                "clean".to_string()
            } else {
                "DIRTY".to_string()
            }
        ));
        for b in self.blockers.iter().take(MAX_FINDINGS) {
            out.push_str(&format!("  BLOCKER: {b}\n"));
        }
        for n in self.notes.iter().take(MAX_FINDINGS) {
            out.push_str(&format!("  note: {n}\n"));
        }
        truncate_string(out, 4096)
    }
}

/// Run the preflight over `root`. Never fails: every problem is a
/// blocker or a note inside the report, never an `Err` — the caller
/// (planner) branches on `report.ok()`, it does not catch.
pub fn preflight(root: &Path) -> PreflightReport {
    let mut build_systems: Vec<String> = Vec::new();
    let mut test_runners: Vec<String> = Vec::new();
    let mut blockers: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    if !root.is_dir() {
        blockers.push(cap(format!(
            "workspace is not a directory: {}",
            root.display()
        )));
        return report(build_systems, test_runners, false, false, blockers, notes);
    }

    for (manifest, build, test) in BUILD_TABLE {
        if root.join(manifest).is_file() {
            push_unique(&mut build_systems, (*build).to_string());
            push_unique(&mut test_runners, (*test).to_string());
        }
    }
    if build_systems.is_empty() {
        blockers.push(cap(
            "no build system detected (no known manifest)".to_string()
        ));
    } else if build_systems.len() > 1 {
        notes.push(cap(format!(
            "multiple build systems: {}; primary is {}",
            build_systems.join(", "),
            build_systems[0]
        )));
    }

    let (in_git_repo, clean_tree) = match crate::git::GitRepo::open(root) {
        Err(e) => {
            notes.push(cap(format!("git open failed: {e:#}")));
            (false, true)
        }
        Ok(None) => {
            notes.push(cap(
                "no git repository; dirty-tree guard does not apply".to_string()
            ));
            (false, true)
        }
        Ok(Some(repo)) => match repo.is_dirty() {
            Err(e) => {
                notes.push(cap(format!("git status unreadable: {e:#}")));
                (true, false)
            }
            Ok(dirty) => {
                if dirty {
                    notes.push(cap(
                        "working tree is DIRTY; mutating it needs operator policy".to_string(),
                    ));
                }
                (true, !dirty)
            }
        },
    };

    report(
        build_systems,
        test_runners,
        in_git_repo,
        clean_tree,
        blockers,
        notes,
    )
}

fn report(
    build_systems: Vec<String>,
    test_runners: Vec<String>,
    in_git_repo: bool,
    clean_tree: bool,
    blockers: Vec<String>,
    notes: Vec<String>,
) -> PreflightReport {
    let mut blockers = blockers;
    let mut notes = notes;
    blockers.truncate(MAX_FINDINGS);
    notes.truncate(MAX_FINDINGS);
    PreflightReport {
        schema: SCHEMA_VERSION,
        build_systems,
        test_runners,
        in_git_repo,
        clean_tree,
        blockers,
        notes,
    }
}

fn push_unique(out: &mut Vec<String>, v: String) {
    if out.len() < MAX_ENTRIES && !out.contains(&v) {
        out.push(v);
    }
}

fn cap(s: String) -> String {
    truncate_string(s, MAX_FINDING_BYTES)
}

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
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

    fn init_repo(dir: &Path) {
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .arg("init")
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "user.email", "test@example.com"])
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "user.name", "Test"])
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "commit.gpgsign", "false"])
            .output();
        std::fs::write(dir.join("README.md"), "hello\n").unwrap();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["add", "."])
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["commit", "-m", "initial"])
            .output();
    }

    #[test]
    fn missing_dir_is_blocker() {
        let r = preflight(Path::new("/definitely/not/here/milo-preflight"));
        assert!(!r.ok());
        assert!(r.blockers.iter().any(|b| b.contains("not a directory")));
    }

    #[test]
    fn empty_dir_has_no_build_system() {
        let dir = tempfile::tempdir().unwrap();
        let r = preflight(dir.path());
        assert!(!r.ok());
        assert!(r.blockers.iter().any(|b| b.contains("no build system")));
        assert!(!r.in_git_repo);
        assert!(r.clean_tree);
    }

    #[test]
    fn cargo_manifest_detected() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\n").unwrap();
        let r = preflight(dir.path());
        assert!(r.ok());
        assert_eq!(r.primary_build_system(), Some("cargo"));
        assert!(r.test_runners.contains(&"cargo test".to_string()));
    }

    #[test]
    fn multiple_systems_noted_with_primary() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\n").unwrap();
        std::fs::write(dir.path().join("package.json"), "{}\n").unwrap();
        let r = preflight(dir.path());
        assert!(r.ok());
        assert_eq!(r.build_systems.len(), 2);
        assert!(r.notes.iter().any(|n| n.contains("multiple build systems")));
    }

    #[test]
    fn clean_repo_is_clean() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\n").unwrap();
        init_repo(dir.path());
        let r = preflight(dir.path());
        assert!(r.in_git_repo);
        assert!(r.clean_tree);
        assert!(r.ok());
    }

    #[test]
    fn dirty_tree_is_note_not_blocker() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\n").unwrap();
        init_repo(dir.path());
        std::fs::write(dir.path().join("uncommitted.txt"), "x\n").unwrap();
        let r = preflight(dir.path());
        assert!(r.in_git_repo);
        assert!(!r.clean_tree);
        assert!(r.ok(), "dirty tree must not block: {}", r.render());
        assert!(r.notes.iter().any(|n| n.contains("DIRTY")));
    }

    #[test]
    fn render_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let r = preflight(dir.path());
        assert!(r.render().len() <= 4096);
    }
}
