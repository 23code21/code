// VERBATIM extraction of the two pure functions from
// crates/core/src/credit_evidence.rs, so the security-critical path
// containment can be proven without the rest of the workspace.

use std::path::{Component, Path, PathBuf};

const MAX_STEM_BYTES: usize = 64;

pub fn evidence_file_stem(run_id: &str) -> String {
    let mut out = String::with_capacity(run_id.len().min(MAX_STEM_BYTES));
    for ch in run_id.chars() {
        if out.len() >= MAX_STEM_BYTES {
            break;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return "run".to_string();
    }
    trimmed.to_string()
}


/// Resolve an artifact path against the bundle, refusing to escape it.
///
/// Returns the REASON as a `String` rather than an `anyhow::Error`: the
/// only caller renders it straight into an [`ArtifactFailure`], and a
/// plain message keeps that a format rather than a re-wrapping.
fn resolve_within(dir: &Path, recorded: &str) -> std::result::Result<PathBuf, String> {
    let candidate = Path::new(recorded);
    // Lexical rejection first. This is the check that does the real
    // work and it never depends on the filesystem: an absolute path, a
    // drive prefix, a root, or a `..` component is refused on sight.
    if candidate.is_absolute() {
        return Err(format!("path is absolute: {recorded}"));
    }
    for component in candidate.components() {
        match component {
            std::path::Component::ParentDir => {
                return Err(format!("path escapes the bundle: {recorded}"))
            }
            std::path::Component::Prefix(_) | std::path::Component::RootDir => {
                return Err(format!("path is not relative: {recorded}"))
            }
            _ => {}
        }
    }

    let joined = dir.join(candidate);

    // Symlink escape check, which DOES need the filesystem and so is
    // best-effort by nature. It runs only when the target exists; if it
    // does not, the caller will fail on the read with a better message,
    // and refusing here would reject a perfectly ordinary path whose
    // intermediate directory has not been created yet.
    if joined.exists() {
        let root = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        let real = joined
            .canonicalize()
            .map_err(|e| format!("cannot resolve {}: {e}", joined.display()))?;
        if !real.starts_with(&root) {
            return Err(format!("path escapes the bundle: {recorded}"));
        }
    }
    Ok(joined)
}


// ---- the tests, also lifted from the same file -------------------#[test]
fn an_ordinary_artifact_path_is_accepted() {
    let dir = std::env::temp_dir().join("harness-bundle");
    std::fs::create_dir_all(&dir).expect("dir");
    assert!(resolve_within(&dir, "cli-1-credit_settlement.json").is_ok());
    assert!(resolve_within(&dir, "sub/dir/file.json").is_ok());
}

#[test]
fn a_traversal_run_id_cannot_escape_the_bundle_directory() {
    for hostile in [
        "../../etc/passwd",
        "..\\..\\windows\\system32",
        "a/b/c",
        "....//....//x",
        "..%2f..%2fetc",
    ] {
        let stem = evidence_file_stem(hostile);
        assert!(
            !stem.contains('/') && !stem.contains('\\'),
            "{hostile} produced a path-bearing stem: {stem}"
        );
        assert!(!stem.is_empty());
        assert_ne!(stem, "..");
        assert_ne!(stem, ".");
    }
}

#[test]
fn a_degenerate_run_id_still_yields_a_usable_name() {
    for degenerate in ["", "   ", "..", ".", "///", "\u{0}", "-_-"] {
        let stem = evidence_file_stem(degenerate);
        assert!(!stem.is_empty());
        assert_ne!(stem, "..");
        assert_ne!(stem, ".");
        assert!(!stem.contains('/'));
    }
}

#[test]
fn an_ordinary_run_id_is_left_readable() {
    assert_eq!(evidence_file_stem("cli-12345-1700000000"), "cli-12345-1700000000");
    let long = "r".repeat(500);
    assert_eq!(evidence_file_stem(&long).len(), MAX_STEM_BYTES);
}

#[test]
fn a_parent_component_is_refused_outright() {
    let dir = std::env::temp_dir().join("harness-bundle2");
    std::fs::create_dir_all(&dir).expect("dir");
    assert!(resolve_within(&dir, "../secret").is_err());
    assert!(resolve_within(&dir, "a/../../secret").is_err());
    assert!(resolve_within(&dir, "..").is_err());
    assert!(resolve_within(&dir, "a/..").is_err());
}

#[test]
fn an_absolute_artifact_path_is_refused() {
    let dir = std::env::temp_dir().join("harness-bundle3");
    std::fs::create_dir_all(&dir).expect("dir");
    assert!(resolve_within(&dir, "/etc/passwd").is_err());
    assert!(resolve_within(&dir, "C:/Windows/system32").is_err());
    assert!(resolve_within(&dir, r"C:\Windows\system32").is_err());
    assert!(resolve_within(&dir, "\\\\server\\share\\x").is_err());
}

#[test]
fn a_dot_prefixed_relative_path_stays_inside_and_is_allowed() {
    // . is not a traversal. A path that stays inside the bundle must
    // not be refused, or a legitimate ./x.json would fail closed on a
    // technicality.
    let dir = std::env::temp_dir().join("harness-bundle4");
    std::fs::create_dir_all(&dir).expect("dir");
    assert!(resolve_within(&dir, "./file.json").is_ok());
    assert!(resolve_within(&dir, "a/./b.json").is_ok());
}

#[test]
fn a_planted_file_outside_the_bundle_is_unreachable() {
    // The attack the guard exists for: a chain naming a file that lives
    // outside the bundle.
    let base = std::env::temp_dir().join("harness-outside");
    let bundle = base.join("bundle");
    std::fs::create_dir_all(&bundle).expect("dirs");
    std::fs::write(base.join("secret.txt"), b"not yours").expect("plant");

    assert!(
        resolve_within(&bundle, "../secret.txt").is_err(),
        "a chain must not be able to name a file outside the bundle"
    );
    assert!(
        resolve_within(&bundle, "secret.txt").is_ok(),
        "the same name INSIDE the bundle is legitimate"
    );
    let _ = std::fs::remove_dir_all(&base);
}

