//! Load a `.env` file into the process environment.
//!
//! WHY THIS FILE EXISTS
//!
//! `.env.example` opens with:
//!
//! ```text
//! Copy this file to `.env` and fill in real values:
//!
//!     cp .env.example .env
//! ```
//!
//! **Nothing loaded it.** Not the CLI, not the desktop, not the Tauri
//! configuration. Every setting in this product is read with
//! `std::env::var`, and `std::env::var` reads the PROCESS environment. So a
//! user who followed the documented setup exactly got an application that
//! ignored every value they typed - and the one that matters most,
//! `MILO_VIDEO_API_KEY`, is the value that decides whether a film can be
//! rendered at all.
//!
//! `milo video status` on a machine with a correct `.env` said "Provider NOT
//! CONFIGURED" and an empty base URL, which is exactly the symptom.
//!
//! THE RULES
//! ---------
//!
//! * **The process environment wins.** A variable that is already set is
//!   never overwritten, so `MILO_VIDEO_API_KEY=... milo video status` beats
//!   the file and a shell export always beats the file. A file is a
//!   DEFAULT, not an override.
//! * `KEY=VALUE`, `export KEY=VALUE`, `# comment`, blank line.
//! * A value may be quoted; the quotes come off and the contents are used
//!   literally.
//! * **A malformed line is skipped, never fatal.** A typo in a `.env` must
//!   not stop the application from starting - the whole point of the file is
//!   that a human edits it.
//! * It runs ONCE, at startup, before anything reads the environment. The
//!   desktop's crash-report directory is resolved from `MILO_DATA_DIR`, so
//!   the loader has to run before that too.
//!
//! WHAT IT DOES NOT DO
//! -------------------
//!
//! It does not resolve the values, validate them, or interpret them. It moves
//! text from a file into the environment, and every consumer keeps its own
//! rules. `MILO_VIDEO_BASE_URL` still has to be a URL, and the provider still
//! refuses anything it does not recognise.

use std::path::{Path, PathBuf};

/// Load `.env` from the first candidate that exists.
///
/// The candidates, in order:
///
/// 1. `MILO_ENV_FILE` - an explicit path, if the operator sets one.
/// 2. `<current directory>/.env` - how a developer runs it, and how the
///    instructions in `.env.example` read ("copy this file to `.env`").
/// 3. `<directory of the executable>/.env` - a packaged install that ships
///    the file next to the binary.
/// 4. `<directory of the executable>/../.env` - a development build, where
///    the executable is in `target/debug/` and the file is in the repository
///    root.
///
/// Returns the number of variables that were set.
pub fn load() -> usize {
    for candidate in candidates() {
        if !candidate.is_file() {
            continue;
        }
        let n = load_from(&candidate);
        if n > 0 {
            tracing::debug!(path = %candidate.display(), set = n, "loaded .env");
        }
        return n;
    }
    0
}

/// The files that are considered, in order.
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(explicit) = std::env::var("MILO_ENV_FILE") {
        if !explicit.trim().is_empty() {
            out.push(PathBuf::from(explicit));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        out.push(cwd.join(".env"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join(".env"));
            if let Some(parent) = dir.parent() {
                out.push(parent.join(".env"));
            }
        }
    }
    out
}

/// Load one file. Returns the number of variables that were set.
///
/// A variable that is already in the environment is left alone: the process
/// environment wins over the file.
pub fn load_from(path: &Path) -> usize {
    let Ok(text) = std::fs::read_to_string(path) else {
        return 0;
    };
    let mut set = 0usize;
    for line in text.lines() {
        let Some((key, value)) = parse_line(line) else {
            continue;
        };
        // The process environment wins. A file is a default.
        if std::env::var_os(&key).is_some() {
            continue;
        }
        // `set_var` is safe in edition 2021, and this workspace denies
        // `unsafe_code` - so there is no unsafe here to justify.
        //
        // It is not safe to call CONCURRENTLY with a read of the
        // environment, which is why this runs once, at startup, before
        // the worker threads exist. The alternative - a global lock every
        // `env::var` in the codebase would have to take - is a far bigger
        // change to a tree that reads the environment from everywhere.
        std::env::set_var(&key, &value);
        set += 1;
    }
    set
}

/// One `KEY=VALUE` line, or `None` for a line that is not one.
fn parse_line(line: &str) -> Option<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
    let (key, value) = line.split_once('=')?;
    let key = key.trim();
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let value = value.trim();
    // A quoted value is used literally; the quotes come off. An unquoted
    // value may carry a trailing comment only when it is clearly one - a `#`
    // inside a value is far more likely to be part of it.
    let value = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        value
            .get(1..value.len() - 1)
            .unwrap_or_default()
            .to_string()
    } else if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        value
            .get(1..value.len() - 1)
            .unwrap_or_default()
            .to_string()
    } else {
        value.to_string()
    };
    Some((key.to_string(), value))
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn parse(line: &str) -> Option<(String, String)> {
        parse_line(line)
    }

    #[test]
    fn a_plain_assignment_is_parsed() {
        assert_eq!(
            parse("MILO_VIDEO_API_KEY=rk_live_abc"),
            Some(("MILO_VIDEO_API_KEY".into(), "rk_live_abc".into()))
        );
    }

    #[test]
    fn export_and_comments_and_blanks_are_handled() {
        assert_eq!(
            parse("export MILO_VIDEO_TIER=eco"),
            Some(("MILO_VIDEO_TIER".into(), "eco".into()))
        );
        assert!(parse("# a comment").is_none());
        assert!(parse("   ").is_none());
        assert!(parse("no equals sign here").is_none());
    }

    #[test]
    fn quoted_values_keep_their_contents() {
        assert_eq!(
            parse("MILO_VIDEO_BASE_URL=\"https://reapi.ai\""),
            Some(("MILO_VIDEO_BASE_URL".into(), "https://reapi.ai".into()))
        );
        assert_eq!(
            parse("MILO_VIDEO_BASE_URL='https://reapi.ai'"),
            Some(("MILO_VIDEO_BASE_URL".into(), "https://reapi.ai".into()))
        );
    }

    #[test]
    fn a_malformed_key_is_skipped() {
        assert!(parse("=novalue").is_none());
        assert!(parse("WITH-DASH=value").is_none());
    }

    #[test]
    fn the_process_environment_wins_over_the_file() {
        // The rule that makes a file safe to keep in a repository: a value
        // already in the environment is never overwritten.
        //
        // The variable name is this test's own: the process environment is
        // global, and a sibling test that set the same key would decide
        // this one's outcome.
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join(".env");
        std::fs::write(&file, "MILO_STUDIO_SELFTEST_ENV_WINS=from_the_file\n").expect("write");

        let key = "MILO_STUDIO_SELFTEST_ENV_WINS";
        std::env::set_var(key, "from_the_environment");
        let set = load_from(&file);
        assert_eq!(set, 0, "an existing variable must not be overwritten");
        assert_eq!(std::env::var(key).unwrap(), "from_the_environment");
        std::env::remove_var(key);
    }

    #[test]
    fn a_file_sets_what_is_missing() {
        // Own variable names, for the same reason as the test above: the
        // process environment is global.
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join(".env");
        std::fs::write(
            &file,
            "# the video provider\nMILO_STUDIO_SELFTEST_FILE_OTHER=from_the_file\n\nMILO_STUDIO_SELFTEST_FILE_KEY=also\n",
        )
        .expect("write");

        let set = load_from(&file);
        assert_eq!(set, 2, "both keys were set");
        assert_eq!(
            std::env::var("MILO_STUDIO_SELFTEST_FILE_OTHER").unwrap(),
            "from_the_file"
        );
        assert_eq!(
            std::env::var("MILO_STUDIO_SELFTEST_FILE_KEY").unwrap(),
            "also"
        );
        std::env::remove_var("MILO_STUDIO_SELFTEST_FILE_OTHER");
        std::env::remove_var("MILO_STUDIO_SELFTEST_FILE_KEY");
    }
}
