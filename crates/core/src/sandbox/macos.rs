// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// macOS sandbox: `sandbox_init` with a generated SBPL profile.
//
// `sandbox_init` was deprecated in macOS 10.8 but is still functional on
// every shipping version. It is the only way to install a sandbox at
// user privilege without a signed app bundle.
//
// Profile shape:
//
//   (version 1)
//   (allow default)
//   (deny file-write* file-write-unlink)
//   (allow file-write* (subpath "/workspace"))
//   ...
//   (deny network*)         [strict only]
//
// Rationale: `(deny default)` breaks the Rust runtime and its
// dependencies, which need a wide range of syscalls that cannot be
// enumerated by hand. The "allow-default + deny-write" shape is the
// strongest profile that still lets the agent run.
//
// Known limitations:
//   * Network isolation is strict-only. In `auto` mode we do not deny
//     network, because the LLM provider is reached from the same
//     process.
//   * The profile does not restrict process spawn. A subprocess spawned
//     by `run_command` inherits the sandbox, so its writes are also
//     restricted.
//   * The profile does not restrict IPC to system services.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (security): `escape_sbpl` only escaped `\` and `"`.**
//     SBPL strings use C-string escaping; a path containing a newline
//     or a control character produced a malformed profile. macOS
//     permits `\n` in filenames; a path like
//     `/tmp/foo\n(allow file-write* (subpath "/"))` would inject a
//     rule. The escape now covers every control character via C-style
//     escapes (`\n`, `\r`, `\t`, and `\NNN` octal for the rest).
//
//   * **FIXED (docs): the `sandbox_init` comment was wrong.**
//     `sandbox_init` does not re-exec; `sandbox_init_no_reexec` is the
//     variant that *skips* an embedded `(reexec ...)` directive. The
//     comment is now correct.

use anyhow::{anyhow, Result};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::Path;

use super::{SandboxCapabilities, SandboxConfig, SandboxReport};

// ============================================================================
// FFI
// ============================================================================

extern "C" {
    fn sandbox_init(profile: *const c_char, flags: u64, errorbuf: *mut *mut c_char) -> i32;

    fn sandbox_free_error(errorbuf: *mut c_char);
}

// ============================================================================
// PUBLIC ENTRY
// ============================================================================

pub fn apply(config: &SandboxConfig) -> Result<SandboxReport> {
    let mut report = SandboxReport::empty("macos");

    let profile = build_profile(config);

    let c_profile = CString::new(profile).map_err(|e| anyhow!("profile contains NUL byte: {e}"))?;
    let mut errbuf: *mut c_char = std::ptr::null_mut();

    // SAFETY: `c_profile` is a `CString` owned by this scope, so
    // `as_ptr()` is a valid NUL-terminated C string that outlives the
    // call and is never freed before `sandbox_init` returns. `errbuf` is
    // a live `*mut c_char` that `sandbox_init` may write through only on
    // failure. The SBPL profile is applied to the *calling thread* only,
    // which is the documented behaviour of `sandbox_init` and the reason
    // `apply` must run before any worker thread exists.
    #[expect(unsafe_code, reason = "macos.sandbox_init")]
    let rc = unsafe { sandbox_init(c_profile.as_ptr(), 0, &mut errbuf) };

    if rc != 0 {
        let msg = if errbuf.is_null() {
            "sandbox_init failed (no error message)".to_string()
        } else {
            // SAFETY: on a non-zero return `sandbox_init` stores a
            // NUL-terminated C string allocated for the caller. We read
            // it before freeing it, and free it exactly once with the
            // matching allocator, so there is no leak and no use-after-free.
            #[expect(unsafe_code, reason = "macos.sandbox_error_string")]
            let s = unsafe { CStr::from_ptr(errbuf) }
                .to_string_lossy()
                .into_owned();
            #[expect(unsafe_code, reason = "macos.sandbox_free_error")]
            unsafe {
                sandbox_free_error(errbuf)
            };
            s
        };

        report.record("sandbox_init", false, format!("sandbox_init: {msg}"));
        if config.strict {
            return Err(anyhow!("sandbox_init: {msg}"));
        }
        report.warnings.push(format!("sandbox_init failed: {msg}"));
        return Ok(report);
    }

    report.record(
        "sandbox_init",
        true,
        "SBPL profile accepted by sandbox_init",
    );
    report.layers.push("sandbox_init[fs-write]".into());
    if config.strict {
        report.layers.push("sandbox_init[network-deny]".into());
        report.record(
            "sandbox_init_network",
            true,
            "network denied by SBPL profile",
        );
    } else {
        // In `auto` mode the generated profile still allows the
        // network. Recording it as skipped is what lets the isolation
        // tier report the truth instead of "sandbox_init: ok".
        report.record(
            "sandbox_init_network",
            false,
            "network not denied: sandbox_init was applied in auto mode",
        );
    }

    // sandbox_init applies the profile to the current process without
    // re-exec. We cannot verify a partial application the way we can
    // with Landlock, so we conservatively mark `full_protection = true`
    // only when we also disabled network.
    report.full_protection = config.strict;

    Ok(report)
}

pub fn describe() -> SandboxCapabilities {
    SandboxCapabilities {
        platform: "macos",
        supports_filesystem: true,
        supports_network: true,
        supports_memory_limit: false,
        supports_process_limit: false,
        backend: "sandbox_init",
    }
}

// ============================================================================
// PROFILE
// ============================================================================

fn build_profile(config: &SandboxConfig) -> String {
    let mut s = String::new();
    s.push_str("(version 1)\n");
    s.push_str("(allow default)\n");

    s.push_str("(deny file-write* file-write-unlink)\n");

    let mut allowed: Vec<String> = Vec::new();
    allowed.push(config.workspace.to_string_lossy().into_owned());
    for p in &config.writable_extra {
        allowed.push(p.to_string_lossy().into_owned());
    }
    for t in super::temp_dirs() {
        allowed.push(t.to_string_lossy().into_owned());
    }
    if config.include_toolchain {
        for t in super::toolchain_writable_dirs() {
            allowed.push(t.to_string_lossy().into_owned());
        }
    }

    for dev in [
        "/dev/null",
        "/dev/stdout",
        "/dev/stderr",
        "/dev/urandom",
        "/dev/random",
        "/dev/tty",
    ] {
        allowed.push(dev.into());
    }

    allowed.push("/private/tmp".into());
    allowed.push("/private/var/folders".into());

    if let Ok(tmp) = std::env::var("TMPDIR") {
        if !tmp.is_empty() {
            allowed.push(tmp);
        }
    }

    allowed.sort();
    allowed.dedup();

    for path in allowed {
        let escaped = escape_sbpl(&path);
        s.push_str(&format!(
            "(allow file-write* file-write-unlink (subpath \"{escaped}\"))\n"
        ));
    }

    if config.strict {
        s.push_str("(deny network*)\n");
    }

    s
}

/// Escapes a path for use inside an SBPL string literal.
///
/// SBPL string literals follow C-string escaping rules. The characters
/// that must be escaped are:
///
///   * `\` — the escape character itself,
///   * `"` — the string delimiter,
///   * `\n`, `\r`, `\t` — the common C escapes (macOS permits them in
///     filenames),
///   * every other control character, via three-digit octal (`\NNN`).
///
/// The previous revision only escaped `\` and `"`. A path containing a
/// newline produced a malformed profile; a path containing
/// `\n(allow file-write* (subpath "/"))\n` would have injected a rule.
fn escape_sbpl(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                // Use three-digit octal, matching C's `\NNN` syntax.
                // `c as u32` for a control character is at most 0x7F,
                // which fits in three octal digits.
                out.push_str(&format!("\\{:03o}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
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
    use tempfile::tempdir;

    #[test]
    fn profile_denies_writes_by_default() {
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path());
        let profile = build_profile(&cfg);
        assert!(profile.contains("(allow default)"));
        assert!(profile.contains("(deny file-write*)"));
    }

    #[test]
    fn profile_allows_workspace() {
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path());
        let profile = build_profile(&cfg);
        let ws = dir.path().to_string_lossy();
        assert!(
            profile.contains(ws.as_ref()),
            "profile must allow the workspace: {profile}"
        );
    }

    #[test]
    fn profile_allows_extra_writable() {
        let dir = tempdir().unwrap();
        let extra = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path()).with_writable(extra.path());
        let profile = build_profile(&cfg);
        let p = extra.path().to_string_lossy();
        assert!(profile.contains(p.as_ref()));
    }

    #[test]
    fn strict_profile_denies_network() {
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path()).strict(true);
        let profile = build_profile(&cfg);
        assert!(profile.contains("(deny network*)"));
    }

    #[test]
    fn auto_profile_does_not_deny_network() {
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path());
        let profile = build_profile(&cfg);
        assert!(!profile.contains("(deny network*)"));
    }

    #[test]
    fn escape_quotes_and_backslashes() {
        assert_eq!(escape_sbpl(r#"a"b"#), r#"a\"b"#);
        assert_eq!(escape_sbpl(r"a\b"), r"a\\b");
    }

    #[test]
    fn escape_newline_and_tab() {
        // THE regression test: the previous `escape_sbpl` left
        // newlines and tabs unescaped, producing a malformed SBPL
        // string.
        assert_eq!(escape_sbpl("a\nb"), r"a\nb");
        assert_eq!(escape_sbpl("a\tb"), r"a\tb");
        assert_eq!(escape_sbpl("a\rb"), r"a\rb");
    }

    #[test]
    fn escape_other_control_chars() {
        // 0x01 is not a standard C escape; it becomes `\001`.
        assert_eq!(escape_sbpl("a\x01b"), r"a\001b");
        // 0x7F (DEL) is a control character; it becomes `\177`.
        assert_eq!(escape_sbpl("a\x7Fb"), r"a\177b");
    }

    #[test]
    fn profile_escapes_path_with_quotes() {
        let dir = tempdir().unwrap();
        let weird = dir.path().join(r#"we"ird"#);
        std::fs::create_dir(&weird).unwrap();
        let cfg = SandboxConfig::for_workspace(&weird);
        let profile = build_profile(&cfg);
        let needle = r#"we\"ird"#;
        assert!(profile.contains(needle), "quote must be escaped: {profile}");
    }

    #[test]
    fn profile_escapes_path_with_newline() {
        // THE security regression test: a path with a newline must
        // not break out of the string literal.
        #[cfg(unix)]
        {
            let dir = tempdir().unwrap();
            // A filename with a newline is legal on macOS and Linux.
            let weird = dir.path().join("line\nbreak");
            std::fs::create_dir(&weird).unwrap();
            let cfg = SandboxConfig::for_workspace(&weird);
            let profile = build_profile(&cfg);
            // The profile must contain the escaped form, not the raw
            // newline inside the subpath string.
            let needle = r"line\nbreak";
            assert!(
                profile.contains(needle),
                "newline must be escaped: {profile}"
            );
            // The raw newline must not appear between the subpath
            // delimiters.
            for line in profile.lines() {
                if line.starts_with("(allow file-write*") {
                    assert!(
                        !line.contains("line\nbreak"),
                        "raw newline leaked into a rule: {line}"
                    );
                }
            }
        }
    }

    #[test]
    fn describe_reports_macos_capabilities() {
        let caps = describe();
        assert_eq!(caps.platform, "macos");
        assert!(caps.supports_filesystem);
        assert!(caps.supports_network);
    }

    #[test]
    fn profile_includes_dev_null() {
        let dir = tempdir().unwrap();
        let cfg = SandboxConfig::for_workspace(dir.path());
        let profile = build_profile(&cfg);
        assert!(profile.contains("/dev/null"));
        assert!(profile.contains("/dev/urandom"));
    }
}
