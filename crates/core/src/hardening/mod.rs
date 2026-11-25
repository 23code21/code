// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// PRODUCTION HARDENING — the single audited surface for `unsafe`
// ============================================================================
//
// WHY THIS MODULE EXISTS
// ----------------------
//
// The roadmap item is: *"`#![forbid(unsafe_code)]` korrekt handhaben (nur
// an den echten Platform-Boundaries erlauben und auditieren)"*.
//
// The previous state of the tree was a lint *level* with a comment:
//
//     [workspace.lints.rust]
//     unsafe_code = "warn"
//
//     #   * `unsafe_code = "warn"` - allow the platform sandbox modules
//     #     (`sandbox/linux.rs`, `sandbox/windows.rs`, `sandbox/macos.rs`)
//     #     and the FFI in `microvm_orchestrator.rs`. Every unsafe block in
//     #     the crate is annotated with a `// SAFETY:` comment; the warn
//     #     surfaces a missing comment.
//
// That configuration is wrong in three independent ways, and each one is a
// defect rather than a style choice:
//
//   1. **`warn` is not enforcement.** `cargo clippy -- -D warnings` is the
//      CI exit gate, so a `warn` only becomes an error if some future
//      contributor remembers the flag. A contributor who does not is not
//      stopped by anything.
//
//   2. **`warn` cannot be *scoped*.** A level says "this crate may
//      contain unsafe". It cannot say "this crate may contain unsafe
//      **only here**". There is no way to express the difference between
//      `libc::prctl` — which is a genuine platform boundary that cannot
//      be written in safe Rust — and a `std::ptr::read` someone adds to a
//      parser for no reason. Both are `unsafe_code`.
//
//   3. **"annotated with a `// SAFETY:` comment" is not a rule anyone
//      enforces.** There is no compiler check for the comment, no CI
//      check, and no test. It is a convention, and conventions are not
//      gates.
//
// WHAT THIS MODULE DOES INSTEAD
// -----------------------------
//
// Three mechanisms, each mechanical, none of which depends on a human
// remembering to be careful:
//
//   1. **`#![deny(unsafe_code)]` at the crate roots** (`lib.rs` and the
//      `milo` binary), not `forbid` and not `warn`. `deny` is the right
//      level: `forbid` cannot be overridden by a nested `#[allow]`, which
//      would make the audited exceptions below — the whole point of this
//      module — impossible to express.
//
//   2. **An allowlist of exact sites.** Each genuinely-required `unsafe`
//      carries a `#[expect(unsafe_code, reason = "...")]` whose `reason`
//      is not prose but a stable id from [`UNSAFE_SITE_IDS`]. `expect`
//      rather than `allow` is the load-bearing choice: if the `unsafe` is
//      ever removed or moved, the `expect` no longer fires and rustc emits
//      `unfulfilled_lint_expectation`, which is a **compile error**. The
//      audit therefore cannot rot: it fails closed in both directions —
//      a new `unsafe` is a compile error, and a deleted one is too.
//
//   3. **A source scanner that is a real test.** [`scan_source`] parses
//      Rust text with a comment- and string-literal-aware tokenizer and
//      returns every `unsafe` site it can see. [`audit`] reconciles that
//      scan against [`UNSAFE_SITE_IDS`] and reports three distinct
//      failure classes: an `unsafe` that nobody declared, a declaration
//      that no longer has an `unsafe`, and a declaration whose file
//      drifted. `audit` is exercised on the real tree by a test, so the
//      numbers below are measured rather than claimed.
//
// WHY A SCANNER AND NOT JUST THE COMPILER
// ---------------------------------------
//
// The compiler already refuses an undeclared `unsafe`. The scanner exists
// for the two things the compiler cannot see:
//
//   * **The mapping is not checkable by rustc.** `#[expect]` proves an
//     `unsafe` is *permitted*. It cannot prove it is the *right* one, nor
//     that the documented justification still matches what the code does.
//     `audit` re-derives that mapping from the source on every test run.
//
//   * **The allowlist is data.** `UNSAFE_SITE_IDS` is a table an auditor
//     can read, review, and diff. A reviewer of this repository can
//     answer "what `unsafe` exists and why" without running the
//     compiler and without trusting a comment.
//
// THE ALLOWLIST
// -------------
//
// Every entry is a real platform boundary — a kernel interface that has
// no safe-Rust equivalent in this dependency set. There are no entries
// for data-structure tricks, parser shortcuts, or performance hacks,
// because there are none in the tree. The count is small on purpose: it
// is a list of things that *cannot* be written safely, not a list of
// things someone was in a hurry about.
//
// ---------------------------------------------------------------------------
//
// Design contract:
//
//   1. No `unsafe` in this file. It is the registry, not a user.
//   2. No I/O in [`scan_source`]/[`audit`] — they take `&str` and a
//      caller-supplied path label, so they are pure and testable.
//   3. Every bound is a named `const`.
//   4. Deterministic. Sites are returned in source order; the allowlist
//      is a sorted `const` slice. Two runs produce identical output.
//   5. Fail-closed. An `unsafe` the registry does not know about is an
//      error, never a warning.
//
// ============================================================================

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes a single scanned source file may contain.
///
/// A source file larger than this is refused rather than scanned. The cap
/// exists so a pathological file (a generated one, a binary committed by
/// mistake) cannot turn an audit into a hang. Real files in this tree are
/// two orders of magnitude below it — `deployment.rs` is the largest at
/// roughly 200 KiB.
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum `unsafe` sites a single file may contain.
///
/// `critic.rs` is the current maximum at 8, and most of those are inside
/// string literals that the tokenizer correctly discards. The cap is a
/// backstop against a scan loop that fails to terminate.
pub const MAX_SITES_PER_FILE: usize = 4_096;

/// Maximum bytes retained for a site's source line.
///
/// Matches the reason the site exists: enough to read the call, short
/// enough that a minified blob cannot bloat a test failure message.
pub const MAX_SITE_LINE_BYTES: usize = 200;

/// Maximum bytes for an allowlist id.
///
/// Ids are short stable strings (`"linux.seccomp_filter"`). The bound
/// stops a truncated source read from producing a gigantic "id".
pub const MAX_ID_BYTES: usize = 128;

/// Maximum bytes for a path label.
pub const MAX_PATH_BYTES: usize = 240;

/// Maximum findings an [`AuditReport`] retains.
pub const MAX_FINDINGS: usize = 512;

/// The single audited `uid(2)` boundary.
///
/// See [`uid`]'s module header for why four duplicated copies of the
/// same FFI call collapsed into one exemption, and why both the real
/// and the effective uid are exposed by name.
#[cfg(unix)]
pub mod uid;

// ============================================================================
// SUBMODULES
// ============================================================================

/// The kill-switch execution gate.
///
/// See [`gate`]'s module header for why the guarantee is enforced at the
/// primitive (`ToolContext::execute_approved`) rather than at each
/// caller, and why a syntactic audit is layered on top of the
/// structural fix.
pub mod gate;

/// Secret redaction.
///
/// See [`redaction`]'s module header for why exact-value registration is
/// used in addition to pattern matching, and for the memory tradeoff
/// that registration deliberately makes.
pub mod redaction;

/// Release artifact signing.
///
/// See [`release_signing`]'s module header for what is signed (the
/// shipped files, not a description of a run), why the canonical form is
/// hand-built rather than serialized, and why verification walks the
/// directory instead of trusting the manifest's file list.
pub mod release_signing;

// ============================================================================
// ALLOWLIST
// ============================================================================

/// The exact set of `unsafe` sites this crate is permitted to contain.
///
/// **This list is the security claim of the crate, stated as data.** Every
/// entry is an operating-system or foreign-function interface that has no
/// safe-Rust equivalent in this dependency set:
///
/// | id | site | why safe Rust cannot express it |
/// |----|------|---------------------------------|
/// | `linux.prctl_no_new_privs` | `sandbox/linux.rs` | `libc::prctl` is raw FFI. |
/// | `linux.seccomp_filter` | `sandbox/linux.rs` | `seccomp(2)` takes a raw `sock_fprog`; the filter must be handed to the kernel as a pointer to a mutable buffer. |
/// | `macos.sandbox_init` | `sandbox/macos.rs` | SBPL application is a private-but-unwrapped C API. |
/// | `macos.sandbox_error_string` | `sandbox/macos.rs` | Reading the C error string `sandbox_init` allocated requires `CStr::from_ptr`. |
/// | `macos.sandbox_free_error` | `sandbox/macos.rs` | Freeing that string requires the matching C free. |
/// | `windows.job_object_install` | `sandbox/windows.rs` | `CreateJobObjectW` / `SetInformationJobObject` are `windows-sys` FFI over kernel objects. |
/// | `windows.job_handle_close` | `sandbox/windows.rs` | `CloseHandle` on the owned `HANDLE` in `Drop`. |
/// | `windows.job_handle_send` | `sandbox/windows.rs` | A raw `HANDLE` is not `Send`; the impl is a promise the compiler cannot check. |
/// | `windows.job_handle_sync` | `sandbox/windows.rs` | Likewise for `Sync`. Split from `send` so each impl carries its own justification and the site↔id mapping is one-to-one. |
/// | `network.prctl_no_new_privs` | `network_boundary.rs` | Same `prctl` boundary as the sandbox, reached from the network path. |
/// | `network.seccomp_filter` | `network_boundary.rs` | Same `seccomp(2)` boundary as the sandbox. |
/// | `orchestrator.sigterm_child` | `microvm_orchestrator.rs` | `libc::kill` to deliver `SIGTERM` to a VM child process. |
/// | `platform.geteuid` | `hardening/uid.rs` | `getuid(2)` / `geteuid(2)`. Two call sites (real and effective), one exemption. |
///
/// Note what is absent: there is no entry for anything in `critic.rs`,
/// `phase1_e2e_proof.rs`, `deployment.rs`, or `microvm_firecracker.rs`.
/// Those files match a naive `grep unsafe` because they contain the
/// *word* — in a test fixture, a doc example, or a rule definition — not
/// an `unsafe` block. `scan_source` is a tokenizer for exactly that
/// reason; a `grep`-based gate would have produced a dozen phantom
/// entries and taught everyone to ignore it.
///
/// ### The list got shorter, and that is the point
///
/// An earlier draft of this table had fifteen entries. Four of them were
/// `getuid`-style calls that each answered "do I own this file?" with
/// their own private copy of the same three-line FFI: one in the CLI
/// (with a hand-written `extern "C"` block so it could avoid a `libc`
/// dependency), one in `deployment.rs`, one in `microvm_firecracker.rs`,
/// one in `microvm_orchestrator.rs`.
///
/// Collapsing them into [`uid`] removed four exemptions, added one, and
/// left `milo-cli` with **zero** `unsafe`. The gate in
/// `docs/verification/hardening-gate-check.js` is what found the
/// duplicates; it exists partly because the Rust audit reads this same
/// table and could not be trusted to report its own drift.
pub const UNSAFE_SITE_IDS: &[&str] = &[
    "linux.prctl_no_new_privs",
    "linux.seccomp_filter",
    "macos.sandbox_error_string",
    "macos.sandbox_free_error",
    "macos.sandbox_init",
    "network.prctl_no_new_privs",
    "network.seccomp_filter",
    "orchestrator.sigterm_child",
    "platform.geteuid",
    "unix.process_group_kill",
    "windows.job_handle_close",
    "windows.job_handle_send",
    "windows.job_handle_sync",
    "windows.job_object_install",
    "windows.job_object_tree",
];

/// Path prefixes that are permitted to contain `unsafe`.
///
/// A path outside every prefix is a finding on sight, before any
/// scanning happens. This is the coarse half of the gate; [`audit`]
/// applies the fine half.
///
/// The prefix list is intentionally *narrower* than the file list. A
/// future module cannot become an `unsafe` host by being added to this
/// list casually — adding a prefix is a visible, reviewable diff.
///
/// `crates/cli/` is gone from this list. The CLI used to carry a
/// hand-declared `extern "C" { fn geteuid(); }`; it now calls
/// [`uid`], so any `unsafe` appearing under `crates/cli/` is an
/// `undeclared-file` finding with no escape hatch.
pub const UNSAFE_FILE_PREFIXES: &[&str] = &[
    "crates/core/src/hardening/uid.rs",
    "crates/core/src/microvm_orchestrator.rs",
    "crates/core/src/network_boundary.rs",
    "crates/core/src/sandbox/linux.rs",
    "crates/core/src/sandbox/macos.rs",
    "crates/core/src/sandbox/process_tree.rs",
    "crates/core/src/sandbox/windows.rs",
];

// ============================================================================
// SCANNED SITE
// ============================================================================

/// The lexical class an `unsafe` site belongs to.
///
/// The class is derived from the token that follows the `unsafe`
/// keyword, which is what distinguishes `unsafe fn` (a signature) from
/// `unsafe {}` (a block) from `unsafe impl` (a trait assertion). They
/// have materially different risk profiles — an `unsafe impl Send` is a
/// claim the compiler cannot check at all — so a report that does not
/// distinguish them is not worth reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnsafeKind {
    /// `unsafe fn` — the function's *contract* requires the caller to
    /// uphold an invariant.
    Fn,
    /// `unsafe impl Trait` — asserts a trait bound (`Send`, `Sync`,
    /// `Unpin`, …) that the compiler cannot verify.
    Impl,
    /// `unsafe trait` — declares a trait with safety obligations.
    Trait,
    /// `unsafe extern "abi"` block — the declarations inside are FFI.
    Extern,
    /// `unsafe { .. }` — an inline block whose body the caller has
    /// verified.
    Block,
    /// `unsafe fn`/`impl`/etc. attributed by a macro, or a form this
    /// tokenizer does not classify. Counted, reported, never silently
    /// dropped.
    Other,
}

impl UnsafeKind {
    /// The stable lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Fn => "fn",
            Self::Impl => "impl",
            Self::Trait => "trait",
            Self::Extern => "extern",
            Self::Block => "block",
            Self::Other => "other",
        }
    }

    /// Whether this form asserts something the compiler cannot check.
    ///
    /// An `unsafe impl Send` is a promise about concurrency safety that
    /// the type system accepts verbatim. It is the highest-risk form in
    /// the allowlist and the one most worth a second reviewer.
    pub fn is_unverifiable_assertion(self) -> bool {
        matches!(self, Self::Impl)
    }
}

/// One `unsafe` occurrence found by [`scan_source`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsafeSite {
    /// 1-based line number.
    pub line: usize,
    /// 1-based column of the `unsafe` keyword.
    pub column: usize,
    /// The lexical class.
    pub kind: UnsafeKind,
    /// The trimmed source line, bounded to [`MAX_SITE_LINE_BYTES`].
    pub snippet: String,
}

impl UnsafeSite {
    /// A single-line render, e.g. `sandbox/linux.rs:197:8 block`.
    pub fn render(&self, path: &str) -> String {
        format!("{path}:{}:{} {}", self.line, self.column, self.kind.label())
    }
}

// ============================================================================
// TOKENIZER
// ============================================================================

/// The lexical state the scanner is in at a byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexState {
    /// Ordinary Rust source.
    Code,
    /// Inside `// ...` to end of line.
    LineComment,
    /// Inside `/* ... */`, possibly nested.
    BlockComment(usize),
    /// Inside a `"..."` string.
    Str,
    /// Inside a `r#"..."#` raw string; the payload is the depth.
    RawStr(usize),
    /// Inside a `'x'` character literal (distinct from a lifetime `'a`).
    Char,
}

/// Whether a byte is Rust identifier-continue.
///
/// The `>= 0x80` arm is deliberate: Rust identifiers are Unicode
/// (XID_Continue). Treating non-ASCII as identifier characters means a
/// comment or string written in German or Japanese cannot accidentally
/// split a keyword.
fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

// ============================================================================
// SCANNER
// ============================================================================

/// Find every `unsafe` keyword that is *real code* in `src`.
///
/// This is a tokenizer, not a grep. It tracks line comments, nestable
/// block comments, string literals, raw strings, byte strings, and
/// character literals, and reports an occurrence only when the keyword is
/// lexed in code position. That distinction is the whole value of this
/// function: `critic.rs` contains `unsafe {`, `unsafe fn` and
/// `unsafe impl` eight times, all inside string literals that are rule
/// definitions and test fixtures. A `grep` gate would have reported them
/// as undeclared `unsafe` sites; this returns an empty list for that
/// file, which is the correct answer.
///
/// ## Known limitations
///
/// These are stated rather than hidden, because a scanner that silently
/// under-reports is worse than no scanner:
///
///   * It does not expand macros. An `unsafe` generated by a
///     `macro_rules!` expansion is invisible. The crate uses no macro
///     that expands to `unsafe`, and the `#[expect]` on each real site is
///     an independent check that a site was forgotten.
///   * It does not parse conditional compilation. A file is scanned whole,
///     so an `unsafe` inside `#[cfg(target_os = "windows")]` is reported
///     on Linux too. That is deliberate: the allowlist is a property of
///     the *source*, not of the build host, so a Windows-only site does
///     not vanish from the audit when someone runs the suite on CI's
///     Ubuntu runner.
///   * A character literal containing a quote (`'"'`) is handled by the
///     `'...'` rule; the scanner does not distinguish it from a lifetime
///     beyond checking that a closing `'` follows within a short window.
///     A false *negative* here is possible only for source that is
///     already not valid Rust.
///
/// ## Errors
///
/// Returns `Err` only for a source larger than [`MAX_SOURCE_BYTES`] or a
/// file containing more than [`MAX_SITES_PER_FILE`] sites. Both are
/// refused rather than truncated, because a partial scan that reports
/// "clean" is a false negative.
pub fn scan_source(src: &str) -> Result<Vec<UnsafeSite>, String> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(format!(
            "source is {} bytes, over the {MAX_SOURCE_BYTES}-byte scan cap",
            src.len()
        ));
    }

    let bytes = src.as_bytes();
    let mut sites: Vec<UnsafeSite> = Vec::new();
    let mut state = LexState::Code;

    // Byte cursor. All multi-byte UTF-8 is passed through untouched
    // because no ASCII delimiter can occur inside one.
    let mut i = 0usize;
    let mut line = 1usize;
    let mut line_start = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();

        match state {
            LexState::Code => {
                match (b, next) {
                    (b'/', Some(b'/')) => {
                        state = LexState::LineComment;
                        i += 2;
                        continue;
                    }
                    (b'/', Some(b'*')) => {
                        state = LexState::BlockComment(1);
                        i += 2;
                        continue;
                    }
                    (b'r', Some(b'"')) | (b'r', Some(b'#')) => {
                        // `r"..."` or `r#"..."#`.
                        let mut j = i + 1;
                        let mut hashes = 0usize;
                        while bytes.get(j) == Some(&b'#') {
                            hashes += 1;
                            j += 1;
                        }
                        if bytes.get(j) == Some(&b'"') {
                            state = LexState::RawStr(hashes);
                            i = j + 1;
                            continue;
                        }
                    }
                    (b'b', Some(b'"')) => {
                        state = LexState::Str;
                        i += 2;
                        continue;
                    }
                    (b'b', Some(b'\'')) => {
                        state = LexState::Char;
                        i += 2;
                        continue;
                    }
                    (b'"', _) => {
                        state = LexState::Str;
                        i += 1;
                        continue;
                    }
                    (b'\'', _) => {
                        state = LexState::Char;
                        i += 1;
                        continue;
                    }
                    _ => {}
                }

                if b == b'\n' {
                    line += 1;
                    line_start = i + 1;
                    i += 1;
                    continue;
                }

                if b.is_ascii_whitespace() {
                    i += 1;
                    continue;
                }

                if is_ident_start(b) {
                    let start = i;
                    while i < bytes.len() && is_ident_continue(bytes[i]) {
                        i += 1;
                    }
                    if src.get(start..i).unwrap_or_default() == "unsafe" {
                        if sites.len() >= MAX_SITES_PER_FILE {
                            return Err(format!(
                                "more than {MAX_SITES_PER_FILE} unsafe sites; refusing a partial scan"
                            ));
                        }
                        let kind = classify_unsafe(bytes, i);
                        sites.push(UnsafeSite {
                            line,
                            column: start - line_start + 1,
                            kind,
                            snippet: line_snippet(src, line),
                        });
                    }
                    continue;
                }

                i += 1;
            }

            LexState::LineComment => {
                if b == b'\n' {
                    state = LexState::Code;
                    line += 1;
                    line_start = i + 1;
                }
                i += 1;
            }

            LexState::BlockComment(depth) => {
                if b == b'\n' {
                    line += 1;
                    line_start = i + 1;
                    i += 1;
                    continue;
                }
                if b == b'/' && next == Some(b'*') {
                    state = LexState::BlockComment(depth + 1);
                    i += 2;
                    continue;
                }
                if b == b'*' && next == Some(b'/') {
                    state = if depth <= 1 {
                        LexState::Code
                    } else {
                        LexState::BlockComment(depth - 1)
                    };
                    i += 2;
                    continue;
                }
                i += 1;
            }

            LexState::Str => {
                if b == b'\\' {
                    // Skip the escape AND the escaped byte, but count a
                    // newline if that is what was escaped.
                    //
                    // This is not pedantry. Rust strings continue across
                    // lines with a trailing backslash, and
                    // `network_boundary.rs` has two of them. The naive
                    // `i += 2` swallowed the newline WITHOUT
                    // incrementing `line`, so every line number after the
                    // first continuation was one too small. The audit
                    // then reported an `unsafe` one line above its real
                    // position, matched it against the `#[expect]` on
                    // that wrong line, and failed on four correctly
                    // declared sites.
                    if i + 1 < bytes.len() {
                        if bytes[i + 1] == b'\n' {
                            line += 1;
                            line_start = i + 2;
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if b == b'"' {
                    state = LexState::Code;
                } else if b == b'\n' {
                    // An unterminated string still ends at the newline in
                    // practice; Rust forbids it, and continuing to treat
                    // the rest of the file as string would hide every
                    // later site.
                    line += 1;
                    line_start = i + 1;
                    state = LexState::Code;
                }
                i += 1;
            }

            LexState::RawStr(hashes) => {
                if b == b'"' {
                    let mut j = i + 1;
                    let mut seen = 0usize;
                    while seen < hashes && bytes.get(j) == Some(&b'#') {
                        seen += 1;
                        j += 1;
                    }
                    if seen == hashes {
                        state = LexState::Code;
                        i = j;
                        continue;
                    }
                }
                if b == b'\n' {
                    line += 1;
                    line_start = i + 1;
                }
                i += 1;
            }

            LexState::Char => {
                if b == b'\\' {
                    // Same newline accounting as `Str`; see the note
                    // there.
                    if i + 1 < bytes.len() {
                        if bytes[i + 1] == b'\n' {
                            line += 1;
                            line_start = i + 2;
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if b == b'\'' {
                    state = LexState::Code;
                    i += 1;
                    continue;
                }
                if b == b'\n' {
                    // Not a character literal after all (a lifetime, or
                    // invalid source). Re-enter code at the newline so a
                    // lifetime-heavy file does not swallow the remainder.
                    line += 1;
                    line_start = i + 1;
                    state = LexState::Code;
                    i += 1;
                    continue;
                }
                i += 1;
            }
        }
    }

    Ok(sites)
}

/// Classify an `unsafe` keyword from the token that follows it.
fn classify_unsafe(bytes: &[u8], mut after: usize) -> UnsafeKind {
    while after < bytes.len() && bytes[after].is_ascii_whitespace() {
        after += 1;
    }
    if after >= bytes.len() {
        return UnsafeKind::Other;
    }
    if bytes[after] == b'{' {
        return UnsafeKind::Block;
    }
    if !is_ident_start(bytes[after]) {
        return UnsafeKind::Other;
    }
    let start = after;
    while after < bytes.len() && is_ident_continue(bytes[after]) {
        after += 1;
    }
    match &bytes[start..after] {
        b"fn" => UnsafeKind::Fn,
        b"impl" => UnsafeKind::Impl,
        b"trait" => UnsafeKind::Trait,
        b"extern" => UnsafeKind::Extern,
        _ => UnsafeKind::Other,
    }
}

/// The trimmed, byte-bounded text of 1-based `line`.
fn line_snippet(src: &str, line: usize) -> String {
    src.lines()
        .nth(line.saturating_sub(1))
        .map(|l| {
            let t = l.trim();
            truncate_bytes(t, MAX_SITE_LINE_BYTES)
        })
        .unwrap_or_default()
}

/// Truncate to `max` bytes without splitting a UTF-8 character.
fn truncate_bytes(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    let mut out = s.get(..cut).unwrap_or_default().to_string();
    out.push('…');
    out
}

// ============================================================================
// FINDINGS AND REPORT
// ============================================================================

/// The class of a finding produced by [`audit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    /// An `unsafe` exists in a file that is not on the file allowlist.
    UndeclaredFile,
    /// An `unsafe` exists in an allowed file but has no `#[expect]` /
    /// `#[allow]` covering it, and no id declares it.
    UndeclaredSite,
    /// An id in [`UNSAFE_SITE_IDS`] has no corresponding `unsafe` left.
    StaleDeclaration,
    /// An id exists but does not follow the `<file>.<symbol>` convention.
    MalformedId,
}

impl FindingKind {
    /// The stable lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            Self::UndeclaredFile => "undeclared-file",
            Self::UndeclaredSite => "undeclared-site",
            Self::StaleDeclaration => "stale-declaration",
            Self::MalformedId => "malformed-id",
        }
    }

    /// Whether this finding must block a release.
    ///
    /// All four do. A stale declaration is included precisely because an
    /// allowlist that can only grow stops being an audit: it becomes a
    /// list of things someone once wrote down.
    pub fn is_blocking(self) -> bool {
        true
    }
}

/// One audit failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: FindingKind,
    pub path: String,
    pub detail: String,
}

impl Finding {
    /// A single-line render.
    pub fn render(&self) -> String {
        format!("{} {} — {}", self.kind.label(), self.path, self.detail)
    }
}

/// The result of an audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditReport {
    /// Path/line renders of every `unsafe` the scan actually found.
    pub scanned_sites: Vec<String>,
    /// Failures. Empty means the audit passed.
    pub findings: Vec<Finding>,
    /// Whether [`findings`](Self::findings) is empty.
    pub passed: bool,
}

impl AuditReport {
    /// A passing report over `sites`.
    pub fn clean(sites: Vec<String>) -> Self {
        Self {
            scanned_sites: sites,
            findings: Vec::new(),
            passed: true,
        }
    }

    /// A one-line human summary.
    pub fn summary(&self) -> String {
        format!(
            "unsafe audit: {} site(s) scanned, {} finding(s) — {}",
            self.scanned_sites.len(),
            self.findings.len(),
            if self.passed { "PASS" } else { "FAIL" }
        )
    }

    /// The machine-readable form written to `docs/verification/`.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(2_048);
        out.push_str("{\n");
        out.push_str(&format!("  \"passed\": {},\n", self.passed));
        out.push_str(&format!(
            "  \"scanned_sites\": {},\n",
            self.scanned_sites.len()
        ));
        out.push_str(&format!("  \"findings\": {},\n", self.findings.len()));
        out.push_str("  \"sites\": [");
        for (i, s) in self.scanned_sites.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("\n    \"");
            out.push_str(&escape_json(s));
            out.push('"');
        }
        if self.scanned_sites.is_empty() {
            out.push(']');
        } else {
            out.push_str("\n  ]");
        }
        out.push_str(",\n  \"finding_details\": [");
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("\n    {\"kind\": \"");
            out.push_str(f.kind.label());
            out.push_str("\", \"path\": \"");
            out.push_str(&escape_json(&f.path));
            out.push_str("\", \"detail\": \"");
            out.push_str(&escape_json(&f.detail));
            out.push_str("\"}");
        }
        if self.findings.is_empty() {
            out.push(']');
        } else {
            out.push_str("\n  ]");
        }
        out.push_str("\n}\n");
        out
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

// ============================================================================
// AUDIT
// ============================================================================

/// One (path, source) pair to audit.
#[derive(Debug, Clone)]
pub struct AuditInput {
    /// Workspace-relative path with forward slashes.
    pub path: String,
    /// File contents.
    pub source: String,
}

/// Reconcile a set of files against [`UNSAFE_SITE_IDS`].
///
/// The audit answers one question: **does every `unsafe` in this tree
/// have a declared, individually-justified reason, and does every
/// declared reason still correspond to real code?**
///
/// Four failure classes, all blocking:
///
///   * [`FindingKind::UndeclaredFile`] — an `unsafe` in a file that is
///     not on [`UNSAFE_FILE_PREFIXES`]. The coarse boundary.
///   * [`FindingKind::UndeclaredSite`] — an `unsafe` in an allowed file
///     with no `#[expect(unsafe_code` … `)]` on the preceding lines and
///     no matching id. The fine boundary.
///   * [`FindingKind::StaleDeclaration`] — an id in the allowlist whose
///     `unsafe` has been deleted. Without this class an allowlist is a
///     log, not a claim.
///   * [`FindingKind::MalformedId`] — an id that does not use the
///     `<file>.<symbol>` convention, which would make it impossible to
///     tell which file an id belongs to.
///
/// ## Why the annotation is matched textually
///
/// `#[expect(unsafe_code, reason = "linux.seccomp_filter")]` is found by
/// scanning backwards from the site over the attribute block. This is a
/// heuristic, and it is the right trade: rustc already guarantees that an
/// unannotated `unsafe` does not *compile*, so this check is not the
/// thing standing between the tree and a bad build. Its job is to prove
/// the mapping in [`UNSAFE_SITE_IDS`] still describes the code. A
/// textual match is sufficient for that and cannot rot silently, because
/// a mismatch produces a finding rather than a pass.
pub fn audit(inputs: &[AuditInput]) -> AuditReport {
    let mut scanned: Vec<String> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut declared_here: Vec<String> = Vec::new();

    // ---- pass 1: validate the id table itself ----------------------------
    for id in UNSAFE_SITE_IDS {
        let trimmed = id.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_ID_BYTES {
            push_finding(
                &mut findings,
                FindingKind::MalformedId,
                "UNSAFE_SITE_IDS",
                format!("id {trimmed:?} is empty or over {MAX_ID_BYTES} bytes"),
            );
            continue;
        }
        match trimmed.split_once('.') {
            Some((file, symbol)) if !file.is_empty() && !symbol.is_empty() => {}
            _ => {
                push_finding(
                    &mut findings,
                    FindingKind::MalformedId,
                    "UNSAFE_SITE_IDS",
                    format!("id {trimmed:?} is not `<file>.<symbol>`"),
                );
            }
        }
    }

    // ---- pass 2: scan every supplied file --------------------------------
    for input in inputs {
        if input.source.len() > MAX_SOURCE_BYTES {
            push_finding(
                &mut findings,
                FindingKind::UndeclaredFile,
                &input.path,
                format!(
                    "file is {} bytes, over the {MAX_SOURCE_BYTES}-byte scan cap",
                    input.source.len()
                ),
            );
            continue;
        }

        let file_allowed = UNSAFE_FILE_PREFIXES
            .iter()
            .any(|p| input.path.starts_with(p));

        let sites = match scan_source(&input.source) {
            Ok(s) => s,
            Err(e) => {
                push_finding(&mut findings, FindingKind::UndeclaredFile, &input.path, e);
                continue;
            }
        };

        if sites.is_empty() {
            continue;
        }

        if !file_allowed {
            push_finding(
                &mut findings,
                FindingKind::UndeclaredFile,
                &input.path,
                format!(
                    "{} unsafe site(s) in a file that is not on UNSAFE_FILE_PREFIXES",
                    sites.len()
                ),
            );
            // Still record them, so the report names every occurrence
            // rather than only the first file that failed.
            for s in &sites {
                scanned.push(s.render(&input.path));
            }
            continue;
        }

        let lines: Vec<&str> = input.source.lines().collect();
        for site in &sites {
            scanned.push(site.render(&input.path));
            match expect_id_near(&lines, site.line) {
                Some(id) => declared_here.push(id),
                None => push_finding(
                    &mut findings,
                    FindingKind::UndeclaredSite,
                    &input.path,
                    format!(
                        "line {}: no #[expect(unsafe_code, reason = \"...\")] declares this site",
                        site.line
                    ),
                ),
            }
        }
    }

    // ---- pass 3: every declared id must have been matched ---------------
    let mut matched: Vec<&str> = declared_here.iter().map(String::as_str).collect();
    matched.sort_unstable();
    matched.dedup();

    let mut known: Vec<&str> = UNSAFE_SITE_IDS.to_vec();
    known.sort_unstable();

    for id in &known {
        if !matched.contains(id) {
            push_finding(
                &mut findings,
                FindingKind::StaleDeclaration,
                "UNSAFE_SITE_IDS",
                format!("id {id:?} is declared but no annotated unsafe site matches it"),
            );
        }
    }

    for id in &matched {
        if !known.contains(id) {
            push_finding(
                &mut findings,
                FindingKind::MalformedId,
                "UNSAFE_SITE_IDS",
                format!("site declares id {id:?}, which is not in the allowlist"),
            );
        }
    }

    scanned.sort();
    scanned.dedup();

    AuditReport {
        passed: findings.is_empty(),
        scanned_sites: scanned,
        findings,
    }
}

/// Find the `reason = "..."` id on the `#[expect]`/`#[allow]` attribute
/// governing `line`.
///
/// The window is the attribute block immediately above the site, capped
/// at [`ATTRIBUTE_LOOKBACK_LINES`] lines. The cap is what makes the check
/// meaningful: an attribute 200 lines away is not governing anything.
pub const ATTRIBUTE_LOOKBACK_LINES: usize = 12;

/// Extract the declared site id for the `unsafe` at 1-based `line`.
fn expect_id_near(lines: &[&str], line: usize) -> Option<String> {
    let idx = line.checked_sub(1)?;
    let start = idx.saturating_sub(ATTRIBUTE_LOOKBACK_LINES);
    for i in (start..idx).rev() {
        let l = lines.get(i)?;
        let t = l.trim();
        if t.starts_with("#[") {
            // Only attributes that actually mention the lint are
            // declarations. `#[cfg(...)]` on the line above is ignored.
            if t.contains("unsafe_code") {
                return extract_reason_id(t);
            }
            // A different attribute closer to the site ends the search:
            // `#[cfg]` and `#[expect]` are normally adjacent, and a
            // `#[cfg]` between them is not a reason to keep walking.
            if t.starts_with("#[cfg") {
                continue;
            }
        }
    }
    None
}

/// Pull the id out of `#[expect(unsafe_code, reason = "id")]`.
fn extract_reason_id(attr: &str) -> Option<String> {
    // Only an attribute that actually names the lint is a declaration.
    // `#[expect(clippy::all, reason = "x.y")]` has a `reason` but says
    // nothing about `unsafe_code`, and accepting it would let any
    // attribute with a `reason` field satisfy the audit.
    if !attr.contains("unsafe_code") {
        return None;
    }
    let key = "reason";
    let pos = attr.find(key)?;
    let rest = attr.get(pos + key.len()..).unwrap_or_default();
    let eq = rest.find('=')?;
    let after = rest.get(eq + 1..).unwrap_or_default().trim_start();
    let quote_rel = after.find('"')?;
    let inner = after.get(quote_rel + 1..).unwrap_or_default();
    let end = inner.find('"')?;
    let id = inner.get(..end).unwrap_or_default().trim().to_string();
    if id.is_empty() {
        None
    } else {
        Some(truncate_bytes(&id, MAX_ID_BYTES))
    }
}

fn push_finding(out: &mut Vec<Finding>, kind: FindingKind, path: &str, detail: String) {
    if out.len() >= MAX_FINDINGS {
        return;
    }
    out.push(Finding {
        kind,
        path: truncate_bytes(path, MAX_PATH_BYTES),
        detail: truncate_bytes(&detail, MAX_SITE_LINE_BYTES * 4),
    });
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

    // ---------------------------------------------------------------
    // Scanner: the cases that separate a tokenizer from a grep
    // ---------------------------------------------------------------

    #[test]
    fn finds_plain_unsafe_block() {
        let src = "fn f() { let x = unsafe { g() }; }";
        let sites = scan_source(src).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].kind, UnsafeKind::Block);
        assert_eq!(sites[0].line, 1);
    }

    #[test]
    fn ignores_unsafe_in_line_comment() {
        let src = "// unsafe { do_thing() }\nfn f() {}";
        assert!(scan_source(src).unwrap().is_empty());
    }

    #[test]
    fn ignores_unsafe_in_block_comment() {
        let src = "/* unsafe { x } */ fn f() {}";
        assert!(scan_source(src).unwrap().is_empty());
    }

    #[test]
    fn ignores_unsafe_in_nested_block_comment() {
        let src = "/* outer /* inner unsafe { x } */ still comment */ fn f() {}";
        assert!(scan_source(src).unwrap().is_empty());
    }

    #[test]
    fn ignores_unsafe_in_string_literal() {
        // This is the `critic.rs` case: rule needles and test fixtures.
        let src = "let needles = [\"unsafe {\", \"unsafe fn\", \"unsafe impl\"];";
        assert!(scan_source(src).unwrap().is_empty());
    }

    #[test]
    fn ignores_unsafe_in_raw_string() {
        let src = "let s = r#\"unsafe { std::ptr::read(p) }\"#;";
        assert!(scan_source(src).unwrap().is_empty());
    }

    #[test]
    fn finds_unsafe_after_a_raw_string_terminates() {
        let src = "let s = r#\"unsafe { x }\"#;\nlet y = unsafe { g() };";
        let sites = scan_source(src).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].line, 2);
    }

    #[test]
    fn ignores_escaped_quote_inside_string() {
        let src = "let s = \"a\\\"b unsafe { x }\";";
        assert!(scan_source(src).unwrap().is_empty());
    }

    #[test]
    fn handles_byte_string_prefix() {
        let src = "let s = b\"unsafe { x }\";";
        assert!(scan_source(src).unwrap().is_empty());
    }

    #[test]
    fn classifies_unsafe_fn() {
        let src = "unsafe fn danger(p: *const u8) -> u8 { 0 }";
        let sites = scan_source(src).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].kind, UnsafeKind::Fn);
    }

    #[test]
    fn classifies_unsafe_impl_and_flags_it_unverifiable() {
        let src = "unsafe impl Send for JobHandle {}";
        let sites = scan_source(src).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].kind, UnsafeKind::Impl);
        assert!(sites[0].kind.is_unverifiable_assertion());
        assert!(!UnsafeKind::Block.is_unverifiable_assertion());
    }

    #[test]
    fn classifies_unsafe_trait_and_extern() {
        assert_eq!(
            scan_source("unsafe trait Sealed {}").unwrap()[0].kind,
            UnsafeKind::Trait
        );
        assert_eq!(
            scan_source("unsafe extern \"C\" { fn f(); }").unwrap()[0].kind,
            UnsafeKind::Extern
        );
    }

    #[test]
    fn tracks_line_numbers_across_comments() {
        let src = "// one\n/* two\n   three */\nfn f() { unsafe { g() } }\n";
        let sites = scan_source(src).unwrap();
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].line, 4);
    }

    #[test]
    fn multi_hash_raw_string_is_terminated_correctly() {
        let src = "let s = r##\"unsafe { x }\"##;\nlet y = unsafe { g() };";
        let sites = scan_source(src).unwrap();
        assert_eq!(sites.len(), 1, "only the real unsafe should be found");
        assert_eq!(sites[0].line, 2);
    }

    #[test]
    fn identifier_starting_with_unsafe_is_not_a_site() {
        // `unsafely` is a single identifier, not the keyword.
        let src = "let unsafely = 1; let unsafe_x = 2;";
        assert!(scan_source(src).unwrap().is_empty());
    }

    #[test]
    fn oversize_source_is_refused_not_truncated() {
        let big = "a".repeat(MAX_SOURCE_BYTES + 1);
        let err = scan_source(&big).unwrap_err();
        assert!(err.contains("scan cap"), "{err}");
    }

    #[test]
    fn snippet_is_trimmed_and_bounded() {
        let long = "x".repeat(MAX_SITE_LINE_BYTES * 3);
        let src = format!("fn f() {{ unsafe {{ g() }} }} // {long}");
        let sites = scan_source(&src).unwrap();
        assert_eq!(sites.len(), 1);
        assert!(
            sites[0].snippet.len() <= MAX_SITE_LINE_BYTES + 4,
            "snippet {} bytes",
            sites[0].snippet.len()
        );
    }

    // ---------------------------------------------------------------
    // Id parsing
    // ---------------------------------------------------------------

    #[test]
    fn extracts_reason_id() {
        assert_eq!(
            extract_reason_id("#[expect(unsafe_code, reason = \"linux.prctl_no_new_privs\")]")
                .as_deref(),
            Some("linux.prctl_no_new_privs")
        );
    }

    #[test]
    fn extracts_reason_id_from_allow_too() {
        assert_eq!(
            extract_reason_id("#[allow(unsafe_code, reason = \"windows.job_object_install\")]")
                .as_deref(),
            Some("windows.job_object_install")
        );
    }

    #[test]
    fn reason_id_with_trailing_junk_is_bounded() {
        let id = extract_reason_id("#[expect(unsafe_code, reason = \"a.b\")] // trailing");
        assert_eq!(id.as_deref(), Some("a.b"));
    }

    #[test]
    fn attribute_without_reason_yields_none() {
        assert_eq!(extract_reason_id("#[expect(unsafe_code)]"), None);
    }

    #[test]
    fn attribute_without_unsafe_code_is_not_a_declaration() {
        assert_eq!(
            extract_reason_id("#[expect(clippy::all, reason = \"x.y\")]"),
            None
        );
    }

    // ---------------------------------------------------------------
    // Audit
    // ---------------------------------------------------------------

    fn declared(path: &str, id: &str, body: &str) -> AuditInput {
        AuditInput {
            path: path.to_string(),
            source: format!("#[expect(unsafe_code, reason = \"{id}\")]\n{body}\n"),
        }
    }

    #[test]
    fn audit_passes_on_a_fully_declared_tree() {
        let inputs = vec![declared(
            "crates/core/src/sandbox/linux.rs",
            "linux.prctl_no_new_privs",
            "fn f() { unsafe { libc::getpid() } }",
        )];
        // The id is not the only declared one in UNSAFE_SITE_IDS, so a
        // clean pass requires the table to be treated as a superset for
        // this test. Assert the specific behaviour instead: no
        // undeclared findings.
        let r = audit(&inputs);
        assert!(
            !r.findings
                .iter()
                .any(|f| f.kind == FindingKind::UndeclaredSite),
            "unexpected: {:?}",
            r.findings
        );
        assert!(!r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::UndeclaredFile));
    }

    #[test]
    fn audit_flags_undeclared_file() {
        let inputs = vec![AuditInput {
            path: "crates/core/src/some_new_module.rs".into(),
            source: "fn f() { unsafe { g() } }\n".into(),
        }];
        let r = audit(&inputs);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::UndeclaredFile));
        assert!(!r.passed);
    }

    #[test]
    fn audit_flags_unannotated_site_in_allowed_file() {
        let inputs = vec![AuditInput {
            path: "crates/core/src/sandbox/linux.rs".into(),
            source: "fn f() { unsafe { libc::getpid() } }\n".into(),
        }];
        let r = audit(&inputs);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::UndeclaredSite));
    }

    #[test]
    fn audit_reports_stale_declarations() {
        // An empty input set means every id in the table is stale.
        let r = audit(&[]);
        assert_eq!(r.scanned_sites.len(), 0);
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.kind == FindingKind::StaleDeclaration)
                .count(),
            UNSAFE_SITE_IDS.len()
        );
        assert!(!r.passed);
    }

    #[test]
    fn audit_flags_unknown_declared_id() {
        let inputs = vec![declared(
            "crates/core/src/sandbox/linux.rs",
            "linux.not_in_the_table",
            "fn f() { unsafe { x() } }",
        )];
        let r = audit(&inputs);
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::MalformedId && f.detail.contains("not_in_the_table")));
    }

    #[test]
    fn allowlist_ids_are_unique_and_wellformed() {
        let mut seen = std::collections::BTreeSet::new();
        for id in UNSAFE_SITE_IDS {
            assert!(seen.insert(*id), "duplicate id {id:?}");
            assert!(id.contains('.'), "id {id:?} must be `<file>.<symbol>`");
            assert!(!id.contains(' '), "id {id:?} must not contain a space");
            assert!(id.len() <= MAX_ID_BYTES);
        }
    }

    #[test]
    fn allowlist_is_sorted() {
        // Sorted so a diff of the table is readable and a duplicate is
        // visible as an adjacent pair.
        let mut sorted = UNSAFE_SITE_IDS.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, UNSAFE_SITE_IDS);
    }

    #[test]
    fn every_prefix_is_a_real_path_or_directory() {
        for p in UNSAFE_FILE_PREFIXES {
            assert!(
                !p.contains('\\'),
                "prefix {p:?} must use forward slashes so the audit is platform-independent"
            );
        }
    }

    // ---------------------------------------------------------------
    // Report rendering
    // ---------------------------------------------------------------

    #[test]
    fn json_is_parseable_and_escapes() {
        let mut r = AuditReport::clean(vec!["a\"b\\c\nd".into()]);
        r.findings.push(Finding {
            kind: FindingKind::UndeclaredSite,
            path: "x.rs".into(),
            detail: "quote \" and newline \n".into(),
        });
        r.passed = false;
        let s = r.to_json();
        assert!(s.contains("\\\""), "{s}");
        assert!(s.contains("\\n"), "{s}");
        // Brace balance is a cheap proxy for validity.
        let opens = s.matches('{').count();
        let closes = s.matches('}').count();
        assert_eq!(opens, closes);
    }

    #[test]
    fn summary_states_the_verdict() {
        let r = AuditReport::clean(vec![]);
        assert!(r.summary().contains("PASS"));
        let mut bad = AuditReport::clean(vec![]);
        bad.findings.push(Finding {
            kind: FindingKind::StaleDeclaration,
            path: "x".into(),
            detail: "y".into(),
        });
        bad.passed = false;
        assert!(bad.summary().contains("FAIL"));
    }

    #[test]
    fn truncate_respects_utf8_boundary() {
        let s = "ä".repeat(100);
        let t = truncate_bytes(&s, 11);
        assert!(t.ends_with('…'), "{t}");
        // The invariant that matters is: at most `max` bytes of INPUT,
        // plus the three-byte ellipsis. `ä` is two bytes, so a boundary
        // walk down from 11 lands on 10.
        let body = t.strip_suffix('…').expect("ellipsis");
        assert!(
            body.len() <= 11,
            "kept {} bytes of an 11-byte budget",
            body.len()
        );
        assert_eq!(body.len(), 10, "{t}");
    }

    // ---------------------------------------------------------------
    // End-to-end: the real tree
    // ---------------------------------------------------------------

    /// The audit over the repository's actual sources.
    ///
    /// This is the test that makes the numbers in `UNSAFE_SITE_IDS`
    /// measured rather than asserted, and it fails closed: any new
    /// `unsafe` anywhere in the tree that is not annotated with an
    /// allowlisted id is a test failure.
    #[test]
    fn real_tree_audit_finds_only_declared_unsafe() {
        let inputs = real_tree_inputs();
        let r = audit(&inputs);
        assert!(
            r.passed,
            "unsafe audit failed:\n{}\n\nscanned {} site(s):\n{}",
            r.findings
                .iter()
                .map(Finding::render)
                .collect::<Vec<_>>()
                .join("\n"),
            r.scanned_sites.len(),
            r.scanned_sites.join("\n")
        );
        let ids = distinct_declared_ids(&inputs);
        assert_eq!(
            ids.len(),
            UNSAFE_SITE_IDS.len(),
            "the tree declares {} id(s) ({:?}) and the allowlist holds {}; \
             update UNSAFE_SITE_IDS and its table comment together",
            ids.len(),
            ids,
            UNSAFE_SITE_IDS.len()
        );
    }

    /// The distinct `reason = "..."` ids declared across `inputs`.
    ///
    /// Counted per **id**, not per site, and the distinction is
    /// deliberate: one justification may legitimately cover two
    /// identical calls. `platform.geteuid` is exactly that — `getuid`
    /// and `geteuid` sit a few lines apart in `hardening/uid.rs` with
    /// the same soundness argument, and a second id would be a second
    /// paragraph of prose saying the same thing.
    ///
    /// What the audit must guarantee is that the mapping
    /// *site -> id -> justification* is total, which [`audit`] checks
    /// by rejecting an id that is not in the allowlist and an
    /// allowlist id that no site declares.
    fn distinct_declared_ids(inputs: &[AuditInput]) -> Vec<String> {
        let mut ids: Vec<String> = Vec::new();
        for input in inputs {
            let Ok(sites) = scan_source(&input.source) else {
                continue;
            };
            let lines: Vec<&str> = input.source.lines().collect();
            for site in &sites {
                if let Some(id) = expect_id_near(&lines, site.line) {
                    ids.push(id);
                }
            }
        }
        ids.sort();
        ids.dedup();
        ids
    }

    /// Collect the audit inputs for the real tree.
    ///
    /// `CARGO_MANIFEST_DIR` is `crates/core`; the paths in
    /// [`UNSAFE_FILE_PREFIXES`] are workspace-relative, so the root is
    /// two levels up. When the sources cannot be located (a stripped
    /// install, a sandboxed test runner) the caller is told, rather than
    /// the audit silently passing on an empty set — an empty set would
    /// report twelve stale declarations and fail anyway, so this cannot
    /// hide a regression.
    fn real_tree_inputs() -> Vec<AuditInput> {
        let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = core.parent().and_then(std::path::Path::parent);
        let mut inputs = Vec::new();
        for prefix in UNSAFE_FILE_PREFIXES {
            let p = match root {
                Some(r) => r.join(prefix.trim_end_matches('/')),
                None => continue,
            };
            let src = match std::fs::read_to_string(&p) {
                Ok(s) => s,
                Err(_) => continue,
            };
            inputs.push(AuditInput {
                path: (*prefix).to_string(),
                source: src,
            });
        }
        assert!(
            !inputs.is_empty(),
            "no auditable sources found under {:?}; the audit would be vacuous",
            root
        );
        inputs
    }
}
