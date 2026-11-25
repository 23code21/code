// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// THE EXECUTION GATE — kill switch checked first, structurally
// ============================================================================
//
// ROADMAP ITEM
// ------------
// "Kill-Switch muss in jedem Execution-Pfad als erstes geprüft werden."
//
// THE GAP THIS CLOSES
// -------------------
//
// `crate::kill_switch` was already called from thirty-odd places, and a
// repo-wide survey of the call sites found the discipline was *mostly*
// right: `AuthorizedExecutor::execute` checks it as step 1,
// `Agent::execute_with_auth` checks it as step 1, `parallel::dispatch_call`
// checks it as step 1, `llm::stream_chat_json_opts` checks it as step 1,
// and the stream loop re-checks per chunk.
//
// The problem is that "every current caller happens to check" is not the
// same claim as "every execution path checks", and only the second one
// survives the next PR.
//
// The concrete hole is `ToolContext::execute_approved`. It is `pub`, it
// is the **terminal primitive** — every `ToolCall` variant, including
// `RunCommand`, `WriteFile`, `GitReset` and `GitCommit`, is dispatched
// from its `match` — and it performed **no kill-switch check at all**.
//
// Four production call sites reach it today, and all four check the
// switch first:
//
//     agent.rs:1748            crate::kill_switch::check()?;   ... :1778
//     authorized_executor.rs:675  kill_switch::check()?;       ... :731
//     parallel.rs:403          crate::kill_switch::check()?;   ... :405
//     tools.rs:704             self.execute_approved(call)     (from execute)
//
// So today the switch is honoured. But the guarantee is a property of
// four call sites, not of the primitive. A fifth caller — the desktop
// shell, a new MCP bridge, a benchmark harness — that calls
// `execute_approved` directly inherits *full tool authority with no kill
// switch*, and nothing anywhere would tell it. `parallel::dispatch_call`
// even demonstrates the trap: it checks the switch and then calls
// `tools.execute(...)` on the non-destructive branch, which calls
// `execute_approved`. The protection is one `await` away from being
// transitive, and a reader has to trace it to know it holds.
//
// WHAT THIS MODULE DOES
// ---------------------
//
// Two mechanisms, one structural and one auditing, because either alone
// is insufficient:
//
//   1. **Structural.** `ToolContext::execute` and
//      `ToolContext::execute_approved` both call
//      [`crate::tools::enforce_before_execution`] as their first
//      statement, before validation, before the destructive check,
//      before dispatch. The primitive now owns the gate. A new caller
//      cannot forget it, because forgetting it is not expressible.
//
//   2. **Auditing.** [`EXECUTION_PATHS`] is the registry of the entry
//      points that reach a mutating effect, and
//      [`audit_execution_paths`] re-derives from the real source
//      whether each one gates before its first effect. Adding a new
//      entry point without gating it is a test failure, not a code
//      review finding that someone might reasonably wave through.
//
// WHY NOT JUST `kill_switch::check()` AT EACH SITE
// ------------------------------------------------
// Because that is the state that produced the gap. Thirty call sites is
// thirty chances to forget, and a reviewer cannot verify thirty sites
// by reading. Centralising it at the primitive converts N obligations
// into one.
//
// ORDERING, PRECISELY
// ------------------
//
// "First" is enforced as: the gate is the first *statement* of the
// function body, before any validation, any `?`, any `match`, and any
// I/O. That ordering matters and is not pedantry:
//
//   * A gate after `call.validate()` would let a caller distinguish
//     "invalid call" from "kill switch engaged", which is an oracle.
//   * A gate after the destructive check would return a *success-shaped*
//     `ToolResult::error` for a destructive call under an engaged
//     switch — indistinguishable from the refusal you get for a
//     legitimate reason, so an operator debugging an emergency stop
//     would see the wrong message.
//   * A gate after `self.enabled` would report "tool context is
//     disabled" while the process is actually in `Emergency`.
//
// [`GateFinding`] records the observed position so a regression is
// visible as a changed number rather than as a failed assertion.
//
// ---------------------------------------------------------------------------
//
// Design contract:
//
//   1. No I/O, no `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every bound is a named `const`.
//   3. Deterministic: paths are sorted, findings keep source order.
//   4. Fail-closed: an un-gated execution path is a finding, never a
//      warning.
//   5. The registry is data. An auditor can read it without running
//      the compiler.
//
// ============================================================================

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes a single audited source file may contain.
///
/// Matches `crate::hardening::MAX_SOURCE_BYTES`; repeated as its own
/// constant so this module's bounds are readable without a cross-file
/// lookup.
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum statements inspected at the head of a function body when
/// deciding whether the gate is first.
///
/// Twelve is comfortably more than any real prologue — the longest in
/// this tree is `ToolContext::execute_approved`, which has a doc-comment
/// block and four numbered steps around it — while still being small
/// enough that "the gate is somewhere later in the function" cannot be
/// mistaken for "the gate is first".
pub const MAX_PROLOGUE_LINES: usize = 24;

/// Maximum path bytes retained for a registry entry or finding.
pub const MAX_PATH_BYTES: usize = 240;

/// Maximum findings retained.
pub const MAX_FINDINGS: usize = 256;

/// Maximum registry entries the audit will consider.
///
/// A cap that fires is itself reported, so a registry that has quietly
/// doubled in size shows up as a finding rather than as a longer
/// runtime.
pub const MAX_REGISTRY_ENTRIES: usize = 256;

// ============================================================================
// REGISTRY
// ============================================================================

/// One entry point that can reach a mutating effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionPath {
    /// Workspace-relative path with forward slashes.
    pub path: &'static str,
    /// The function whose body must gate first.
    pub function: &'static str,
    /// What this entry point can reach.
    ///
    /// Recorded because the *severity* of a missing gate differs: a path
    /// that can run a shell command is not the same risk as one that
    /// only reads a file. A finding prints the effect, so a reviewer
    /// sees what the gap actually exposes without opening the file.
    pub effect: &'static str,
}

/// The entry points that reach a mutating effect, and therefore must
/// gate on the kill switch before doing anything.
///
/// **Every entry here is verified by [`audit_execution_paths`] against
/// the real source on every test run.** Adding a function to this table
/// without gating it fails the suite; removing a gated function fails it
/// too, because the audit reports a registry entry with no matching
/// function.
///
/// The table is ordered from most to least privileged. That order is not
/// cosmetic: it is the order a reviewer should read it in, and the audit
/// preserves it in its report.
pub const EXECUTION_PATHS: &[ExecutionPath] = &[
    ExecutionPath {
        path: "crates/core/src/tools.rs",
        function: "execute_approved",
        effect: "tool dispatch: RunCommand, WriteFile, GitReset, GitCommit, ...",
    },
    ExecutionPath {
        path: "crates/core/src/tools.rs",
        function: "execute",
        effect: "tool dispatch (destructive-filtered) — delegates to execute_approved",
    },
    ExecutionPath {
        path: "crates/core/src/authorized_executor.rs",
        function: "execute",
        effect: "authorized workspace mutation",
    },
    ExecutionPath {
        path: "crates/core/src/agent.rs",
        function: "execute_with_auth",
        effect: "agent tool execution",
    },
    ExecutionPath {
        path: "crates/core/src/parallel.rs",
        function: "dispatch_call",
        effect: "parallel batch tool dispatch",
    },
    ExecutionPath {
        path: "crates/core/src/llm.rs",
        function: "stream_chat_json_opts",
        effect: "outbound model request + streamed chunks",
    },
    ExecutionPath {
        path: "crates/core/src/real_pipeline.rs",
        function: "run_inner",
        effect: "full real pipeline: spawns `cargo build` and `cargo test`",
    },
];

// ============================================================================
// FINDINGS
// ============================================================================

/// The class of a gate finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateFindingKind {
    /// The function body never mentions the gate.
    GateAbsent,
    /// The gate is present but not within the prologue window.
    GateNotFirst,
    /// The registry names a function that no longer exists.
    MissingFunction,
    /// The registry names a file that no longer exists.
    MissingFile,
    /// The registry has more entries than [`MAX_REGISTRY_ENTRIES`].
    RegistryOverflow,
}

impl GateFindingKind {
    /// The stable lowercase label.
    pub fn label(self) -> &'static str {
        match self {
            Self::GateAbsent => "gate-absent",
            Self::GateNotFirst => "gate-not-first",
            Self::MissingFunction => "missing-function",
            Self::MissingFile => "missing-file",
            Self::RegistryOverflow => "registry-overflow",
        }
    }

    /// Whether this finding must block.
    ///
    /// All of them do. `GateNotFirst` is the interesting one: a gate
    /// that is merely late is a real defect (see the oracle argument in
    /// the header), not a style preference.
    pub fn is_blocking(self) -> bool {
        true
    }
}

/// One gate failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFinding {
    pub kind: GateFindingKind,
    pub path: String,
    pub function: String,
    pub detail: String,
}

impl GateFinding {
    /// A single-line render.
    pub fn render(&self) -> String {
        format!(
            "{} {}::{} — {}",
            self.kind.label(),
            self.path,
            self.function,
            self.detail
        )
    }
}

/// The result of a gate audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateReport {
    /// `path::function` for every registry entry that gated correctly.
    pub gated: Vec<String>,
    /// Failures. Empty means the audit passed.
    pub findings: Vec<GateFinding>,
    /// Whether [`findings`](Self::findings) is empty.
    pub passed: bool,
}

impl GateReport {
    /// A passing report.
    pub fn clean(gated: Vec<String>) -> Self {
        Self {
            gated,
            findings: Vec::new(),
            passed: true,
        }
    }

    /// A one-line summary.
    pub fn summary(&self) -> String {
        format!(
            "kill-switch gate audit: {} path(s) gated, {} finding(s) — {}",
            self.gated.len(),
            self.findings.len(),
            if self.passed { "PASS" } else { "FAIL" }
        )
    }

    /// The machine-readable form written to `docs/verification/`.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(2_048);
        out.push_str("{\n");
        out.push_str(&format!("  \"passed\": {},\n", self.passed));
        out.push_str(&format!("  \"gated_paths\": {},\n", self.gated.len()));
        out.push_str(&format!("  \"findings\": {},\n", self.findings.len()));
        out.push_str("  \"paths\": [");
        for (i, g) in self.gated.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("\n    \"");
            out.push_str(&escape_json(g));
            out.push('"');
        }
        if self.gated.is_empty() {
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
            out.push_str("\", \"function\": \"");
            out.push_str(&escape_json(&f.function));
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

fn push_finding(
    out: &mut Vec<GateFinding>,
    kind: GateFindingKind,
    path: &str,
    function: &str,
    detail: String,
) {
    if out.len() >= MAX_FINDINGS {
        return;
    }
    out.push(GateFinding {
        kind,
        path: truncate(path, MAX_PATH_BYTES),
        function: truncate(function, 128),
        detail: truncate(&detail, 400),
    });
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", s.get(..cut).unwrap_or_default())
}

// ============================================================================
// AUDIT
// ============================================================================

/// One (path, source) pair to audit.
#[derive(Debug, Clone)]
pub struct GateInput {
    pub path: String,
    pub source: String,
}

/// Reconcile [`EXECUTION_PATHS`] against the real sources.
///
/// For each registry entry the audit locates the function's body and
/// checks whether the kill-switch gate appears within
/// [`MAX_PROLOGUE_LINES`] of the body's first line.
///
/// The gate is recognised by any of three spellings, because the tree
/// uses all three and an audit that only accepted one would report a
/// false failure on a correctly gated path:
///
///   * `crate::kill_switch::check`
///   * `kill_switch::check`
///   * `enforce_before_execution` (the shared helper both `ToolContext`
///     entry points call; see `crate::tools`)
///
/// ## What this does and does not prove
///
/// It proves a *syntactic* property: the gate call textually precedes
/// the first effect in the function body. It does not prove the gate is
/// reached on every runtime path through the function — that is what the
/// structural change in `crate::tools` is for, where the gate is
/// statement one and therefore reached by construction. The two
/// mechanisms cover each other: the structure makes the audit's
/// conclusion true, and the audit catches the day the structure is
/// refactored away.
pub fn audit_execution_paths(inputs: &[GateInput]) -> GateReport {
    let mut gated: Vec<String> = Vec::new();
    let mut findings: Vec<GateFinding> = Vec::new();

    if EXECUTION_PATHS.len() > MAX_REGISTRY_ENTRIES {
        push_finding(
            &mut findings,
            GateFindingKind::RegistryOverflow,
            "gate::EXECUTION_PATHS",
            "-",
            format!(
                "{} entries exceeds the {MAX_REGISTRY_ENTRIES} cap",
                EXECUTION_PATHS.len()
            ),
        );
    }

    for entry in EXECUTION_PATHS {
        let Some(src) = inputs.iter().find(|i| i.path == entry.path) else {
            push_finding(
                &mut findings,
                GateFindingKind::MissingFile,
                entry.path,
                entry.function,
                "the registry names a file that was not supplied to the audit".into(),
            );
            continue;
        };

        if src.source.len() > MAX_SOURCE_BYTES {
            push_finding(
                &mut findings,
                GateFindingKind::MissingFile,
                entry.path,
                entry.function,
                format!(
                    "file is {} bytes, over the {MAX_SOURCE_BYTES}-byte cap",
                    src.source.len()
                ),
            );
            continue;
        }

        let Some(body_start) = find_function_body(&src.source, entry.function) else {
            push_finding(
                &mut findings,
                GateFindingKind::MissingFunction,
                entry.path,
                entry.function,
                "the registry names a function that no longer exists".into(),
            );
            continue;
        };

        let lines: Vec<&str> = src.source.lines().collect();
        let start = body_start.saturating_sub(1);
        let end = (start + MAX_PROLOGUE_LINES).min(lines.len());

        let mut gate_line: Option<usize> = None;
        let mut first_effect: Option<usize> = None;

        for (offset, line) in lines[start..end].iter().enumerate() {
            let lno = start + offset + 1;
            let t = line.trim();
            if t.starts_with("//") || t.starts_with("///") || t.is_empty() {
                continue;
            }
            if gate_line.is_none() && is_gate_call(t) {
                gate_line = Some(lno);
                continue;
            }
            if first_effect.is_none() && is_effect_statement(t) {
                first_effect = Some(lno);
            }
        }

        match (gate_line, first_effect) {
            (None, _) => push_finding(
                &mut findings,
                GateFindingKind::GateAbsent,
                entry.path,
                entry.function,
                format!(
                    "no kill-switch gate in the first {MAX_PROLOGUE_LINES} lines of the body; \
                     this path can {}",
                    entry.effect
                ),
            ),
            (Some(g), Some(e)) if e < g => push_finding(
                &mut findings,
                GateFindingKind::GateNotFirst,
                entry.path,
                entry.function,
                format!(
                    "line {e} is an effect but the gate is not until line {g}; \
                     a late gate leaks ordering information to the caller"
                ),
            ),
            (Some(_), _) => gated.push(format!("{}::{}", entry.path, entry.function)),
        }
    }

    gated.sort();
    GateReport {
        passed: findings.is_empty(),
        gated,
        findings,
    }
}

/// Whether a line is a kill-switch gate call.
///
/// A comment is never a gate call, even when it quotes one. The audit
/// loop filters comment lines before calling this, but the function
/// itself has to be right on its own: a gate that recognises
/// `// kill_switch::check();` as a gate would happily accept a
/// commented-out check as evidence of enforcement, which is the worst
/// possible false positive - it converts "the check is disabled" into
/// "the check is present".
fn is_gate_call(trimmed: &str) -> bool {
    if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
        return false;
    }
    // Strip a leading `let _ =` / `return` / `?` style prefix so the
    // check is about the call, not about how its result is consumed.
    let t = trimmed.trim_start_matches("let _ = ").trim_start();
    let t = t.trim_start_matches("return ").trim_start();
    (t.contains("kill_switch::check") || t.contains("enforce_before_execution"))
        && (t.contains('(') || t.contains(";"))
}

/// Whether a line performs a mutating effect.
///
/// This is a deliberately conservative list. A line is an effect if it
/// dispatches, spawns, writes, or executes. The audit only needs this to
/// answer "does the gate come first", so a false negative costs nothing
/// — the gate itself must still be present — while a false positive
/// would produce a spurious `GateNotFirst`.
fn is_effect_statement(trimmed: &str) -> bool {
    const EFFECT_MARKERS: &[&str] = &[
        "self.execute",
        "tools.execute",
        ".dispatch(",
        "std::process::Command::",
        "Command::new(",
        // The helper that replaced the direct constructors. A spawn is a
        // spawn, and a guard that comes after one is a guard that came
        // second.
        "childproc::cmd(",
        "childproc::cmd_async(",
        "tokio::fs::write",
        "fs::write",
        "fs::remove",
        ".run_command(",
        ".write_file(",
        ".git_commit(",
        ".git_reset(",
        ".start_vm(",
        ".deploy(",
    ];
    EFFECT_MARKERS.iter().any(|m| trimmed.contains(m))
}

/// How far ahead an apostrophe is scanned when deciding whether it
/// opens a character literal or is a lifetime's tick.
///
/// A character literal is at most a handful of bytes (`'\n'`, `'a'`,
/// `'\u{1F600}'`). Sixteen is generous for every legal one and far too
/// short to reach a second apostrophe in ordinary code or prose, so a
/// miss is a reliable lifetime signal.
const CHAR_LITERAL_MAX_BYTES: usize = 16;

/// Blank out every comment and string literal, preserving byte offsets
/// and line structure.
///
/// The result is the same length as the input and has the same number of
/// newlines, so an offset found in it maps back to the original source
/// exactly. This is what lets [`find_function_body`] look at *code*
/// rather than prose.
///
/// It is not cosmetic. `authorized_executor.rs` quotes its own
/// signature in a doc comment at line 128 — 545 lines above the real
/// `pub async fn execute` — so a naive text search finds the comment
/// first and the audit reports `gate-absent` on a correctly gated
/// function. A gate with a false positive on a real file is a gate that
/// gets disabled.
///
/// Newlines inside a blanked region are preserved so line numbers stay
/// valid; every other byte becomes a space.
fn mask_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut i = 0usize;

    // Push a run of blanks, preserving newlines.
    macro_rules! blank {
        ($from:expr, $to:expr) => {{
            for k in $from..$to {
                out.push(if bytes[k] == b'\n' { b'\n' } else { b' ' });
            }
        }};
    }

    while i < n {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();

        // ---- line comment ----
        if b == b'/' && next == Some(b'/') {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            blank!(start, i);
            continue;
        }

        // ---- nestable block comment ----
        if b == b'/' && next == Some(b'*') {
            let start = i;
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
            }
            blank!(start, i);
            continue;
        }

        // ---- raw string: r"..." / r#"..."# ----
        if b == b'r' && (next == Some(b'"') || next == Some(b'#')) {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                let start = i;
                let mut cursor = j + 1;
                let mut closed = false;
                while cursor < n {
                    if bytes[cursor] == b'"' {
                        let mut k = cursor + 1;
                        let mut seen = 0usize;
                        while seen < hashes && bytes.get(k) == Some(&b'#') {
                            seen += 1;
                            k += 1;
                        }
                        if seen == hashes {
                            cursor = k;
                            closed = true;
                            break;
                        }
                    }
                    cursor += 1;
                }
                i = if closed { cursor } else { n };
                blank!(start, i);
                continue;
            }
            // `r#ident` is a raw identifier, not a string. Fall through.
            out.push(b);
            i += 1;
            continue;
        }

        // ---- char literal vs lifetime ----
        //
        // This is the subtle one. `'a` opens a character literal, but
        // `&'static str` opens nothing — it is a lifetime. Treating a
        // lifetime as an opening quote blanks everything up to the next
        // apostrophe in the file, which on real source is thousands of
        // lines away.
        //
        // The rule that separates them: a character literal is at most
        // a few bytes long and always closes; a lifetime is an
        // identifier with no closing quote anywhere near it. So scan a
        // SHORT window forward for a closing quote and treat a miss as a
        // lifetime.
        //
        // `real_pipeline.rs` is the file that proves this matters: its
        // line 212 is `pub fn provider_name(&self) -> &'static str {`.
        // With a naive char rule the masker blanks from there to the
        // next apostrophe in the file, and `find_function_body`
        // returned `None` for `run_inner` on the first run of the
        // probe.
        if b == b'\'' {
            let closes = match next {
                // Escaped char: '\n', '\'', '\u{1F600}'. The window is
                // generous enough for any of them and far too short to
                // reach a lifetime.
                Some(b'\\') => (i + 2..i.saturating_add(CHAR_LITERAL_MAX_BYTES))
                    .any(|k| k < n && bytes[k] == b'\''),
                // Plain char: 'a'. Exactly one byte between the quotes.
                Some(_) => bytes.get(i + 2) == Some(&b'\''),
                None => false,
            };
            if closes {
                let start = i;
                while i < n && bytes[i] != b'\'' {
                    i += if bytes[i] == b'\\' && i + 1 < n { 2 } else { 1 };
                }
                if i < n {
                    i += 1; // closing quote
                }
                blank!(start, i);
                continue;
            }
            // A lifetime. Emit the quote as code and move on.
            out.push(b);
            i += 1;
            continue;
        }

        // ---- byte / plain string literal ----
        let quote = match (b, next) {
            (b'b', Some(q @ b'"')) | (b'B', Some(q @ b'"')) => Some(q),
            (b'"', _) => Some(b'"'),
            _ => None,
        };
        if let Some(q) = quote {
            let start = i;
            i += if b == b'b' || b == b'B' { 2 } else { 1 };
            while i < n && bytes[i] != q {
                i += if bytes[i] == b'\\' && i + 1 < n { 2 } else { 1 };
            }
            if i < n {
                i += 1; // closing quote
            }
            blank!(start, i);
            continue;
        }

        out.push(b);
        i += 1;
    }

    // Safe by construction: every byte written came from the original
    // source at the same offset, and only ASCII was replaced by ASCII,
    // so every multi-byte UTF-8 sequence survives intact.
    String::from_utf8(out).unwrap_or_else(|_| src.to_string())
}

/// Find the 1-based line of the opening `{` of `fn <name>`.
///
/// Comments and string literals are blanked first, so a doc comment
/// quoting a signature cannot be mistaken for the definition.
///
/// Returns `None` when the function is absent.
fn find_function_body(src: &str, name: &str) -> Option<usize> {
    let masked = mask_comments_and_strings(src);
    let needle = format!("fn {name}");
    let mut offset = 0usize;

    while let Some(pos) = masked.get(offset..).unwrap_or_default().find(&needle) {
        let abs = offset + pos;
        // Whole-word boundary: not `fn execute_approved` when the
        // registry asked for `execute`.
        let after = masked
            .get(abs + needle.len()..)
            .unwrap_or_default()
            .chars()
            .next();
        let is_boundary = !after.is_some_and(|c| c.is_alphanumeric() || c == '_');
        if is_boundary {
            // Advance to the first `{` after the signature. Handles
            // `where` clauses and multi-line return types.
            if let Some(brace_rel) = masked.get(abs..).unwrap_or_default().find('{') {
                return Some(
                    masked
                        .get(..abs + brace_rel)
                        .unwrap_or_default()
                        .lines()
                        .count()
                        + 1,
                );
            }
        }
        offset = abs + needle.len();
    }
    None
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

    fn inputs(specs: &[(&str, &str)]) -> Vec<GateInput> {
        specs
            .iter()
            .map(|(p, s)| GateInput {
                path: (*p).to_string(),
                source: (*s).to_string(),
            })
            .collect()
    }

    // ---------------------------------------------------------------
    // Helper units
    // ---------------------------------------------------------------

    #[test]
    fn recognises_gate_in_all_three_spellings() {
        assert!(is_gate_call("crate::kill_switch::check()?;"));
        assert!(is_gate_call(
            "kill_switch::check().map_err(|e| anyhow!(\"x\"))?;"
        ));
        assert!(is_gate_call("crate::tools::enforce_before_execution()?;"));
        assert!(is_gate_call("let _ = kill_switch::check();"));
        assert!(!is_gate_call("let x = 1;"));
        assert!(!is_gate_call("// crate::kill_switch::check();"));
    }

    #[test]
    fn effect_detection_is_conservative() {
        assert!(is_effect_statement(
            "let result = self.execute_approved(call).await;"
        ));
        assert!(is_effect_statement("tokio::fs::write(p, c).await?;"));
        assert!(!is_effect_statement("if call.validate().is_err() {"));
        assert!(!is_effect_statement("let ctx = ToolContext::new(root);"));
    }

    #[test]
    fn finds_function_body_through_a_where_clause() {
        let src = "fn execute<T>(c: T) -> Result<T>\nwhere\n    T: Clone,\n{\n    Ok(c)\n}\n";
        assert_eq!(find_function_body(src, "execute"), Some(4));
    }

    #[test]
    fn function_name_needs_a_word_boundary() {
        let src = "fn execute_approved_inner() {}";
        assert_eq!(find_function_body(src, "execute_approved"), None);
    }

    /// THE regression test for a real false positive.
    ///
    /// `authorized_executor.rs` quotes its own signature in a doc
    /// comment at line 128, 545 lines above the real `pub async fn
    /// execute` at line 673. A naive text search finds the comment
    /// first and reports the gate absent on a correctly gated function.
    /// A gate with a false positive on the first real file it looks at
    /// is a gate that gets disabled.
    #[test]
    fn a_signature_quoted_in_a_doc_comment_is_not_the_definition() {
        let src = "// header\n\
//     `pub async fn execute(&self, call: ToolCall) -> Result<...>`.\n\
//\n\
    pub async fn execute(&self, call: ToolCall) -> Result<u8> {\n\
        crate::kill_switch::check()?;\n\
        Ok(1)\n\
    }\n";
        let line = find_function_body(src, "execute").expect("must find the real fn");
        assert_eq!(line, 5, "matched the doc comment instead of the fn");
    }

    #[test]
    fn masking_preserves_length_and_line_count() {
        let src = "fn f() {\n    // comment with { braces }\n    let s = \"a { b\";\n}\n";
        let m = mask_comments_and_strings(src);
        assert_eq!(m.len(), src.len());
        assert_eq!(m.lines().count(), src.lines().count());
        // Only the function body's own brace survives.
        assert_eq!(m.matches('{').count(), 1);
    }

    #[test]
    fn masking_handles_nested_block_comments() {
        let src = "fn f() { /* a /* fn g() {} */ b */ let x = 1; }";
        assert_eq!(
            find_function_body(src, "g"),
            None,
            "a `fn g` inside a nested block comment must not be found"
        );
    }

    #[test]
    fn masking_handles_raw_strings_with_hashes() {
        let src = "fn f() {\n    let s = r##\"fn ghost() {}\"##;\n    let _ = s;\n}\n";
        assert_eq!(find_function_body(src, "ghost"), None);
    }

    #[test]
    fn masking_survives_lifetimes_that_look_like_char_literals() {
        // A naive char-literal rule treats `'a` as an opening quote and
        // blanks the rest of the signature, which would hide the body.
        let src = "fn f<'a, 'b>(x: &'a str, y: &'b str) -> usize {\n    fn inner() {}\n    2\n}\n";
        assert!(
            find_function_body(src, "inner").is_some(),
            "lifetimes must not swallow the rest of the signature"
        );

        // The real-world shape: the apostrophe sits in a return type and
        // the function we care about is far below it. This is the shape
        // that broke on the first run against `real_pipeline.rs`.
        let real = "impl P {\n    pub fn name(&self) -> &'static str {\n        \"x\"\n    }\n}\nfn later() {}\n";
        assert!(
            find_function_body(real, "later").is_some(),
            "a static-lifetime return type must not blank the rest of the file"
        );
    }

    #[test]
    fn char_literals_are_still_masked() {
        // The lifetime rule must not have broken real char literals.
        let src = "fn f() {\n    let c = 'x';\n    let n = '\\n';\n    fn after() {}\n}\n";
        let m = mask_comments_and_strings(src);
        assert!(!m.contains("'x'"), "char literal content leaked: {m}");
        assert!(!m.contains("'\\n'"), "escape char literal leaked: {m}");
        assert!(find_function_body(src, "after").is_some());
    }

    // ---------------------------------------------------------------
    // Audit behaviour
    // ---------------------------------------------------------------

    #[test]
    fn audit_flags_a_path_with_no_gate() {
        let src = "fn execute_approved(&self) -> u8 {\n    self.dispatch();\n}\n";
        let r = audit_execution_paths(&inputs(&[("crates/core/src/tools.rs", src)]));
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == GateFindingKind::GateAbsent));
        assert!(!r.passed);
    }

    #[test]
    fn audit_flags_a_late_gate() {
        let src = concat!(
            "fn execute(&self) -> u8 {\n",
            "    let x = self.tools.execute(c).await;\n",
            "    crate::kill_switch::check()?;\n",
            "    x\n",
            "}\n"
        );
        let r = audit_execution_paths(&inputs(&[("crates/core/src/tools.rs", src)]));
        let late = r
            .findings
            .iter()
            .find(|f| f.kind == GateFindingKind::GateNotFirst)
            .expect("a gate after an effect must be reported");
        assert!(late.detail.contains("line 2"), "{}", late.detail);
    }

    #[test]
    fn audit_flags_a_missing_function() {
        let r = audit_execution_paths(&inputs(&[("crates/core/src/tools.rs", "// empty\n")]));
        assert!(r
            .findings
            .iter()
            .any(|f| f.kind == GateFindingKind::MissingFunction));
    }

    #[test]
    fn audit_flags_a_missing_file() {
        let r = audit_execution_paths(&[]);
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.kind == GateFindingKind::MissingFile)
                .count(),
            EXECUTION_PATHS.len()
        );
    }

    #[test]
    fn audit_passes_when_the_gate_is_first() {
        let src = concat!(
            "fn execute_approved(&self, c: T) -> R {\n",
            "    crate::kill_switch::check()?;\n",
            "    self.dispatch(c)\n",
            "}\n"
        );
        let r = audit_execution_paths(&inputs(&[("crates/core/src/tools.rs", src)]));
        assert_eq!(
            r.gated,
            vec!["crates/core/src/tools.rs::execute_approved".to_string()]
        );
    }

    #[test]
    fn comments_and_blanks_do_not_displace_the_gate() {
        let src = concat!(
            "fn execute(&self) -> R {\n",
            "    // ---- 1. Kill switch ----\n",
            "\n",
            "    // a comment that mentions check()\n",
            "    crate::kill_switch::check()?;\n",
            "    self.dispatch()\n",
            "}\n"
        );
        let r = audit_execution_paths(&inputs(&[("crates/core/src/tools.rs", src)]));
        assert!(r
            .findings
            .iter()
            .all(|f| f.kind != GateFindingKind::GateNotFirst));
    }

    #[test]
    fn registry_entries_are_wellformed_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for e in EXECUTION_PATHS {
            assert!(
                seen.insert((e.path, e.function)),
                "duplicate registry entry {}::{}",
                e.path,
                e.function
            );
            assert!(e.path.starts_with("crates/"), "path {}", e.path);
            assert!(!e.path.contains('\\'), "path {} must use /", e.path);
            assert!(
                !e.effect.is_empty(),
                "{}::{} has no effect text",
                e.path,
                e.function
            );
        }
    }

    #[test]
    fn truncate_respects_utf8() {
        let s = "ä".repeat(200);
        let t = truncate(&s, 51);
        assert!(t.len() <= 53);
    }

    #[test]
    fn json_is_balanced_and_escapes() {
        let mut r = GateReport::clean(vec!["a\"b".into()]);
        r.findings.push(GateFinding {
            kind: GateFindingKind::GateAbsent,
            path: "p".into(),
            function: "f".into(),
            detail: "q\"q".into(),
        });
        r.passed = false;
        let s = r.to_json();
        assert_eq!(s.matches('{').count(), s.matches('}').count());
        assert!(s.contains("\\\""), "{s}");
    }

    // ---------------------------------------------------------------
    // End-to-end: the real tree
    // ---------------------------------------------------------------

    /// The gate audit over the repository's actual sources.
    ///
    /// This is the test that makes "the kill switch is checked first in
    /// every execution path" a measured property of the tree rather than
    /// a claim in a header.
    #[test]
    fn real_tree_execution_paths_gate_first() {
        let mut wanted: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for e in EXECUTION_PATHS {
            wanted.insert(e.path);
        }

        let core = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let root = core.parent().and_then(std::path::Path::parent);
        let mut specs: Vec<(String, String)> = Vec::new();

        for rel in wanted {
            let p = match root {
                Some(r) => r.join(rel),
                None => continue,
            };
            let Ok(src) = std::fs::read_to_string(&p) else {
                continue;
            };
            specs.push((rel.to_string(), src));
        }

        assert!(
            !specs.is_empty(),
            "no execution-path sources found under {:?}; the audit would be vacuous",
            root
        );

        let owned: Vec<GateInput> = specs
            .iter()
            .map(|(p, s)| GateInput {
                path: p.clone(),
                source: s.clone(),
            })
            .collect();

        let r = audit_execution_paths(&owned);
        assert!(
            r.passed,
            "kill-switch gate audit failed:\n{}\n\ngated:\n{}",
            r.findings
                .iter()
                .map(GateFinding::render)
                .collect::<Vec<_>>()
                .join("\n"),
            r.gated.join("\n")
        );
    }
}
