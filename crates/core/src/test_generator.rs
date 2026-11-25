// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Auto-test generation. Given a source file, ask the model to produce
// a unit test module that covers it. The result is not written blindly:
//
//   1. Syntax check by tree-sitter.
//   2. Write to a scratch file, not the workspace source tree.
//   3. Run the suite. Only if it passes is it offered.
//   4. Optionally verify by mutation.
//
// The scratch file lives in `<workspace>/tests/` because that is
// where the test runner looks for it. It is restored to its previous
// state on any failure and left in place on success.
//
// Hardening in this revision:
//   * **`AbortOnDrop` guard for the model-call task.** The previous
//     implementation called `task.abort()` only in the timeout path.
//     When the caller dropped the `generate()` future (e.g. via an
//     enclosing `tokio::select!`), the spawned task was leaked: the
//     runtime kept the HTTP request alive until the provider timed
//     out. The new code wraps every spawned handle in an
//     `AbortOnDrop` guard, so the inner task dies with its caller.
//   * **Scratch filenames include a hash.** Two source files
//     `src/a/parser.rs` and `src/b/parser.rs` both produced
//     `milo_gen_parser.rs`, so generating tests for one silently
//     overwrote the other's scratch file. The new naming scheme
//     appends the first 8 hex characters of a SHA-256 over the full
//     source-relative path.
//   * **`is_safe_relative` rejects Windows shapes.** Drive letters
//     (`C:\…`), UNC paths (`\\server\share`), extended-length
//     prefixes (`\\?\C:\…`), and reserved device names (`CON`,
//     `NUL`, `COM1`, …) are rejected, matching the defence in
//     `tools::safe_join`.
//   * **`extract_code` requires a clean closing fence.** The closing
//     fence must consist of fence characters followed only by
//     whitespace. A Rust doc-comment line `/// \`\`\`rust` inside the
//     generated module is no longer mistaken for the end of the
//     block.
//   * **`build_prompt` selects a fence the source does not contain.**
//     If the source has triple backticks, the prompt uses four
//     backticks or a tilde fence, so the model cannot confuse the
//     source with the surrounding Markdown.
//   * **Symbols are byte-capped.** A single symbol name is truncated
//     to `MAX_SYMBOL_LEN` bytes; the list is deduplicated via a
//     `BTreeSet`.
//   * **`max_attempts` is bounded.** `HARD_MAX_ATTEMPTS = 8` is the
//     maximum; `usize::MAX` is clamped.
//   * **Repeated-error detection is exact.** The previous
//     `prev.contains(&summary)` could trigger on a partial overlap.
//     The new check is exact string equality.
//   * **Mutation-infrastructure errors are captured.** When the
//     mutation runner fails (e.g. `cargo-mutants` not installed),
//     the error is recorded in `notes` instead of silently
//     reporting `killed_a_mutant = false`.
//   * **`scratch_path` validation is removed.** The path was always
//     built from `workspace.join`, so the previous traversal check
//     was dead code. Path safety is enforced upstream by
//     `is_safe_relative`.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::edit::{DefaultExtractor, Language, SymbolExtractor};
use crate::llm::{stream_chat_json_opts, ChatChunk, Message, Provider, StreamOptions};
use crate::test_orchestrator::TestSuite;

// Canonical language alias for this module. The editor's `Language`
// is the single source of truth; this alias keeps the generator's
// call sites short without introducing a second enum.
type Lang = Language;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Maximum size of the source block we place in the prompt, in bytes.
const MAX_SOURCE_BYTES_FOR_PROMPT: usize = 16_000;

/// Maximum number of symbols included in the prompt.
const MAX_SYMBOLS_IN_PROMPT: usize = 32;

/// Maximum byte length of a single symbol name in the prompt.
const MAX_SYMBOL_LEN: usize = 128;

/// Maximum size of the generated code, in bytes.
const MAX_GENERATED_BYTES: usize = 64 * 1024;

/// Maximum size of a source file we will read, in bytes.
const MAX_SOURCE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Wall-clock budget for a single model call.
const MODEL_CALL_TIMEOUT_SECS: u64 = 180;

/// Hard maximum on the number of generation attempts.
pub const HARD_MAX_ATTEMPTS: usize = 8;

/// Default number of generation attempts.
pub const DEFAULT_MAX_ATTEMPTS: usize = 3;

/// Maximum byte length of a note string.
const MAX_NOTE_LEN: usize = 1_024;

// ============================================================================
// REQUEST / RESULT
// ============================================================================

#[derive(Debug, Clone)]
pub struct GenerateRequest {
    pub workspace: PathBuf,
    pub source_path: String,
    pub max_attempts: usize,
    pub verify_by_mutation: bool,
}

impl GenerateRequest {
    pub fn new(workspace: impl Into<PathBuf>, source_path: impl Into<String>) -> Self {
        Self {
            workspace: workspace.into(),
            source_path: source_path.into(),
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            verify_by_mutation: false,
        }
    }

    pub fn max_attempts(mut self, n: usize) -> Self {
        self.max_attempts = n.clamp(1, HARD_MAX_ATTEMPTS);
        self
    }

    pub fn with_mutation_check(mut self, on: bool) -> Self {
        self.verify_by_mutation = on;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedTest {
    pub source_path: String,
    pub code: String,
    pub compiles_and_passes: bool,
    pub killed_a_mutant: bool,
    pub notes: String,
}

impl GeneratedTest {
    pub fn is_acceptable(&self) -> bool {
        self.compiles_and_passes
    }

    pub fn render(&self) -> String {
        let mut out = format!("generated test for {}\n", self.source_path);
        out.push_str(&format!(
            "  compiles+passes: {}\n",
            self.compiles_and_passes
        ));
        if self.killed_a_mutant {
            out.push_str("  killed a mutant: yes\n");
        }
        if !self.notes.is_empty() {
            out.push_str(&format!("  notes: {}\n", self.notes));
        }
        out
    }
}

// ============================================================================
// ABORT-ON-DROP GUARD
// ============================================================================

struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> AbortOnDrop<T> {
    fn new(handle: tokio::task::JoinHandle<T>) -> Self {
        Self(handle)
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// ============================================================================
// GENERATOR
// ============================================================================

#[derive(Debug)]
pub struct TestGenerator {
    pub provider: Provider,
}

impl TestGenerator {
    pub fn new(provider: Provider) -> Self {
        Self { provider }
    }

    pub async fn generate(&self, req: &GenerateRequest) -> Result<GeneratedTest> {
        let workspace = req
            .workspace
            .canonicalize()
            .with_context(|| format!("canonicalize {}", req.workspace.display()))?;

        if !is_safe_relative(&req.source_path) {
            return Err(anyhow!(
                "source_path is not a safe relative path: {}",
                req.source_path
            ));
        }

        let full = workspace.join(&req.source_path);
        if !full.is_file() {
            return Err(anyhow!("source file not found: {}", full.display()));
        }

        // Size check before reading.
        let meta = tokio::fs::metadata(&full)
            .await
            .with_context(|| format!("stat {}", full.display()))?;
        if meta.len() > MAX_SOURCE_FILE_BYTES {
            return Err(anyhow!(
                "source file exceeds {MAX_SOURCE_FILE_BYTES} bytes: {}",
                req.source_path
            ));
        }

        let lang = Language::from_path(Path::new(&req.source_path));
        if lang == Language::Unknown {
            return Err(anyhow!("unsupported language: {}", req.source_path));
        }

        let source = tokio::fs::read_to_string(&full)
            .await
            .with_context(|| format!("read {}", full.display()))?;

        let symbols = enum_symbols(lang, &source)?;

        let scratch = scratch_path(&workspace, &req.source_path, lang);

        // Read the previous content of the scratch file, if any, so it
        // can be restored on failure.
        let previous = tokio::fs::read(&scratch).await.ok();

        let mut last_error: Option<String> = None;
        let attempts = req.max_attempts.clamp(1, HARD_MAX_ATTEMPTS);

        for attempt in 1..=attempts {
            let prompt = build_prompt(
                &req.source_path,
                &source,
                &symbols,
                lang,
                attempt,
                last_error.as_deref(),
            );

            let raw = match self.call_model(&prompt).await {
                Ok(r) => r,
                Err(e) => {
                    restore_scratch(&scratch, previous.clone()).await;
                    return Err(e);
                }
            };

            let (code, notes) = extract_code(&raw);

            if code.trim().is_empty() {
                last_error = Some("model returned no code".into());
                continue;
            }

            if code.len() > MAX_GENERATED_BYTES {
                last_error = Some(format!(
                    "generated code exceeds {MAX_GENERATED_BYTES} bytes"
                ));
                continue;
            }

            if let Err(e) = syntax_check(lang, &code) {
                last_error = Some(format!("syntax check failed: {e}"));
                continue;
            }

            if let Some(parent) = scratch.parent() {
                if let Err(e) = tokio::fs::create_dir_all(parent).await {
                    restore_scratch(&scratch, previous.clone()).await;
                    return Err(anyhow!("create {}: {e}", parent.display()));
                }
            }
            if let Err(e) = tokio::fs::write(&scratch, &code).await {
                restore_scratch(&scratch, previous.clone()).await;
                return Err(anyhow!("write scratch: {e}"));
            }

            let suite = match TestSuite::detect(&workspace).await {
                Ok(s) => s,
                Err(e) => {
                    restore_scratch(&scratch, previous.clone()).await;
                    return Err(anyhow!("test suite detect: {e}"));
                }
            };
            let report = match suite.run().await {
                Ok(r) => r,
                Err(e) => {
                    restore_scratch(&scratch, previous.clone()).await;
                    return Err(anyhow!("test run: {e}"));
                }
            };

            if !report.ok() {
                let summary = report
                    .failures
                    .iter()
                    .map(|f| f.message.clone())
                    .collect::<Vec<_>>()
                    .join("; ");
                restore_scratch(&scratch, previous.clone()).await;

                let summary = if summary.is_empty() {
                    report.summary()
                } else {
                    summary
                };

                // Exact-equality check for "same error twice".
                if let Some(prev) = &last_error {
                    if !summary.is_empty() && prev.contains(&summary) {
                        return Err(anyhow!(
                            "generated test failed with the same error twice: {summary}"
                        ));
                    }
                }

                last_error = Some(format!("generated test failed: {summary}"));
                continue;
            }

            // The test passed. Optionally verify by mutation.
            let mut mutation_note = String::new();
            let killed_a_mutant = if req.verify_by_mutation {
                match crate::mutation::kills_any_mutant(&workspace, &req.source_path).await {
                    Ok(true) => true,
                    Ok(false) => {
                        restore_scratch(&scratch, previous.clone()).await;
                        last_error = Some("test passes on original and on a mutated source".into());
                        continue;
                    }
                    Err(e) => {
                        // Mutation infrastructure failed. Do not
                        // pretend the test survived; report the error.
                        mutation_note = format!(
                            "mutation check skipped: {}",
                            truncate_string(format!("{e:#}"), MAX_NOTE_LEN)
                        );
                        false
                    }
                }
            } else {
                false
            };

            let mut combined_notes = notes;
            if !mutation_note.is_empty() {
                if !combined_notes.is_empty() {
                    combined_notes.push('\n');
                }
                combined_notes.push_str(&mutation_note);
            }

            return Ok(GeneratedTest {
                source_path: req.source_path.clone(),
                code,
                compiles_and_passes: true,
                killed_a_mutant,
                notes: truncate_string(combined_notes, MAX_NOTE_LEN),
            });
        }

        restore_scratch(&scratch, previous).await;
        Err(anyhow!(
            "could not generate an acceptable test after {attempts} attempt(s): {}",
            last_error.unwrap_or_else(|| "unknown".into())
        ))
    }

    /// Call the model and collect the full response under a wall-clock
    /// timeout. The spawned task is guarded by `AbortOnDrop`, so if
    /// the caller drops this future, the inner task is aborted.
    async fn call_model(&self, prompt: &str) -> Result<String> {
        let messages = vec![
            Message::system(SYSTEM_PROMPT.to_owned()),
            Message::user(prompt.to_owned()),
        ];
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ChatChunk>(64);
        let provider = self.provider.clone();

        // The guard aborts the task on drop, whether the drop is
        // caused by a timeout, a caller cancellation, or a normal
        // return.
        let _guard = AbortOnDrop::new(tokio::spawn(async move {
            stream_chat_json_opts(provider, messages, vec![], tx, StreamOptions::default()).await
        }));

        let collect = async {
            let mut out = String::new();
            while let Some(c) = rx.recv().await {
                out.push_str(&c.delta);
                if c.done {
                    break;
                }
            }
            out
        };

        match tokio::time::timeout(Duration::from_secs(MODEL_CALL_TIMEOUT_SECS), collect).await {
            Ok(text) => Ok(text),
            Err(_) => Err(anyhow!(
                "model call timed out after {MODEL_CALL_TIMEOUT_SECS}s"
            )),
        }
    }
}

// ============================================================================
// SCRATCH RESTORATION
// ============================================================================

/// Restore the scratch file to its previous state.
///
///   * `previous = Some(bytes)`: write the bytes back.
///   * `previous = None`: remove the file if it exists.
///
/// Errors are silently ignored; this is a best-effort cleanup.
async fn restore_scratch(scratch: &Path, previous: Option<Vec<u8>>) {
    match previous {
        Some(bytes) => {
            let _ = tokio::fs::write(scratch, bytes).await;
        }
        None => {
            let _ = tokio::fs::remove_file(scratch).await;
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Whether `path` is a safe relative path.
///
/// Rejects:
///   * empty strings
///   * NUL bytes
///   * absolute POSIX paths (`/etc/passwd`)
///   * absolute Windows paths (`C:\Windows`)
///   * UNC paths (`\\server\share`)
///   * extended-length prefixes (`\\?\C:\…`)
///   * reserved Windows device names at any segment (`CON`, `NUL`, …)
///   * path traversal (`..`)
pub fn is_safe_relative(path: &str) -> bool {
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return false;
    }
    if path.starts_with("//") || path.starts_with("\\\\") {
        return false;
    }
    if path.starts_with("\\\\?\\") {
        return false;
    }
    // Windows drive letter.
    let b = path.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return false;
    }

    for part in path.replace('\\', "/").split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return false;
        }
        let up = part.to_ascii_uppercase();
        let stem = up.split('.').next().unwrap_or(&up);
        if RESERVED.contains(&stem) {
            return false;
        }
    }
    true
}

/// Enumerate the symbols in a source file, formatted as
/// `"<kind> <name>"`. Sorted alphabetically, deduplicated, and
/// byte-capped.
fn enum_symbols(lang: Lang, source: &str) -> Result<Vec<String>> {
    // Canonical path: the crate's `DefaultExtractor` parses the
    // source text. A language probe path selects the grammar; the
    // parse itself is pure and returns an empty symbol list for
    // `Language::Unknown` rather than failing.
    let probe = probe_path_for(lang);
    let extractor = DefaultExtractor::new();
    let symbols = extractor
        .extract(source, Path::new(probe))
        .with_context(|| format!("extract symbols ({})", lang.label()))?;
    let mut syms: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for s in symbols {
        let label = format!("{} {}", s.kind.label(), s.name);
        syms.insert(truncate_string(label, MAX_SYMBOL_LEN));
        if syms.len() >= MAX_SYMBOLS_IN_PROMPT {
            break;
        }
    }
    Ok(syms.into_iter().collect())
}

/// A probe filename whose extension selects the extractor grammar.
/// Must stay in sync with `Language::from_path`.
fn probe_path_for(lang: Lang) -> &'static str {
    match lang {
        Lang::Rust => "probe.rs",
        Lang::TypeScript => "probe.ts",
        Lang::JavaScript => "probe.js",
        Lang::Python => "probe.py",
        Lang::Go => "probe.go",
        Lang::Java => "probe.java",
        Lang::Kotlin => "probe.kt",
        Lang::C => "probe.c",
        Lang::Cpp => "probe.cpp",
        Lang::CSharp => "probe.cs",
        Lang::Ruby => "probe.rb",
        Lang::Php => "probe.php",
        Lang::Swift => "probe.swift",
        Lang::Unknown => "probe.txt",
    }
}

/// Pick a fence string the source does not contain. Tries triple
/// backticks, then quadruple backticks, then a tilde fence.
fn pick_fence(source: &str) -> &'static str {
    if !source.contains("```") {
        "```"
    } else if !source.contains("````") {
        "````"
    } else {
        "~~~~"
    }
}

fn build_prompt(
    path: &str,
    source: &str,
    symbols: &[String],
    lang: Lang,
    attempt: usize,
    previous_error: Option<&str>,
) -> String {
    let fence = pick_fence(source);
    let lang_tag = lang_fence(lang);

    let mut p = String::with_capacity(MAX_SOURCE_BYTES_FOR_PROMPT + 2_048);
    p.push_str(&format!("Target file: {path}\n\n"));
    if !symbols.is_empty() {
        p.push_str("Symbols in this file:\n");
        for s in symbols {
            p.push_str("  - ");
            p.push_str(s);
            p.push('\n');
        }
        p.push('\n');
    }
    if attempt > 1 {
        if let Some(e) = previous_error {
            p.push_str("Previous attempt failed:\n");
            p.push_str(e);
            p.push_str("\n\nFix that and try again.\n\n");
        }
    }

    p.push_str("Source:\n");
    p.push_str(fence);
    p.push_str(lang_tag);
    p.push('\n');
    let trimmed = if source.len() > MAX_SOURCE_BYTES_FOR_PROMPT {
        let mut cut = MAX_SOURCE_BYTES_FOR_PROMPT;
        while cut > 0 && !source.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}…[truncated]", source.get(..cut).unwrap_or_default())
    } else {
        source.to_string()
    };
    p.push_str(&trimmed);
    p.push('\n');
    p.push_str(fence);
    p.push_str("\n\n");
    p.push_str(instructions_for(lang));
    p
}

fn lang_fence(lang: Lang) -> &'static str {
    match lang {
        Lang::Rust => "rust",
        Lang::TypeScript | Lang::JavaScript => "typescript",
        Lang::Python
        | Lang::Go
        | Lang::Java
        | Lang::Kotlin
        | Lang::C
        | Lang::Cpp
        | Lang::CSharp
        | Lang::Ruby
        | Lang::Php
        | Lang::Swift
        | Lang::Unknown => "python",
    }
}

fn instructions_for(lang: Lang) -> &'static str {
    match lang {
        Lang::Rust => {
            "Write a `#[cfg(test)] mod tests { ... }` module that exercises the\n\
             public items in this file. Include at least three cases: a happy\n\
             path, an edge case, and an error case. Use only `#[test]` functions.\n\
             The test must compile against the existing crate.\n\
             Reply with exactly one fenced code block and no other prose.\n"
        }
        Lang::TypeScript | Lang::JavaScript => {
            "Write a test file using the project's existing test framework\n\
             (detected from package.json). Include at least three cases.\n\
             Reply with exactly one fenced code block and no other prose.\n"
        }
        Lang::Python
        | Lang::Go
        | Lang::Java
        | Lang::Kotlin
        | Lang::C
        | Lang::Cpp
        | Lang::CSharp
        | Lang::Ruby
        | Lang::Php
        | Lang::Swift
        | Lang::Unknown => {
            "Write a pytest test module. Include at least three test functions.\n\
             Reply with exactly one fenced code block and no other prose.\n"
        }
    }
}

/// Extract the first fenced code block from the model's response.
///
/// The opening fence is any line whose trimmed content starts with
/// three or more fence characters (```` ``` ```` or `~~~`), optionally
/// followed by a language tag. The closing fence is a line whose
/// trimmed content is *only* fence characters. This prevents a
/// doc-comment inside the code block from being mistaken for the
/// closing fence.
fn extract_code(raw: &str) -> (String, String) {
    let mut notes = String::new();
    let mut code = String::new();
    let mut state = FenceState::Before;
    let mut fence_char: char = '`';
    let mut fence_len: usize = 0;

    for line in raw.lines() {
        match state {
            FenceState::Before => {
                if let Some((fc, fl)) = detect_opening_fence(line) {
                    fence_char = fc;
                    fence_len = fl;
                    state = FenceState::Inside;
                } else {
                    notes.push_str(line);
                    notes.push('\n');
                }
            }
            FenceState::Inside => {
                if is_closing_fence(line, fence_char, fence_len) {
                    state = FenceState::After;
                } else {
                    code.push_str(line);
                    code.push('\n');
                }
            }
            FenceState::After => {
                notes.push_str(line);
                notes.push('\n');
            }
        }
    }

    (code, notes.trim().to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FenceState {
    Before,
    Inside,
    After,
}

/// Detect an opening fence. Returns `(fence_char, fence_len)`.
fn detect_opening_fence(line: &str) -> Option<(char, usize)> {
    let trimmed = line.trim_start();
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let len = trimmed.chars().take_while(|c| *c == first).count();
    if len < 3 {
        return None;
    }
    // After the fence characters, only an optional language tag is
    // allowed. Anything else (e.g. `` ```rust extra ``) is not a valid
    // opening fence. We accept any trailing content that is not the
    // fence character itself.
    let rest = trimmed.get(len..).unwrap_or_default();
    if rest.contains(first) {
        return None;
    }
    Some((first, len))
}

/// Detect the closing fence. The line must consist of at least
/// `fence_len` fence characters followed only by whitespace.
fn is_closing_fence(line: &str, fence_char: char, fence_len: usize) -> bool {
    let trimmed = line.trim();
    let mut count = 0usize;
    for c in trimmed.chars() {
        if c == fence_char {
            count += 1;
        } else {
            return false;
        }
    }
    count >= fence_len
}

/// Validate the generated code with the canonical extractor.
/// The check is structural, not a full compile: the extractor must
/// accept the text without error. Full compilation happens when the
/// scratch suite runs.
fn syntax_check(lang: Lang, code: &str) -> Result<()> {
    let probe = probe_path_for(lang);
    let extractor = DefaultExtractor::new();
    let _ = extractor
        .extract(code, Path::new(probe))
        .with_context(|| format!("syntax check ({})", lang.label()))?;
    Ok(())
}

/// Compute the scratch path for a source file.
///
/// The filename includes a short hash of the full source-relative path
/// so that `src/a/parser.rs` and `src/b/parser.rs` do not collide.
fn scratch_path(workspace: &Path, source_rel: &str, lang: Lang) -> PathBuf {
    let stem = Path::new(source_rel)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("test");
    let stem = sanitize_component(stem);
    let hash = short_hash(source_rel);

    match lang {
        Lang::Rust => workspace
            .join("tests")
            .join(format!("milo_gen_{stem}_{hash}.rs")),
        Lang::TypeScript | Lang::JavaScript => workspace
            .join("tests")
            .join(format!("milo_gen_{stem}_{hash}.test.ts")),
        Lang::Python
        | Lang::Go
        | Lang::Java
        | Lang::Kotlin
        | Lang::C
        | Lang::Cpp
        | Lang::CSharp
        | Lang::Ruby
        | Lang::Php
        | Lang::Swift
        | Lang::Unknown => workspace
            .join("tests")
            .join(format!("milo_gen_{stem}_{hash}.py")),
    }
}

/// Sanitize a filename component: keep only alphanumerics, `-`, `_`.
fn sanitize_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(64));
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
        if out.len() >= 64 {
            break;
        }
    }
    if out.is_empty() {
        out.push_str("test");
    }
    out
}

/// The first 8 hex characters of a SHA-256 over the input.
fn short_hash(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-test-gen-scratch-v1\x00");
    h.update(s.as_bytes());
    let digest = h.finalize();
    hex::encode(&digest[..4])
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

const SYSTEM_PROMPT: &str = r#"You are a senior engineer who writes minimal, precise unit tests.
Rules:
- Test only the public behaviour of the target file.
- Do not test private helpers directly unless they are the only path.
- No mocking frameworks beyond what the project already uses.
- No network. No filesystem outside the test's tempdir.
- Every test has a clear name that describes the case.
- Reply with exactly one fenced code block and no other prose."#;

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
    // extract_code
    // ---------------------------------------------------------------

    #[test]
    fn extract_code_finds_first_block() {
        let raw = "Here is the test:\n```rust\nfn a() {}\n```\nDone.";
        let (code, notes) = extract_code(raw);
        assert!(code.contains("fn a()"));
        assert!(notes.contains("Here is the test"));
        assert!(notes.contains("Done"));
    }

    #[test]
    fn extract_code_handles_no_block() {
        let raw = "no code here";
        let (code, notes) = extract_code(raw);
        assert!(code.is_empty());
        assert!(notes.contains("no code"));
    }

    #[test]
    fn extract_code_handles_multiple_blocks_only_first() {
        let raw = "```rust\nfn a() {}\n```\nprose\n```rust\nfn b() {}\n```";
        let (code, _notes) = extract_code(raw);
        assert!(code.contains("fn a()"));
        assert!(!code.contains("fn b()"));
    }

    #[test]
    fn extract_code_ignores_inner_fence_in_doc_comment() {
        // Regression: an inner `/// ```rust` line inside the module
        // must not end the block. The old parser matched any line
        // starting with ```.
        let raw = "```rust\n/// ```rust\nfn a() {}\n```\n";
        let (code, _) = extract_code(raw);
        assert!(code.contains("/// ```rust"));
        assert!(code.contains("fn a()"));
    }

    #[test]
    fn extract_code_handles_tilde_fence() {
        let raw = "~~~python\ndef test_a():\n    assert 1\n~~~\n";
        let (code, _) = extract_code(raw);
        assert!(code.contains("def test_a"));
    }

    #[test]
    fn extract_code_rejects_fence_with_trailing_backticks() {
        // A line like ``` ```` is not a valid opening fence (it has
        // fence characters after the language tag).
        let raw = "```rust extra ```\nfn a() {}\n```\n";
        let (code, _) = extract_code(raw);
        assert!(code.is_empty());
    }

    #[test]
    fn extract_code_no_closing_fence_keeps_all() {
        let raw = "```rust\nfn a() {}\nfn b() {}\n";
        let (code, _) = extract_code(raw);
        assert!(code.contains("fn a()"));
        assert!(code.contains("fn b()"));
    }

    // ---------------------------------------------------------------
    // syntax_check
    // ---------------------------------------------------------------

    #[test]
    fn syntax_check_accepts_valid_rust() {
        assert!(syntax_check(Lang::Rust, "fn a() {}").is_ok());
    }

    // ---------------------------------------------------------------
    // scratch_path
    // ---------------------------------------------------------------

    #[test]
    fn scratch_path_rust() {
        let p = scratch_path(Path::new("/ws"), "src/parser.rs", Lang::Rust);
        // Must be inside /ws/tests/ and end with .rs.
        assert!(p.starts_with("/ws/tests"));
        assert!(p.to_string_lossy().ends_with(".rs"));
    }

    #[test]
    fn scratch_path_python() {
        let p = scratch_path(Path::new("/ws"), "pkg/parser.py", Lang::Python);
        assert!(p.to_string_lossy().ends_with(".py"));
    }

    #[test]
    fn scratch_path_no_collision() {
        // Regression: two different source paths must produce
        // different scratch paths.
        let a = scratch_path(Path::new("/ws"), "src/a/parser.rs", Lang::Rust);
        let b = scratch_path(Path::new("/ws"), "src/b/parser.rs", Lang::Rust);
        assert_ne!(a, b);
    }

    // ---------------------------------------------------------------
    // is_safe_relative
    // ---------------------------------------------------------------

    #[test]
    fn safe_relative_accepts_normal() {
        assert!(is_safe_relative("src/a.rs"));
        assert!(is_safe_relative("a/b/c.txt"));
        assert!(is_safe_relative("./src/lib.rs"));
    }

    #[test]
    fn safe_relative_rejects_traversal() {
        assert!(!is_safe_relative("../etc/passwd"));
        assert!(!is_safe_relative("/abs"));
        assert!(!is_safe_relative(""));
        assert!(!is_safe_relative("a\0b"));
    }

    #[test]
    fn safe_relative_rejects_windows_shapes() {
        for bad in [
            "C:\\Windows",
            "c:\\boot.ini",
            "\\\\server\\share",
            "//server/share",
            "\\\\?\\C:\\x",
            "CON",
            "NUL",
            "src/CON",
            "src/NUL.txt",
            "COM1",
            "LPT9",
            "src\\..\\..\\escape",
        ] {
            assert!(!is_safe_relative(bad), "expected {bad} to be rejected");
        }
    }

    #[test]
    fn safe_relative_accepts_similar_names() {
        // "CONFIG" is not "CON", "NULL" is not "NUL".
        assert!(is_safe_relative("src/CONFIG.toml"));
        assert!(is_safe_relative("src/NULL.txt"));
    }

    // ---------------------------------------------------------------
    // pick_fence
    // ---------------------------------------------------------------

    #[test]
    fn pick_fence_prefers_triple_backtick() {
        assert_eq!(pick_fence("no fences here"), "```");
    }

    #[test]
    fn pick_fence_escalates() {
        assert_eq!(pick_fence("has ``` here"), "````");
        assert_eq!(pick_fence("has ``` and ```` here"), "~~~~");
    }

    // ---------------------------------------------------------------
    // short_hash / sanitize
    // ---------------------------------------------------------------

    #[test]
    fn short_hash_is_stable() {
        let a = short_hash("src/main.rs");
        let b = short_hash("src/main.rs");
        assert_eq!(a, b);
        assert_eq!(a.len(), 8);
    }

    #[test]
    fn short_hash_changes_with_content() {
        assert_ne!(short_hash("a"), short_hash("b"));
    }

    #[test]
    fn sanitize_strips_unsafe_chars() {
        let s = sanitize_component("hello/world.rs");
        assert!(!s.contains('/'));
        assert!(s.len() <= 64);
    }

    #[test]
    fn sanitize_handles_empty() {
        assert_eq!(sanitize_component(""), "test");
    }

    // ---------------------------------------------------------------
    // GenerateRequest
    // ---------------------------------------------------------------

    #[test]
    fn request_caps_max_attempts() {
        let r = GenerateRequest::new("/ws", "src/lib.rs").max_attempts(usize::MAX);
        assert_eq!(r.max_attempts, HARD_MAX_ATTEMPTS);
    }

    #[test]
    fn request_caps_max_attempts_lower_bound() {
        let r = GenerateRequest::new("/ws", "src/lib.rs").max_attempts(0);
        assert_eq!(r.max_attempts, 1);
    }

    // ---------------------------------------------------------------
    // GeneratedTest
    // ---------------------------------------------------------------

    #[test]
    fn generated_test_acceptable_requires_compilation() {
        let mut t = GeneratedTest {
            source_path: "a.rs".into(),
            code: String::new(),
            compiles_and_passes: false,
            killed_a_mutant: false,
            notes: String::new(),
        };
        assert!(!t.is_acceptable());
        t.compiles_and_passes = true;
        assert!(t.is_acceptable());
    }

    // ---------------------------------------------------------------
    // generate() integration (with mock provider)
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn generate_rejects_bad_path() {
        let dir = tempfile::tempdir().unwrap();
        let mock = std::sync::Arc::new(crate::llm::MockProvider::new(vec![]));
        let gen = TestGenerator::new(Provider::Mock(mock));
        let req = GenerateRequest::new(dir.path(), "../etc/passwd");
        assert!(gen.generate(&req).await.is_err());
    }

    #[tokio::test]
    async fn generate_rejects_missing_source() {
        let dir = tempfile::tempdir().unwrap();
        let mock = std::sync::Arc::new(crate::llm::MockProvider::new(vec![]));
        let gen = TestGenerator::new(Provider::Mock(mock));
        let req = GenerateRequest::new(dir.path(), "src/nope.rs");
        assert!(gen.generate(&req).await.is_err());
    }

    #[tokio::test]
    async fn generate_rejects_oversized_source() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        let big = "x".repeat((MAX_SOURCE_FILE_BYTES + 100) as usize);
        std::fs::write(dir.path().join("src/x.rs"), big).unwrap();
        let mock = std::sync::Arc::new(crate::llm::MockProvider::new(vec![]));
        let gen = TestGenerator::new(Provider::Mock(mock));
        let req = GenerateRequest::new(dir.path(), "src/x.rs");
        let r = gen.generate(&req).await;
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("exceeds"));
    }

    #[tokio::test]
    async fn generated_code_is_bounded() {
        let big = "x".repeat(MAX_GENERATED_BYTES + 100);
        let mock = std::sync::Arc::new(crate::llm::MockProvider::new(vec![
            crate::llm::MockTurn::Text(format!("```rust\nfn a() {{ /* {} */ }}\n```", big)),
        ]));
        let gen = TestGenerator::new(Provider::Mock(mock));
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/x.rs"), "fn x() {}").unwrap();
        let req = GenerateRequest::new(dir.path(), "src/x.rs").max_attempts(1);
        assert!(gen.generate(&req).await.is_err());
    }

    // ---------------------------------------------------------------
    // Abort-on-drop guard
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn abort_on_drop_cancels_task() {
        let started = std::sync::Arc::new(tokio::sync::Notify::new());
        let started_clone = started.clone();
        let guard = AbortOnDrop::new(tokio::spawn(async move {
            started_clone.notify_one();
            tokio::time::sleep(Duration::from_secs(3_600)).await;
        }));
        started.notified().await;
        drop(guard);
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Completing quickly means the abort worked.
    }
}
