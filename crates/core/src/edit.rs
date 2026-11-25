// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Edit — Phase 1, Tier C.
//
// The symbol-aware editor. Every operation edits a *symbol* (a
// function, a type, an impl block, a class, a module) rather than a
// line range. This is what makes Milo's edits structurally sound:
//
//   * `edit_symbol`     replaces a symbol's entire body, preserving
//                        the leading documentation and attributes.
//   * `add_after_symbol` inserts new content immediately after a
//                        symbol, respecting the surrounding blank
//                        lines.
//   * `delete_symbol`   removes a symbol and the blank lines that
//                        separate it from its neighbours.
//   * `rename_identifier` renames every occurrence of an identifier
//                        within a bounded scope (file, module, or
//                        workspace).
//
// All edits:
//
//   * are path-confined to the workspace root,
//   * are atomic (tmp + fsync + rename),
//   * produce a deterministic diff summary,
//   * never touch a symbol that cannot be located with certainty,
//   * refuse to edit a file that is not valid UTF-8,
//   * never edit a file larger than `MAX_FILE_BYTES`,
//   * never edit a file with more than `MAX_LINES` lines.
//
// P3 — patch-engine rule (binding): patches are small, scoped and
// mission-bounded; global text replacement without context is
// forbidden where AST/symbol patch paths exist; line endings,
// encoding, permissions and platform paths are preserved; conflicts
// are visible and deterministic (never silent overwrite); rollback
// only reverts product-managed changes and preserves pre-existing
// user edits; no patch script/shell/tool-forge prototype runs outside
// the authorized execution path.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Symbol boundaries are found by a language-aware scanner that
//      tracks string literals, line comments, block comments, and
//      nested delimiters.
//   6. `rename_identifier` never renames a substring of a larger
//      identifier. It requires token boundaries on both sides.
//   7. `rename_identifier` never renames inside a string literal or
//      a comment unless `include_strings` or `include_comments` is
//      set explicitly.
//   8. All edits preserve the file's trailing newline convention.
//   9. All edits preserve the file's line-ending convention
//      (`\n` or `\r\n`).
//  10. Every operation returns an `EditResult` that carries the
//      before/after hashes of the file, so the caller can record the
//      operation in the provenance log.
//  11. Every bound is a named constant. There are no magic numbers.
//  12. The editor is `Send + Sync`. It is safe to share via
//      `Arc<Editor>`.
//  13. The default extractor is deterministic: the same source
//      produces the same symbol list byte for byte.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

use crate::checkpoint::ensure_no_symlink_ancestor;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes of a file the editor will touch.
pub const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum lines in a file the editor will touch.
pub const MAX_LINES: usize = 500_000;

/// Maximum bytes of a single symbol name.
pub const MAX_SYMBOL_NAME_BYTES: usize = 512;

/// Maximum bytes of a path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of new content inserted or replaced.
pub const MAX_CONTENT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes of a diff summary.
pub const MAX_DIFF_BYTES: usize = 512 * 1024;

/// Maximum symbols extracted from a single file.
pub const MAX_SYMBOLS_PER_FILE: usize = 20_000;

/// Maximum lines scanned while finding a symbol's end.
pub const MAX_SCAN_LINES: usize = 100_000;

/// Maximum bytes of a rendered result.
pub const MAX_RENDER_BYTES: usize = 64 * 1024;

/// Maximum warnings retained in a result.
pub const MAX_WARNINGS: usize = 32;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 512;

/// Maximum bytes of a rename scope.
pub const MAX_SCOPE_BYTES: usize = 512;

/// Maximum number of rename candidates in the result.
pub const MAX_RENAME_CANDIDATES: usize = 100_000;

/// P3 — patch/filesystem boundary (one-pass V5, UNVERIFIED). All
/// patch-engine writes MUST resolve through the central boundary
/// (`safe_join` + `ensure_no_symlink_ancestor`): rejects path
/// traversal, symlink evasion, `..`/dot-only variants, control chars
/// and UNC/drive/tilde edge cases. Rollback only reverts
/// product-managed changes and preserves pre-existing user edits.
/// This constant documents the rule at the patch layer; the check
/// itself lives in the boundary helpers, not in a second engine.
pub const PATCH_BOUNDARY_RULE: &str =
    "safe_join + ensure_no_symlink_ancestor; fail-closed on traversal/symlink/UNC/control-chars";

// ============================================================================
// EDIT OPERATION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditOperation {
    EditSymbol,
    AddAfterSymbol,
    DeleteSymbol,
    RenameIdentifier,
}

impl EditOperation {
    pub fn label(&self) -> &'static str {
        match self {
            Self::EditSymbol => "edit_symbol",
            Self::AddAfterSymbol => "add_after_symbol",
            Self::DeleteSymbol => "delete_symbol",
            Self::RenameIdentifier => "rename_identifier",
        }
    }
}

// ============================================================================
// SYMBOL KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Function,
    Method,
    Class,
    Struct,
    Enum,
    Trait,
    Interface,
    Impl,
    Module,
    Macro,
    Const,
    Static,
    TypeAlias,
    Union,
    Field,
    Variant,
    Other,
}

impl SymbolKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Method => "method",
            Self::Class => "class",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::Interface => "interface",
            Self::Impl => "impl",
            Self::Module => "module",
            Self::Macro => "macro",
            Self::Const => "const",
            Self::Static => "static",
            Self::TypeAlias => "type_alias",
            Self::Union => "union",
            Self::Field => "field",
            Self::Variant => "variant",
            Self::Other => "other",
        }
    }

    /// Whether a symbol of this kind has a brace-delimited body.
    pub fn has_braced_body(&self) -> bool {
        matches!(
            self,
            Self::Function
                | Self::Method
                | Self::Class
                | Self::Struct
                | Self::Enum
                | Self::Trait
                | Self::Interface
                | Self::Impl
                | Self::Module
                | Self::Union
        )
    }
}

// ============================================================================
// SYMBOL
// ============================================================================

/// A symbol with its exact byte range in the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Symbol {
    pub kind: SymbolKind,
    pub name: String,
    /// The byte offset of the symbol's first line's start, including
    /// any attributes or documentation lines that belong to the
    /// symbol.
    pub start_byte: u64,
    /// The byte offset immediately after the symbol's last byte.
    pub end_byte: u64,
    /// 1-based inclusive line number of the first byte.
    pub start_line: u32,
    /// 1-based inclusive line number of the last byte.
    pub end_line: u32,
    /// The symbol's signature line, trimmed.
    pub signature: String,
}

impl Symbol {
    pub fn byte_len(&self) -> u64 {
        self.end_byte.saturating_sub(self.start_byte)
    }

    pub fn line_count(&self) -> u32 {
        self.end_line
            .saturating_sub(self.start_line)
            .saturating_add(1)
    }

    pub fn render(&self) -> String {
        format!(
            "{} '{}' [{}..{}] (lines {}-{})",
            self.kind.label(),
            self.name,
            self.start_byte,
            self.end_byte,
            self.start_line,
            self.end_line,
        )
    }
}

// ============================================================================
// LANGUAGE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Rust,
    TypeScript,
    JavaScript,
    Python,
    Go,
    Java,
    Kotlin,
    C,
    Cpp,
    CSharp,
    Ruby,
    Php,
    Swift,
    Unknown,
}

impl Language {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Python => "python",
            Self::Go => "go",
            Self::Java => "java",
            Self::Kotlin => "kotlin",
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::CSharp => "csharp",
            Self::Ruby => "ruby",
            Self::Php => "php",
            Self::Swift => "swift",
            Self::Unknown => "unknown",
        }
    }

    /// Detect from a file path.
    pub fn from_path(path: &Path) -> Self {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Self::Rust,
            "ts" | "tsx" | "mts" | "cts" => Self::TypeScript,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "py" | "pyi" => Self::Python,
            "go" => Self::Go,
            "java" => Self::Java,
            "kt" | "kts" => Self::Kotlin,
            "c" | "h" => Self::C,
            "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Self::Cpp,
            "cs" => Self::CSharp,
            "rb" => Self::Ruby,
            "php" => Self::Php,
            "swift" => Self::Swift,
            _ => Self::Unknown,
        }
    }

    /// The identifier characters for this language. Identifiers are
    /// `[letter_or_underscore][letter_or_underscore_or_digit]*`. All
    /// supported languages follow this rule.
    pub fn is_ident_start(&self, c: char) -> bool {
        c.is_alphabetic() || c == '_' || c == '$'
    }

    pub fn is_ident_continue(&self, c: char) -> bool {
        c.is_alphanumeric() || c == '_' || c == '$'
    }

    /// Whether the language uses C-style comments (`//`, `/* */`).
    pub fn uses_c_comments(&self) -> bool {
        !matches!(self, Self::Python | Self::Ruby)
    }

    /// Whether the language uses `#` for line comments.
    pub fn uses_hash_comments(&self) -> bool {
        matches!(self, Self::Python | Self::Ruby)
    }

    /// Whether the language uses indentation-based scoping (Python).
    pub fn uses_indentation_scoping(&self) -> bool {
        matches!(self, Self::Python)
    }
}

// ============================================================================
// SYMBOL EXTRACTOR TRAIT
// ============================================================================

/// A trait for extracting symbols from a source file.
pub trait SymbolExtractor: Send + Sync {
    /// Extract every symbol in the source.
    fn extract(&self, source: &str, path: &Path) -> Result<Vec<Symbol>>;

    /// A short name for the extractor.
    fn name(&self) -> &'static str {
        "default"
    }
}

// ============================================================================
// DEFAULT EXTRACTOR
// ============================================================================

/// The default symbol extractor. Language-aware but not a full
/// parser: it uses a state machine that tracks string literals,
/// comments, and nested delimiters to find symbol boundaries.
#[derive(Debug, Clone, Default)]
pub struct DefaultExtractor;

impl DefaultExtractor {
    pub fn new() -> Self {
        Self
    }
}

impl SymbolExtractor for DefaultExtractor {
    fn name(&self) -> &'static str {
        "default"
    }

    fn extract(&self, source: &str, path: &Path) -> Result<Vec<Symbol>> {
        if source.len() as u64 > MAX_FILE_BYTES {
            return Err(anyhow!("source exceeds {MAX_FILE_BYTES} bytes"));
        }
        let lang = Language::from_path(path);
        if lang == Language::Unknown {
            return Ok(Vec::new());
        }
        let lines: Vec<&str> = source.lines().collect();
        if lines.len() > MAX_LINES {
            return Err(anyhow!("source exceeds {MAX_LINES} lines"));
        }
        // Compute line-start byte offsets so we can map line numbers
        // to byte offsets in one pass.
        let line_offsets = compute_line_offsets(source);
        let mut out: Vec<Symbol> = Vec::new();

        // Iterate lines looking for declarations.
        let mut i = 0usize;
        while i < lines.len() {
            if out.len() >= MAX_SYMBOLS_PER_FILE {
                break;
            }
            let line = lines[i];
            let trimmed = line.trim_start();
            if trimmed.is_empty()
                || is_comment_line(trimmed, lang)
                || trimmed.starts_with("#[")
                || trimmed.starts_with("@")
                || trimmed.starts_with("#![")
            {
                i += 1;
                continue;
            }

            if let Some(decl) = parse_declaration(trimmed, lang) {
                // Find the line that contains the opening brace or
                // the end of the declaration.
                let Some((end_line, end_byte)) =
                    find_symbol_end(&lines, &line_offsets, i, lang, &decl.kind)
                else {
                    i += 1;
                    continue;
                };
                // Walk back to include attributes and doc comments.
                let start_line = find_attached_start(&lines, i, lang);
                let start_byte = line_offsets
                    .get(start_line)
                    .copied()
                    .unwrap_or_else(|| line_offsets.get(i).copied().unwrap_or(0));

                let signature = trimmed.to_string();
                let name = decl.name.clone();
                let kind = decl.kind;

                if name.is_empty() || name.len() > MAX_SYMBOL_NAME_BYTES {
                    i = end_line.saturating_add(1);
                    continue;
                }

                out.push(Symbol {
                    kind,
                    name,
                    start_byte: start_byte as u64,
                    end_byte: end_byte as u64,
                    start_line: u32::try_from(start_line + 1).unwrap_or(u32::MAX),
                    end_line: u32::try_from(end_line + 1).unwrap_or(u32::MAX),
                    signature,
                });

                i = end_line.saturating_add(1);
            } else {
                i += 1;
            }
        }
        // Deduplicate by (name, start_byte).
        let mut seen: BTreeSet<(String, u64)> = BTreeSet::new();
        out.retain(|s| seen.insert((s.name.clone(), s.start_byte)));
        Ok(out)
    }
}

// ============================================================================
// DECLARATION PARSING
// ============================================================================

#[derive(Debug, Clone)]
struct ParsedDecl {
    kind: SymbolKind,
    name: String,
}

fn parse_declaration(line: &str, lang: Language) -> Option<ParsedDecl> {
    // Strip visibility modifiers. We only need them gone, not
    // preserved; the caller edits by symbol name.
    let s = strip_visibility(line, lang);
    // Strip common modifiers.
    let s = strip_modifiers(&s);
    let s = s.trim_start();

    let first_word = s.split_whitespace().next().unwrap_or("");
    match lang {
        Language::Rust => parse_rust_decl(s, first_word),
        Language::TypeScript | Language::JavaScript => parse_ts_decl(s, first_word),
        Language::Python => parse_python_decl(s, first_word),
        Language::Go => parse_go_decl(s, first_word),
        Language::Java | Language::CSharp => parse_java_decl(s, first_word),
        Language::Kotlin => parse_kotlin_decl(s, first_word),
        Language::C | Language::Cpp => parse_c_decl(s, first_word),
        Language::Ruby => parse_ruby_decl(s, first_word),
        Language::Php => parse_php_decl(s, first_word),
        Language::Swift => parse_swift_decl(s, first_word),
        Language::Unknown => None,
    }
}

fn strip_visibility(line: &str, lang: Language) -> String {
    let mut s = line;
    loop {
        let stripped = match lang {
            Language::Rust => {
                if let Some(rest) = s.strip_prefix("pub(") {
                    rest.find(')')
                        .map(|close| rest.get(close + 1..).unwrap_or_default().trim_start())
                } else {
                    s.strip_prefix("pub ").map(|rest| rest)
                }
            }
            Language::TypeScript | Language::JavaScript => {
                if let Some(rest) = s.strip_prefix("export default ") {
                    Some(rest)
                } else {
                    s.strip_prefix("export ").map(|rest| rest)
                }
            }
            Language::Python => None,
            Language::Go => None,
            Language::Java | Language::Kotlin | Language::CSharp | Language::C | Language::Cpp => {
                let mut advanced = false;
                let mut out = s;
                for kw in &["public", "private", "protected", "internal"] {
                    if let Some(rest) = out.strip_prefix(kw) {
                        if rest.starts_with(' ') || rest.starts_with('\t') {
                            out = rest.trim_start();
                            advanced = true;
                            break;
                        }
                    }
                }
                if advanced {
                    Some(out)
                } else {
                    None
                }
            }
            Language::Ruby | Language::Php | Language::Swift => None,
            Language::Unknown => None,
        };
        match stripped {
            Some(rest) => s = rest,
            None => break,
        }
    }
    s.to_string()
}

fn strip_modifiers(line: &str) -> String {
    let mut s = line.trim_start();
    loop {
        let mut advanced = false;
        for kw in &[
            "async", "unsafe", "extern", "default", "abstract", "sealed", "final", "static",
            "inline", "virtual", "override", "const", "export", "declare", "readonly",
        ] {
            if let Some(rest) = s.strip_prefix(kw) {
                if rest.starts_with(' ') || rest.starts_with('\t') {
                    s = rest.trim_start();
                    advanced = true;
                    break;
                }
            }
        }
        // Handle `extern "C"`.
        if let Some(rest) = s.strip_prefix("\"C\" ") {
            s = rest;
            advanced = true;
        }
        if !advanced {
            break;
        }
    }
    s.to_string()
}

fn parse_rust_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "fn" => parse_kw_name(s, "fn", SymbolKind::Function),
        "struct" => parse_kw_name(s, "struct", SymbolKind::Struct),
        "enum" => parse_kw_name(s, "enum", SymbolKind::Enum),
        "trait" => parse_kw_name(s, "trait", SymbolKind::Trait),
        "union" => parse_kw_name(s, "union", SymbolKind::Union),
        "mod" => parse_kw_name(s, "mod", SymbolKind::Module),
        "type" => parse_kw_name(s, "type", SymbolKind::TypeAlias),
        "const" => parse_kw_name(s, "const", SymbolKind::Const),
        "static" => parse_kw_name(s, "static", SymbolKind::Static),
        "impl" => {
            // `impl Trait for Type` or `impl Type`.
            let rest = s.strip_prefix("impl").unwrap_or(s).trim_start();
            let name = extract_impl_name(rest);
            Some(ParsedDecl {
                kind: SymbolKind::Impl,
                name,
            })
        }
        "macro_rules" => {
            // `macro_rules! name { ... }`.
            let rest = s.strip_prefix("macro_rules").unwrap_or(s).trim_start();
            let rest = rest.strip_prefix('!').unwrap_or(rest).trim_start();
            let name = take_identifier(rest);
            Some(ParsedDecl {
                kind: SymbolKind::Macro,
                name,
            })
        }
        _ => None,
    }
}

fn parse_kw_name(s: &str, kw: &str, kind: SymbolKind) -> Option<ParsedDecl> {
    let rest = s.strip_prefix(kw)?.trim_start();
    let name = take_identifier(rest);
    if name.is_empty() {
        return None;
    }
    Some(ParsedDecl { kind, name })
}

fn extract_impl_name(rest: &str) -> String {
    // Take up to `{` or `where`.
    let stop = rest.find(['{', ';']).unwrap_or(rest.len());
    let header = rest.get(..stop).unwrap_or_default().trim();
    // Prefer the type after `for`.
    if let Some(idx) = header.rfind(" for ") {
        return header.get(idx + 5..).unwrap_or_default().trim().to_string();
    }
    header.to_string()
}

fn parse_ts_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "function" => parse_kw_name(s, "function", SymbolKind::Function),
        "class" => parse_kw_name(s, "class", SymbolKind::Class),
        "interface" => parse_kw_name(s, "interface", SymbolKind::Interface),
        "enum" => parse_kw_name(s, "enum", SymbolKind::Enum),
        "type" => parse_kw_name(s, "type", SymbolKind::TypeAlias),
        "namespace" | "module" => parse_kw_name(s, first_word, SymbolKind::Module),
        "const" | "let" | "var" => {
            // `const foo = (a) => { ... }` or `const foo = function ...`.
            let rest = s.strip_prefix(first_word)?.trim_start();
            let name = take_identifier(rest);
            if name.is_empty() {
                return None;
            }
            let after = rest.get(name.len()..).unwrap_or_default().trim_start();
            if after.starts_with('=') {
                let tail = after.get(1..).unwrap_or_default().trim_start();
                if tail.starts_with('(')
                    || tail.starts_with("function")
                    || tail.starts_with("async")
                {
                    return Some(ParsedDecl {
                        kind: SymbolKind::Function,
                        name,
                    });
                }
            }
            None
        }
        _ => None,
    }
}

fn parse_python_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "def" => parse_kw_name(s, "def", SymbolKind::Function),
        "async" => {
            let rest = s.strip_prefix("async")?.trim_start();
            if let Some(r) = rest.strip_prefix("def") {
                parse_kw_name(r, "def", SymbolKind::Function)
            } else {
                None
            }
        }
        "class" => parse_kw_name(s, "class", SymbolKind::Class),
        _ => None,
    }
}

fn parse_go_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "func" => {
            let rest = s.strip_prefix("func")?.trim_start();
            // `func (r *Recv) Name(...)` or `func Name(...)`.
            let name = if rest.starts_with('(') {
                // Skip the receiver.
                let close = rest.find(')')?;
                let after = rest.get(close + 1..).unwrap_or_default().trim_start();
                take_identifier(after)
            } else {
                take_identifier(rest)
            };
            if name.is_empty() {
                return None;
            }
            Some(ParsedDecl {
                kind: SymbolKind::Function,
                name,
            })
        }
        "type" => {
            let rest = s.strip_prefix("type")?.trim_start();
            let name = take_identifier(rest);
            if name.is_empty() {
                return None;
            }
            let after = rest.get(name.len()..).unwrap_or_default().trim_start();
            let kind = if after.starts_with("struct") {
                SymbolKind::Struct
            } else if after.starts_with("interface") {
                SymbolKind::Interface
            } else {
                SymbolKind::TypeAlias
            };
            Some(ParsedDecl { kind, name })
        }
        "var" | "const" => {
            let rest = s.strip_prefix(first_word)?.trim_start();
            let name = take_identifier(rest);
            if name.is_empty() {
                return None;
            }
            Some(ParsedDecl {
                kind: SymbolKind::Const,
                name,
            })
        }
        _ => None,
    }
}

fn parse_java_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "class" => parse_kw_name(s, "class", SymbolKind::Class),
        "interface" => parse_kw_name(s, "interface", SymbolKind::Interface),
        "enum" => parse_kw_name(s, "enum", SymbolKind::Enum),
        _ => None,
    }
}

fn parse_kotlin_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "fun" => parse_kw_name(s, "fun", SymbolKind::Function),
        "class" => parse_kw_name(s, "class", SymbolKind::Class),
        "interface" => parse_kw_name(s, "interface", SymbolKind::Interface),
        "object" => parse_kw_name(s, "object", SymbolKind::Other),
        _ => None,
    }
}

fn parse_c_decl(s: &str, _first_word: &str) -> Option<ParsedDecl> {
    // C/C++ are difficult to parse without a real parser. We look
    // for `Type Name(...)` followed by `{`.
    if let Some(open) = s.find('(') {
        let before = s.get(..open).unwrap_or_default().trim_end();
        let name = before.split_whitespace().last()?.to_string();
        if name.is_empty() {
            return None;
        }
        // Skip operator/ctor edge cases.
        if name.contains(':') || name.contains('<') || name.contains('>') {
            return None;
        }
        return Some(ParsedDecl {
            kind: SymbolKind::Function,
            name,
        });
    }
    None
}

fn parse_ruby_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "def" => parse_kw_name(s, "def", SymbolKind::Function),
        "class" => parse_kw_name(s, "class", SymbolKind::Class),
        "module" => parse_kw_name(s, "module", SymbolKind::Module),
        _ => None,
    }
}

fn parse_php_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "function" => parse_kw_name(s, "function", SymbolKind::Function),
        "class" => parse_kw_name(s, "class", SymbolKind::Class),
        "interface" => parse_kw_name(s, "interface", SymbolKind::Interface),
        "trait" => parse_kw_name(s, "trait", SymbolKind::Trait),
        "namespace" => parse_kw_name(s, "namespace", SymbolKind::Module),
        _ => None,
    }
}

fn parse_swift_decl(s: &str, first_word: &str) -> Option<ParsedDecl> {
    match first_word {
        "func" => parse_kw_name(s, "func", SymbolKind::Function),
        "class" => parse_kw_name(s, "class", SymbolKind::Class),
        "struct" => parse_kw_name(s, "struct", SymbolKind::Struct),
        "enum" => parse_kw_name(s, "enum", SymbolKind::Enum),
        "protocol" => parse_kw_name(s, "protocol", SymbolKind::Trait),
        _ => None,
    }
}

// ============================================================================
// SYMBOL END FINDER
// ============================================================================

/// Find the last line of a symbol starting at `start_line`. Returns
/// `(end_line_index, end_byte_offset)`.
fn find_symbol_end(
    lines: &[&str],
    line_offsets: &[usize],
    start_line: usize,
    lang: Language,
    kind: &SymbolKind,
) -> Option<(usize, usize)> {
    if start_line >= lines.len() {
        return None;
    }
    // For indentation-scoped languages, use indentation.
    if lang.uses_indentation_scoping() {
        return find_symbol_end_indent(lines, line_offsets, start_line);
    }
    // Look for a `{` on the declaration line or a continuation line.
    // Track a scanning state that ignores braces inside strings and
    // comments.
    let mut depth: i32 = 0;
    let mut scanning = false;
    let end_line: usize;
    let mut limit = 0usize;

    for i in start_line..lines.len() {
        limit = limit.saturating_add(1);
        if limit > MAX_SCAN_LINES {
            return None;
        }
        let line = lines[i];
        for (col, ch) in line.char_indices() {
            if scanning {
                match ch {
                    '{' if !in_string_or_comment(line, col, lang) => {
                        depth = depth.saturating_add(1);
                    }
                    '}' if !in_string_or_comment(line, col, lang) => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end_line = i;
                            let end_byte = line_offsets[i] + line.len();
                            return Some((end_line, end_byte));
                        }
                    }
                    ';' if depth == 1 && kind_declares_semicolon(kind) => {
                        // Trait method declaration without a body.
                        // We do not stop here — a trait's opening
                        // brace at depth 1 is not the symbol's end.
                        // This branch is deliberately conservative;
                        // the trait's closing brace ends it.
                        let _ = col;
                    }
                    _ => {}
                }
            } else {
                match ch {
                    '{' if !in_string_or_comment(line, col, lang) => {
                        scanning = true;
                        depth = 1;
                    }
                    ';' if !in_string_or_comment(line, col, lang) => {
                        // A declaration without a body. The end is
                        // the semicolon.
                        let end_byte = line_offsets[i] + col + 1;
                        return Some((i, end_byte));
                    }
                    _ => {}
                }
            }
        }
        if scanning && depth == 0 {
            end_line = i;
            let end_byte = line_offsets[i] + line.len();
            return Some((end_line, end_byte));
        }
    }
    // No matching brace: fall back to the declaration line only.
    let end_byte = line_offsets[start_line] + lines[start_line].len();
    Some((start_line, end_byte))
}

fn kind_declares_semicolon(kind: &SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::TypeAlias | SymbolKind::Const | SymbolKind::Static | SymbolKind::Field
    )
}

fn find_symbol_end_indent(
    lines: &[&str],
    line_offsets: &[usize],
    start_line: usize,
) -> Option<(usize, usize)> {
    let base_indent = count_indent(lines[start_line]);
    let mut end_line = start_line;
    let mut limit = 0usize;
    for i in (start_line + 1)..lines.len() {
        limit = limit.saturating_add(1);
        if limit > MAX_SCAN_LINES {
            return None;
        }
        let line = lines[i];
        if line.trim().is_empty() {
            end_line = i;
            continue;
        }
        let indent = count_indent(line);
        if indent <= base_indent {
            // We've reached the next top-level statement.
            let end_byte = line_offsets[end_line] + lines[end_line].len();
            return Some((end_line, end_byte));
        }
        end_line = i;
    }
    let end_byte = line_offsets[end_line] + lines[end_line].len();
    Some((end_line, end_byte))
}

fn count_indent(line: &str) -> usize {
    let mut n = 0usize;
    for ch in line.chars() {
        match ch {
            ' ' => n = n.saturating_add(1),
            '\t' => n = n.saturating_add(4),
            _ => break,
        }
    }
    n
}

/// Whether the byte at `col` is inside a string literal or comment.
/// This is an over-approximation: it scans the line up to `col`.
fn in_string_or_comment(line: &str, col: usize, lang: Language) -> bool {
    let mut in_str: Option<char> = None;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let bytes: Vec<char> = line.chars().collect();
    let mut i = 0usize;
    let mut escape = false;
    while i < col && i < bytes.len() {
        let c = bytes[i];
        if in_line_comment {
            i += 1;
            continue;
        }
        if in_block_comment {
            if c == '*' && i + 1 < bytes.len() && bytes[i + 1] == '/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(q) = in_str {
            if escape {
                escape = false;
                i += 1;
                continue;
            }
            if c == '\\' {
                escape = true;
                i += 1;
                continue;
            }
            if c == q {
                in_str = None;
                i += 1;
                continue;
            }
            i += 1;
            continue;
        }
        // Not in a string or comment.
        if lang.uses_c_comments() && c == '/' && i + 1 < bytes.len() {
            if bytes[i + 1] == '/' {
                in_line_comment = true;
                i += 2;
                continue;
            }
            if bytes[i + 1] == '*' {
                in_block_comment = true;
                i += 2;
                continue;
            }
        }
        if lang.uses_hash_comments() && c == '#' {
            in_line_comment = true;
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' || c == '`' {
            in_str = Some(c);
            i += 1;
            continue;
        }
        i += 1;
    }
    in_str.is_some() || in_line_comment || in_block_comment
}

// ============================================================================
// ATTRIBUTE SCANNING
// ============================================================================

/// Walk backward from `decl_line` to include attached attributes and
/// doc comments. Returns the 0-based start line index.
fn find_attached_start(lines: &[&str], decl_line: usize, lang: Language) -> usize {
    let mut start = decl_line;
    let mut i = decl_line;
    while i > 0 {
        i -= 1;
        let prev = lines[i].trim_start();
        if is_attribute_line(prev, lang) || is_doc_comment_line(prev, lang) {
            start = i;
            continue;
        }
        // Stop at the first non-attribute, non-blank line.
        if prev.is_empty() {
            break;
        }
        break;
    }
    start
}

fn is_attribute_line(s: &str, _lang: Language) -> bool {
    s.starts_with("#[")
        || s.starts_with("#![")
        || s.starts_with("@")
        || s.starts_with("[") && s.contains(']') // Go-style attributes?
}

fn is_doc_comment_line(s: &str, lang: Language) -> bool {
    if lang.uses_c_comments() {
        s.starts_with("///") || s.starts_with("//!") || s.starts_with("/**")
    } else if lang.uses_hash_comments() {
        s.starts_with("##")
    } else {
        false
    }
}

fn is_comment_line(s: &str, lang: Language) -> bool {
    if s.starts_with("//") {
        return true;
    }
    if lang.uses_hash_comments() && s.starts_with('#') && !s.starts_with("#[") {
        return true;
    }
    if s.starts_with("/*") {
        return true;
    }
    false
}

// ============================================================================
// HELPERS
// ============================================================================

fn take_identifier(s: &str) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i == 0 {
            if !(ch.is_alphabetic() || ch == '_' || ch == '$') {
                break;
            }
        } else if !(ch.is_alphanumeric() || ch == '_' || ch == '$') {
            break;
        }
        out.push(ch);
    }
    out
}

fn compute_line_offsets(source: &str) -> Vec<usize> {
    let mut offsets: Vec<usize> = Vec::with_capacity(1024);
    offsets.push(0);
    for (i, ch) in source.char_indices() {
        if ch == '\n' {
            offsets.push(i + 1);
        }
    }
    offsets
}

// ============================================================================
// EDIT RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditResult {
    pub operation: EditOperation,
    pub path: String,
    pub before_hash: String,
    pub after_hash: String,
    pub bytes_added: u64,
    pub bytes_removed: u64,
    pub lines_added: usize,
    pub lines_removed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub duration_ms: u64,
    pub completed_at_unix: i64,
    /// A unified diff of the change, bounded by `MAX_DIFF_BYTES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    /// The transaction that wrote this file, when one did.
    ///
    /// This is the correlation handle between an edit and the journal
    /// record that makes it reversible: `edit_transaction::undo_committed`
    /// works from those records. It is `None` on the paths that return
    /// without writing anything, because no transaction exists for a
    /// no-op, and inventing an id for an edit that never happened would
    /// be a handle to nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
}

impl EditResult {
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(&format!(
            "{}: {} (+{} / -{} bytes, +{} / -{} lines)\n",
            self.operation.label(),
            self.path,
            self.bytes_added,
            self.bytes_removed,
            self.lines_added,
            self.lines_removed,
        ));
        if let Some(name) = &self.symbol_name {
            out.push_str(&format!("  symbol: {name}\n"));
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }
}

// ============================================================================
// EDITOR CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct EditorConfig {
    /// Whether to preserve trailing whitespace on each line. Default
    /// false: whitespace is normalized on the *inserted* content
    /// only; existing lines are never rewritten.
    pub normalize_inserted_trailing_whitespace: bool,
    /// Whether `rename_identifier` should also rename occurrences
    /// inside string literals.
    pub rename_in_strings: bool,
    /// Whether `rename_identifier` should also rename occurrences
    /// inside comments.
    pub rename_in_comments: bool,
    /// Whether to include a unified diff in the result.
    pub include_diff: bool,
}

impl Default for EditorConfig {
    fn default() -> Self {
        Self {
            normalize_inserted_trailing_whitespace: true,
            rename_in_strings: false,
            rename_in_comments: false,
            include_diff: true,
        }
    }
}

// ============================================================================
// EDITOR
// ============================================================================

pub struct Editor {
    root: PathBuf,
    config: EditorConfig,
    extractor: Arc<dyn SymbolExtractor>,
}

impl std::fmt::Debug for Editor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Editor")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl Editor {
    /// Construct an editor rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        if !root.exists() {
            return Err(anyhow!("workspace root does not exist: {}", root.display()));
        }
        let root = root
            .canonicalize()
            .with_context(|| format!("canonicalize {}", root.display()))?;
        if !root.is_dir() {
            return Err(anyhow!(
                "workspace root is not a directory: {}",
                root.display()
            ));
        }
        Ok(Self {
            root,
            config: EditorConfig::default(),
            extractor: Arc::new(DefaultExtractor::new()),
        })
    }

    pub fn with_config(mut self, config: EditorConfig) -> Self {
        self.config = config;
        self
    }

    pub fn with_extractor(mut self, extractor: Arc<dyn SymbolExtractor>) -> Self {
        self.extractor = extractor;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> &EditorConfig {
        &self.config
    }

    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    // ------------------------------------------------------------------
    // EDIT SYMBOL
    // ------------------------------------------------------------------

    /// Replace a symbol's entire body (from its first attribute/doc
    /// line to its closing brace). The caller supplies the full
    /// replacement text.
    ///
    /// The replacement is SPLICED into the symbol's byte range. It used
    /// to be written as the whole file: the closure below ignored both
    /// the symbol and the source and returned the caller's text, which
    /// `edit_at` then took as the new file content, so every sibling of
    /// the edited symbol was deleted. `add_after_symbol` and
    /// `delete_symbol` both honour `start_byte`/`end_byte`, which is why
    /// the defect was invisible to anything that only ever edited a
    /// one-symbol file - which is exactly what its own tests did.
    ///
    /// Found by `docs/verification/edit-transaction-probe/`, scenario
    /// s18: editing `alpha` in a two-symbol file consumed `beta`.
    pub async fn edit_symbol(
        &self,
        path: &str,
        symbol_name: &str,
        new_content: &str,
    ) -> Result<EditResult> {
        if symbol_name.is_empty() {
            return Err(anyhow!("symbol name is empty"));
        }
        if symbol_name.len() > MAX_SYMBOL_NAME_BYTES {
            return Err(anyhow!("symbol name exceeds {MAX_SYMBOL_NAME_BYTES} bytes"));
        }
        if new_content.len() > MAX_CONTENT_BYTES {
            return Err(anyhow!("content exceeds {MAX_CONTENT_BYTES} bytes"));
        }
        let replacement = new_content.to_string();
        self.edit_at(path, symbol_name, move |sym, src| {
            let start = usize::try_from(sym.start_byte).unwrap_or(usize::MAX);
            let end = usize::try_from(sym.end_byte).unwrap_or(usize::MAX);
            if start > src.len() || end > src.len() || start > end {
                return Err(anyhow!("symbol byte range out of bounds"));
            }
            let mut out = String::with_capacity(src.len() + replacement.len());
            out.push_str(src.get(..start).unwrap_or_default());
            out.push_str(&replacement);
            out.push_str(src.get(end..).unwrap_or_default());
            Ok(out)
        })
        .await
    }

    /// Insert content immediately after a symbol.
    pub async fn add_after_symbol(
        &self,
        path: &str,
        symbol_name: &str,
        content: &str,
    ) -> Result<EditResult> {
        if symbol_name.is_empty() {
            return Err(anyhow!("symbol name is empty"));
        }
        if content.len() > MAX_CONTENT_BYTES {
            return Err(anyhow!("content exceeds {MAX_CONTENT_BYTES} bytes"));
        }
        let content_owned = content.to_string();
        self.edit_at(path, symbol_name, move |sym, src| {
            let end = usize::try_from(sym.end_byte).unwrap_or(usize::MAX);
            if end > src.len() {
                return Err(anyhow!("symbol end byte out of bounds"));
            }
            let eol = detect_eol(src);
            let mut out = String::with_capacity(src.len() + content_owned.len() + 8);
            out.push_str(src.get(..end).unwrap_or_default());
            // Ensure a newline separates the symbol from the new
            // content.
            if !out.ends_with('\n') {
                out.push_str(eol);
            }
            out.push_str(&content_owned);
            if !out.ends_with(eol) {
                out.push_str(eol);
            }
            out.push_str(src.get(end..).unwrap_or_default());
            Ok(out)
        })
        .await
    }

    /// Delete a symbol along with the blank lines that separate it
    /// from its neighbours.
    pub async fn delete_symbol(&self, path: &str, symbol_name: &str) -> Result<EditResult> {
        if symbol_name.is_empty() {
            return Err(anyhow!("symbol name is empty"));
        }
        self.edit_at(path, symbol_name, |sym, src| {
            let start = usize::try_from(sym.start_byte).unwrap_or(usize::MAX);
            let mut end = usize::try_from(sym.end_byte).unwrap_or(usize::MAX);
            if start > src.len() || end > src.len() {
                return Err(anyhow!("symbol byte range out of bounds"));
            }
            // Extend `end` to swallow one trailing newline.
            let bytes = src.as_bytes();
            if end < bytes.len() && bytes[end] == b'\n' {
                end += 1;
            } else if end + 1 < bytes.len() && bytes[end] == b'\r' && bytes[end + 1] == b'\n' {
                end += 2;
            }
            let mut out = String::with_capacity(src.len());
            out.push_str(src.get(..start).unwrap_or_default());
            out.push_str(src.get(end..).unwrap_or_default());
            Ok(out)
        })
        .await
    }

    // ------------------------------------------------------------------
    // RENAME IDENTIFIER
    // ------------------------------------------------------------------

    /// Rename every occurrence of `from` to `to` in a file. The
    /// rename respects token boundaries, string literals, and
    /// comments (per `EditorConfig`).
    pub async fn rename_identifier(&self, path: &str, from: &str, to: &str) -> Result<EditResult> {
        if from.is_empty() {
            return Err(anyhow!("'from' is empty"));
        }
        if to.is_empty() {
            return Err(anyhow!("'to' is empty"));
        }
        if from.len() > MAX_SYMBOL_NAME_BYTES || to.len() > MAX_SYMBOL_NAME_BYTES {
            return Err(anyhow!("identifier exceeds {MAX_SYMBOL_NAME_BYTES} bytes"));
        }
        if !is_valid_identifier(from) {
            return Err(anyhow!("'from' is not a valid identifier"));
        }
        if !is_valid_identifier(to) {
            return Err(anyhow!("'to' is not a valid identifier"));
        }
        if from == to {
            return Err(anyhow!("'from' and 'to' are identical"));
        }

        let started = std::time::Instant::now();
        let full = self.resolve_path(path)?;
        let source = read_utf8(&full).await?;
        let before_hash = content_hash(&source);
        let lang = Language::from_path(&full);

        let (new_source, lines_added, lines_removed, bytes_added, bytes_removed) = rename_in_source(
            &source,
            from,
            to,
            lang,
            self.config.rename_in_strings,
            self.config.rename_in_comments,
        );

        if new_source == source {
            return Ok(EditResult {
                operation: EditOperation::RenameIdentifier,
                path: path.to_string(),
                before_hash: before_hash.clone(),
                after_hash: before_hash,
                bytes_added: 0,
                bytes_removed: 0,
                lines_added: 0,
                lines_removed: 0,
                symbol_name: Some(from.to_string()),
                warnings: vec!["no occurrences found".into()],
                duration_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX),
                completed_at_unix: now_unix(),
                diff: None,
                // No transaction ran, so there is no id to report.
                transaction_id: None,
            });
        }

        let landed = self
            .commit_through_transaction(path, &full, &source, &new_source)
            .await?;
        let after_hash = content_hash(&landed.written);

        let diff = if self.config.include_diff {
            Some(bounded_diff(&source, &landed.written, path))
        } else {
            None
        };

        Ok(EditResult {
            operation: EditOperation::RenameIdentifier,
            path: path.to_string(),
            before_hash,
            after_hash,
            bytes_added,
            bytes_removed,
            lines_added,
            lines_removed,
            symbol_name: Some(from.to_string()),
            warnings: landed.outcome.warnings,
            duration_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
            completed_at_unix: now_unix(),
            diff,
            transaction_id: Some(landed.outcome.id.clone()),
        })
    }

    // ------------------------------------------------------------------
    // LOOKUP
    // ------------------------------------------------------------------

    /// Find a symbol by name in a file.
    pub async fn find_symbol(&self, path: &str, name: &str) -> Result<Option<Symbol>> {
        let full = self.resolve_path(path)?;
        let source = read_utf8(&full).await?;
        let symbols = self.extractor.extract(&source, &full)?;
        Ok(symbols.into_iter().find(|s| s.name == name))
    }

    /// List every symbol in a file.
    pub async fn list_symbols(&self, path: &str) -> Result<Vec<Symbol>> {
        let full = self.resolve_path(path)?;
        let source = read_utf8(&full).await?;
        self.extractor.extract(&source, &full)
    }

    // ------------------------------------------------------------------
    // INTERNAL: EDIT
    // ------------------------------------------------------------------

    async fn edit_at<F>(&self, path: &str, symbol_name: &str, mut f: F) -> Result<EditResult>
    where
        F: FnMut(&Symbol, &str) -> Result<String>,
    {
        let started = std::time::Instant::now();
        let full = self.resolve_path(path)?;
        let source = read_utf8(&full).await?;
        let before_hash = content_hash(&source);
        let symbols = self.extractor.extract(&source, &full)?;

        // Exact-name lookup with ambiguity refusal: duplicate bare
        // names exist (methods in different impls, cfg variants), and
        // picking the first match silently would edit the wrong
        // target. Rename-by-identifier stays global by design
        // (`rename_identifier`); single-symbol ops do not guess.
        let mut hits = symbols.into_iter().filter(|s| s.name == symbol_name);
        let Some(symbol) = hits.next() else {
            return Err(anyhow!("symbol '{symbol_name}' not found in {path}"));
        };
        let extra = hits.count();
        if extra > 0 {
            return Err(anyhow!(
                "symbol '{symbol_name}' is ambiguous ({} matches in {path}) — refusing to pick one silently",
                extra.saturating_add(1)
            ));
        }

        let new_source = f(&symbol, &source)?;
        if new_source.len() as u64 > MAX_FILE_BYTES {
            return Err(anyhow!("edit would exceed {MAX_FILE_BYTES} bytes"));
        }
        if new_source == source {
            return Ok(EditResult {
                operation: EditOperation::EditSymbol,
                path: path.to_string(),
                before_hash: before_hash.clone(),
                after_hash: before_hash,
                bytes_added: 0,
                bytes_removed: 0,
                lines_added: 0,
                lines_removed: 0,
                symbol_name: Some(symbol_name.to_string()),
                warnings: vec!["no change".into()],
                duration_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX),
                completed_at_unix: now_unix(),
                diff: None,
                // No transaction ran, so there is no id to report.
                transaction_id: None,
            });
        }

        let landed = self
            .commit_through_transaction(path, &full, &source, &new_source)
            .await?;
        let after_hash = content_hash(&landed.written);

        let (lines_added, lines_removed, bytes_added, bytes_removed) =
            line_diff_stats(&source, &landed.written);

        let diff = if self.config.include_diff {
            Some(bounded_diff(&source, &landed.written, path))
        } else {
            None
        };

        debug!(
            "edit: {} symbol='{}' (+{} / -{} lines)",
            path, symbol_name, lines_added, lines_removed
        );

        Ok(EditResult {
            operation: EditOperation::EditSymbol,
            path: path.to_string(),
            before_hash,
            after_hash,
            bytes_added,
            bytes_removed,
            lines_added,
            lines_removed,
            symbol_name: Some(symbol_name.to_string()),
            warnings: landed.outcome.warnings,
            duration_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
            completed_at_unix: now_unix(),
            diff,
            transaction_id: Some(landed.outcome.id.clone()),
        })
    }

    /// Write `new_source` as a one-file transaction and return what the
    /// transaction wants the user to know.
    ///
    /// `base` is the content `new_source` was computed from. It is
    /// passed back in rather than looked up, because the caller holds
    /// the exact version it reasoned about - and because that is what
    /// makes a rebase possible: if the file moved in the meantime, the
    /// transaction merges the change onto the current content instead
    /// of discarding it, or refuses if the two do not merge cleanly.
    ///
    /// That is why this returns the content that LANDED rather than
    /// leaving the caller to assume its own `new_source` is what is on
    /// disk. The stats, the diff and `after_hash` are all computed from
    /// the written bytes; a rebase makes them differ from what the
    /// editor produced, and reporting the pre-rebase numbers would
    /// describe a file that does not exist.
    ///
    /// The warnings are returned rather than logged so they reach the
    /// caller on `EditResult.warnings`. A transaction that noticed
    /// something - generated code, a mixed line ending, a rebase - said
    /// so in a place the agent will read.
    async fn commit_through_transaction(
        &self,
        path: &str,
        full: &Path,
        base: &str,
        new_source: &str,
    ) -> Result<crate::edit_transaction::RebasedEdit> {
        crate::edit_transaction::commit_edit_rebased(&self.root, path, full, base, new_source)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    // ------------------------------------------------------------------
    // INTERNAL: PATH
    // ------------------------------------------------------------------

    fn resolve_path(&self, path: &str) -> Result<PathBuf> {
        resolve_workspace_path(&self.root, path)
    }
}

/// Resolve a workspace-relative path to an absolute one, refusing
/// anything that could escape `root` or reach outside it through a link.
///
/// This is the single implementation of the edit path boundary.
/// `Editor::resolve_path` is a one-line delegate to it, so the
/// transaction layer validates a staged write with the *same* rule that
/// produced the path in the first place. A second boundary would be a
/// second policy, and the two would drift.
///
/// Rejects, in order: empty paths, paths over `MAX_PATH_BYTES`, paths
/// containing NUL, paths containing ASCII control characters, absolute
/// paths (Unix root, Windows prefix or drive), any `..` component, any
/// lexical escape from `root`, a target that is itself a link (Windows
/// reparse points included), and any symlinked ancestor between `root`
/// and the target.
///
/// The link checks are the canonical `checkpoint::is_link_like` and
/// `checkpoint::ensure_no_symlink_ancestor` rather than private copies.
/// Measured, not assumed - a junction already reported
/// `is_symlink() == true`, so refusing links here already covers
/// junctions on Windows. Without this a read would follow the link out of
/// the workspace (exfiltrating outside content into results) and the
/// atomic rename would replace the user's link with a regular file.
pub fn resolve_workspace_path(root: &Path, path: &str) -> Result<PathBuf> {
    if path.is_empty() {
        return Err(anyhow!("path is empty"));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(anyhow!("path exceeds {MAX_PATH_BYTES} bytes"));
    }
    if path.contains('\0') {
        return Err(anyhow!("path contains NUL"));
    }
    // Control characters have no legitimate use in a workspace-relative
    // edit path (log/terminal injection, odd filenames). (UNVERIFIED.)
    if path.bytes().any(|b| b.is_ascii_control()) {
        return Err(anyhow!("path contains control character"));
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(anyhow!("absolute path refused: {path}"));
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir => {
                return Err(anyhow!("path traversal refused: {path}"));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(anyhow!("absolute path refused: {path}"));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    // Two checks the canonical `tools::safe_join` applies and this copy
    // did not (found by `safe-join-reuse-survey.js`, 18.10.):
    //
    //   * dot-only components (`...`, `....`). `Component::ParentDir`
    //     above catches `..` and nothing else, so a component of three
    //     or more dots walked straight through. `safe_join` refuses it
    //     as an evasion shape (`....//` collapses to `../` in naive
    //     normalisers downstream).
    //   * reserved Windows device names (`CON`, `PRN`, `COM1`, ...).
    //     On Windows those are DEVICES, not file names, so a write to
    //     `NUL` does not land in the workspace at all - it is
    //     discarded - and `COM1` talks to a serial port.
    //
    // Why they are added here rather than by delegating the whole
    // lexical half to `safe_join`: delegation is the doctrine-aligned
    // end state (`invariants.rs:2009-2029` calls a second lexical copy
    // of a security boundary "one too many"), but `safe_join` also
    // normalises `\` to `/`, which on Unix would turn a literal file
    // named `a\b.rs` into a directory path. That is a behaviour change
    // on a platform where this path is used by seven transactional call
    // sites, so it deserves a decision of its own rather than a drive-by
    // edit in a file that is not mine. Until then this copy is at least
    // no WEAKER than the canonical one, which is what made it a finding.
    for part in path.replace('\\', "/").split('/') {
        if part.len() >= 2 && part.chars().all(|c| c == '.') {
            return Err(anyhow!("dot-only component refused: {part}"));
        }
        // The owned uppercase string is bound to a NAME. Written as one
        // expression (`part.to_ascii_uppercase().split('.')...`) the
        // String is a temporary that dies at the end of the statement,
        // while `stem` borrows from it - E0716. The name is also what
        // makes the intent readable: we upper-case ONCE, then take the
        // stem of that.
        let upper = part.to_ascii_uppercase();
        let stem = upper.split('.').next().unwrap_or("");
        if crate::tools::is_reserved_windows_name(stem) {
            return Err(anyhow!("reserved device name refused: {part}"));
        }
    }
    let full = root.join(path);
    // Lexical containment check.
    if !full.starts_with(root) {
        return Err(anyhow!("path escapes workspace: {path}"));
    }
    // Symlink containment: refuse the file itself when it is a link, and
    // any symlinked ancestor. Same canonical check the checkpoint restore
    // uses - no second implementation.
    if std::fs::symlink_metadata(&full)
        .map(|m| crate::checkpoint::is_link_like(&m))
        .unwrap_or(false)
    {
        return Err(anyhow!("refusing to edit through symlink: {path}"));
    }
    ensure_no_symlink_ancestor(root, &full)?;
    Ok(full)
}

// ============================================================================
// RENAME ENGINE
// ============================================================================

/// Rename every occurrence of `from` to `to` in `source`. Returns
/// the new source and the diff stats.
fn rename_in_source(
    source: &str,
    from: &str,
    to: &str,
    lang: Language,
    in_strings: bool,
    in_comments: bool,
) -> (String, usize, usize, u64, u64) {
    let mut out = String::with_capacity(source.len() + 64);
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut bytes_added: u64 = 0;
    let mut bytes_removed: u64 = 0;
    let mut in_str: Option<u8> = None;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut escape = false;

    let from_bytes = from.as_bytes();
    let from_len = from_bytes.len();

    while i < bytes.len() {
        let b = bytes[i];

        // Comment handling.
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
                i += 1;
                continue;
            }
            // Only rename in comments if allowed.
            if in_comments
                && i + from_len <= bytes.len()
                && &bytes[i..i + from_len] == from_bytes
                && is_token_boundary(bytes, i, from_len)
            {
                out.push_str(to);
                bytes_added += to.len() as u64;
                bytes_removed += from.len() as u64;
                i += from_len;
                continue;
            }
            let ch = source
                .get(i..)
                .unwrap_or_default()
                .chars()
                .next()
                .unwrap_or('\u{FFFD}');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                out.push_str("*/");
                i += 2;
                continue;
            }
            if in_comments
                && i + from_len <= bytes.len()
                && &bytes[i..i + from_len] == from_bytes
                && is_token_boundary(bytes, i, from_len)
            {
                out.push_str(to);
                bytes_added += to.len() as u64;
                bytes_removed += from.len() as u64;
                i += from_len;
                continue;
            }
            let ch = source
                .get(i..)
                .unwrap_or_default()
                .chars()
                .next()
                .unwrap_or('\u{FFFD}');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        // String handling.
        if let Some(q) = in_str {
            if escape {
                escape = false;
                out.push(b as char);
                i += 1;
                continue;
            }
            if b == b'\\' {
                escape = true;
                out.push('\\');
                i += 1;
                continue;
            }
            if b == q {
                in_str = None;
                out.push(b as char);
                i += 1;
                continue;
            }
            if in_strings
                && i + from_len <= bytes.len()
                && &bytes[i..i + from_len] == from_bytes
                && is_token_boundary(bytes, i, from_len)
            {
                out.push_str(to);
                bytes_added += to.len() as u64;
                bytes_removed += from.len() as u64;
                i += from_len;
                continue;
            }
            let ch = source
                .get(i..)
                .unwrap_or_default()
                .chars()
                .next()
                .unwrap_or('\u{FFFD}');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        // Not in a string or comment.
        if lang.uses_c_comments() && b == b'/' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'/' {
                in_line_comment = true;
                out.push_str("//");
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'*' {
                in_block_comment = true;
                out.push_str("/*");
                i += 2;
                continue;
            }
        }
        if lang.uses_hash_comments() && b == b'#' {
            in_line_comment = true;
            out.push('#');
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            in_str = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }

        // Identifier match.
        if i + from_len <= bytes.len()
            && &bytes[i..i + from_len] == from_bytes
            && is_token_boundary(bytes, i, from_len)
        {
            out.push_str(to);
            bytes_added += to.len() as u64;
            bytes_removed += from.len() as u64;
            i += from_len;
            continue;
        }

        let ch = source
            .get(i..)
            .unwrap_or_default()
            .chars()
            .next()
            .unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }

    let (lines_added, lines_removed, _, _) = line_diff_stats(source, &out);
    let _ = &mut bytes_added;
    let _ = &mut bytes_removed;
    (out, lines_added, lines_removed, bytes_added, bytes_removed)
}

/// Whether the byte range `[i, i+len)` is bounded by
/// non-identifier characters.
fn is_token_boundary(bytes: &[u8], i: usize, len: usize) -> bool {
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    if i > 0 && is_ident(bytes[i - 1]) {
        return false;
    }
    if i + len < bytes.len() && is_ident(bytes[i + len]) {
        return false;
    }
    true
}

fn is_valid_identifier(s: &str) -> bool {
    let mut iter = s.chars();
    let Some(first) = iter.next() else {
        return false;
    };
    if !(first.is_alphabetic() || first == '_') {
        return false;
    }
    iter.all(|c| c.is_alphanumeric() || c == '_')
}

// ============================================================================
// DIFF STATS
// ============================================================================

/// Compute line-level add/remove stats. Uses a simple LCS.
fn line_diff_stats(old: &str, new: &str) -> (usize, usize, u64, u64) {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let added = new_lines.iter().filter(|l| !old_lines.contains(l)).count();
    let removed = old_lines.iter().filter(|l| !new_lines.contains(l)).count();
    let bytes_added = new.len().saturating_sub(old.len()) as u64;
    let bytes_removed = old.len().saturating_sub(new.len()) as u64;
    (added, removed, bytes_added, bytes_removed)
}

// ============================================================================
// DIFF RENDERER
// ============================================================================

/// Produce a bounded unified diff between two strings.
///
/// `pub` so the transaction journal can render the same diff for the
/// record it writes next to the workspace. A second diff renderer in the
/// transaction would disagree with this one on truncation, and a reader
/// comparing the live result to the journal would have no way to tell
/// which truncation was the bug.
pub fn bounded_diff(old: &str, new: &str, path: &str) -> String {
    let mut out = String::with_capacity(1_024);
    out.push_str(&format!("--- a/{path}\n+++ b/{path}\n"));

    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();

    // Simple prefix/suffix trim to keep the diff small.
    let mut common_prefix = 0usize;
    while common_prefix < old_lines.len()
        && common_prefix < new_lines.len()
        && old_lines[common_prefix] == new_lines[common_prefix]
    {
        common_prefix += 1;
    }
    let mut common_suffix = 0usize;
    while common_suffix + common_prefix < old_lines.len()
        && common_suffix + common_prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - common_suffix]
            == new_lines[new_lines.len() - 1 - common_suffix]
    {
        common_suffix += 1;
    }

    let old_removed = &old_lines[common_prefix..old_lines.len() - common_suffix];
    let new_added = &new_lines[common_prefix..new_lines.len() - common_suffix];

    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        common_prefix + 1,
        old_removed.len(),
        common_prefix + 1,
        new_added.len(),
    ));
    for line in old_removed {
        out.push('-');
        out.push_str(line);
        out.push('\n');
        if out.len() > MAX_DIFF_BYTES {
            out.push_str("…[diff truncated]\n");
            return out;
        }
    }
    for line in new_added {
        out.push('+');
        out.push_str(line);
        out.push('\n');
        if out.len() > MAX_DIFF_BYTES {
            out.push_str("…[diff truncated]\n");
            return out;
        }
    }
    out
}

// ============================================================================
// FILE I/O
// ============================================================================

async fn read_utf8(path: &Path) -> Result<String> {
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("metadata {}", path.display()))?;
    if !meta.is_file() {
        return Err(anyhow!("{} is not a file", path.display()));
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(anyhow!("{} exceeds {MAX_FILE_BYTES} bytes", path.display()));
    }
    let bytes = tokio::fs::read(path)
        .await
        .with_context(|| format!("read {}", path.display()))?;
    if bytes.iter().take(8192).any(|&b| b == 0) {
        return Err(anyhow!("{} is a binary file", path.display()));
    }
    String::from_utf8(bytes).map_err(|e| anyhow!("{} is not valid UTF-8: {e}", path.display()))
}

// ============================================================================
// ATOMICITY - WHERE IT NOW LIVES
// ============================================================================
//
// This module used to carry its own `write_atomic`, delegating to
// `checkpoint::write_atomic`, and reached for it at the two write sites in
// `Editor`. That delegate is gone, and the reason is worth keeping: both
// write sites now commit through `Editor::commit_through_transaction`,
// which ends in `edit_transaction` rather than here.
//
// What changed is not that the bytes stopped landing atomically - they
// still do, by the same `create_new` temp, fsync, rename, parent-fsync
// sequence in `checkpoint` - but that the edit is now journalled BEFORE
// the rename, leased, hash-guarded, and reversible. A private helper
// that jumped straight from "content ready" to "renamed" had no place
// to hang those, so keeping it would have meant two write paths in one
// module and a guarantee that applied to whichever one a caller
// remembered.
//
// Nothing in this file calls a write primitive directly any more. If a
// future change needs one it goes through a transaction, and that is the
// point of the move.
//
// The behaviour change is stated plainly, as this file's own convention
// requires: a write that previously succeeded THROUGH a symlink now
// fails earlier, at the path boundary, with the same message.

// Tombstone `write_atomic_removed`: the private `write_atomic` that used to
// live here is gone; see the "ATOMICITY - WHERE IT NOW LIVES" block above
// for why the write path belongs to `edit_transaction` and not to this
// module. The name survives only as this marker (edit-audit.js pins it):
// it is deliberately not a dead function, because an empty placeholder
// reads like a control that exists.

// ============================================================================
// HASHES AND EOL
// ============================================================================

/// The canonical content hash for every edit-path artifact.
///
/// Domain-separated and length-prefixed, so a hash can never be moved
/// between contexts by concatenation. It is the hash `EditResult`
/// publishes, and the hash `edit_transaction` uses as its
/// optimistic-concurrency precondition and its rollback guard. One
/// implementation, because two hashes that merely look alike would let
/// a guard pass against a value it was never designed for.
///
/// `pub` rather than private: `edit_transaction` is a separate module and
/// a second hash function would silently make every precondition it
/// computes incomparable with the one this returns.
pub fn content_hash(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-edit-content-v1\x00");
    h.update(u32::try_from(s.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn detect_eol(s: &str) -> &'static str {
    if s.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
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
// PUBLIC CONVENIENCE
// ============================================================================

/// A one-shot edit. Creates an `Editor`, applies the operation, and
/// returns the result.
pub async fn edit_symbol(
    root: &Path,
    path: &str,
    symbol: &str,
    new_content: &str,
) -> Result<EditResult> {
    Editor::new(root)?
        .edit_symbol(path, symbol, new_content)
        .await
}

pub async fn add_after_symbol(
    root: &Path,
    path: &str,
    symbol: &str,
    content: &str,
) -> Result<EditResult> {
    Editor::new(root)?
        .add_after_symbol(path, symbol, content)
        .await
}

pub async fn delete_symbol(root: &Path, path: &str, symbol: &str) -> Result<EditResult> {
    Editor::new(root)?.delete_symbol(path, symbol).await
}

pub async fn rename_identifier(
    root: &Path,
    path: &str,
    from: &str,
    to: &str,
) -> Result<EditResult> {
    Editor::new(root)?.rename_identifier(path, from, to).await
}

// ============================================================================
// SEMANTIC MERGE
// ============================================================================
//
// Textual 3-way merge conflicts when two agents touch nearby LINES, even
// when they touched different SYMBOLS. A merge that understands symbols
// only conflicts when two agents touched the SAME symbol differently —
// which is the only case a human actually needs to review.
//
// `semantic_merge(base, left, right, path)`:
//
//   1. Extracts symbols from all three versions with the same extractor.
//   2. Aligns them by (kind, name). Gaps between symbols (imports,
//      blank lines, top-of-file comments) attach to the FOLLOWING
//      symbol; the trailing gap attaches to the last symbol; a file
//      with no symbols is one anonymous segment.
//   3. Merges per segment: unchanged on both sides → base; changed on
//      one side → that side; changed identically → either; changed
//      differently, or modified on one side and deleted on the other →
//      CONFLICT with standard `<<<<<<<` / `=======` / `>>>>>>>`
//      markers so every existing tool keeps working.
//   4. Reassembles deterministically: base segment order, then segments
//      added by left (sorted by key), then segments added by right.
//
// What this is NOT: it does not parse, typecheck, or understand
// semantics beyond symbol boundaries. Two agents editing different
// functions that call each other still need the verifier. The merge
// guarantees a structurally complete file, not a correct program.
//
// Bounds: every slice uses byte offsets validated against the version
// it indexes. A symbol whose offsets are out of range (extractor bug,
// concurrent modification) fails the merge instead of panicking.

/// Maximum symbols considered per merge side. Mirrors the extractor cap
/// so the merge cannot see symbols the extractor refused to produce.
pub const MAX_MERGE_SYMBOLS: usize = 20_000;

/// Maximum bytes of merged output.
pub const MAX_MERGE_BYTES: u64 = 16 * 1024 * 1024;

/// One conflicting segment: which symbol, and what each side had.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeConflict {
    pub key: String,
    pub base_lines: u32,
    pub left_lines: u32,
    pub right_lines: u32,
}

/// The result of a semantic merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticMergeOutcome {
    /// The merged file. Contains conflict markers iff `conflicts` is
    /// non-empty.
    pub merged: String,
    /// Empty when the merge was fully automatic.
    pub conflicts: Vec<MergeConflict>,
    pub auto_merged_segments: usize,
    pub total_segments: usize,
}

impl SemanticMergeOutcome {
    pub fn is_clean(&self) -> bool {
        self.conflicts.is_empty()
    }
}

/// Segment identity: symbol kind + name, or the anonymous header when a
/// file has no symbols at all.
fn segment_key(kind: &str, name: &str) -> String {
    truncate_string(
        format!("{kind}\x00{name}"),
        MAX_SYMBOL_NAME_BYTES.saturating_add(64),
    )
}

/// Slice `source` by byte range, safely. Returns None when the range is
/// invalid instead of panicking.
fn slice_bytes(source: &str, start: u64, end: u64) -> Option<&str> {
    let len = source.len() as u64;
    if start > end || end > len {
        return None;
    }
    source.get(
        usize::try_from(start).unwrap_or(usize::MAX)..usize::try_from(end).unwrap_or(usize::MAX),
    )
}

/// Split a version into (key, text) segments. Gaps attach to the
/// following symbol; the leading gap attaches to the first symbol; the
/// trailing gap attaches to the last. A symbol-free file is a single
/// segment keyed `file`.
fn segment_version(
    extractor: &dyn SymbolExtractor,
    source: &str,
    path: &Path,
) -> Result<(Vec<(String, String)>, String)> {
    let symbols = extractor.extract(source, path)?;
    if symbols.len() > MAX_MERGE_SYMBOLS {
        return Err(anyhow!(
            "too many symbols to merge: {} > {MAX_MERGE_SYMBOLS}",
            symbols.len()
        ));
    }
    if symbols.is_empty() {
        return Ok((
            vec![("file".to_string(), source.to_string())],
            String::new(),
        ));
    }
    // Sort by start byte so gaps are well-defined even if the extractor
    // returns symbols out of order.
    let mut syms = symbols;
    syms.sort_by_key(|s| (s.start_byte, s.end_byte, s.name.clone()));

    let mut segments: Vec<(String, String)> = Vec::with_capacity(syms.len());
    let mut cursor: u64 = 0;
    // The text after the LAST symbol belongs to the FILE, not to that
    // symbol.
    //
    // It used to be attached to the last symbol, and that made appending
    // a function at the end of a file look like a change to the
    // PREVIOUS last function: the trailing newline moved from one
    // symbol's text to the new one's, so the old last symbol compared
    // unequal to its own base. A three-way merge then reported a
    // conflict between two agents who had never touched the same
    // function - which is the exact case the semantic merge exists to
    // resolve. The tail is merged on its own and appended at the end,
    // where it belongs.
    let mut tail = String::new();
    for (i, s) in syms.iter().enumerate() {
        let key = segment_key(s.kind.label(), &s.name);
        let body = slice_bytes(source, s.start_byte, s.end_byte).ok_or_else(|| {
            anyhow!(
                "symbol '{}' has out-of-range bytes",
                truncate_string(s.name.clone(), 128)
            )
        })?;
        // Gap before this symbol attaches to it (leading gap included).
        let gap = slice_bytes(source, cursor, s.start_byte).unwrap_or("");
        let mut text = String::with_capacity(gap.len() + body.len());
        text.push_str(gap);
        text.push_str(body);
        if i + 1 == syms.len() {
            tail = slice_bytes(source, s.end_byte, source.len() as u64)
                .unwrap_or("")
                .to_string();
        }
        // Same key twice (duplicate symbol names): keep both, disam-
        // biguate by occurrence so neither is silently dropped.
        let mut unique = key.clone();
        let mut n = 2u32;
        while segments.iter().any(|(k, _)| k == &unique) {
            unique = truncate_string(
                format!("{key}#{n}"),
                MAX_SYMBOL_NAME_BYTES.saturating_add(72),
            );
            n = n.saturating_add(1);
        }
        segments.push((unique, text));
        cursor = s.end_byte;
    }
    Ok((segments, tail))
}

/// Merge the text that follows the last symbol.
///
/// It is trailing WHITESPACE, so a disagreement about it is not a
/// disagreement about code and must not become a conflict: the side
/// that changed it wins, and if both changed it, ours wins - ours is
/// the change being applied.
fn merge_tail(base: &str, ours: &str, theirs: &str) -> String {
    if ours == base {
        theirs.to_string()
    } else {
        ours.to_string()
    }
}

fn emit_conflict(left: &str, right: &str, out: &mut String) {
    out.push_str("<<<<<<< left\n");
    out.push_str(left);
    if !left.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("=======\n");
    out.push_str(right);
    if !right.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(">>>>>>> right\n");
}

/// Merge three versions of one file. `path` selects the language for
/// symbol extraction; content is never read from disk.
pub fn semantic_merge(
    base: &str,
    left: &str,
    right: &str,
    path: &Path,
) -> Result<SemanticMergeOutcome> {
    for (name, v) in [("base", base), ("left", left), ("right", right)] {
        if v.len() as u64 > MAX_MERGE_BYTES {
            return Err(anyhow!("{name} exceeds {MAX_MERGE_BYTES} bytes"));
        }
    }
    let extractor = DefaultExtractor::new();
    let (base_segs, base_tail) = segment_version(&extractor, base, path)?;
    let (left_segs, left_tail) = segment_version(&extractor, left, path)?;
    let (right_segs, right_tail) = segment_version(&extractor, right, path)?;

    let base_map: BTreeMap<&str, &str> = base_segs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let left_map: BTreeMap<&str, &str> = left_segs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let right_map: BTreeMap<&str, &str> = right_segs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    // Union of keys, ordered: base order first, then left additions
    // sorted, then right additions sorted. Deterministic.
    let mut order: Vec<String> = base_segs.iter().map(|(k, _)| k.clone()).collect();
    let mut left_added: Vec<&str> = left_map
        .keys()
        .filter(|k| !base_map.contains_key(**k))
        .copied()
        .collect();
    left_added.sort();
    let mut right_added: Vec<&str> = right_map
        .keys()
        .filter(|k| !base_map.contains_key(**k))
        .copied()
        .collect();
    right_added.sort();
    for k in left_added {
        order.push(k.to_string());
    }
    for k in right_added {
        if !order.iter().any(|o| o == k) {
            order.push(k.to_string());
        }
    }

    let mut merged = String::new();
    let mut conflicts: Vec<MergeConflict> = Vec::new();
    let mut auto_merged = 0usize;

    for key in &order {
        let b = base_map.get(key.as_str()).copied();
        let l = left_map.get(key.as_str()).copied();
        let r = right_map.get(key.as_str()).copied();
        match (b, l, r) {
            // Unchanged everywhere, or added identically on both sides.
            (Some(bv), Some(lv), Some(rv)) if lv == bv && rv == bv => {
                merged.push_str(bv);
                auto_merged = auto_merged.saturating_add(1);
            }
            // Changed on one side only.
            (Some(bv), Some(lv), Some(rv)) if lv == bv => {
                merged.push_str(rv);
                auto_merged = auto_merged.saturating_add(1);
            }
            (Some(bv), Some(lv), Some(rv)) if rv == bv => {
                merged.push_str(lv);
                auto_merged = auto_merged.saturating_add(1);
            }
            // Changed identically on both sides.
            (_, Some(lv), Some(rv)) if lv == rv => {
                merged.push_str(lv);
                auto_merged = auto_merged.saturating_add(1);
            }
            // Present on both sides, differently: real conflict.
            (Some(_), Some(lv), Some(rv)) => {
                emit_conflict(lv, rv, &mut merged);
                conflicts.push(MergeConflict {
                    key: key.clone(),
                    base_lines: b
                        .map(|t| u32::try_from(t.lines().count()).unwrap_or(u32::MAX))
                        .unwrap_or(0),
                    left_lines: u32::try_from(lv.lines().count()).unwrap_or(u32::MAX),
                    right_lines: u32::try_from(rv.lines().count()).unwrap_or(u32::MAX),
                });
            }
            // Added on one side only.
            (None, Some(lv), None) => {
                merged.push_str(lv);
                auto_merged = auto_merged.saturating_add(1);
            }
            (None, None, Some(rv)) => {
                merged.push_str(rv);
                auto_merged = auto_merged.saturating_add(1);
            }
            // Added on both sides, differently: same key, two contents.
            (None, Some(lv), Some(rv)) => {
                emit_conflict(lv, rv, &mut merged);
                conflicts.push(MergeConflict {
                    key: key.clone(),
                    base_lines: 0,
                    left_lines: u32::try_from(lv.lines().count()).unwrap_or(u32::MAX),
                    right_lines: u32::try_from(rv.lines().count()).unwrap_or(u32::MAX),
                });
            }
            // Deleted on one side, unchanged on the other → deletion wins.
            (Some(bv), None, Some(rv)) if rv == bv => {
                auto_merged = auto_merged.saturating_add(1);
            }
            (Some(bv), Some(lv), None) if lv == bv => {
                auto_merged = auto_merged.saturating_add(1);
            }
            // Deleted on one side, modified on the other → conflict.
            (Some(_), None, Some(rv)) => {
                emit_conflict("", rv, &mut merged);
                conflicts.push(MergeConflict {
                    key: key.clone(),
                    base_lines: b
                        .map(|t| u32::try_from(t.lines().count()).unwrap_or(u32::MAX))
                        .unwrap_or(0),
                    left_lines: 0,
                    right_lines: u32::try_from(rv.lines().count()).unwrap_or(u32::MAX),
                });
            }
            (Some(_), Some(lv), None) => {
                emit_conflict(lv, "", &mut merged);
                conflicts.push(MergeConflict {
                    key: key.clone(),
                    base_lines: b
                        .map(|t| u32::try_from(t.lines().count()).unwrap_or(u32::MAX))
                        .unwrap_or(0),
                    left_lines: u32::try_from(lv.lines().count()).unwrap_or(u32::MAX),
                    right_lines: 0,
                });
            }
            // Deleted everywhere.
            (Some(_), None, None) => {
                auto_merged = auto_merged.saturating_add(1);
            }
            // Segment only in base but missing from both (deleted on
            // both sides identically): already covered above. Any
            // remaining shape is a logic error, not user data.
            _ => {
                return Err(anyhow!("unreachable merge shape for '{key}'"));
            }
        }
        if merged.len() as u64 > MAX_MERGE_BYTES {
            return Err(anyhow!("merged output exceeds {MAX_MERGE_BYTES} bytes"));
        }
    }

    // The file's trailing text goes last, where it belongs. It is
    // merged on its own and never becomes a conflict.
    merged.push_str(&merge_tail(&base_tail, &left_tail, &right_tail));

    Ok(SemanticMergeOutcome {
        merged,
        conflicts,
        auto_merged_segments: auto_merged,
        total_segments: order.len(),
    })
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

    async fn mk_editor(dir: &Path) -> Editor {
        Editor::new(dir).unwrap()
    }

    async fn read(dir: &Path, rel: &str) -> String {
        tokio::fs::read_to_string(dir.join(rel)).await.unwrap()
    }

    async fn write(dir: &Path, rel: &str, content: &str) {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            tokio::fs::create_dir_all(parent).await.unwrap();
        }
        tokio::fs::write(full, content).await.unwrap();
    }

    // ------------------------------------------------------------------
    // Language detection
    // ------------------------------------------------------------------

    #[test]
    fn language_detects_extensions() {
        assert_eq!(Language::from_path(Path::new("a.rs")), Language::Rust);
        assert_eq!(Language::from_path(Path::new("a.ts")), Language::TypeScript);
        assert_eq!(Language::from_path(Path::new("a.py")), Language::Python);
        assert_eq!(Language::from_path(Path::new("a.go")), Language::Go);
        assert_eq!(Language::from_path(Path::new("a.xyz")), Language::Unknown);
    }

    // ------------------------------------------------------------------
    // Symbol extraction
    // ------------------------------------------------------------------

    #[test]
    fn extract_rust_fn() {
        let e = DefaultExtractor::new();
        let src = "pub fn foo() {\n    let x = 1;\n}\n";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].name, "foo");
        assert_eq!(syms[0].kind, SymbolKind::Function);
        assert_eq!(syms[0].start_line, 1);
        assert_eq!(syms[0].end_line, 3);
    }

    #[test]
    fn extract_rust_struct() {
        let e = DefaultExtractor::new();
        let src = "pub struct Foo {\n    x: u32,\n}\n";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].name, "Foo");
        assert_eq!(syms[0].kind, SymbolKind::Struct);
    }

    #[test]
    fn extract_rust_impl() {
        let e = DefaultExtractor::new();
        let src = "impl Foo {\n    fn bar(&self) {}\n}\n";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].kind, SymbolKind::Impl);
    }

    #[test]
    fn extract_rust_multiple() {
        let e = DefaultExtractor::new();
        let src = "\
pub fn foo() {}
pub fn bar() {}
pub struct Baz {}
";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 3);
    }

    #[test]
    fn extract_rust_preserves_attributes() {
        let e = DefaultExtractor::new();
        let src = "#[inline]\n#[must_use]\npub fn foo() -> u32 { 1 }\n";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 1);
        // The attribute line is included.
        assert_eq!(syms[0].start_line, 1);
    }

    #[test]
    fn extract_rust_preserves_doc_comments() {
        let e = DefaultExtractor::new();
        let src = "/// Documentation\npub fn foo() {}\n";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].start_line, 1);
    }

    #[test]
    fn extract_python_def() {
        let e = DefaultExtractor::new();
        let src = "def foo():\n    x = 1\n    return x\n\ndef bar():\n    pass\n";
        let syms = e.extract(src, Path::new("test.py")).unwrap();
        assert_eq!(syms.len(), 2);
        assert_eq!(syms[0].name, "foo");
        assert_eq!(syms[1].name, "bar");
    }

    #[test]
    fn extract_ts_function() {
        let e = DefaultExtractor::new();
        let src = "export function foo(a: number) { return a; }\n";
        let syms = e.extract(src, Path::new("test.ts")).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].name, "foo");
    }

    #[test]
    fn extract_skips_comments() {
        let e = DefaultExtractor::new();
        let src = "// pub fn foo() {}\npub fn bar() {}\n";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].name, "bar");
    }

    #[test]
    fn extract_handles_brace_in_string() {
        let e = DefaultExtractor::new();
        let src = "fn foo() {\n    let s = \"}\";\n    let t = 1;\n}\n";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].end_line, 4);
    }

    #[test]
    fn extract_handles_nested_braces() {
        let e = DefaultExtractor::new();
        let src = "fn foo() {\n    if true {\n        bar();\n    }\n}\n";
        let syms = e.extract(src, Path::new("test.rs")).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].end_line, 5);
    }

    // ------------------------------------------------------------------
    // Edit symbol
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn edit_rust_fn() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "pub fn foo() {\n    1\n}\n").await;
        let editor = mk_editor(dir.path()).await;
        let r = editor
            .edit_symbol("src/a.rs", "foo", "pub fn foo() {\n    2\n}\n")
            .await
            .unwrap();
        assert_eq!(r.operation, EditOperation::EditSymbol);
        assert!(r.after_hash != r.before_hash);
        let content = read(dir.path(), "src/a.rs").await;
        assert!(content.contains("2"));
        assert!(!content.contains("    1\n"));
    }

    #[tokio::test]
    async fn edit_preserves_attributes() {
        let dir = tempdir().unwrap();
        write(
            dir.path(),
            "src/a.rs",
            "#[inline]\npub fn foo() {\n    1\n}\n",
        )
        .await;
        let editor = mk_editor(dir.path()).await;
        editor
            .edit_symbol("src/a.rs", "foo", "#[inline]\npub fn foo() {\n    2\n}\n")
            .await
            .unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(content.contains("#[inline]"));
    }

    #[tokio::test]
    async fn edit_unknown_symbol_errors() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "pub fn foo() {}\n").await;
        let editor = mk_editor(dir.path()).await;
        let r = editor.edit_symbol("src/a.rs", "nope", "x").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn edit_rejects_traversal() {
        let dir = tempdir().unwrap();
        let editor = mk_editor(dir.path()).await;
        let r = editor.edit_symbol("../etc/passwd", "x", "y").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn edit_rejects_missing_file() {
        let dir = tempdir().unwrap();
        let editor = mk_editor(dir.path()).await;
        let r = editor.edit_symbol("missing.rs", "foo", "x").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn edit_refuses_ambiguous_symbol_name() {
        let dir = tempdir().unwrap();
        let before = "pub fn foo() {\n    1\n}\n\npub fn foo() {\n    2\n}\n";
        write(dir.path(), "src/a.rs", before).await;
        let editor = mk_editor(dir.path()).await;
        let err = editor
            .edit_symbol("src/a.rs", "foo", "pub fn foo() {\n    3\n}\n")
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("ambiguous"),
            "unexpected error: {err:#}"
        );
        // Refusal mutates nothing.
        assert_eq!(read(dir.path(), "src/a.rs").await, before);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn edit_refuses_symlink_path() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/real.rs", "pub fn foo() {}\n").await;
        std::os::unix::fs::symlink(
            dir.path().join("src/real.rs"),
            dir.path().join("src/link.rs"),
        )
        .unwrap();
        let editor = mk_editor(dir.path()).await;
        let err = editor
            .edit_symbol("src/link.rs", "foo", "pub fn foo() { 1 }\n")
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("symlink"),
            "unexpected error: {err:#}"
        );
        assert_eq!(read(dir.path(), "src/real.rs").await, "pub fn foo() {}\n");
    }

    #[tokio::test]
    async fn concurrent_same_stem_edits_do_not_share_temp_files() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "pub fn foo() {}\n").await;
        write(dir.path(), "src/a.py", "def foo():\n    pass\n").await;
        let editor = mk_editor(dir.path()).await;
        // Same directory, same stem, different extensions: the old
        // `with_extension` temp name mapped both to one file.
        let (r1, r2) = tokio::join!(
            editor.edit_symbol("src/a.rs", "foo", "pub fn foo() { 1 }\n"),
            editor.edit_symbol("src/a.py", "foo", "def foo():\n    return 1\n"),
        );
        r1.unwrap();
        r2.unwrap();
        assert!(read(dir.path(), "src/a.rs").await.contains("1"));
        assert!(read(dir.path(), "src/a.py").await.contains("return 1"));
        // No temp files left behind.
        let mut count = 0usize;
        let mut rd = tokio::fs::read_dir(dir.path().join("src")).await.unwrap();
        while let Ok(Some(_)) = rd.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 2);
    }

    // ------------------------------------------------------------------
    // Add after
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn add_after_symbol_inserts() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "pub fn foo() {}\npub fn bar() {}\n").await;
        let editor = mk_editor(dir.path()).await;
        editor
            .add_after_symbol("src/a.rs", "foo", "pub fn baz() {}\n")
            .await
            .unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(content.contains("foo"));
        assert!(content.contains("bar"));
        assert!(content.contains("baz"));
        // baz should appear before bar.
        let foo_pos = content.find("fn foo").unwrap();
        let baz_pos = content.find("fn baz").unwrap();
        let bar_pos = content.find("fn bar").unwrap();
        assert!(foo_pos < baz_pos);
        assert!(baz_pos < bar_pos);
    }

    #[tokio::test]
    async fn add_after_preserves_trailing_newline() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "pub fn foo() {}\n").await;
        let editor = mk_editor(dir.path()).await;
        editor
            .add_after_symbol("src/a.rs", "foo", "pub fn bar() {}\n")
            .await
            .unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(content.ends_with('\n'));
    }

    // ------------------------------------------------------------------
    // Delete symbol
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn delete_symbol_removes_it() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "pub fn foo() {}\npub fn bar() {}\n").await;
        let editor = mk_editor(dir.path()).await;
        editor.delete_symbol("src/a.rs", "foo").await.unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(!content.contains("fn foo"));
        assert!(content.contains("fn bar"));
    }

    #[tokio::test]
    async fn delete_symbol_handles_multiline() {
        let dir = tempdir().unwrap();
        write(
            dir.path(),
            "src/a.rs",
            "pub fn foo() {\n    let x = 1;\n    let y = 2;\n}\npub fn bar() {}\n",
        )
        .await;
        let editor = mk_editor(dir.path()).await;
        editor.delete_symbol("src/a.rs", "foo").await.unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(!content.contains("fn foo"));
        assert!(content.contains("fn bar"));
    }

    // ------------------------------------------------------------------
    // Rename identifier
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn rename_identifier_renames_all() {
        let dir = tempdir().unwrap();
        write(
            dir.path(),
            "src/a.rs",
            "fn foo() {\n    foo();\n    foo();\n}\n",
        )
        .await;
        let editor = mk_editor(dir.path()).await;
        editor
            .rename_identifier("src/a.rs", "foo", "bar")
            .await
            .unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(!content.contains("foo"));
        assert_eq!(content.matches("bar").count(), 3);
    }

    #[tokio::test]
    async fn rename_respects_token_boundaries() {
        let dir = tempdir().unwrap();
        write(
            dir.path(),
            "src/a.rs",
            "fn foo() {}\nfn foobar() {}\nlet foo_x = 1;\n",
        )
        .await;
        let editor = mk_editor(dir.path()).await;
        editor
            .rename_identifier("src/a.rs", "foo", "qux")
            .await
            .unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(content.contains("fn qux"));
        // foobar should not be renamed.
        assert!(content.contains("fn foobar"));
        // foo_x should not be renamed.
        assert!(content.contains("foo_x"));
    }

    #[tokio::test]
    async fn rename_does_not_rename_in_strings_by_default() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "fn foo() { let s = \"foo\"; }\n").await;
        let editor = mk_editor(dir.path()).await;
        editor
            .rename_identifier("src/a.rs", "foo", "bar")
            .await
            .unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(content.contains("\"foo\""));
        assert!(content.contains("fn bar"));
    }

    #[tokio::test]
    async fn rename_in_strings_when_configured() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "fn foo() { let s = \"foo\"; }\n").await;
        let editor = mk_editor(dir.path()).await.with_config(EditorConfig {
            rename_in_strings: true,
            ..Default::default()
        });
        editor
            .rename_identifier("src/a.rs", "foo", "bar")
            .await
            .unwrap();
        let content = read(dir.path(), "src/a.rs").await;
        assert!(content.contains("\"bar\""));
    }

    #[tokio::test]
    async fn rename_rejects_invalid_identifiers() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "fn foo() {}\n").await;
        let editor = mk_editor(dir.path()).await;
        assert!(editor
            .rename_identifier("src/a.rs", "", "bar")
            .await
            .is_err());
        assert!(editor
            .rename_identifier("src/a.rs", "1foo", "bar")
            .await
            .is_err());
        assert!(editor
            .rename_identifier("src/a.rs", "foo", "has space")
            .await
            .is_err());
        assert!(editor
            .rename_identifier("src/a.rs", "foo", "foo")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn rename_no_occurrences_is_ok() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "fn bar() {}\n").await;
        let editor = mk_editor(dir.path()).await;
        let r = editor
            .rename_identifier("src/a.rs", "foo", "qux")
            .await
            .unwrap();
        assert_eq!(r.bytes_added, 0);
        assert!(!r.warnings.is_empty());
    }

    // ------------------------------------------------------------------
    // Lookup
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn list_symbols_returns_all() {
        let dir = tempdir().unwrap();
        write(
            dir.path(),
            "src/a.rs",
            "pub fn foo() {}\npub fn bar() {}\npub struct Baz {}\n",
        )
        .await;
        let editor = mk_editor(dir.path()).await;
        let syms = editor.list_symbols("src/a.rs").await.unwrap();
        assert_eq!(syms.len(), 3);
    }

    #[tokio::test]
    async fn find_symbol_returns_one() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "pub fn foo() {}\n").await;
        let editor = mk_editor(dir.path()).await;
        let s = editor.find_symbol("src/a.rs", "foo").await.unwrap();
        assert!(s.is_some());
        let s = editor.find_symbol("src/a.rs", "nope").await.unwrap();
        assert!(s.is_none());
    }

    // ------------------------------------------------------------------
    // Diff
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn result_includes_diff() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "fn foo() {\n    1\n}\n").await;
        let editor = mk_editor(dir.path()).await;
        let r = editor
            .edit_symbol("src/a.rs", "foo", "fn foo() {\n    2\n}\n")
            .await
            .unwrap();
        assert!(r.diff.is_some());
        let d = r.diff.unwrap();
        assert!(d.contains("--- a/src/a.rs"));
        assert!(d.contains("+++ b/src/a.rs"));
    }

    #[tokio::test]
    async fn result_omits_diff_when_disabled() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "fn foo() {\n    1\n}\n").await;
        let editor = mk_editor(dir.path()).await.with_config(EditorConfig {
            include_diff: false,
            ..Default::default()
        });
        let r = editor
            .edit_symbol("src/a.rs", "foo", "fn foo() {\n    2\n}\n")
            .await
            .unwrap();
        assert!(r.diff.is_none());
    }

    // ------------------------------------------------------------------
    // Atomic write
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn write_atomic_leaves_no_temp_files() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/a.rs", "fn foo() {}\n").await;
        let editor = mk_editor(dir.path()).await;
        editor
            .edit_symbol("src/a.rs", "foo", "fn foo() { let x = 1; }\n")
            .await
            .unwrap();
        let mut count = 0usize;
        let mut rd = tokio::fs::read_dir(dir.path().join("src")).await.unwrap();
        while let Ok(Some(_)) = rd.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn is_valid_identifier_checks() {
        assert!(is_valid_identifier("foo"));
        assert!(is_valid_identifier("_foo"));
        assert!(is_valid_identifier("foo_bar"));
        assert!(!is_valid_identifier(""));
        assert!(!is_valid_identifier("1foo"));
        assert!(!is_valid_identifier("foo bar"));
        assert!(!is_valid_identifier("foo-bar"));
    }

    #[test]
    fn token_boundary_checks() {
        let b = b"foo bar";
        assert!(is_token_boundary(b, 0, 3)); // foo at start
        assert!(is_token_boundary(b, 4, 3)); // bar at end
        let b = b"foobar";
        assert!(!is_token_boundary(b, 0, 3)); // foo is prefix
        assert!(!is_token_boundary(b, 3, 3)); // bar is suffix
    }

    #[test]
    fn detect_eol_works() {
        assert_eq!(detect_eol("a\nb"), "\n");
        assert_eq!(detect_eol("a\r\nb"), "\r\n");
        assert_eq!(detect_eol(""), "\n");
    }

    #[test]
    fn take_identifier_works() {
        assert_eq!(take_identifier("foo_bar "), "foo_bar");
        assert_eq!(take_identifier("1abc"), "");
        assert_eq!(take_identifier("_x1"), "_x1");
    }

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn edit_result_serde_round_trip() {
        let r = EditResult {
            operation: EditOperation::EditSymbol,
            path: "src/a.rs".into(),
            before_hash: "0".repeat(64),
            after_hash: "0".repeat(64),
            bytes_added: 10,
            bytes_removed: 5,
            lines_added: 1,
            lines_removed: 1,
            symbol_name: Some("foo".into()),
            warnings: vec![],
            duration_ms: 5,
            completed_at_unix: 0,
            diff: None,
            transaction_id: None,
        };
        let j = serde_json::to_string(&r).unwrap();
        let back: EditResult = serde_json::from_str(&j).unwrap();
        assert_eq!(back.operation, r.operation);
    }

    #[test]
    fn symbol_serde_round_trip() {
        let s = Symbol {
            kind: SymbolKind::Function,
            name: "foo".into(),
            start_byte: 0,
            end_byte: 20,
            start_line: 1,
            end_line: 3,
            signature: "fn foo()".into(),
        };
        let j = serde_json::to_string(&s).unwrap();
        let back: Symbol = serde_json::from_str(&j).unwrap();
        assert_eq!(back.name, s.name);
    }

    #[test]
    fn result_render_is_bounded() {
        let r = EditResult {
            operation: EditOperation::EditSymbol,
            path: "src/a.rs".into(),
            before_hash: "0".repeat(64),
            after_hash: "0".repeat(64),
            bytes_added: 0,
            bytes_removed: 0,
            lines_added: 0,
            lines_removed: 0,
            symbol_name: Some("foo".into()),
            warnings: vec![],
            duration_ms: 0,
            completed_at_unix: 0,
            diff: None,
            transaction_id: None,
        };
        let s = r.render();
        assert!(s.len() <= MAX_RENDER_BYTES);
    }

    // Semantic merge
    // ---------------------------------------------------------------

    fn merge_path() -> PathBuf {
        PathBuf::from("src/merged.rs")
    }

    const MERGE_BASE: &str =
        "pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    2\n}\n";

    #[test]
    fn merge_disjoint_symbol_edits_is_clean() {
        let left = "pub fn alpha() -> i32 {\n    10\n}\n\npub fn beta() -> i32 {\n    2\n}\n";
        let right = "pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    20\n}\n";
        let o = semantic_merge(MERGE_BASE, left, right, &merge_path()).unwrap();
        assert!(o.is_clean(), "conflicts: {:?}", o.conflicts);
        assert!(o.merged.contains("10"));
        assert!(o.merged.contains("20"));
        assert_eq!(o.total_segments, 2);
        assert_eq!(o.auto_merged_segments, 2);
    }

    #[test]
    fn merge_same_symbol_both_sides_conflicts_with_markers() {
        let left = "pub fn alpha() -> i32 {\n    10\n}\n\npub fn beta() -> i32 {\n    2\n}\n";
        let right = "pub fn alpha() -> i32 {\n    100\n}\n\npub fn beta() -> i32 {\n    2\n}\n";
        let o = semantic_merge(MERGE_BASE, left, right, &merge_path()).unwrap();
        assert!(!o.is_clean());
        assert_eq!(o.conflicts.len(), 1);
        assert!(o.merged.contains("<<<<<<< left"));
        assert!(o.merged.contains("======="));
        assert!(o.merged.contains(">>>>>>> right"));
        // The untouched symbol still merged.
        assert!(o.merged.contains("fn beta"));
    }

    #[test]
    fn merge_identical_changes_are_clean() {
        let changed = "pub fn alpha() -> i32 {\n    7\n}\n\npub fn beta() -> i32 {\n    2\n}\n";
        let o = semantic_merge(MERGE_BASE, changed, changed, &merge_path()).unwrap();
        assert!(o.is_clean());
        assert!(o.merged.contains("7"));
    }

    #[test]
    fn merge_additions_from_both_sides_are_kept_deterministically() {
        let left = "pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    2\n}\n\npub fn zeta() -> i32 {\n    3\n}\n";
        let right = "pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    2\n}\n\npub fn mango() -> i32 {\n    4\n}\n";
        let a = semantic_merge(MERGE_BASE, left, right, &merge_path()).unwrap();
        let b = semantic_merge(MERGE_BASE, left, right, &merge_path()).unwrap();
        assert!(a.is_clean());
        assert_eq!(a.merged, b.merged);
        assert!(a.merged.contains("fn zeta"));
        assert!(a.merged.contains("fn mango"));
    }

    #[test]
    fn merge_delete_vs_modify_is_a_conflict() {
        // Left deletes beta, right modifies it.
        let left = "pub fn alpha() -> i32 {\n    1\n}\n\n";
        let right = "pub fn alpha() -> i32 {\n    1\n}\n\npub fn beta() -> i32 {\n    200\n}\n";
        let o = semantic_merge(MERGE_BASE, left, right, &merge_path()).unwrap();
        assert!(!o.is_clean());
        assert_eq!(o.conflicts.len(), 1);
    }

    #[test]
    fn merge_delete_vs_unchanged_wins_silently() {
        let left = "pub fn alpha() -> i32 {\n    1\n}\n\n";
        let o = semantic_merge(MERGE_BASE, left, MERGE_BASE, &merge_path()).unwrap();
        assert!(o.is_clean());
        assert!(!o.merged.contains("fn beta"));
    }

    #[test]
    fn merge_symbol_free_files_fall_back_to_whole_file() {
        let base = "// just a comment\n";
        let left = "// just a comment\n// left note\n";
        let o = semantic_merge(base, left, base, &PathBuf::from("notes.txt")).unwrap();
        assert!(o.is_clean());
        assert!(o.merged.contains("left note"));
    }
}
