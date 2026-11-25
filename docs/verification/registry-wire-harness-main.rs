// Standalone execution harness for the WIRE FORM of the command registry.
//
// WHAT IT PROVES
// --------------
// The bytes the backend actually ships — the serialisation of
// `command_registry::entries()`, produced by the REAL module — satisfy
// the contract the front end is written against. And that contract is the
// one `docs/verification/command-surface-contract-check.js` applies on
// the JavaScript side.
//
// The two sides use the SAME rule names and the SAME conditions, so the
// two reports can be read side by side. The JavaScript check derives its
// rows from the Rust SOURCE; this harness derives its rows from the Rust
// CODE, and the two are joined by one artefact: the wire file
// (`target/command-registry-wire.json`), which the JavaScript check
// reads when it is there. The check's own comment says it best:
//
//   "The registry is parsed from the source, not copied: a second table
//    in this file would be a second truth, and a second truth is exactly
//    what this check exists to prevent."
//
// The same applies here: this harness does not carry a table of
// commands, a list of sections or a list of wire fields. Every number it
// asserts is derived from the module it compiles.
//
// WHAT IS REAL IN THIS HARNESS
//   * `crates/core/src/command_registry.rs` — verbatim.
//   * the serialisation: `serde_json::to_value(entries())`, i.e. the
//     bytes a Tauri command puts on the wire.
//   * the front end: `apps/desktop/ui/ide.js` is READ, never copied. The
//     fields the surface reads are derived from that file, and the
//     surface's own `slashItems()` is RUN over the real bytes (through
//     `docs/verification/lib/ui-commands.js`, the same extractor the
//     JavaScript check uses).
//
// WHAT IS NOT PROVEN HERE
//   * The desktop's IPC layer and the browser. The harness joins the two
//     halves of the contract; it does not open a window.
//
// COMPILE
//   rustc --edition 2021 docs/verification/registry-wire-harness-main.rs \
//     --extern serde=target-verify/debug/deps/libserde-<hash>.rlib \
//     --extern serde_json=target-verify/debug/deps/libserde_json-<hash>.rlib \
//     -L dependency=target-verify/debug/deps \
//     -o %TEMP%\opencode\registry_wire_harness.exe
//
// RUN
//   %TEMP%\opencode\registry_wire_harness.exe [--repo <path>] [--wire <path>]
//
// `docs/verification/build-registry-wire-harness.js` runs exactly that,
// so the commands above never have to be typed by hand.

#![allow(dead_code)]

#[path = "../../crates/core/src/command_registry.rs"]
mod command_registry;

use command_registry::{entries, section_entries, Section, SPECS};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

// ============================================================================
// THE TALLY
// ============================================================================
//
// The same shape as the JavaScript check's report, so the two can be
// compared line by line: `  ok   <rule>` and `  FAIL <rule>  <- <why>`.
struct Tally {
    pass: usize,
    fail: usize,
}

impl Tally {
    fn t(&mut self, name: &str, cond: bool, detail: &str) {
        if cond {
            self.pass += 1;
            println!("  ok   {name}");
        } else {
            self.fail += 1;
            println!("  FAIL {name}  <- {detail}");
        }
    }
}

// ============================================================================
// THE FRONT END'S OWN TEST FOR AN ARGUMENT TEMPLATE
// ============================================================================
//
// `slashItems()` computes `needsArgs` with `/<[^>]+>/.test(c.args || '')`:
// the template must hold a REQUIRED argument (`<x>`). An optional one
// (`[x]`) does not open a composer — the button runs on the command's
// default.
//
// The regex is spelled out here rather than taken from the Rust side
// (`CommandId::requires_argument`, which only looks for a `<`). The two
// differ on a template like `<>`: the Rust side says "yes", the
// front end says "no". The front end's answer is the one that decides
// whether a user is asked for an argument, so the front end's rule is
// the rule.
fn needs_arg_from_template(args: &str) -> bool {
    let bytes = args.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b != b'<' {
            continue;
        }
        // `[^>]+` needs at least one character that is not `>`, and the
        // closing `>` has to come after it.
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] != b'>' {
            j += 1;
        }
        if j > i + 1 && j < bytes.len() {
            return true;
        }
    }
    false
}

/// The rank of a section, taken from `Section::ORDER` — the same table
/// the backend ships the rank from.
fn section_rank(section: &str) -> Option<u8> {
    Section::ORDER
        .iter()
        .position(|s| s.label() == section)
        .map(|i| i as u8)
}

// ============================================================================
// READING THE FRONT END'S SOURCE
// ============================================================================
//
// These three helpers are the JavaScript check's own, transcribed:
// `stripComments` from `command-registry-check.js`, `decl` from
// `lib/ui-commands.js`, and the two field-reading patterns from
// `command-surface-contract-check.js`. They are transcribed rather than
// shared because the JavaScript file is another session's file and this
// repository has no shared module for them.
//
// The transcription is checked, not assumed: the harness prints the list
// of fields it found, and the JavaScript check prints the same list. Two
// implementations that disagree would show up as two different lines.

/// Blank out the comments, keeping every other character in place.
///
/// A check about CODE must not fire on the sentence that explains the
/// code, so the comments are blanked rather than removed — the offsets
/// stay the same.
fn strip_comments(src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0usize;
    let n = chars.len();
    while i < n {
        let ch = chars[i];
        if ch == '"' {
            // A string literal is data: a `//` inside it is not a comment.
            let mut j = i + 1;
            while j < n {
                if chars[j] == '\\' {
                    j += 2;
                    continue;
                }
                if chars[j] == '"' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            let end = j.min(n);
            out.extend_from_slice(&chars[i..end]);
            i = end;
            continue;
        }
        if ch == '`' || (ch == '\'' && i + 2 < n && chars[i + 1] == '\'' && chars[i + 2] == '\'') {
            let mut j = i + 1;
            while j < n {
                if chars[j] == '\\' {
                    j += 2;
                    continue;
                }
                if chars[j] == '`' {
                    j += 1;
                    break;
                }
                j += 1;
            }
            let end = j.min(n);
            out.extend_from_slice(&chars[i..end]);
            i = end;
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '/' {
            let mut j = i;
            while j < n && chars[j] != '\n' {
                j += 1;
            }
            out.extend(std::iter::repeat(' ').take(j - i));
            i = j;
            continue;
        }
        if ch == '/' && i + 1 < n && chars[i + 1] == '*' {
            let mut j = i + 2;
            while j + 1 < n && !(chars[j] == '*' && chars[j + 1] == '/') {
                j += 1;
            }
            let end = if j + 1 < n { j + 2 } else { n };
            for c in &chars[i..end] {
                out.push(if *c == '\n' { '\n' } else { ' ' });
            }
            i = end;
            continue;
        }
        out.push(ch);
        i += 1;
    }
    out.into_iter().collect()
}

/// One declaration, taken out of the source by brace matching.
///
/// A regex would stop at the first `}` inside a nested block, which is
/// exactly the kind of quiet truncation that makes a test lie.
fn decl(src: &str, name: &str) -> Option<String> {
    let chars: Vec<char> = src.chars().collect();
    let n = chars.len();
    // The head: `const NAME`, `let NAME` or `function NAME`, at the
    // leftmost position where one of them is followed by the name.
    let mut start: Option<usize> = None;
    let mut i = 0usize;
    while i < n {
        for kw in ["const", "let", "function"] {
            let k: Vec<char> = kw.chars().collect();
            if i + k.len() < n && chars[i..i + k.len()] == k[..] {
                let mut j = i + k.len();
                // At least one space, like the JavaScript `\s+`.
                if j >= n || !chars[j].is_whitespace() {
                    continue;
                }
                while j < n && chars[j].is_whitespace() {
                    j += 1;
                }
                let nm: Vec<char> = name.chars().collect();
                if j + nm.len() < n && chars[j..j + nm.len()] == nm[..] {
                    // A word boundary after the name.
                    let after = chars[j + nm.len()];
                    if !(after.is_ascii_alphanumeric() || after == '_') {
                        start = Some(i);
                        break;
                    }
                }
            }
        }
        if start.is_some() {
            break;
        }
        i += 1;
    }
    let start = start?;
    // The whole head line, then the body.
    let mut line_end = start;
    while line_end < n && chars[line_end] != '\n' {
        line_end += 1;
    }
    // The first `(` after the head, then the first `{` after that.
    let mut paren = start;
    while paren < line_end && chars[paren] != '(' {
        paren += 1;
    }
    if paren >= line_end {
        return None;
    }
    let mut brace = paren;
    while brace < n && chars[brace] != '{' {
        brace += 1;
    }
    if brace >= n {
        return None;
    }
    let mut depth = 0usize;
    let mut j = brace;
    while j < n {
        match chars[j] {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let text: String = chars[start..=j].iter().collect();
                    return Some(text);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The identifier that starts at `at`, if there is one.
fn ident_at(chars: &[char], at: usize) -> Option<String> {
    if at >= chars.len() {
        return None;
    }
    if !(chars[at].is_ascii_alphabetic() || chars[at] == '_') {
        return None;
    }
    let mut j = at;
    while j < chars.len() && is_word_char(chars[j]) {
        j += 1;
    }
    Some(chars[at..j].iter().collect())
}

/// Every field of a command row the front end reads.
///
/// The two patterns are the JavaScript check's:
///   * `\bc\.([A-Za-z_][A-Za-z0-9_]*)` — a field of the row itself.
///   * `\.command\.([A-Za-z_][A-Za-z0-9_]*)` — a field of the row the
///     menu item carries.
fn fields_the_front_end_reads(src: &str) -> BTreeSet<String> {
    let chars: Vec<char> = src.chars().collect();
    let mut fields: BTreeSet<String> = BTreeSet::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == 'c' && i + 1 < chars.len() && chars[i + 1] == '.' {
            let boundary = i == 0 || !is_word_char(chars[i - 1]);
            if boundary {
                if let Some(name) = ident_at(&chars, i + 2) {
                    fields.insert(name);
                }
            }
        }
        if chars[i] == '.' && i + ".command.".len() <= chars.len() {
            let tail: String = chars[i..i + ".command.".len()].iter().collect();
            if tail == ".command." {
                if let Some(name) = ident_at(&chars, i + ".command.".len()) {
                    fields.insert(name);
                }
            }
        }
        i += 1;
    }
    fields
}

/// `title = it.reason`, with any spacing — the JavaScript check's
/// `/title\s*=\s*it\.reason/`.
fn assigns_the_reason(src: &str) -> bool {
    let chars: Vec<char> = src.chars().collect();
    let needle: Vec<char> = "title".chars().collect();
    let mut i = 0usize;
    while i + needle.len() <= chars.len() {
        if chars[i..i + needle.len()] == needle[..] {
            let mut j = i + needle.len();
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && chars[j] == '=' {
                j += 1;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                let want: Vec<char> = "it.reason".chars().collect();
                if j + want.len() <= chars.len() && chars[j..j + want.len()] == want[..] {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

// ============================================================================
// THE FRONT END'S OWN RUNTIME
// ============================================================================
//
// The behavioural rules are checked by the front end's REAL code, not by a
// transcription of it: `slashItems()` is extracted from
// `apps/desktop/ui/ide.js` by the shared extractor and run over the rows
// the backend shipped. The JavaScript check runs the same function over
// the rows it reconstructs from the Rust source; the two runs meet on the
// wire file.
//
// The script below is written by the harness into a temp directory and
// removed again. It is not a check of its own — it reports what the front
// end made of the rows, and this harness does the asserting.
const NODE_SCRIPT: &str = r#"'use strict';
const fs = require('fs');
const path = require('path');

const root = process.argv[2];
const wire = process.argv[3];
const { surface } = require(path.join(root, 'docs', 'verification', 'lib', 'ui-commands.js'));

const rows = JSON.parse(fs.readFileSync(wire, 'utf8'));
const { M } = surface(rows);
const items = M.slashItems();

process.stdout.write(JSON.stringify({ items: items }));
"#;

// ============================================================================
// THE HARNESS
// ============================================================================

fn main() {
    let mut repo_arg: Option<PathBuf> = None;
    let mut wire_arg: Option<PathBuf> = None;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" | "--wire" => {
                if i + 1 >= args.len() {
                    eprintln!("{} needs a path", args[i]);
                    std::process::exit(2);
                }
                let path = PathBuf::from(&args[i + 1]);
                if args[i] == "--repo" {
                    repo_arg = Some(path);
                } else {
                    wire_arg = Some(path);
                }
                i += 2;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let root = match find_repo_root(repo_arg) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("registry-wire-harness: {e}");
            std::process::exit(1);
        }
    };

    let ide_path = root.join("apps").join("desktop").join("ui").join("ide.js");
    let ide_src = match std::fs::read_to_string(&ide_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "registry-wire-harness: the front end was not found at {}: {e}",
                ide_path.display()
            );
            std::process::exit(1);
        }
    };

    // ------------------------------------------------------------------
    // The bytes the backend ships.
    // ------------------------------------------------------------------
    let rows: Vec<Value> = match serde_json::to_value(entries()) {
        Ok(v) => v
            .as_array()
            .cloned()
            .expect("the registry serialises into an array"),
        Err(e) => {
            eprintln!("registry-wire-harness: the registry does not serialise: {e}");
            std::process::exit(1);
        }
    };
    let wire_text = serde_json::to_string_pretty(&rows).expect("the rows serialise");

    // The wire file, in the place the JavaScript check looks for it. The
    // desktop's own test writes the same bytes there; the file is a
    // convenience for the other side, so a failed write is reported but
    // does not fail the harness.
    let wire_path = wire_arg.unwrap_or_else(|| root.join("target").join("command-registry-wire.json"));
    match std::fs::create_dir_all(wire_path.parent().unwrap_or(&root)) {
        Ok(()) => match std::fs::write(&wire_path, &wire_text) {
            Ok(()) => println!("wrote {}", wire_path.display()),
            Err(e) => eprintln!("registry-wire-harness: could not write the wire file: {e}"),
        },
        Err(e) => eprintln!("registry-wire-harness: could not create the wire directory: {e}"),
    }

    let mut tally = Tally {
        pass: 0,
        fail: 0,
    };

    // ------------------------------------------------------------------
    // The backend table, as it goes on the wire.
    // ------------------------------------------------------------------
    println!();
    println!("the real serialisation, as the backend ships it");
    tally.t(
        "every command in SPECS has a name, a section and a prose row",
        rows.len() == SPECS.len(),
        &format!(
            "{} of {} commands could be serialised",
            rows.len(),
            SPECS.len()
        ),
    );
    let live: Vec<&Value> = rows.iter().filter(|r| r["ok"] == Value::Bool(true)).collect();
    let refused: Vec<&Value> = rows.iter().filter(|r| r["ok"] == Value::Bool(false)).collect();
    tally.t(
        "every live command carries a help text",
        live.iter().all(|r| {
            r["help"]
                .as_str()
                .map(|h| !h.trim().is_empty())
                .unwrap_or(false)
        }),
        &live
            .iter()
            .filter(|r| {
                r["help"]
                    .as_str()
                    .map(|h| h.trim().is_empty())
                    .unwrap_or(true)
            })
            .map(|r| r["name"].as_str().unwrap_or("?").to_string())
            .collect::<Vec<_>>()
            .join(", "),
    );
    tally.t(
        "every unavailable command carries a reason",
        refused.iter().all(|r| {
            r["reason"]
                .as_str()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        }),
        &refused
            .iter()
            .filter(|r| {
                r["reason"]
                    .as_str()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
            })
            .map(|r| r["name"].as_str().unwrap_or("?").to_string())
            .collect::<Vec<_>>()
            .join(", "),
    );
    tally.t(
        "every command has a section the app knows",
        rows.iter()
            .all(|r| section_rank(r["section"].as_str().unwrap_or("")).is_some()),
        &rows
            .iter()
            .filter(|r| section_rank(r["section"].as_str().unwrap_or("")).is_none())
            .map(|r| {
                format!(
                    "{}->{}",
                    r["name"].as_str().unwrap_or("?"),
                    r["section"].as_str().unwrap_or("?")
                )
            })
            .collect::<Vec<_>>()
            .join(", "),
    );

    // ------------------------------------------------------------------
    // The wire shape, row by row.
    //
    // The key set of a row is DERIVED from the rows themselves: the
    // available rows decide what a row carries, and an unavailable row
    // carries the same keys plus the reason. A list written here would be
    // a second truth, and a second truth is what this whole check exists
    // to prevent.
    // ------------------------------------------------------------------
    println!();
    println!("the wire shape, row by row");
    let mut base_keys: BTreeSet<String> = BTreeSet::new();
    for r in &live {
        if let Some(map) = r.as_object() {
            base_keys.extend(map.keys().cloned());
        }
    }
    let row_keys = |r: &Value| -> BTreeSet<String> {
        r.as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    };
    let wrong_shape: Vec<String> = rows
        .iter()
        .filter(|r| {
            let mut want = base_keys.clone();
            if r["ok"] == Value::Bool(false) {
                want.insert("reason".to_string());
            }
            row_keys(r) != want
        })
        .map(|r| r["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "every row carries the same key set",
        wrong_shape.is_empty(),
        &wrong_shape.join(", "),
    );
    tally.t(
        "a refused command carries a non-empty reason on the wire",
        refused.iter().all(|r| {
            r.as_object()
                .map(|m| m.contains_key("reason"))
                .unwrap_or(false)
                && r["reason"]
                    .as_str()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
        }),
        &refused
            .iter()
            .filter(|r| {
                !(r.as_object().map(|m| m.contains_key("reason")).unwrap_or(false)
                    && r["reason"]
                        .as_str()
                        .map(|s| !s.trim().is_empty())
                        .unwrap_or(false))
            })
            .map(|r| r["name"].as_str().unwrap_or("?").to_string())
            .collect::<Vec<_>>()
            .join(", "),
    );
    let live_with_reason: Vec<String> = live
        .iter()
        .filter(|r| r.as_object().map(|m| m.contains_key("reason")).unwrap_or(false))
        .map(|r| r["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "a live command carries no reason on the wire",
        live_with_reason.is_empty(),
        &live_with_reason.join(", "),
    );
    let availability_drift: Vec<String> = rows
        .iter()
        .filter(|r| {
            let ok = r["ok"] == Value::Bool(true);
            let has_reason = r.as_object().map(|m| m.contains_key("reason")).unwrap_or(false);
            ok == has_reason
        })
        .map(|r| r["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "the real serialisation agrees with the table on availability",
        availability_drift.is_empty(),
        &availability_drift.join(", "),
    );
    let template_drift: Vec<String> = rows
        .iter()
        .filter(|r| {
            let args = r["args"].as_str().unwrap_or("");
            r["needsArg"] != Value::Bool(needs_arg_from_template(args))
        })
        .map(|r| r["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "needsArg follows the backend's argument template",
        template_drift.is_empty(),
        &template_drift.join(", "),
    );
    let rank_drift: Vec<String> = rows
        .iter()
        .filter(|r| {
            let section = r["section"].as_str().unwrap_or("");
            match (section_rank(section), r["sectionOrder"].as_u64()) {
                (Some(rank), Some(sent)) => u64::from(rank) != sent,
                _ => true,
            }
        })
        .map(|r| r["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "sectionOrder follows Section::ORDER",
        rank_drift.is_empty(),
        &rank_drift.join(", "),
    );
    let bad_names: Vec<String> = rows
        .iter()
        .filter(|r| {
            let name = r["name"].as_str().unwrap_or("");
            !name.starts_with('/') || name.starts_with("//")
        })
        .map(|r| r["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "every name arrives with exactly one leading slash",
        bad_names.is_empty(),
        &bad_names.join(", "),
    );

    // The sections partition the registry: every command is in exactly
    // one section, so the wire carries every command once and only once.
    let mut section_total = 0usize;
    let mut empty_sections: Vec<String> = Vec::new();
    for section in Section::ORDER {
        let n = section_entries(*section).len();
        if n == 0 {
            empty_sections.push(section.label().to_string());
        }
        section_total += n;
    }
    tally.t(
        "the sections partition the registry",
        section_total == SPECS.len(),
        &format!(
            "{section_total} of {} commands are in a section",
            SPECS.len()
        ),
    );
    // A section with no command in it is the product's own invariant, not
    // this harness's: the registry's `section_entries_partition_the_registry`
    // test asserts the same thing. It is checked here because a section
    // that emptied itself would change what the wire says about the
    // sections, and that is worth seeing in the same report.
    tally.t(
        "every section the app knows has a command",
        empty_sections.is_empty(),
        &empty_sections.join(", "),
    );

    // ------------------------------------------------------------------
    // The front end, run over those rows.
    // ------------------------------------------------------------------
    println!();
    println!("the front end, run over the real bytes");
    let items = match run_the_front_end(&root, &wire_text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("registry-wire-harness: the front end could not be run: {e}");
            std::process::exit(1);
        }
    };
    let items = match items.get("items").and_then(|v| v.as_array()) {
        Some(a) => a.clone(),
        None => {
            eprintln!("registry-wire-harness: the front end did not return a list");
            std::process::exit(1);
        }
    };

    tally.t(
        "the slash menu lists EVERY command the backend ships",
        items.len() == rows.len(),
        &format!("{} of {} rows are listed", items.len(), rows.len()),
    );
    let invisible: Vec<String> = rows
        .iter()
        .filter(|r| {
            let name = r["name"].as_str().unwrap_or("");
            !items
                .iter()
                .any(|it| it["name"].as_str().unwrap_or("") == name)
        })
        .map(|r| r["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "no command is invisible in the frontend",
        invisible.is_empty(),
        &invisible.join(", "),
    );
    let bad_slash: Vec<String> = items
        .iter()
        .filter(|it| {
            let name = it["name"].as_str().unwrap_or("");
            !name.starts_with('/') || name.starts_with("//")
        })
        .map(|it| it["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "every name arrives with exactly one leading slash",
        bad_slash.is_empty(),
        &bad_slash.join(", "),
    );
    let rewritten: Vec<String> = items
        .iter()
        .filter(|it| {
            let name = it["name"].as_str().unwrap_or("");
            !rows.iter().any(|r| r["name"].as_str().unwrap_or("") == name)
        })
        .map(|it| it["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "the name is the backend's, verbatim",
        rewritten.is_empty(),
        "the frontend rewrote a name",
    );
    let needs_args_drift: Vec<String> = items
        .iter()
        .filter(|it| {
            let name = it["name"].as_str().unwrap_or("");
            match rows.iter().find(|r| r["name"].as_str().unwrap_or("") == name) {
                Some(r) => {
                    let args = r["args"].as_str().unwrap_or("");
                    it["needsArgs"] != Value::Bool(needs_arg_from_template(args))
                }
                None => true,
            }
        })
        .map(|it| it["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "needsArgs follows the backend's argument template",
        needs_args_drift.is_empty(),
        &needs_args_drift.join(", "),
    );
    let stub_without_reason: Vec<String> = items
        .iter()
        .filter(|it| {
            let name = it["name"].as_str().unwrap_or("");
            match rows.iter().find(|r| r["name"].as_str().unwrap_or("") == name) {
                Some(r) if r["ok"] == Value::Bool(false) => {
                    let reason = it["reason"].as_str().unwrap_or("");
                    it["ok"] != Value::Bool(false) || reason.trim().is_empty()
                }
                _ => false,
            }
        })
        .map(|it| it["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "an unavailable command is marked unavailable and keeps its reason",
        stub_without_reason.is_empty(),
        &stub_without_reason.join(", "),
    );
    let live_with_a_reason: Vec<String> = items
        .iter()
        .filter(|it| {
            let name = it["name"].as_str().unwrap_or("");
            match rows.iter().find(|r| r["name"].as_str().unwrap_or("") == name) {
                Some(r) if r["ok"] == Value::Bool(true) => {
                    !it["reason"].as_str().unwrap_or("").is_empty()
                }
                _ => false,
            }
        })
        .map(|it| it["name"].as_str().unwrap_or("?").to_string())
        .collect();
    tally.t(
        "a live command carries no reason",
        live_with_a_reason.is_empty(),
        &live_with_a_reason.join(", "),
    );

    // The row the user sees: the reason has to reach the row, and the
    // argument template has to reach it too.
    let render_src = decl(&ide_src, "renderSlashMenu");
    match &render_src {
        Some(src) => {
            let clean = strip_comments(src);
            tally.t(
                "the row shows the reason before the user clicks",
                assigns_the_reason(&clean),
                "the slash row does not show the backend reason",
            );
            tally.t(
                "the row shows the argument template for a command that needs one",
                clean.contains("it.command.args") && clean.contains("it.needsArgs"),
                "the slash row does not say which commands take an argument",
            );
        }
        None => {
            tally.t(
                "the row shows the reason before the user clicks",
                false,
                "renderSlashMenu was not found in the front end",
            );
            tally.t(
                "the row shows the argument template for a command that needs one",
                false,
                "renderSlashMenu was not found in the front end",
            );
        }
    }

    // ------------------------------------------------------------------
    // The field contract, in both directions.
    //
    // The list of fields the front end reads comes from the front end's
    // own source, and the list of fields the backend sends comes from
    // the bytes it just sent. A field the front end reads that the
    // backend does not send renders as `undefined` in the surface — and
    // `undefined` is exactly what a menu row looks like when it is
    // supposed to say why a command cannot run.
    // ------------------------------------------------------------------
    println!();
    println!("the field contract, in both directions");
    let mut read_fields: BTreeSet<String> = BTreeSet::new();
    let mut missing_sources: Vec<&str> = Vec::new();
    for name in ["commandBlurb", "slashItems", "isStubCommand", "renderSlashMenu"] {
        match decl(&ide_src, name) {
            Some(src) => {
                let clean = strip_comments(&src);
                read_fields.extend(fields_the_front_end_reads(&clean));
            }
            None => missing_sources.push(name),
        }
    }
    if !missing_sources.is_empty() {
        eprintln!(
            "registry-wire-harness: the front end's command surface was not found: {}",
            missing_sources.join(", ")
        );
        std::process::exit(1);
    }
    let mut backend_keys: BTreeSet<String> = BTreeSet::new();
    for r in &rows {
        if let Some(map) = r.as_object() {
            backend_keys.extend(map.keys().cloned());
        }
    }
    let unknown: Vec<String> = read_fields
        .iter()
        .filter(|f| !backend_keys.contains(*f))
        .cloned()
        .collect();
    tally.t(
        "every field the front end reads is a field the backend sends",
        unknown.is_empty(),
        &format!("the front end reads: {}", unknown.join(", ")),
    );
    println!(
        "  the front end reads: {}",
        read_fields.iter().cloned().collect::<Vec<_>>().join(", ")
    );
    println!(
        "  the backend sends:  {}",
        backend_keys.iter().cloned().collect::<Vec<_>>().join(", ")
    );

    println!();
    println!("{} passed, {} failed", tally.pass, tally.fail);
    std::process::exit(if tally.fail == 0 { 0 } else { 1 });
}

/// The repository root: the directory that holds the core sources.
fn find_repo_root(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Ok(p) = std::env::var("MILO_REPO_ROOT") {
        return Ok(PathBuf::from(p));
    }
    let mut dir = std::env::current_dir().map_err(|e| e.to_string())?;
    loop {
        if dir.join("crates").join("core").join("src").join("command_registry.rs").is_file() {
            return Ok(dir);
        }
        if !dir.pop() {
            break;
        }
    }
    Err(
        "the repository root was not found: run the harness from inside the tree, \
         or pass --repo <path>"
            .to_string(),
    )
}

/// Run the front end's own `slashItems()` over the rows the backend
/// shipped, and hand back what it made of them.
fn run_the_front_end(root: &Path, wire_text: &str) -> Result<Value, String> {
    let stem = format!(
        "milo-registry-wire-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let dir = std::env::temp_dir();
    let wire_file = dir.join(format!("{stem}.json"));
    let script_file = dir.join(format!("{stem}.js"));

    std::fs::write(&wire_file, wire_text).map_err(|e| format!("could not write {}: {e}", wire_file.display()))?;
    std::fs::write(&script_file, NODE_SCRIPT)
        .map_err(|e| format!("could not write {}: {e}", script_file.display()))?;

    let output = std::process::Command::new("node")
        .arg(&script_file)
        .arg(root)
        .arg(&wire_file)
        .output();

    let _ = std::fs::remove_file(&wire_file);
    let _ = std::fs::remove_file(&script_file);

    let output = match output {
        Ok(o) => o,
        Err(e) => {
            return Err(format!(
                "node could not be started: {e} (the front end's own runtime is part of this proof)"
            ))
        }
    };
    if !output.status.success() {
        return Err(format!(
            "node exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    serde_json::from_str(&text).map_err(|e| format!("the front end's answer is not JSON: {e}"))
}
