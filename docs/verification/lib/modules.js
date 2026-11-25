'use strict';

// ---------------------------------------------------------------------------
// module-surface.js — the module disposition analysis.
//
// WHY THIS FILE EXISTS
//
// The repository declared 143 modules in `crates/core/src/lib.rs`. Thirty of
// them had ZERO production reference from outside themselves: ~55,000 lines,
// ~1,600 public items, ~1,350 tests — none of it reachable from a single
// execution path. `unwired-modules.js` had been measuring this since the
// audit and exiting 0 by design, because "should this module exist" is a human
// judgement and a gate that failed on every unwired module would be failing on
// a fact rather than on a defect.
//
// This library is the analysis half of the decision. For every module
// declared in `crates/core/src`, it answers three questions mechanically:
//
//   1. How is it declared — `pub mod`, `mod`, and under which `cfg`
//      predicates?
//   2. Can production code outside the module actually name it?
//   3. Is it listed in the canonical ledger of staged modules?
//
// The gate (`module-surface-check.js`) turns those answers into an exit code.
// The Rust module (`crates/core/src/module_registry.rs`) holds the ledger and
// re-implements the same rules at runtime, so the verdict is also available
// from `milo modules --verify` with no Node in the picture. Two
// implementations of one rule is not duplication for its own sake: the Node
// gate is what CI runs on every push, and the Rust one is what ships in the
// binary. Both read the same table, so a rule change has one source.
//
// THE ONE RULE
//
//     No `pub mod` that production code cannot reach.
//
// A module in `crates/core/src` is therefore one of exactly two things:
//
//   Reachable   production code outside the module names it from a non-test
//               path. Compiled into the default build, part of the public
//               API, and — the point — nothing to declare anywhere. This is
//               the DEFAULT: a module is reachable unless proven otherwise.
//
//   Staged      real, complete, tested code that no execution path consults
//               yet. Compiled ONLY behind `#[cfg(feature = "mod-<name>")]`,
//               so it is absent from the default build's public API and from
//               the default build's warnings, and present in CI's
//               `--all-features` build where its tests run.
//
// There is no third bucket and no exemption syntax. A module that is neither
// reachable nor staged is a finding, not a style preference — which is what
// makes this a gate rather than another survey.
//
// WHY THE LEDGER LISTS ONLY THE EXCEPTION
//
// An earlier design recorded all 161 modules with a disposition column. It was
// the wrong shape for a reason that only showed up under concurrent edit:
// every module another author added would have had to be classified before the
// build went green, even though the healthy 130 entries said nothing.
//
// The ledger's job is to record the EXCEPTION and its justification. A
// reachable module is proven by reachability and needs no row. A staged module
// needs a row, a Cargo feature, a `cfg` gate, and one line saying what it is
// for — because that is the only way a reader can tell "deliberately staged,
// with a plan" from "forgotten".
//
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const { productionSectionWithNotes, literalEnd } = require('./rustsrc.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..', '..');

const CORE_SRC = 'crates/core/src';

// ---------------------------------------------------------------------------
// Rust literal / brace helpers
// ---------------------------------------------------------------------------

// Index just past the `}` that balances the `{` at `i`, or -1.
// Comments are skipped; braces inside them cannot drift the count.
function matchBrace(src, i) {
  if (src[i] !== '{') return -1;
  let depth = 0;
  for (let j = i; j < src.length; j++) {
    const c = src[j];
    if (c === '/' && src[j + 1] === '/') { const nl = src.indexOf('\n', j); j = nl < 0 ? src.length : nl; continue; }
    if (c === '/' && src[j + 1] === '*') { const e = src.indexOf('*/', j + 2); j = e < 0 ? src.length : e + 1; continue; }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) return j + 1; }
  }
  return -1;
}

// ---------------------------------------------------------------------------
// `mod` declarations
// ---------------------------------------------------------------------------

// Parse every `mod <name>;` declaration out of a Rust file, together with
// the `cfg` attributes attached to it.
//
// Returns [{ name, isPub, cfgs: [string], line, braceBodied }].
//
// `cfgs` are the RAW `cfg(...)` argument strings, so `cfg(unix)` and
// `cfg(all(unix, feature = "mod-x"))` are both representable and the caller
// decides what they mean. Flattening that decision here is how a gate ends up
// believing a unix-only module is compiled on Windows.
function parseModDeclarations(src) {
  const out = [];
  // Anchored to line start (plus indentation) so a `mod` inside a string or a
  // doc comment is not mistaken for a declaration.
  const re = /^([ \t]*)((?:pub(?:\s*\([^)]*\))?\s+)?)mod\s+([a-z_][a-z0-9_]*)\s*([;{])/gm;
  let m;
  while ((m = re.exec(src)) !== null) {
    const indent = m[1];
    const vis = m[2];
    const name = m[3];
    const tail = m[4];
    out.push({
      name,
      isPub: /pub/.test(vis),
      braceBodied: tail === '{',
      cfgs: collectCfgAbove(src, m.index, indent),
      line: src.slice(0, m.index).split('\n').length,
      index: m.index,
    });
  }
  return out;
}

// Walk backwards from `index` over the contiguous attribute block and
// collect every `cfg(...)` argument found.
//
// Three constraints, each fixing a bug this function shipped with:
//
//   * only attribute lines may be climbed, or the walk runs straight through
//     the preceding `mod x;` and inherits its attributes — which is how
//     `tools` came to look `#[cfg(test)]` because `phase1_contract_tests`
//     sits above it;
//   * the block ENDS at the first complete single-line attribute, or the walk
//     climbs past a closed `#[cfg(unix)]` and makes the next module look
//     unix-gated when it is not;
//   * a `//` line ends the block, because a doc comment above a declaration
//     routinely mentions the previous one.
function collectCfgAbove(src, index, indent) {
  const cfgs = [];
  const lines = src.slice(0, index).split('\n');
  lines.pop();                      // drop the empty tail of the match's own line
  const buf = [];
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i];
    const trimmed = line.trim();
    if (trimmed === '') {
      // Blank lines inside an attribute block are formatting; a blank line
      // before any attribute is just spacing.
      if (buf.length === 0) continue;
      break;
    }
    if (trimmed.startsWith('//')) break;
    if (/^[^\s]/.test(line) && line.slice(0, indent.length) !== indent) break;
    if (!trimmed.startsWith('#') && buf.length === 0) break;
    buf.unshift(line);
    if (/^#\[[^\[\]]*\]$/.test(trimmed)) break;
  }
  const text = buf.join('\n');
  const re = /#\[\s*cfg\(([\s\S]*?)\)\s*\]/g;
  let c;
  while ((c = re.exec(text)) !== null) cfgs.push(c[1].replace(/\s+/g, ' ').trim());
  return cfgs;
}

// Does this `cfg` argument list select code that only exists under
// `cargo test`? `cfg(not(test))` is the opposite, so a `not(...)` group is
// removed whole rather than searched for `test` inside it.
function isTestOnlyCfgArg(arg) {
  let s = arg;
  for (;;) {
    const at = s.indexOf('not');
    if (at < 0) break;
    const after = s.slice(at + 3);
    const rel = after.indexOf('(');
    if (rel < 0) break;
    if (at > 0 && /[A-Za-z0-9_]/.test(s[at - 1])) { s = after; continue; }
    let depth = 0;
    let end = -1;
    for (let i = rel; i < after.length; i++) {
      if (after[i] === '(') depth++;
      else if (after[i] === ')') { depth--; if (depth === 0) { end = i; break; } }
    }
    if (end < 0) break;
    s = s.slice(0, at) + after.slice(rel + 1, end);
  }
  return /(^|[^A-Za-z0-9_])test([^A-Za-z0-9_]|$)/.test(s);
}

// Does this `cfg` argument list require `feature = "<name>"`?
function requiredFeature(cfgArg) {
  const m = /feature\s*=\s*"([^"]+)"/.exec(cfgArg);
  return m ? m[1] : null;
}

// ---------------------------------------------------------------------------
// Cargo features
// ---------------------------------------------------------------------------

// Read `[features]` out of a Cargo manifest without a TOML dependency.
//
// Only the keys are needed and only at the top level of the section, so a
// line-anchored parse is sufficient and keeps this file dependency-free like
// every other checker in this directory.
function parseCargoFeatures(tomlText) {
  const lines = tomlText.replace(/\t/g, '  ').split('\n');
  let inFeatures = false;
  const features = new Map();
  for (const line of lines) {
    if (/^\s*\[/.test(line)) { inFeatures = /^\s*\[features\]\s*$/.test(line); continue; }
    if (!inFeatures) continue;
    const m = /^([A-Za-z0-9_.+-]+)\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    features.set(m[1], (m[2].match(/"([^"]+)"/g) || []).map((d) => d.slice(1, -1)));
  }
  return features;
}

// ---------------------------------------------------------------------------
// The staged-module ledger
// ---------------------------------------------------------------------------

// Locate the `staged_modules! { .. }` INVOCATION inside `module_registry.rs`
// and return its body, or null. The macro DEFINITION is
// `macro_rules! staged_modules {`, which does not contain `staged_modules!`,
// so the search cannot land on the wrong one.
function stagedBody(registrySrc) {
  const at = registrySrc.indexOf('staged_modules!');
  if (at < 0) return null;
  const open = registrySrc.indexOf('{', at);
  if (open < 0) return null;
  const close = matchBrace(registrySrc, open);
  if (close < 0) return null;
  return registrySrc.slice(open + 1, close - 1);
}

// Parse the ledger body into [{ name, file, feature, purpose }].
//
// Statement-oriented, not line-oriented: the Rust table wraps a long purpose
// onto its own line, so entries accumulate until a line ends with the tuple
// terminator. A statement that never terminates is REPORTED, never skipped —
// a silently-dropped ledger row is a staged module that quietly stops being
// staged while still reading as one.
const ENTRY_RE =
  /^([a-z_][a-z0-9_]*(?:::[a-z_][a-z0-9_]*)*)\s+"([^"]+)"\s+"([^"]+)"\s+"((?:[^"\\]|\\.)*)"\s*[,;]?\s*$/;

function parseStaged(registrySrc) {
  const body = stagedBody(registrySrc);
  const result = { entries: [], malformed: [], found: body !== null };
  if (body === null) return result;

  let pending = '';
  let pendingStart = 0;
  const lines = body.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t === '' || t.startsWith('//')) continue;
    if (pending === '') pendingStart = i + 1;
    pending = pending === '' ? t : `${pending} ${t}`;
    if (!/[,;]\s*$/.test(t)) continue;
    const m = ENTRY_RE.exec(pending);
    if (!m) {
      result.malformed.push({ line: pendingStart, text: pending, why: 'does not match the staged-module grammar' });
    } else {
      // Trim defensively. A padded column once made `cfg!(feature = "mod-auth   ")`
      // and every staged module reported as ungated — a formatting choice that
      // silently disabled the gate.
      result.entries.push({
        name: m[1].trim(),
        file: m[2].trim(),
        feature: m[3].trim(),
        purpose: m[4].trim(),
      });
    }
    pending = '';
  }
  if (pending !== '') {
    result.malformed.push({ line: pendingStart, text: pending, why: 'entry never terminates' });
  }
  return result;
}

// ---------------------------------------------------------------------------
// Reachability
// ---------------------------------------------------------------------------

function rustFiles(dir, out = []) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    if (e.name === 'target' || e.name === 'node_modules') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) rustFiles(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

// Blank out the CONTENTS of string, char and raw-string literals, keeping the
// quotes so byte offsets stay valid.
//
// This is not cosmetic. `module_registry/tests.rs` holds the literal
// `"use crate::policy::Rule;"` as test data; without masking, a regex over the
// raw text counts that as a production reference to `policy`, the module reads
// as wired, and the rule silently stops policing it. The Rust scanner skips
// literals because its tokenizer knows what one is — this is the Node half of
// the same rule.
function maskLiterals(src) {
  const out = src.split('');
  const n = src.length;
  let i = 0;
  while (i < n) {
    const c = src[i];
    // Comments first: a `"` inside a comment is not a string opener, and
    // testing literals first turns every such comment into a bogus
    // unterminated literal that swallows the rest of the file.
    if (c === '/' && src[i + 1] === '/') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      let depth = 0;
      let j2 = i;
      while (j2 < n) {
        if (src[j2] === '/' && src[j2 + 1] === '*') { depth++; j2 += 2; }
        else if (src[j2] === '*' && src[j2 + 1] === '/') {
          depth--;
          j2 += 2;
          if (depth === 0) break;
        } else j2++;
      }
      // An unterminated block comment runs to end-of-input, exactly as the
      // compiler would read it. Leaving `i` in place would spin forever.
      i = j2 >= n ? n : j2;
      continue;
    }
    if (c === '"' || c === "'" || c === 'r' || c === 'b') {
      // `literalEnd` is the SAME primitive `rustsrc.js` uses to brace-count
      // safely, and it already handles raw strings, byte prefixes and the
      // char-literal-versus-lifetime ambiguity. Re-implementing that here is
      // what blanked 95% of `billing.rs`: a hand-rolled apostrophe rule read
      // one lifetime as a char literal and ran to end-of-file.
      const end = literalEnd(src, i);
      if (end > 0) {
        // Blank ASCII only. Overwriting a byte inside a multi-byte character
        // produces invalid UTF-8, and the final `toString('utf8')` then
        // substitutes a replacement character that no longer matches anything
        // it was measured against. Non-ASCII content can never be a module
        // name, so leaving it in place costs nothing and keeps the string
        // well-formed.
        for (let k = i + 1; k < end - 1; k++) {
          if (src.charCodeAt(k) >= 0x80) continue;
          if (out[k] !== '\n' && out[k] !== '\r') out[k] = ' ';
        }
        i = end;
        continue;
      }
    }
    i++;
  }
  return out.join('');
}
// Production text of every Rust file in the workspace: `#[cfg(test)]` items
// masked, comments removed, string literals blanked, `mod X;` declarations
// blanked.
//
// A module is "unreachable" only if NOTHING OUTSIDE it can name it. A module
// mentioned only in a doc comment or a test literal reads as unreferenced,
// which is correct — neither can call it.
//
// The `mod X;` masking is what makes the count meaningful. Without it,
// `pub mod policy;` in `lib.rs` counts as a reference to `policy`, every
// module in the crate reads as reachable, and the rule is void. Excluding
// `lib.rs` and every `mod.rs` from the scan instead would have been the
// simpler fix, and it is wrong: `model_fabric/adapters/mod.rs` genuinely CALLS
// `deepseek::…`, and dropping the file would invent an unreachable module out
// of live code. Masking the declaration keeps the caller.
function productionTexts(root) {
  const files = rustFiles(path.join(root, 'crates'))
    .concat(rustFiles(path.join(root, 'apps', 'desktop', 'src-tauri', 'src')));
  const map = new Map();
  for (const f of files) {
    // ORDER IS LOAD-BEHAVING. Literals are masked BEFORE comments are
    // stripped, because stripping first deletes the `"` that closes
    // `"http://localhost:11434"` along with the `//` inside it, and the
    // literal scanner then runs from that dangling quote to end-of-file. That
    // exact bug blanked 97% of `llm.rs` and made `hardening::redaction` —
    // which `llm.rs` calls in production — read as unreferenced.
    const cfgMasked = productionSectionWithNotes(fs.readFileSync(f, 'utf8')).text;
    let stripped = maskLiterals(cfgMasked);
    stripped = stripped.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ');
    // Blank the declaration line and any attribute block above it. Only the
    // `mod X;` file form: an inline `mod x { .. }` is a body, and blanking a
    // body would hide real references.
    stripped = stripped.replace(
      /(^|\n)([ \t]*)((?:pub(?:\s*\([^)]*\))?\s+)?mod\s+[a-z_][a-z0-9_]*\s*;)/g,
      (whole, nl, indent, decl) => `${nl}${indent}${' '.repeat(decl.length)}`);
    stripped = stripped.replace(
      /(^|\n)([ \t]*)#\[[^\r\n]*\][ \t]*\r?\n(?=[ \t]*\r?\n?[ \t]*mod\s)/g,
      (whole) => ' '.repeat(whole.length - (whole.endsWith('\n') ? 1 : 0)) + (whole.endsWith('\n') ? '\n' : ''),
    );
    // Masking literals twice is NOT idempotent: after the first pass every
    // literal is a run of spaces between two quotes, so the second pass reads
    // the opening quote, finds no closing quote before end-of-line, and
    // swallows the rest of the file. That blanked everything after line 2309
    // of `crates/cli/src/lib.rs` and made four live CLI commands read as
    // dead. One pass, once.
    map.set(path.resolve(f), stripped);
  }
  return map;
}

// Count production references to `name` from files OTHER than the module's
// own files.
//
// A reference is an identifier at a SEGMENT BOUNDARY — preceded by nothing,
// `:`, `{` or `,` — and followed by `:`, `,`, `}` or `;`. That admits
// `policy::evaluate`, `crate::policy::X`, `use policy::Y;`,
// `use crate::{policy, hooks};` and `use policy;`.
//
// It refuses `foo.policy::x` (a field), `mod-policy` inside a string (a string
// is not an identifier) and `mypolicy::x` (not a boundary). Refusing is the
// point: over-counting would mark a dead module as live and void the rule,
// while every refusal is fixed with one `use` line.
// A reference is an identifier at a SEGMENT BOUNDARY — preceded by nothing,
// `:`, `{`, `,` or whitespace — and followed by `:`, `,`, `}` or `;`. That
// admits `policy::evaluate`, `crate::policy::X`, `use policy::Y;`,
// `use crate::{policy, hooks};` and `use policy;`.
//
// `.` is deliberately NOT a boundary. A field access reads as
// `self.policy` — and counting it would let `self.live_thing` mark a module
// as wired. The Rust scanner tokenizes, so `.` is a punctuation token there
// and was never in the set; this regex has to agree with it exactly, or the
// two implementations of one rule stop being one rule.
//
// It also refuses `mod-policy` inside a string (a string is not an identifier)
// and `mypolicy::x` (not a boundary). Refusing is the point: over-counting
// would mark a dead module as live and void the rule, while every refusal is
// fixed with one `use` line.
function externalReferences(texts, name, ownFiles) {
  const nameRe = new RegExp(`(?:^|[:{,]|[\\s])(?:crate::)?${name}(?=::|[,};])`, 'g');
  // `use linux as imp;` followed by `imp::apply(..)` is a real caller of
  // `linux`, and it is how `sandbox/mod.rs` binds its four platform backends.
  // Without this rule all four read as unreferenced while the sandbox is the
  // single most load-bearing module in the crate. The alias must actually be
  // used: a dead import is not a caller, and that keeps the rule from
  // over-counting.
  const aliasRe = new RegExp(`\\buse\\s+[^;{]*\\b${name}\\s+as\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*[;,]`, 'g');
  let total = 0;
  const files = new Set();
  for (const [file, code] of texts) {
    if (ownFiles.has(path.resolve(file))) continue;
    let n = 0;
    let m;
    nameRe.lastIndex = 0;
    while ((m = nameRe.exec(code)) !== null) n++;
    aliasRe.lastIndex = 0;
    while ((m = aliasRe.exec(code)) !== null) {
      const alias = m[1];
      const used = new RegExp(`(?:^|[^A-Za-z0-9_])${alias}(?=::)`).test(code);
      if (used) n++;
    }
    if (n > 0) { total += n; files.add(file); }
  }
  return { total, files: [...files] };
}

// Every file that belongs to a module, plus every file that belongs to a
// STAGED module (which is not compiled into the default build at all).
//
// A folder module owns its whole directory. A FLAT module owns its `.rs`
// file AND a sibling directory of the same name if one exists: `mod tests;`
// inside `module_registry.rs` resolves to `module_registry/tests.rs`, and a
// test fixture naming the module it tests is not a production reference.
// Without the sibling rule the ledger's own test data reads as a live caller
// of every staged module and the rule stops policing all of them.
function ownFileSet(abs, decl, dirPath, extra) {
  const own = new Set([...(extra || [])]);
  own.add(path.resolve(path.join(abs, CORE_SRC, 'lib.rs')));
  if (dirPath) {
    own.add(path.resolve(path.join(abs, CORE_SRC, dirPath)));
    return own;
  }
  own.add(path.resolve(path.join(abs, CORE_SRC, `${decl.name}.rs`)));
  for (const f of rustFiles(path.join(abs, CORE_SRC, decl.name))) own.add(path.resolve(f));
  return own;
}

// ---------------------------------------------------------------------------
// The whole analysis
// ---------------------------------------------------------------------------

function analyze(root = ROOT) {
  const abs = path.resolve(root);
  const libPath = path.join(abs, CORE_SRC, 'lib.rs');
  const registryPath = path.join(abs, CORE_SRC, 'module_registry.rs');
  const manifestPath = path.join(abs, 'crates/core/Cargo.toml');

  const libSrc = fs.readFileSync(libPath, 'utf8');
  const registrySrc = fs.existsSync(registryPath) ? fs.readFileSync(registryPath, 'utf8') : null;
  const features = parseCargoFeatures(fs.readFileSync(manifestPath, 'utf8'));
  const texts = productionTexts(abs);

  // Top-level declarations from lib.rs. Brace-bodied entries (`mod tests
  // { .. }`) are inline modules: no file, no public path, no ledger row.
  const declared = parseModDeclarations(libSrc).filter((d) => !d.braceBodied);

  // Folder modules, recursively. Their children are still public API.
  const nested = [];
  const walkDir = (parentName, modFile, depth) => {
    if (depth > 4) return;                      // bounded: a module tree is shallow
    const text = fs.readFileSync(modFile, 'utf8');
    // `parentName` is a `::`-joined module path; on disk it is a directory
    // chain. Emitting the path verbatim produced
    // `model_fabric::adapters/common.rs`, a file that does not exist.
    const parentDir = parentName.replace(/::/g, '/');
    for (const child of parseModDeclarations(text)) {
      if (child.braceBodied) continue;
      nested.push({
        ...child,
        parent: parentName,
        key: `${parentName}::${child.name}`,
        path: `${parentDir}/${child.name}.rs`,
      });
      const grandchild = path.join(abs, CORE_SRC, parentDir, child.name, 'mod.rs');
      if (fs.existsSync(grandchild)) walkDir(`${parentName}::${child.name}`, grandchild, depth + 1);
    }
  };
  for (const d of declared) {
    const dirMod = path.join(abs, CORE_SRC, d.name, 'mod.rs');
    if (fs.existsSync(dirMod)) walkDir(d.name, dirMod, 1);
  }

  const staged = parseStaged(registrySrc || '');
  const stagedByKey = new Map(staged.entries.map((e) => [e.name, e]));

  // Files that belong to a STAGED module. A staged module is compiled only
  // behind its feature, so a reference from one of these files is not present
  // in the default build and must not make its target look wired.
  //
  // Without this, `router` — called only by `model_fallback`, itself staged —
  // reads as reachable, and the ledger has to carry a row for a module that
  // never ships by default. That is the difference between "staged" and
  // "staged except where another staged module happens to call it".
  const stagedFiles = new Set();
  for (const e of staged.entries) {
    const p = path.resolve(path.join(abs, CORE_SRC, e.file));
    stagedFiles.add(p);
    stagedFiles.add(path.resolve(path.join(abs, CORE_SRC, path.dirname(e.file))));
  }

  const records = [];
  const seen = new Set();

  const consider = (decl, dirPath) => {
    const key = decl.parent ? `${decl.parent}::${decl.name}` : decl.name;
    if (seen.has(key)) return;
    seen.add(key);
    const own = ownFileSet(abs, decl, dirPath, stagedFiles);
    const refs = externalReferences(texts, decl.name, own);
    records.push({
      name: decl.name,
      key,
      parent: decl.parent || null,
      isPub: decl.isPub,
      cfgs: decl.cfgs,
      line: decl.line,
      path: dirPath || `${decl.name}.rs`,
      references: refs.total,
      refFiles: refs.files.map((f) => path.relative(abs, f).replace(/\\/g, '/')).sort(),
      staged: stagedByKey.get(key) || null,
      testOnly: decl.cfgs.some(isTestOnlyCfgArg),
    });
  };

  for (const d of declared) {
    const isDir = fs.existsSync(path.join(abs, CORE_SRC, d.name, 'mod.rs'));
    consider(d, isDir ? `${d.name}/mod.rs` : null);
  }
  for (const d of nested) consider(d, d.path);

  // -------------------------------------------------------------------
  // Rules — identical ids and identical meanings to `module_registry::verify`
  // -------------------------------------------------------------------
  const violations = [];
  const fail = (rule, module, detail) => violations.push({ rule, module, detail });

  // R1 — the ledger exists, every row is well formed, and every row is unique.
  if (!staged.found) {
    fail('R1', 'module_registry.rs',
      'no `staged_modules! { .. }` block: the canonical staged-module ledger is missing');
  }
  for (const m of staged.malformed) {
    fail('R1', 'module_registry.rs',
      `malformed ledger row at ${CORE_SRC}/module_registry.rs:${m.line} (${m.why}): ${m.text}`);
  }
  const counts = new Map();
  for (const e of staged.entries) counts.set(e.name, (counts.get(e.name) || 0) + 1);
  for (const [name, n] of counts) {
    if (n > 1) fail('R1', name, `listed ${n} times in the staged-module ledger`);
  }

  // R2 — a ledger row must name a file that exists.
  for (const e of staged.entries) {
    if (!fs.existsSync(path.join(abs, CORE_SRC, e.file))) {
      fail('R2', e.name, `ledger names ${CORE_SRC}/${e.file}, which does not exist`);
    }
  }

  // R3 — a ledger row must say what the module is for. A staged module with
  // no stated purpose cannot be reviewed, and an unreviewable table is how
  // ~1,600 unexplained public items came to exist in the first place.
  for (const e of staged.entries) {
    if (e.purpose.length < 24) {
      fail('R3', e.name,
        'ledger row has no usable purpose; it needs one sentence saying what the module ' +
        'is for and what it still needs');
    }
  }

  // R4 — a staged module is a Cargo feature, and the feature is declared.
  for (const e of staged.entries) {
    if (!e.feature) { fail('R4', e.name, 'ledger row has no feature name'); continue; }
    if (!/^mod-[a-z0-9_]+(-[a-z0-9_]+)*$/.test(e.feature)) {
      fail('R4', e.name,
        `feature "${e.feature}" does not follow the mod-<name> convention; a whitespace or ` +
        'punctuation character here is a gate that silently never fires');
      continue;
    }
    if (!features.has(e.feature)) {
      fail('R4', e.name, `feature "${e.feature}" is not declared in crates/core/Cargo.toml [features]`);
    }
  }

  for (const r of records) {
    const declaredFeatures = r.cfgs.map(requiredFeature).filter(Boolean);
    if (!r.staged) {
      // R5 — THE HEADLINE RULE. Nothing else in this file matters as much.
      if (r.references === 0 && !r.testOnly) {
        fail('R5', r.key,
          'no production code outside this module names it, and it is not listed as staged. ' +
          'Wire it into an execution path, or add it to `staged_modules!` with a Cargo ' +
          'feature so it leaves the default public API.');
      }
      if (declaredFeatures.length > 0) {
        fail('R5', r.key,
          `not listed as staged, yet gated behind ${declaredFeatures.join(', ')}. A ` +
          'feature-gated module that is not in the ledger is a module that can silently ' +
          'disappear from a build nobody audits.');
      }
      continue;
    }
    // R6 — staged means compiled but unreachable, and the declaration must
    // actually carry the gate.
    if (!declaredFeatures.includes(r.staged.feature)) {
      fail('R6', r.key,
        `listed as staged but its declaration carries no #[cfg(feature = "${r.staged.feature}")] ` +
        `(found: ${r.cfgs.join(' | ') || 'no cfg'})`);
    }
    if (r.testOnly) {
      fail('R6', r.key, 'listed as staged but declared #[cfg(test)]; that is a different thing');
    }
  }

  // R7 — a ledger row must correspond to a declaration. A staged module that
  // nothing declares is a row that will outlive its own deletion.
  for (const e of staged.entries) {
    if (!seen.has(e.name)) {
      fail('R7', e.name,
        'listed as staged but not declared in lib.rs (or a module directory); the module ' +
        'was deleted or renamed and the row was not');
    }
  }

  // R8 — a module that has become reachable is no longer staged, and saying
  // otherwise is a false claim about the build.
  for (const r of records) {
    if (!r.staged) continue;
    if (r.references > 0) {
      fail('R8', r.key,
        `listed as staged, but ${r.references} production reference(s) exist ` +
        `(${r.refFiles.slice(0, 3).join(', ')}). It is wired; remove the row so it returns ` +
        'to the default public API.');
    }
  }

  return {
    root: abs,
    records,
    violations,
    counts: {
      declared: records.length,
      reachable: records.filter((r) => r.references > 0).length,
      staged: staged.entries.length,
      testOnly: records.filter((r) => r.testOnly).length,
      features: features.size,
    },
    features,
    stagedFound: staged.found,
  };
}

module.exports = {
  ROOT,
  CORE_SRC,
  matchBrace,
  parseModDeclarations,
  parseCargoFeatures,
  parseStaged,
  productionTexts,
  maskLiterals,
  externalReferences,
  isTestOnlyCfgArg,
  requiredFeature,
  analyze,
};