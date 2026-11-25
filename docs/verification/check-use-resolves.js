// Does every `use crate::X::{A, B, C}` resolve to an item `X` actually exports?
//
// WHY
// ---
// The dominant compile error in this tree today is not a logic bug. It is
// one module being rewritten while another module still imports the names it
// used to export. `test_impact.rs` alone carried six of them, all against a
// `test_graph` that was being edited at the time.
//
// rustc answers this question, correctly, in about four seconds — on a
// machine where four agents are running twenty concurrent builds it answers
// it in forty minutes, and by then the code has moved again. This answers it
// in under a second, for the whole crate, and names the exact missing
// symbol.
//
// WHAT IT CANNOT DO
// -----------------
// It is a NAME resolver, not a type checker. It resolves `use crate::x::y`
// against `x`'s own `pub` declarations and re-exports. It does not resolve
// glob imports, external crates, macro-generated items, or items brought in
// through a re-export chain deeper than one hop. A green run here means "no
// missing name is visible here", NOT "this compiles" — and saying otherwise
// would be the exact lie this repository's gates exist to avoid.
//
// Run: node docs/verification/check-use-resolves.js
const fs = require('fs');
const path = require('path');

const SRC = path.resolve(__dirname, '..', '..', 'crates', 'core', 'src');
const LIB = fs.readFileSync(path.join(SRC, 'lib.rs'), 'utf8');

const walk = (dir) => {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name === 'target') continue;
      out.push(...walk(p));
    } else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
};
const files = walk(SRC);

/** What a module path exports: every item declared or re-exported in it. */
function exportsOf(file, includePrivate) {
  const s = fs.readFileSync(file, 'utf8');
  const names = new Set();
  const vis = includePrivate
    // Optional visibility: with `includePrivate`, `fn f` and `pub fn f` both
    // count. Getting this wrong makes `includePrivate` a no-op, which is
    // how `agent::undo_path_for` stayed flagged after the privacy rule was
    // added.
    ? '(?:pub(?:\\([a-z]+\\))?\\s+)?'
    : 'pub(?:\\([a-z]+\\))?\\s+';
  const decl = new RegExp('^' + vis + '(?:const|static|fn|async\\s+fn|struct|enum|union|trait|type|mod)\\s+([A-Za-z_][A-Za-z0-9_]*)', 'gm');
  for (const m of s.matchAll(decl)) names.add(m[1]);
  // `pub use x::{A, B as C};` — a `use` statement may span many lines, so the
  // statement is matched with `s` and the `;` terminator, not per line. A
  // per-line matcher misses every multi-line re-export, which is most of
  // them in a module whose items are long.
  for (const m of s.matchAll(/\bpub(?:\([a-z]+\))?\s+use\s+[a-zA-Z_][\s\S]*?;/g)) {
    const stmt = m[0].replace(/^pub\s+use\s+/, '').replace(/;$/, '').trim();
    const braces = stmt.match(/\{([\s\S]*)\}/);
    if (braces) {
      for (const n of braces[1].split(',')) {
        const id = n.trim().split(/\s+as\s+/).pop().trim();
        if (id && /^[A-Za-z_][A-Za-z0-9_]*$/.test(id)) names.add(id);
      }
      const head = stmt.slice(0, stmt.indexOf('{')).trim();
      if (/^[A-Za-z_][A-Za-z0-9_:]*$/.test(head)) {
        const last = head.split('::').pop();
        names.add(last);
      }
    } else if (/^[A-Za-z_][A-Za-z0-9_:]*$/.test(stmt)) {
      names.add(stmt.split('::').pop());
    }
  }
  return names;
}

// ---- map module paths to files ---------------------------------------------

const moduleFile = new Map(); // "test_graph" -> path
for (const f of files) {
  const base = path.basename(f, '.rs');
  if (base === 'lib' || base === 'main') continue;
  // Only a TOP-LEVEL file or a folder module's mod.rs is addressable as
  // `crate::name`; a nested `foo/bar.rs` is `crate::foo::bar`.
  const rel = path.relative(SRC, f).replace(/\\/g, '/');
  if (rel.includes('/')) {
    if (rel.endsWith('/mod.rs')) moduleFile.set(rel.slice(0, -'/mod.rs'.length), f);
  } else {
    moduleFile.set(base, f);
  }
}
// `crate::video_studio::capabilities` and friends resolve through a folder.
function resolve(modPath) {
  if (moduleFile.has(modPath)) return moduleFile.get(modPath);
  return null;
}

// ---- check every `use crate::…::{…}` ---------------------------------------

let findings = 0;
let stagedFindings = 0;
let checked = 0;

for (const f of files) {
  const s = fs.readFileSync(f, 'utf8');
  const rel = path.relative(SRC, f).replace(/\\/g, '/');
  // Strip comments and string literals: an import named in a doc comment is
  // prose, and prose that fails to resolve is not a compile error.
  const code = s.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ')
               .replace(/^#!?\[.*\]$/gm, ' ');

  const re = /\buse\s+crate::([a-z_][a-z0-9_]*(?:::[a-z_][a-z0-9_]*)?)::\{([^}]*)\}\s*;/g;
  for (const m of code.matchAll(re)) {
    const modPath = m[1];
    const target = resolve(modPath);
    if (!target) continue; // an unknown module path is a different error
    // Rust privacy: an item private to a module is still visible to that
    // module's DESCENDANTS. A `#[cfg(test)] mod inner { use crate::outer::priv_fn; }`
    // is legal, and modelling that wrongly produced a false positive on
    // `agent::undo_path_for` — the exact shape this repo uses for its
    // migrated-surface tests.
    const have = exportsOf(target, target === f);

    // A file inside a module that is NOT in the default build cannot break
    // the default build. Reporting it would put a permanent red on the gate
    // for code nobody compiles, which is how a gate gets switched off — so
    // an unresolved name in a staged tree is reported as INFORMATION, and
    // only one in a compiled tree fails the run.
    //
    // A TOP-LEVEL file's owner is the file itself, not a directory: its
    // stem is what `lib.rs` declares. Getting this wrong marks every
    // single-file module as staged, which silently disables the gate for
    // most of the crate.
    const relParts = path.relative(SRC, f).split(path.sep);
    const owner = relParts.length === 1 ? relParts[0].replace(/\.rs$/, '') : relParts[0];
    const declared = new RegExp('pub\\s+mod\\s+' + owner + '\\s*;').test(LIB);
    const gated = new RegExp('cfg\\(feature\\s*=\\s*"mod-' + owner + '"\\)').test(LIB);
    const staged = !declared || gated;
    const wanted = m[2].split(',').map((s2) => s2.trim()).filter(Boolean)
      .map((s2) => s2.replace(/^pub\s+/, '').split(/\s+as\s+/)[0].trim())
      .filter((s2) => /^[A-Za-z_][A-Za-z0-9_]*$/.test(s2))
      // `self` names the MODULE PATH, not an item in it. `use crate::foo::{self, Bar}`
      // imports the module `foo` and the item `Bar`; treating `self` as a
      // missing item produces one false positive per aliased import in the
      // crate, and a gate that cries wolf is a gate that gets switched off.
      .filter((s2) => s2 !== 'self');
    if (!wanted.length) continue;
    checked++;
    const missing = wanted.filter((w) => !have.has(w));
    if (missing.length) {
      if (staged) {
        stagedFindings++;
        console.log('staged  ' + rel + ':  crate::' + modPath + ' has no ' + missing.join(', ') +
          '  (not in the default build)');
      } else {
        findings += missing.length;
        console.log(rel + ':  crate::' + modPath + ' does not export  ' + missing.join(', '));
        console.log('        (declared in ' + path.relative(SRC, target).replace(/\\/g, '/') + ')');
      }
    }
  }
}

console.log('');
console.log('braced `use crate::…` imports checked : ' + checked);
console.log('unresolved in a COMPILED module       : ' + findings);
console.log('unresolved in a staged module        : ' + stagedFindings + '  (informational)');
console.log('');
console.log(findings
  ? findings + ' unresolved name(s) in a default build'
  : 'every braced crate-internal import in a default build resolves to a declared or re-exported name');
console.log('NOTE  this resolves NAMES only. It does not type-check, does not expand globs, and');
console.log('      does not follow re-export chains deeper than one hop. Green here is not "it compiles".');
process.exit(findings ? 1 : 0);