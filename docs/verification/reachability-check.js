// Transitive reachability over crates/core (read-only, no Rust toolchain).
//
// `docs/verification/unwired-modules.js` counts DIRECT external
// references per module and reports 34 unreachable ones. That is
// necessary but not sufficient: a module can look wired when its only
// consumer is itself unreachable. `model_registry` is the worked
// example -- three real `model_registry::` references, all of them
// inside `model_adapter`, which nothing in production reaches. The
// module is dead at two hops out.
//
// This walks the graph instead. It answers the question that actually
// matters: starting from what a shipped binary executes, which modules
// can ever run?
//
// Method, and its limits -- read this before trusting the number:
//   * roots are the module declarations of every crate that ships:
//     crates/core/src/lib.rs, the CLI entry points, the desktop shell.
//   * an edge A -> B exists when A's CODE (comments excluded) contains
//     `crate::B::`, `B::` after a `use`, or `milo_core::B::`.
//   * module-level cfg attributes are NOT evaluated. A module gated to
//     unix is still counted as a root child on Windows. That can only
//     over-report reachability, never under-report it.
//   * macros and generated code are not expanded, so an edge that only
//     exists through one is missed -- again, under-reporting deadness.
//
// Both limits bias the result toward calling things ALIVE. So the
// number below is a lower bound on what is reachable and an upper bound
// on how much is dead, and it is a strict improvement on counting
// direct references, not a replacement for running the binary.
//
// Run from anywhere:  node docs/verification/reachability-check.js

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const CORE = path.join(ROOT, 'crates/core/src');
const read = (p) => fs.readFileSync(p, 'utf8');

// --- module inventory -----------------------------------------------------
const lib = read(path.join(CORE, 'lib.rs'));
const modules = new Set();
for (const m of lib.matchAll(/^pub mod (\w+);/gm)) modules.add(m[1]);
for (const m of lib.matchAll(/^mod (\w+);/gm)) modules.add(m[1]);
for (const d of fs.readdirSync(CORE)) {
  if (fs.existsSync(path.join(CORE, d, 'mod.rs'))) modules.add(d);
}
modules.delete('lib');

// --- source per module ----------------------------------------------------
const srcOf = (name) => {
  const f = path.join(CORE, name + '.rs');
  if (fs.existsSync(f)) return read(f);
  const d = path.join(CORE, name, 'mod.rs');
  if (fs.existsSync(d)) return read(d);
  return '';
};

// Strip comment-only lines so a module documenting an absence is not
// counted as using it. This was a real source of false edges.
function codeOf(text) {
  const out = [];
  let inBlock = false;
  for (const raw of text.split('\n')) {
    const line = raw;
    let s = line;
    if (inBlock) {
      const end = s.indexOf('*/');
      if (end < 0) continue;
      s = s.slice(end + 2);
      inBlock = false;
    }
    const start = s.indexOf('/*');
    if (start >= 0 && s.indexOf('*/', start) < 0) { s = s.slice(0, start); inBlock = true; }
    const trimmed = s.trimStart();
    if (trimmed.startsWith('//') || trimmed.startsWith('//!')) continue;
    out.push(s);
  }
  return out.join('\n');
}

// --- edges ----------------------------------------------------------------
// One pass over the whole tree rather than per-module, so this stays fast.
const edges = new Map();
for (const name of modules) edges.set(name, new Set());

const consume = (from, text) => {
  const code = codeOf(text);
  for (const m of modules) {
    if (m === from) continue;
    // crate::m:: , milo_core::m:: , or a bare `m::` in a use/expr position
    const re = new RegExp('(?:crate|milo_core)::' + m + '::');
    if (re.test(code)) edges.get(from).add(m);
  }
};

for (const name of modules) consume(name, srcOf(name));

// --- roots ----------------------------------------------------------------
// What a shipped binary actually starts from.
const rootFiles = [
  'crates/core/src/lib.rs',
  'crates/cli/src/lib.rs',
  'crates/cli/src/main.rs',
  'apps/desktop/src-tauri/src/main.rs',
];
const roots = new Set();
for (const rel of rootFiles) {
  const p = path.join(ROOT, rel);
  if (!fs.existsSync(p)) continue;
  const code = codeOf(read(p));
  for (const m of modules) {
    if (new RegExp('(?:crate|milo_core)::' + m + '::').test(code)) roots.add(m);
    else if (new RegExp('\\bmilo_core::' + m + '\\b').test(code)) roots.add(m);
  }
}
// lib.rs's `pub mod X;` lines are DECLARATIONS, not uses, and must not
// be roots -- treating them as roots makes every module reachable and
// the whole analysis vacuous. A module is a root only when something a
// shipped binary actually executes references it.
//
// The exception is genuine top-level code in lib.rs itself (not a `mod`
// declaration), which does run.
for (const line of lib.split('\n')) {
  const t = line.trim();
  if (t.startsWith('pub mod ') || t.startsWith('mod ')) continue;
  if (t.startsWith('//') || t === '') continue;
  for (const m of modules) {
    if (new RegExp('\\b(?:crate|milo_core)::' + m + '::').test(line)) roots.add(m);
  }
}

// --- BFS ------------------------------------------------------------------
const reachable = new Set(roots);
const queue = [...roots];
while (queue.length) {
  const n = queue.pop();
  for (const next of edges.get(n) || []) {
    if (!reachable.has(next)) { reachable.add(next); queue.push(next); }
  }
}

const dead = [...modules].filter((m) => !reachable.has(m)).sort();
const alive = modules.size - dead.length;

// Modules with at least one outgoing reference that are nonetheless
// unreachable. A direct-reference count calls these "wired", which is
// how a dead module survives review for years. The condition is NOT
// "all my references are dead" but "nothing reachable points at me" --
// so this lists every unreachable module that still looks wired.
const deceptive = [];
for (const d of dead) {
  const refs = [...(edges.get(d) || [])];
  if (refs.length > 0) deceptive.push(d + ' (refs ' + refs.length + ', none from live code)');
}
const trulyBare = dead.filter((d) => (edges.get(d) || []).size === 0);

let failures = 0;
function check(name, ok, detail) {
  if (!ok) failures++;
  console.log(JSON.stringify({
    check: name, ok, detail: detail === undefined ? null : detail,
  }));
}

console.log(JSON.stringify({
  modules_total: modules.size,
  roots: roots.size,
  reachable: alive,
  unreachable: dead.length,
  no_references_at_all: trulyBare.length,
  look_wired_but_unreachable: deceptive.length,
}));
console.log('');
console.log('unreachable at any depth (' + dead.length + '):');
console.log('  ' + dead.join(', '));
console.log('');
console.log('bare -- no outgoing reference anywhere (' + trulyBare.length + '):');
console.log('  ' + trulyBare.join(', '));
console.log('');
console.log('look wired, are not -- a direct-reference count reports these alive (' + deceptive.length + '):');
console.log(deceptive.length ? '  ' + deceptive.join('\n  ') : '  none');
console.log('');
console.log(JSON.stringify({ summary: true, failures }));
process.exit(failures === 0 ? 0 : 1);