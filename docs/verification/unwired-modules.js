// Which modules can production code actually reach?
//
// This came out of a comment that claimed a consumer which did not
// exist (see docs/verification/claim-check.js). Following the claim one
// level down led to something bigger: `software_simulation.rs` is 1,882
// lines with 67 public items and 39 tests, and NOTHING outside the
// module references it. `milo-core` is `publish = false`, so there is no
// possible external consumer either.
//
// A module like that is implemented, tested, and unreachable. That is
// the same shape as a placebo button, one level up, and the project's
// rules forbid it — but nothing could see it, because "is this wired?"
// is not a question the compiler asks.
//
// SURVEY, exit 0 by design. The judgement "should this module exist?" is
// a human's, and a gate that failed on every unwired module would be
// failing on facts, not on defects. What this does is make the set
// visible and ranked by size, so nobody has to discover it by reading.
//
// Run: node docs/verification/unwired-modules.js

const fs = require('fs');
const path = require('path');

const { productionSection } = require('./lib/rustsrc.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

function rustFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) rustFiles(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

const coreSrc = path.join(ROOT, 'crates', 'core', 'src');
const allFiles = rustFiles(path.join(ROOT, 'crates'))
  .concat(rustFiles(path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src')));

// Modules actually declared by lib.rs (top level and nested `mod x;`).
const libRs = fs.readFileSync(path.join(coreSrc, 'lib.rs'), 'utf8');
const declared = [];
for (const m of libRs.matchAll(/^\s*pub\s+mod\s+([a-z_][a-z0-9_]*)\s*;/gm)) declared.push(m[1]);
for (const m of libRs.matchAll(/^\s*mod\s+([a-z_][a-z0-9_]*)\s*;/gm)) {
  if (!declared.includes(m[1])) declared.push(m[1]);
}

// Production text of every file except the module's own, so a module is
// "unreferenced" only if nothing OUTSIDE it can name it.
const prodByFile = new Map();
for (const f of allFiles) {
  prodByFile.set(f, productionSection(fs.readFileSync(f, 'utf8'))
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' '));
}

const rows = [];
for (const name of declared) {
  const own = path.join(coreSrc, name + '.rs');
  const alt = path.join(coreSrc, name, 'mod.rs');
  const file = fs.existsSync(own) ? own : (fs.existsSync(alt) ? alt : null);

  let externalRefs = 0;
  let refFiles = new Set();
  const qualified = new RegExp('\\b(?:crate::)?' + name + '::', 'g');
  const bareImport = new RegExp('\\buse\\s+[^;]*\\b' + name + '\\b', 'g');
  for (const [f, code] of prodByFile) {
    if (f === file || f === path.join(coreSrc, 'lib.rs')) continue;
    const n = (code.match(qualified) || []).length + (code.match(bareImport) || []).length;
    if (n > 0) { externalRefs += n; refFiles.add(path.relative(ROOT, f).replace(/\\/g, '/')); }
  }

  const src = file ? fs.readFileSync(file, 'utf8') : '';
  const lines = src ? src.split('\n').length : 0;
  const pubItems = file ? (src.match(/^\s*pub (fn|struct|enum|const|trait|type)\b/gm) || []).length : 0;
  const tests = file ? (src.match(/#\[(tokio::)?test\]/g) || []).length : 0;

  rows.push({ name, lines, pubItems, tests, externalRefs, refFiles: [...refFiles] });
}

rows.sort((a, b) => b.lines - a.lines);
const unwired = rows.filter((r) => r.externalRefs === 0 && r.lines > 0);

console.log(JSON.stringify({
  check: 'unwired:modules-production-code-cannot-reach',
  note: 'SURVEY — whether an unwired module should exist is a human decision',
  declaredModules: declared.length,
  unwired: unwired.length,
  unwiredLines: unwired.reduce((n, r) => n + r.lines, 0),
  totalLines: rows.reduce((n, r) => n + r.lines, 0),
}));

console.log('\nmodules with NO production reference from outside themselves:');
console.log('  lines  pub  tests  module');
for (const r of unwired.slice(0, 30)) {
  console.log(`  ${String(r.lines).padStart(5)}  ${String(r.pubItems).padStart(3)}  ${String(r.tests).padStart(5)}  ${r.name}`);
}
if (unwired.length > 30) console.log(`  ... and ${unwired.length - 30} more`);

const pct = rows.length
  ? Math.round(100 * unwired.reduce((n, r) => n + r.lines, 0) / rows.reduce((n, r) => n + r.lines, 0))
  : 0;
console.log(`\n  ${pct}% of the code in crates/core/src is unreachable from production code.`);
console.log(`  ${unwired.reduce((n, r) => n + r.pubItems, 0)} public items and ` +
  `${unwired.reduce((n, r) => n + r.tests, 0)} tests live in those modules.`);

// A module being "unwired" is a fact, not a verdict. Some modules are
// deliberately staged ahead of their wiring; the mistake this tool exists
// to prevent is a module READING as live when it cannot run. Spot-checked
// case-sensitively: `policy`, `taint`, `forensics`, `semantic_diff`,
// `cloud_agents` and `replay` each have exactly 0 external references.
// `checkpoint` has 17, which is the contrasting live shape.
console.log('\n  sanity: external reference counts for known-live modules');
for (const probe of ['checkpoint', 'tools', 'memory', 'invariants']) {
  const row = rows.find((r) => r.name === probe);
  if (row) console.log(`    ${probe.padEnd(14)} ${row.externalRefs} external reference(s)`);
}

console.log('\n  the full list, for the decision this feeds:');
console.log('    ' + unwired.map((r) => r.name).sort().join(', '));

process.exit(0);