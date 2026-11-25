// Sizes the modules `reachability-check` reports as unreachable, WITHOUT
// classifying them.
//
// WHY THERE IS NO CLASSIFICATION HERE
//
// A first version of this file split the 53 into "verification" and
// "production" and got it wrong. Its second trigger was "the module has an
// `async fn run_*`", which `model_ensemble.rs` satisfies with
// `async fn run_debate(` at L646 — a private PRODUCTION function, not a
// test-suite runner. The same pass put `model_ensemble` in the verification
// bucket and `model_consensus`, `model_council` and `model_adapter` in the
// production bucket, splitting one family four ways. `worktree` (52 pub
// items) and `cli` (67 pub items) landed in "verification" as well.
//
// The mistake is not a bad regex, it is a bad question. Whether a module
// SHOULD be reachable from production is a judgement about its purpose, and
// purpose is not derivable from the file's own text: a verification suite
// legitimately exports `run_escape_suite()` and can carry hundreds of `pub`
// items. The codebase already answers it for the important case, in prose —
// `threat_model.rs` L24-32, `phase1_proof.rs` L883 and
// `agent_wiring_v2.rs` L33-35 all state that `escape_suite` has zero
// `#[test]` functions and no production caller BY DESIGN.
//
// So this file reports FACTS and lets a human classify. It reports:
//   lines     production lines, after masking `#[cfg(test)]`
//   pub items exported items in the production section
//   tests     `#[test]` / `#[tokio::test]` in the WHOLE file (0 means the
//             module ships no in-file tests at all — a fact, not a verdict)
//
// Read-only. Writes nothing.
// Run: node docs/verification/unreachable-split.js

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { productionSection } = require(path.join(__dirname, 'lib', 'rustsrc.js'));

const repoRoot = path.join(__dirname, '..', '..');
const coreSrc = path.join(repoRoot, 'crates', 'core', 'src');

// Read the list from the gate rather than keeping a second copy. A duplicate
// list would drift, and the drift would be invisible.
function readUnreachable() {
  let out = '';
  try {
    out = execFileSync(process.execPath, [path.join(__dirname, 'reachability-check.js')], {
      encoding: 'utf8',
      maxBuffer: 1 << 24,
    });
  } catch (e) {
    out = e.stdout || '';
  }
  const m = /unreachable at any depth \(\d+\):\s*\n\s*([^\n]+)/.exec(out);
  return m ? m[1].split(',').map((s) => s.trim()).filter(Boolean) : [];
}

const mods = readUnreachable();
if (!mods.length) {
  console.error('could not read the unreachable list from reachability-check.js');
  process.exit(2);
}

const rows = [];
for (const mod of mods) {
  const cand = [
    path.join(coreSrc, mod + '.rs'),
    path.join(coreSrc, mod, 'mod.rs'),
    path.join(repoRoot, 'crates', 'cli', 'src', mod + '.rs'),
  ].find((p) => fs.existsSync(p));
  if (!cand) {
    rows.push({ mod, lines: 0, items: 0, tests: 0, note: 'file not found' });
    continue;
  }
  const raw = fs.readFileSync(cand, 'utf8');
  const prod = productionSection(raw);
  rows.push({
    mod,
    lines: prod.split('\n').length,
    items:
      (prod.match(/^\s*pub (?:async )?fn /gm) || []).length +
      (prod.match(/^\s*pub (?:struct|enum|trait|const|static|type) /gm) || []).length,
    tests: (raw.match(/#\[(?:tokio::)?test\]/g) || []).length,
  });
}

const pad = (s, n) => String(s).padEnd(n);
const num = (n) => String(n).padStart(6);
rows.sort((a, b) => b.lines - a.lines);

const totalLines = rows.reduce((n, r) => n + r.lines, 0);
const noTests = rows.filter((r) => r.tests === 0);

console.log('unreachable-split  (inventory only — deliberately NOT classified)');
console.log('  source    : reachability-check.js, unreachable at any depth');
console.log('  modules   :', mods.length);
console.log('  lines     :', totalLines, 'production lines after masking #[cfg(test)]');
console.log('');
console.log('  ' + pad('module', 30) + num('lines') + num('pub') + num('tests') +
  (noTests.length ? '   <- no in-file tests at all' : ''));
console.log('  ' + '-'.repeat(78));
for (const r of rows) {
  console.log(
    '  ' + pad(r.mod, 30) + num(r.lines) + num(r.items) + num(r.tests) +
    (r.tests === 0 ? '   <- ships no #[test]' : '')
  );
}
console.log('  ' + '-'.repeat(78));
console.log('');
console.log(`  ${rows.length} modules, ${totalLines} lines.`);
console.log(`  ${noTests.length} of them contain no #[test] anywhere in the file.`);
console.log('');
console.log('  This file does NOT say which of these should be reachable. That is a');
console.log('  judgement about purpose, and it is not in the text. The codebase');
console.log('  already answers it where it matters — see threat_model.rs L24-32,');
console.log('  phase1_proof.rs L883, agent_wiring_v2.rs L33-35 — for escape_suite.');
console.log('  An earlier version of this file guessed, got model_ensemble and');
console.log('  worktree wrong, and was replaced by this one.');