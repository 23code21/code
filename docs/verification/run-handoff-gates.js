#!/usr/bin/env node
/*
 * run-handoff-gates.js
 *
 * WHY THIS EXISTS
 * ---------------
 * MIN-110 measured that none of the gates built in this pass is invoked
 * anywhere: not by the 7 workflows (125 `run:` keys, measured with CRLF
 * handled), not by `gate-selftest.js` (a selftest for five named gates,
 * hard-coded), not by `scripts/run-full-verification.{ps1,sh}` (eight
 * cargo stages and no Node gate at all - the name says "full"), and
 * there is no package.json to aggregate through.
 *
 * That leaves the owner fourteen CI steps. This reduces it to one:
 *
 *     - run: node docs/verification/run-handoff-gates.js
 *
 * It is NOT a replacement for `ci.yml`. It is the thing `ci.yml` would
 * call, so that adding a gate later is one edit in THIS file rather than
 * two edits in a file this pass does not own.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not pin a baseline. A baseline of "today's exit codes" is a
 * count pinned to a tree, and MIN-108.5 showed what that costs: it
 * fires on ordinary growth and trains readers to ignore red. The runner
 * reports what happened; it does not decide what should happen.
 *
 * It does not swallow a failing gate. A red gate here is the point -
 * `unreached-source-check` exits 1 with seven true findings, and a
 * runner that hid that would be the same defect one level up.
 *
 * Exit code: 1 if any gate exits non-zero. Selftests are run too, and a
 * failing selftest is equally fatal: a gate whose selftest fails is a
 * gate whose green means nothing.
 */
'use strict';

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

/* Overridable so the selftest can point the runner at a fixture
 * directory. Without it the family could only ever be exercised against
 * the real gates, and a runner whose only test is "it works on the
 * real thing" cannot distinguish a correct aggregator from one that
 * always reports green. */
const HERE = process.env.HANDOFF_GATES_DIR
  ? path.resolve(process.env.HANDOFF_GATES_DIR)
  : __dirname;

/*
 * The family. Each entry names the gate, and whether a selftest exists
 * beside it.
 *
 * The list is EXPLICIT rather than a directory scan, for one reason: a
 * scan would also pick up `run-handoff-gates.js` itself (recursion),
 * `gate-selftest.js` (whose five gates are not ours), and any scratch
 * file a future session drops in the directory. `identifier-class-check`
 * already enumerates the directory for counting purposes; this file is
 * for running, and a runner that runs whatever is present is a runner
 * that eventually runs something unsafe.
 */
const FAMILY = process.env.HANDOFF_GATES_FAMILY
  ? process.env.HANDOFF_GATES_FAMILY.split(',').map(s => s.trim()).filter(Boolean)
  : [
    'citation-feature-gate-check',
    'unsafe-site-cardinality-check',
    'contract-claims-check',
    'doc-pointer-gate-check',
    'phase1-warning-check',
    'staged-module-mentions',
    'unreached-source-check',
    'rule-control-coverage-check',
    'handoff-integrity-check',
    'line-split-invariant-check',
  ];

function runOne(name) {
  const script = path.join(HERE, name + '.js');
  if (!fs.existsSync(script)) return { name, code: 127, note: 'MISSING' };
  try {
    const out = execFileSync(process.execPath, [script], { encoding: 'utf8' });
    return { name, code: 0, out };
  } catch (e) {
    return { name, code: e.status === null ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

function summarise(r) {
  const out = r.out || '';
  let findings = null;
  if (/^\s*findings:\s*(\d+)/m.test(out)) findings = RegExp.$1;
  else if (/FINDINGS:\s*(\d+)/.test(out)) findings = RegExp.$1;
  let cases = null;
  const c = out.match(/cases:\s*(\d+)\s*(?:failed:\s*(\d+))?/) || out.match(/cases:\s*(\d+)\/(\d+)\s*green/);
  if (c) cases = c[2] !== undefined ? c[1] + '/' + c[2] : c[1];
  if (r.note) return { findings: '-', cases: r.note };
  return { findings: findings === null ? '-' : findings, cases: cases === null ? '-' : cases };
}

const rows = [];
for (const name of FAMILY) {
  const gate = runOne(name);
  rows.push({ kind: 'gate', name, code: gate.code, s: summarise(gate) });
  const st = runOne(name + '-selftest');
  rows.push({ kind: 'selftest', name: name + '-selftest', code: st.code, s: summarise(st) });
}

const failed = rows.filter(r => r.code !== 0);

console.log('run-handoff-gates  (static, no Rust toolchain)');
console.log('  family: ' + FAMILY.length + ' gates + ' + FAMILY.length + ' selftests');
console.log('');
console.log('  Note: this runner RED is the runner working. Every member here is a');
console.log('  measurement with a true, currently-unfixed condition behind it.');
console.log('');
console.log('  ' + 'kind'.padEnd(10) + 'exit  findings  cases    script');
for (const r of rows) {
  console.log('  ' + r.kind.padEnd(10) +
    String(r.code).padStart(4) + '  ' +
    String(r.s.findings).padStart(8) + '  ' +
    String(r.s.cases).padStart(7) + '  ' + r.name + '.js');
}
console.log('');
console.log('  scripts run : ' + rows.length);
console.log('  failed      : ' + failed.length);

/*
 * Two different things go red here, and calling them the same thing is
 * the first version of this runner's error.
 *
 *   a red GATE     says something about the CODE. True conditions that
 *                  nobody has fixed. That is the gate working.
 *   a red SELFTEST says something about an INSTRUMENT. Either a gate
 *                  changed under its control (a real signal) or the
 *                  control is broken (my defect). It is never "the
 *                  codebase has a problem", and saying so would let a
 *                  broken control be filed as a finding.
 */
const redGates = failed.filter(r => r.kind === 'gate');
const redTests = failed.filter(r => r.kind === 'selftest');
if (redGates.length) {
  console.log('');
  console.log('  red GATES - findings about the code, currently unfixed:');
  for (const r of redGates) {
    console.log('    ' + r.name + '.js  exit ' + r.code +
      (r.s.findings !== '-' ? '  findings ' + r.s.findings : ''));
  }
}
if (redTests.length) {
  console.log('');
  console.log('  red SELFTESTS - these are about the INSTRUMENTS, not the code:');
  for (const r of redTests) {
    console.log('    ' + r.name + '.js  exit ' + r.code +
      (r.s.cases !== '-' ? '  ' + r.s.cases : ''));
  }
}
console.log('');
if (failed.length === 0) {
  console.log('  All green. Note that most of these gates report findings: 0');
  console.log('  because their conditions are absent - not because they are off.');
} else if (redGates.length && !redTests.length) {
  console.log('');
  console.log('  A red GATE here is not a runner failure. It is the gate working:');
  console.log('  each finding is a true, currently-unfixed condition, and the fix');
  console.log('  is written down under its MIN block. Do not silence the runner to');
  console.log('  get to green - a green runner over a red gate is the defect.');
} else if (redTests.length) {
  console.log('');
  console.log('  At least one SELFTEST is red, so a green result from the family');
  console.log('  means nothing until that is explained. A control that fails is a');
  console.log('  claim about an instrument; read it before filing it as a finding.');
}
console.log('');
process.exit(failed.length > 0 ? 1 : 0);