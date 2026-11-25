#!/usr/bin/env node
/*
 * run-my-instruments.js (19.10.2026) - one command for everything this
 * lane added, with the gate and its proof run together.
 *
 * Why: the project has `run-gates.js` for its own roster, and I had
 * added five instruments plus four proof companions over two days. Run
 * one at a time, a green day looks green even when half the instruments
 * were never invoked - which is the exact failure this project keeps
 * documenting. A runner prints its own coverage for the same reason.
 *
 * Rules this runner holds itself to:
 *   * every instrument ships WITH its proof, and both are run - a gate
 *     without its negative controls is half an instrument;
 *   * the three answers are kept apart: 0 clean, 1 a real problem,
 *     2 could not look. Aggregating them into one number is how a
 *     broken box and a clean tree end up wearing the same face;
 *   * the exit code of the RUNNER is only 0 when every instrument was
 *     clean AND every proof was green.
 *
 * Usage: node docs/verification/run-my-instruments.js [repoRoot]
 */
'use strict';

const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = process.argv[2] ? path.resolve(process.argv[2]) : path.resolve(__dirname, '..', '..');

// [file, what it answers, passes a repo root?, is a gate?]
const INSTRUMENTS = [
  ['link-rule-check.js', 'ONE predicate decides whether a path component is a link', true, true],
  ['link-rule-check-selftest.js', '  proof: it fires, locates, and refuses to guess', false, true],
  ['relpath-shape-survey.js', 'every relative-path normalizer and what it does with ".."', true, false],
  ['prove-relpath-shape-survey.js', '  proof: REFUSES vs COLLAPSES, tests and non-paths excluded', false, true],
  ['safe-join-reuse-survey.js', 'who inlines the containment loop, and what its copy lacks', true, false],
  ['prove-safe-join-reuse-survey.js', '  proof: finds a copy, marks a canonicalising one, ignores a parser', false, true],
  ['batch-errorlevel-selftest.js', '  proof: the cmd wrappers cannot report a false success', false, true],
];

const rows = [];
let problems = 0;
let couldNotLook = 0;

for (const [file, what, wantsRoot, isGate] of INSTRUMENTS) {
  const args = wantsRoot ? [path.join(__dirname, file), ROOT] : [path.join(__dirname, file)];
  let code = 0;
  let note = '';
  try {
    execFileSync(process.execPath, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    code = 0;
  } catch (e) {
    code = typeof e.status === 'number' ? e.status : -1;
    const out = (e.stdout || '') + (e.stderr || '');
    const oneLine = out.split(/\r?\n/).map((l) => l.trim()).filter(Boolean).pop() || '';
    note = oneLine.slice(0, 110);
  }
  // 2 is the agreed "could not look" answer (see link-rule-check.js).
  if (code === 2) couldNotLook++;
  else if (code !== 0) problems++;
  rows.push({ file, what, isGate, code, note });
}

console.log('run-my-instruments  (19.10.2026)');
console.log('root: ' + ROOT);
console.log('');
for (const r of rows) {
  const tag = r.code === 0 ? 'ok    ' : r.code === 2 ? 'no-look' : 'PROBLEM';
  console.log(`  ${tag}  exit=${r.code}  ${r.file}`);
  console.log(`          ${r.what}`);
  if (r.note) console.log(`          ${r.note}`);
}
console.log('');
const clean = rows.filter((r) => r.code === 0).length;
console.log(`instruments: ${rows.length}   clean: ${clean}   problems: ${problems}   could-not-look: ${couldNotLook}`);
console.log('');
console.log(
  problems || couldNotLook
    ? 'NOT GREEN. A problem is an instrument saying the tree is wrong;'
      + '\n  "could not look" is an instrument saying it could not read the tree.'
      + '\n  They are different failures and this runner refuses to add them.'
    : 'All instruments clean, and every proof green.'
);
console.log(JSON.stringify({ summary: true, instruments: rows.length, clean, problems, couldNotLook }));
process.exit(problems || couldNotLook ? (couldNotLook && !problems ? 2 : 1) : 0);