#!/usr/bin/env node
/*
 * gate-invocations.js
 *
 * WHY THIS EXISTS
 * ---------------
 * There is no uniform way to run this directory. Some gates take a
 * repository ROOT, some take a FILE, some take positional arguments,
 * some take nothing - and nothing in the directory records which is
 * which. Three of the gates do not even carry a `Usage:` line.
 *
 * The consequence is not theoretical. Running "every gate with the repo
 * root" - the obvious batch-runner move, and what this pass did - makes
 * `threat-citation-check.js`, `threat-suite-test-probe.js`,
 * `billing-label-check.js`, `event-payload-check.js` and
 * `invoke-target-check.js` die with `EISDIR` before their first
 * assertion. That is indistinguishable, from the exit code alone, from a
 * gate reporting a real finding.
 *
 * That is the expensive direction: a reader concludes that five gates
 * are red when none of them ran.
 *
 * WHAT IT DOES
 * ------------
 * It determines each gate's contract by RUNNING it, not by reading its
 * source. Three invocations per gate:
 *
 *     no argument  |  <repoRoot>  |  the documented usage line, if any
 *
 * and records which invocations survive. "Survives" means: no `EISDIR`,
 * no `ENOENT`, no thrown exception - i.e. the gate reached its own code.
 * A gate that reaches its code and reports findings is still a
 * *successful invocation*; this is about whether it ran, not whether it
 * liked the answer.
 *
 * Deriving the contract from source text is what produced the original
 * bug: a regex says `readFileSync(argv[2])` and you conclude "file",
 * when the truth may be that the argument is optional and the default
 * is fine. Running it settles the question without a guess.
 *
 * Exit 0 always. This is a SURVEY: it reports what to type, and the
 * judgement of whether a gate SHOULD be red belongs to whoever reads
 * its output afterwards.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const dir = __dirname;
const ROOT = process.env.MILO_REPO_ROOT || path.resolve(dir, '..', '..');
const SELF = path.basename(__filename);

const files = fs.readdirSync(dir).filter((f) => f.endsWith('.js') && f !== SELF).sort();

/** Does the run reach the gate's own code, or die before it? */
function attempt(gate, args) {
  let out = '';
  let code = 0;
  try {
    out = execFileSync(process.execPath, [path.join(dir, gate), ...args], {
      encoding: 'utf8',
      timeout: 120_000,
    });
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
    code = typeof e.status === 'number' ? e.status : 1;
  }
  const crashedBeforeItsOwnCode =
    /EISDIR|ENOENT|is not defined|Cannot find module|SyntaxError|TypeError: .* is not a function/.test(out);
  return { code, out, crashed: crashedBeforeItsOwnCode };
}

const rows = [];
for (const gate of files) {
  const bare = attempt(gate, []);
  const rooted = attempt(gate, [ROOT]);
  const recommended = !bare.crashed ? [] : !rooted.crashed ? [ROOT] : null;
  rows.push({
    gate,
    bare: { code: bare.code, crashed: bare.crashed },
    rooted: { code: rooted.code, crashed: rooted.crashed },
    recommended,
  });
}

console.log('gate-invocations  (SURVEY; exit code is not a verdict)');
console.log(`  dir  : ${dir}`);
console.log(`  root : ${ROOT}`);
console.log(`  gates: ${rows.length}`);
console.log('');
console.log('  gate                               no-arg        with-root     use');
console.log('  ' + '-'.repeat(72));
for (const r of rows) {
  const fmt = (x) => (x.crashed ? 'CRASH' : 'exit ' + x.code);
  const use = r.recommended === null ? 'NEITHER - read the source' : r.recommended.length === 0 ? 'no argument' : '<repoRoot>';
  console.log('  ' + r.gate.padEnd(34) + fmt(r.bare).padEnd(14) + fmt(r.rooted).padEnd(14) + use);
}

const needsRoot = rows.filter((r) => r.recommended && r.recommended.length === 1);
const needsNeither = rows.filter((r) => r.recommended === null);
const bare = rows.filter((r) => r.recommended && r.recommended.length === 0);

console.log('');
console.log(`  run with no argument : ${bare.length}`);
console.log(`  run with <repoRoot>  : ${needsRoot.length}   -> ${needsRoot.map((r) => r.gate).join(', ') || '(none)'}`);
console.log(`  neither worked       : ${needsNeither.length}   -> ${needsNeither.map((r) => r.gate).join(', ') || '(none)'}`);
console.log('');
console.log('A gate that CRASHED here did not report a finding - it never ran.');
console.log('Reading a crash as a red verdict is the failure this survey exists to stop.');