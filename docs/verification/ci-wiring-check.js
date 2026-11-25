#!/usr/bin/env node
/*
 * ci-wiring-check.js
 *
 * WHY THIS GATE IS PERMANENTLY RED, AND WHY THAT IS CORRECT
 * ---------------------------------------------------------
 * The other nine gates report findings about CODE. Their findings appear
 * when someone introduces a defect, and they disappear when someone fixes
 * it. That is what a gate is for.
 *
 * This gate reports something else: that ten gates and ten selftests
 * exist, are green, and are invoked by NOTHING. MIN-110 measured that
 * once by hand - 125 `run:` keys across seven workflows, none of them
 * reaching any gate of this pass - and nothing since has watched it.
 *
 * A condition measured once is not a condition that stays true. It is a
 * sentence in a document. This gate turns it into a state.
 *
 * And it stays red until a line is added to a workflow, which is a
 * FOREIGN file this pass does not edit (MIN-9: no blind edits into a
 * parallel session's work). So the family goes from "all green" back to
 * "one red".
 *
 * That is the right trade. "All green" while nothing runs the family
 * says "the code is clean" when the truth is "nobody is looking". A
 * family whose headline is a permanent red that names the one thing
 * that matters is more honest than a family whose headline is a green
 * that means nothing.
 *
 * THE CRLF PIN, and why it is the whole case
 * -----------------------------------------
 * All seven workflow files are CRLF. In JavaScript `.` does not match a
 * LineTerminator and `$` without the m flag matches only at end of input,
 * so an anchored pattern reads none of them. MIN-110 measured exactly
 * that: a regex reported 1 of 125 `run:` keys, and I retracted a
 * "measurement" that was an artifact. The CR is stripped before any
 * matching here, and the strip is counted so the reader can see that the
 * file really was CRLF.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const WF = process.env.CI_WIRING_DIR
  ? path.resolve(process.env.CI_WIRING_DIR)
  : path.join(__dirname, '..', '..', '.github', 'workflows');

/* The single entry point. Wiring the runner wires all ten gates and all
 * ten selftests, which is why the rule names one thing and not twenty. */
const RUNNER = 'run-handoff-gates.js';

const findings = [];

if (!fs.existsSync(WF)) {
  console.log('ci-wiring-check  (static, no Rust toolchain)');
  console.log('');
  console.log('  UNANALYSABLE  ' + WF + ' does not exist');
  process.exit(1);
}

const files = fs.readdirSync(WF).filter(f => /\.ya?ml$/i.test(f)).sort();

let totalRunKeys = 0;
let totalCrlf = 0;
let totalNode = 0;
const wiredIn = [];

for (const f of files) {
  const buf = fs.readFileSync(path.join(WF, f));

  /* CRLF count taken from the RAW bytes, so the strip below cannot hide
   * it - the same two-view arrangement handoff-integrity-check uses for
   * its own CRLF finding. */
  const raw = buf.toString('latin1');
  const crlf = (raw.match(/\r\n/g) || []).length;
  totalCrlf += crlf;

  const lines = buf.toString('utf8').split('\n')
    .map(l => (l.endsWith('\r') ? l.slice(0, -1) : l));

  const runKeys = lines.filter(l => /^\s*-?\s*run\s*:/.test(l)).length;
  const nodeCalls = lines.filter(l => /\bnode\s+/.test(l)).length;
  totalRunKeys += runKeys;
  totalNode += nodeCalls;

  const mentions = lines.filter(l => /docs\/verification\/[a-z-]+-check/.test(l));
  if (mentions.length) wiredIn.push({ f, lines: mentions.length });
}

console.log('ci-wiring-check  (static, no Rust toolchain)');
console.log('');
console.log('  workflows : ' + WF);
console.log('  measured  : ' + new Date().toISOString());
console.log('  files     : ' + files.length + '   ' + files.join(' '));
console.log('');
console.log('  `run:` keys measured   : ' + totalRunKeys +
  '   (after stripping CR; ' + totalCrlf + ' CRLF endings were present)');
console.log('  node invocations       : ' + totalNode);
console.log('  naming the runner      : ' + wiredIn.length +
  (wiredIn.length ? '  (' + wiredIn.map(w => w.f).join(' ') + ')' : ''));
console.log('');

if (wiredIn.length > 0) {
  for (const w of wiredIn) {
    console.log('  WIRED in ' + w.f + '  (' + w.lines + ' mention' +
      (w.lines === 1 ? '' : 's') + ')');
  }
  console.log('');
  console.log('findings: 0');
  process.exit(0);
}

findings.push('NOT WIRED  ' + files.length + ' workflows carry ' + totalRunKeys +
  ' `run:` keys and ' + totalNode + ' node invocations, and NONE of them reaches ' +
  RUNNER + ' - so none of the ten gates or ten selftests of this pass runs in CI. ' +
  'A green family that nothing executes reports on nobody');

console.log('  The whole family enters CI through ONE line, and that line is not');
console.log('  applied here because .github/workflows belongs to the other session');
console.log('  and every file in it is CRLF:');
console.log('');
console.log('      - name: handoff static gates');
console.log('        run: node docs/verification/run-handoff-gates.js');
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);
console.log('');
process.exit(1);