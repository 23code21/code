#!/usr/bin/env node
/*
 * ci-wiring-check-selftest.js
 *
 * Case 3 is the pin that matters: a CRLF workflow that DOES name the
 * runner must be detected as wiring. Without stripping the CR first, the
 * line-anchored matches read nothing - which is how MIN-110 reported
 * "1 of 125 run: keys" for a file full of them, and how I retracted a
 * measurement that was an artifact rather than a fact.
 *
 * Case 4 pins the other half: naming ONE gate is not wiring. The rule
 * names the runner because the runner is what brings all twenty scripts
 * in; a single gate wired alone would leave nine unrun and still look
 * deliberate.
 *
 * ON CLEANUP: fixture directories are collected in a list and removed from
 * that list at the end. This session has twice tried to delete %TEMP%
 * itself by taking the dirname of a directory directly under it (MIN-118.1,
 * MIN-123.4). A name in a list cannot be a path expression; that is the
 * whole reason for the list.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'ci-wiring-check.js');
const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

const created = [];

function fixture(files) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'ciwire-'));
  created.push(d);
  for (const [rel, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(d, rel), body, 'utf8');
  }
  return d;
}

function run(dir) {
  const env = Object.assign({}, process.env);
  if (dir === undefined) delete env.CI_WIRING_DIR;
  else env.CI_WIRING_DIR = dir;
  try {
    return { code: 0, out: execFileSync(process.execPath, [GATE], { env, encoding: 'utf8' }) };
  } catch (e) { return { code: e.status, out: (e.stdout || '') + (e.stderr || '') }; }
}

const WIRED = [
  'name: gates',
  'jobs:',
  '  static:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - name: handoff static gates',
  '        run: node docs/verification/run-handoff-gates.js',
  '',
].join('\n');

const NOT_WIRED = [
  'name: build',
  'jobs:',
  '  build:',
  '    steps:',
  '      - run: cargo check',
  '      - run: cargo test --workspace',
  '      - run: node scripts/other.js',
  '',
].join('\n');

const ONE_GATE = [
  'name: partial',
  'jobs:',
  '  partial:',
  '    steps:',
  '      - run: node docs/verification/unreached-source-check.js',
  '',
].join('\n');

const asCrlf = s => s.replace(/\n/g, '\r\n');

/* 1. A workflow that names the runner IS wiring. */
{
  const r = run(fixture({ 'a.yml': WIRED }));
  check('a workflow naming the runner is reported as wired',
    r.code === 0 && /findings: 0/.test(r.out) && /naming the runner {6}: 1/.test(r.out),
    'exit ' + r.code + '  ' + (r.out.match(/naming the runner\s+:\s+\d+/) || [''])[0]);
}

/* 2. A workflow that does not is not. */
{
  const r = run(fixture({ 'a.yml': NOT_WIRED }));
  check('a workflow that does not name the runner is reported as NOT WIRED',
    r.code === 1 && /FINDING {2}NOT WIRED/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || [''])[0]));
}

/* 3. THE CRLF PIN. */
{
  const r = run(fixture({ 'a.yml': asCrlf(WIRED) }));
  check('a CRLF workflow naming the runner is still detected as wiring',
    r.code === 0 && /naming the runner {6}: 1/.test(r.out),
    'exit ' + r.code + '  ' + (r.out.match(/naming the runner\s+:\s+\d+/) || [''])[0]);
  check('and the CRLF endings are counted, so the strip is visible',
    /CRLF endings were present\)/.test(r.out) && /\d+ CRLF endings were present/.test(r.out),
    (r.out.match(/\d+ CRLF endings were present/) || ['(absent)'])[0]);
}

/* 4. Naming one gate is not wiring. */
{
  const r = run(fixture({ 'a.yml': ONE_GATE }));
  check('naming ONE gate of the family is still NOT WIRED',
    r.code === 1 && /FINDING {2}NOT WIRED/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || [''])[0]));
}

/* 5. The run: keys of a CRLF file are counted, not lost. */
{
  const body = [
    'name: many',
    'jobs:',
    '  j:',
    '    steps:',
    '      - run: cargo a',
    '      - run: cargo b',
    '      - run: cargo c',
    '      - run: node x.js',
    '      - run: cargo d',
    '',
  ].join('\n');
  const lf = run(fixture({ 'a.yml': body }));
  const cr = run(fixture({ 'a.yml': asCrlf(body) }));
  const n = r => (r.out.match(/`run:` keys measured {3}: (\d+)/) || [, '-1'])[1];
  const nodeCalls = r => (r.out.match(/node invocations {7}: (\d+)/) || [, '-1'])[1];
  check('LF and CRLF workflows yield the same run: and node counts',
    n(lf) === '5' && n(cr) === '5' && nodeCalls(lf) === '1' && nodeCalls(cr) === '1',
    'LF run:=' + n(lf) + ' node=' + nodeCalls(lf) +
    '   CRLF run:=' + n(cr) + ' node=' + nodeCalls(cr));
}

/* 6. An empty workflows directory. */
{
  const r = run(fixture({}));
  check('an empty workflows directory is reported, not silently green',
    r.code === 1 && /files {5}: 0/.test(r.out) && /NOT WIRED/.test(r.out),
    'exit ' + r.code + '  ' + (r.out.match(/files\s+:\s+\d+/) || [''])[0]);
}

/* 7. A missing directory is UNANALYSABLE, distinct from "not wired". */
{
  const missing = path.join(created.length ? created[0] : os.tmpdir(), 'does-not-exist');
  const r = run(missing);
  check('a missing workflows directory is UNANALYSABLE, not a finding',
    r.code === 1 && /UNANALYSABLE/.test(r.out) && !/FINDING/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/UNANALYSABLE.*/) || [''])[0]));
}

/* 8. The real directory: red by design, and it measured something. */
{
  let r;
  try { r = { code: 0, out: execFileSync(process.execPath, [GATE], { encoding: 'utf8' }) }; }
  catch (e) { r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') }; }
  const keys = (r.out.match(/`run:` keys measured {3}: (\d+)/) || [, '0'])[1];
  check('the real family is NOT wired - this gate is red by design',
    r.code === 1 && /FINDING {2}NOT WIRED/.test(r.out) && +keys > 50,
    'exit ' + r.code + '  run: keys measured ' + keys);
  check('the real run names the one line that would fix it',
    /run: node docs\/verification\/run-handoff-gates\.js/.test(r.out) &&
    /\.github\/workflows belongs to the other session/.test(r.out),
    'the remedy line and the reason for not applying it are both printed');
  check('the real run carries a timestamp',
    /measured {2}: \d{4}-\d{2}-\d{2}T/.test(r.out),
    (r.out.match(/measured\s+: \S+/) || ['(absent)'])[0]);
}

for (const d of created) {
  try { fs.rmSync(d, { recursive: true, force: true }); } catch (_) { /* best effort */ }
}

const bad = results.filter(r => !r.ok);
console.log('ci-wiring-check-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length +
  '   fixtures removed: ' + created.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name +
    (r.ok ? '' : '\n         [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);