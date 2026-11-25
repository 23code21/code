#!/usr/bin/env node
/*
 * run-handoff-gates-selftest.js
 *
 * The runner's own logic is thin - spawn each family member, collect
 * exit codes, exit 1 if any is non-zero - and that thinness is exactly
 * where a runner can be wrong in the dangerous direction: a runner that
 * reports green whatever the gates say.
 *
 * So the assertions are on the aggregation, not on any gate's subject
 * matter:
 *
 *   1. all-green family            -> exit 0
 *   2. one failing GATE            -> exit 1, named
 *   3. one failing SELFTEST        -> exit 1, named
 *   4. a missing gate              -> exit 1 (not silently skipped)
 *   5. a missing SELFTEST          -> exit 1 (a gate with no control
 *                                     is a gate whose green means
 *                                     nothing)
 *   6. exit code is max-of-children, not "first failure" or "last"
 *   7. the real family has 7 members and each has a selftest on disk
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const RUNNER = path.resolve(__dirname, 'run-handoff-gates.js');
const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

function run(dir, family) {
  try {
    const out = execFileSync(process.execPath, [RUNNER], {
      env: Object.assign({}, process.env, {
        HANDOFF_GATES_DIR: dir,
        HANDOFF_GATES_FAMILY: family.join(','),
      }),
      encoding: 'utf8',
    });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

/* A fixture directory of trivially predictable scripts. */
function fixture(scripts) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'handoff-runner-'));
  for (const [name, code] of Object.entries(scripts)) {
    fs.writeFileSync(path.join(d, name + '.js'),
      '#!/usr/bin/env node\nconsole.log("findings: 0");\nprocess.exit(' + code + ');\n');
  }
  return d;
}

const GREEN = { 'green-gate': 0, 'green-gate-selftest': 0 };

/* 1 */
{
  const d = fixture(GREEN);
  const r = run(d, ['green-gate']);
  check('an all-green family exits 0', r.code === 0 && /failed\s+: 0/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/failed\s+: \d+/) || [''])[0]);
  fs.rmSync(d, { recursive: true, force: true });
}

/* 2 */
{
  const d = fixture(Object.assign({}, GREEN, { 'red-gate': 1, 'red-gate-selftest': 0 }));
  const r = run(d, ['green-gate', 'red-gate']);
  check('a failing GATE makes the runner exit 1 and is named',
    r.code === 1 && /red-gate\.js/.test(r.out) && /failed\s+: 1/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/failed\s+: \d+/) || [''])[0]);
  fs.rmSync(d, { recursive: true, force: true });
}

/* 3 */
{
  const d = fixture(Object.assign({}, GREEN, { 'quiet-gate': 0, 'quiet-gate-selftest': 1 }));
  const r = run(d, ['quiet-gate']);
  check('a failing SELFTEST makes the runner exit 1 and is named',
    r.code === 1 && /quiet-gate-selftest\.js/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/failed\s+: \d+/) || [''])[0]);
  fs.rmSync(d, { recursive: true, force: true });
}

/*
 * 4 and 5. A missing script must NOT be skipped.
 *
 * The dangerous shape is a runner that treats "cannot find" as "not
 * applicable" - then deleting a gate, or a typo in the FAMILY list,
 * silently removes coverage. The runner reports it as code 127.
 */
{
  const d = fixture(GREEN);
  const r = run(d, ['green-gate', 'absent-gate']);
  check('a MISSING gate is a failure, not a skip',
    r.code === 1 && /absent-gate/.test(r.out) && /MISSING/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/absent-gate.*/) || [''])[0] || '(not reported)'));
  fs.rmSync(d, { recursive: true, force: true });
}
{
  /* Only the gate exists; its selftest does not. An earlier version of
   * this case reused GREEN, which contains BOTH files - so it asserted
   * a missing selftest against a fixture that had one, and passed for
   * the wrong reason. */
  const d = fixture({ 'lonely-gate': 0 });
  const r = run(d, ['lonely-gate']);
  check('a MISSING selftest is a failure, not a skip',
    r.code === 1 && /lonely-gate-selftest\.js/.test(r.out) && /MISSING/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/lonely-gate-selftest.*/) || [''])[0] || '(not reported)'));
  fs.rmSync(d, { recursive: true, force: true });
}

/*
 * 6. Aggregation is over ALL members, not just the first.
 *
 * This case was written wrong and passed for the wrong reason. It
 * asserted `/c-gate\.js/` appears in the output - but the runner prints
 * EVERY script in a table before it prints the failures, so the string
 * is always there whether or not c-gate was reported as failing. The
 * mutation "count only the first failing member" therefore went
 * undetected: the test was green on a broken runner.
 *
 * So the assertion is now scoped to the FAILURE SECTION - the lines
 * between `failed      : N` and the blank line after it - which is the
 * only place a member is declared failed.
 */
{
  const d = fixture({ 'a-gate': 0, 'a-gate-selftest': 0, 'b-gate': 1, 'b-gate-selftest': 0, 'c-gate': 2, 'c-gate-selftest': 0 });
  const r = run(d, ['a-gate', 'b-gate', 'c-gate']);

  const lines = r.out.split('\n');
  const at = lines.findIndex(l => /^\s*failed\s+:/.test(l));
  const declared = at === -1 ? -1 : parseInt((lines[at].match(/:\s*(\d+)/) || [, '-1'])[1], 10);
  /*
   * The named failures now carry their kind in the SECTION HEADER, not
   * in the row:
   *
   *     red GATES - findings about the code, currently unfixed:
   *       b-gate.js  exit 1
   *       c-gate.js  exit 1
   *
   * So the assertion is scoped to that section - the only place a member
   * is named as failing - and takes the second token as the name.
   */
  const gateAt = lines.findIndex(l => /red GATES/.test(l));
  const selAt = lines.findIndex(l => /red SELFTESTS/.test(l));
  const end = Math.min(...[selAt, lines.length].filter(v => v > gateAt));
  const section = gateAt === -1 ? []
    : lines.slice(gateAt, end).map(l => /^\s{4}(\S+\.js)\s+exit\s+\d+/.exec(l)).filter(Boolean).map(m => m[1]);

  check('every failing member is reported, not only the first',
    r.code === 1 && declared === 2 && section.length === 2 &&
    section.includes('b-gate.js') && section.includes('c-gate.js'),
    'exit=' + r.code + '  failed=' + declared + '  named: ' + section.join(', '));
  fs.rmSync(d, { recursive: true, force: true });
}

/* 7. The real family. */
{
  let r;
  try {
    r = { code: 0, out: execFileSync(process.execPath, [RUNNER], { encoding: 'utf8' }) };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  check('the real family is non-empty and every gate has a selftest beside it',
    /family: \d+ gates \+ \d+ selftests/.test(r.out) && !/MISSING/.test(r.out),
    (r.out.match(/family: .*/) || [''])[0] + '  ' + (r.out.match(/MISSING.*/) || ['(no missing script)'])[0]);

  /*
   * Self-consistency, not a pinned count.
   *
   * This case asserted "7 gates" and "14 scripts run" and went red the
   * moment a gate was added to the family - the third time this pass a
   * test broke on ordinary growth rather than on a defect. Both numbers
   * are DERIVED: scripts = 2 x family, and the table must have that many
   * rows. Those hold whatever the family size is.
   */
  const fam = parseInt((r.out.match(/family: (\d+) gates/) || [, '-1'])[1], 10);
  const scripts = parseInt((r.out.match(/scripts run : (\d+)/) || [, '-1'])[1], 10);
  const rows = (r.out.match(/^ {2}(?:gate|selftest)\s+\d+/gm) || []).length;
  check('the runner reports 2 scripts per gate, and a table row for each',
    fam > 0 && scripts === fam * 2 && rows === fam * 2,
    'family=' + fam + '  scripts run=' + scripts + '  table rows=' + rows);

  check('the real family is red today, because two gates have true findings',
    r.code === 1 && /unreached-source-check\.js/.test(r.out),
    'exit=' + r.code + '  (a green runner here would mean the gates stopped finding)');
}

const bad = results.filter(r => !r.ok);
console.log('run-handoff-gates-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);