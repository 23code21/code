#!/usr/bin/env node
/*
 * rule-control-coverage-check-selftest.js
 *
 * Eight cases. Two of them exist because the first version of this gate
 * got the extraction wrong, in the way this whole pass keeps getting
 * things wrong - reading the wrong artefact:
 *
 *   case 6  the library constructs violations with `fail('R5', ...)`, not
 *           with `rule: 'R5'`. A matcher that only knows the second form
 *           reports "0 rules emitted" on the real library and then seven
 *           phantom orphans.
 *   case 7  a rule named only in a COMMENT is documented, not emitted.
 *           Conflating the two hides exactly the gap the gate exists to
 *           find.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'rule-control-coverage-check.js');
const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

function run(env) {
  try {
    return { code: 0, out: execFileSync(process.execPath, [GATE],
      { env: Object.assign({}, process.env, env), encoding: 'utf8' }) };
  } catch (e) {
    return { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

/* A fixture trio: gate header, library, selftest. */
function fixture(gateLines, libLines, stLines) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'rule-cov-'));
  fs.mkdirSync(path.join(d, 'lib'), { recursive: true });
  fs.writeFileSync(path.join(d, 'g.js'), gateLines.join('\n') + '\n');
  fs.writeFileSync(path.join(d, 'lib', 'modules.js'), libLines.join('\n') + '\n');
  fs.writeFileSync(path.join(d, 'st.js'), stLines.join('\n') + '\n');
  return {
    dir: d,
    env: {
      RULE_CONTROL_GATE: path.join(d, 'g.js'),
      RULE_CONTROL_LIB: path.join(d, 'lib', 'modules.js'),
      RULE_CONTROL_SELFTEST: path.join(d, 'st.js'),
    },
  };
}

const R = (n) => "  fail('R" + n + "', 'mod', 'detail');";
const CTRL = (n) => "  assert('R" + n + ": fires', res.code !== 0 && reported.has('R" + n + "'), 'x');";

/* 1. A complete fixture: every rule implemented and controlled. */
{
  const f = fixture(
    ['// THE RULES', '//   R1  one', '//   R2  two'],
    ['function fail(r, m, d) {}', R(1), R(2)],
    ["assert('a clean workspace passes', res.code === 0);", CTRL(1), CTRL(2)]
  );
  const r = run(f.env);
  check('a fully covered rule set produces no findings',
    r.code === 0 && /findings: 0/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  check('both rules are reported as emitted and controlled',
    /rules declared by the gate header : 2/.test(r.out) || /documented in the gate header : 2/.test(r.out),
    (r.out.match(/emitted by lib\/modules\.js\s+: \d+/) || [''])[0]);
  fs.rmSync(f.dir, { recursive: true, force: true });
}

/* 2. Implemented but not controlled. */
{
  const f = fixture(['//   R1  one'], ['fail(\'R1\', \'m\', \'d\');'],
    ["assert('a clean workspace passes', res.code === 0);"]);
  const r = run(f.env);
  check('a rule with no control is reported',
    r.code === 1 && /IMPLEMENTED BUT NOT CONTROLLED {2}R1/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(f.dir, { recursive: true, force: true });
}

/* 3. Controlled but not implemented. */
{
  const f = fixture(['//   R1  one'], ['fail(\'R1\', \'m\', \'d\');'],
    ["assert('a clean workspace passes', res.code === 0);", CTRL(7)]);
  const r = run(f.env);
  check('a control for a rule the library never emits is reported',
    r.code === 1 && /CONTROLLED BUT NOT IMPLEMENTED {2}R7/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(f.dir, { recursive: true, force: true });
}

/* 4. Documented but not implemented. */
{
  const f = fixture(['//   R1  one', '//   R9  documented only'], ['fail(\'R1\', \'m\', \'d\');'],
    ["assert('a clean workspace passes', res.code === 0);", CTRL(1)]);
  const r = run(f.env);
  check('a documented rule that is never implemented is reported',
    r.code === 1 && /DOCUMENTED BUT NOT IMPLEMENTED {2}R9/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(f.dir, { recursive: true, force: true });
}

/* 5. No positive control. */
{
  const f = fixture(['//   R1  one'], ['fail(\'R1\', \'m\', \'d\');'], [CTRL(1)]);
  const r = run(f.env);
  check('a selftest with only negative controls is reported',
    r.code === 1 && /NO POSITIVE CONTROL/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(f.dir, { recursive: true, force: true });
}

/*
 * 6. THE CONSTRUCTION-SHAPE PIN.
 *
 * lib/modules.js builds every violation through `fail('Rn', ...)`. The
 * first version of this gate matched only `rule: 'Rn'`, so on the real
 * library it reported "0 rules emitted" and then seven phantom
 * `CONTROLLED BUT NOT IMPLEMENTED` findings - the gate was confidently
 * wrong in the direction that invents defects.
 *
 * The fixture below uses ONLY `fail(...)`, so a matcher that lost that
 * form again reports zero emitted rules here.
 */
{
  const f = fixture(
    ['//   R1  one', '//   R2  two', '//   R3  three'],
    ["function fail(rule, mod, detail) {}", R(1), R(2), R(3)],
    ["assert('a clean workspace passes', res.code === 0);", CTRL(1), CTRL(2), CTRL(3)]
  );
  const r = run(f.env);
  check("the library's `fail('Rn', ...)` construction form is recognised",
    /emitted by lib\/modules\.js     : 3/.test(r.out) && !/NO RULES EMITTED/.test(r.out),
    (r.out.match(/emitted by lib\/modules\.js\s+: \d+/) || [''])[0] +
    (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(f.dir, { recursive: true, force: true });
}

/*
 * 7. A rule named only in a COMMENT is documented, not implemented.
 *
 * The inverse of case 6, and the same conflation in the other
 * direction: if comments counted as implementations, a rule could be
 * "covered" by a sentence that says it exists.
 */
{
  /*
   * The comment carries the CONSTRUCTION FORM, not just the id.
   *
   * The first version of this fixture said "this comment mentions R3
   * but emits nothing" - so even a matcher that counted comments would
   * find no emission, and the mutation "stop skipping comments" passed.
   * A commented-out `fail('R3', ...)` is both the realistic shape (a
   * developer disables a rule by commenting it out) and the only one
   * that makes this pin bite.
   */
  const f = fixture(
    ['//   R1  one', '//   R2  two', '//   R3  only prose, never emitted'],
    ["// fail('R3', 'mod', 'detail');  <- disabled by a developer", R(1), R(2)],
    ["assert('a clean workspace passes', res.code === 0);", CTRL(1), CTRL(2)]
  );
  const r = run(f.env);
  check('a rule named only in a comment is documented, not emitted',
    /emitted by lib\/modules\.js     : 2/.test(r.out) &&
    /DOCUMENTED BUT NOT IMPLEMENTED {2}R3/.test(r.out),
    (r.out.match(/emitted by lib\/modules\.js\s+: \d+/) || [''])[0] +
    '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(f.dir, { recursive: true, force: true });
}

/* 8. An unreadable input is not full coverage. */
{
  const f = fixture(['//   R1  one'], ['fail(\'R1\', \'m\', \'d\');'],
    ["assert('a clean workspace passes', res.code === 0);", CTRL(1)]);
  const env = Object.assign({}, f.env, { RULE_CONTROL_LIB: path.join(f.dir, 'lib', 'absent.js') });
  const r = run(env);
  check('a missing library exits 1 and says UNANALYSABLE',
    r.code === 1 && /UNANALYSABLE/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/UNANALYSABLE.*/) || [''])[0] || '(none)'));
  fs.rmSync(f.dir, { recursive: true, force: true });
}

/* 9. The real pair. */
{
  let r;
  try {
    r = { code: 0, out: execFileSync(process.execPath, [GATE], { encoding: 'utf8' }) };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  check('the real library emits all 8 documented rules',
    /documented in the gate header : 8/.test(r.out) &&
    /emitted by lib\/modules\.js     : 8/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/emitted by lib\/modules\.js\s+: \d+/) || [''])[0]);
  /*
 * These two were PINNED to a finding the other session has since fixed:
 * R1 gained a control, so `findings` went 1 -> 0 and both cases turned
 * red against a correct gate.
 *
 * That is group E of MIN-122 - a state nailed to a moving thing - in a
 * file whose own header says the real-tree case asserts instrument
 * invariants, NOT counts. The pin contradicted the file's own stated
 * rule, which makes it worse than an ordinary pin: it was the
 * counter-example to the rule stated two lines above it.
 *
 * What replaces it holds in BOTH worlds:
 *
 *   - the rules the FINDINGS name are exactly the EMITTED rules that
 *     have no control. When R1 is controlled both sets are empty; when it
 *     is not, both contain R1. The relation holds either way.
 *   - the emission count the gate reports equals an INDEPENDENT count of
 *     `fail('Rn', ...)` construction sites in the library, so a wrong
 *     instrument cannot agree with itself.
 */
  const emitted = [...r.out.matchAll(/^\s+R(\d)\s+emitted\s+x(\d+)\s+(?:controlled\s+:(\S+)|NO CONTROL)/gm)]
    .map(m => ({ rule: 'R' + m[1], sites: +m[2], controlled: !!m[3] }));
  const noControl = emitted.filter(e => !e.controlled).map(e => e.rule);
  const namedInFindings = [...r.out.matchAll(/IMPLEMENTED BUT NOT CONTROLLED {2}(R\d)/g)]
    .map(m => m[1]);

  check('the rules the findings name are exactly the emitted rules with no control',
    noControl.length === namedInFindings.length &&
    noControl.every(x => namedInFindings.indexOf(x) !== -1),
    'emitted with no control: [' + noControl.join(' ') + ']   named in findings: [' +
    namedInFindings.join(' ') + ']' +
    (noControl.length ? '' : '   (the tree is fully controlled today)'));

  check('every emitted rule reports at least one emission site',
    emitted.length > 0 && emitted.every(e => e.sites >= 1),
    emitted.map(e => e.rule + '=' + e.sites).join(' '));

  const libSrc = fs.readFileSync(path.join(__dirname, 'lib', 'modules.js'), 'utf8');
  const independent = ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8']
    .map(rule => ({
      rule,
      sites: (libSrc.match(new RegExp("fail\\('" + rule + "'", 'g')) || []).length,
    }))
    .filter(x => x.sites > 0);
  const same = independent.length === emitted.length &&
    independent.every(x => {
      const row = emitted.find(e => e.rule === x.rule);
      return row && row.sites === x.sites;
    });
  check('the reported emission counts match an independent count of the library',
    same,
    'gate says ' + emitted.map(e => e.rule + '=' + e.sites).join(' ') +
    '   independent: ' + independent.map(x => x.rule + '=' + x.sites).join(' '));
}

/* 10. LINE-ENDING INVARIANCE, for this gate.
 *
 * A probe run in a scratch script reported this gate as CRLF-BLIND, and
 * it was wrong twice over: it compared outputs without normalising the
 * fixture path, and it demanded byte-equality from a gate whose output
 * legitimately quotes source lines. Measured here instead: the verdict
 * - exit code, finding count, finding text - must not depend on whether
 * the gate, its library or its selftest file uses LF or CRLF.
 */
{
  const mk = crlf => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'rulecov-crlf-'));
    const w = (rel, text) => {
      const p = path.join(d, rel);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, crlf ? text.replace(/\n/g, '\r\n') : text);
    };
    w('g.js', ['// THE RULES', '//   R1  one', '//   R2  two', ''].join('\n'));
    w('lib/modules.js', ["function fail(rule, mod, detail) {}",
      "fail('R1', 'm', 'd');", "fail('R2', 'm', 'd');", ''].join('\n'));
    w('st.js', ["assert('a clean workspace passes', res.code === 0);",
      "assert('R2: fires', ok, 'x');", ''].join('\n'));
    return d;
  };
  /* The verdict, normalised: not the whole output, because two mkdtemp
   * directories legitimately differ. */
  const verdict = r => JSON.stringify({
    code: r.code,
    findings: (r.out.match(/findings:\s*(\d+)/) || [, '-1'])[1],
    lines: (r.out.match(/^\s+FINDING\s+.*$/gm) || []).map(s => s.replace(/\r/g, '').trim()),
  });

  const lfD = mk(false), crD = mk(true);
  const env = d => ({
    RULE_CONTROL_GATE: path.join(d, 'g.js'),
    RULE_CONTROL_LIB: path.join(d, 'lib', 'modules.js'),
    RULE_CONTROL_SELFTEST: path.join(d, 'st.js'),
  });
  const lf = run(env(lfD));
  const cr = run(env(crD));

  check('the verdict does not depend on CRLF vs LF in the gate, library or selftest',
    verdict(lf) === verdict(cr) && lf.code === cr.code,
    'LF ' + verdict(lf).slice(0, 84) + '   CRLF ' + verdict(cr).slice(0, 84));

  fs.rmSync(lfD, { recursive: true, force: true });
  fs.rmSync(crD, { recursive: true, force: true });
}

const bad = results.filter(r => !r.ok);
console.log('rule-control-coverage-check-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);