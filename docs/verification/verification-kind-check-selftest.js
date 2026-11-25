#!/usr/bin/env node
/*
 * verification-kind-check-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The gate exists because `threat-citation-check.js` detects all four
 * CITES-IMPL citations and reports every one of them as `ok`. A check
 * that has only ever been seen green is not a check - that is the
 * vacuous-pass failure recorded four times in this pass already.
 *
 * Two of these cases pin defects that happened while writing the gate
 * itself, because both were live errors in this session:
 *
 *   - Reading only the first 40 lines of another gate's output and
 *     concluding there was one CITES-IMPL. There were four.
 *   - Parsing `.with_verification("...")` with a single-line regex,
 *     which missed six citations whose literal wraps onto the next
 *     source line. Case 6 pins that.
 *
 * WHAT IT ASSERTS
 * ---------------
 * Six cases over synthetic trees. Each states what the gate must do,
 * and each has been observed to do it.
 *
 * Exit 0 = every case behaved as declared. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'verification-kind-check.js');
const TMP = path.join(os.tmpdir(), 'milo-verif-kind-fixture');

/* A module with one real test and one plain production function. */
function moduleRs() {
  return [
    'pub fn production_helper(x: &str) -> String {',
    '    x.to_string()',
    '}',
    '',
    'pub fn other_production() -> u8 { 7 }',
    '',
    '#[cfg(test)]',
    'mod tests {',
    '    use super::*;',
    '',
    '    #[test]',
    '    fn a_real_test() {',
    '        assert_eq!(production_helper("x"), "x");',
    '    }',
    '}',
    '',
  ].join('\n');
}

/*
 * `verification` literals WRAP. Six of the real 34 are invisible to a
 * single-line regex; this fixture reproduces that shape on purpose.
 */
function threatRs(verificationBody) {
  return [
    '// Milo - Local-first coding agent.',
    '',
    'pub struct Threat;',
    '',
    'pub fn canonical_threat_model() -> Vec<Threat> {',
    '    vec![Threat]',
    '}',
    '',
    verificationBody,
    '',
    '#[cfg(test)]',
    'mod tests {',
    '    #[test]',
    '    fn placeholder() {}',
    '}',
    '',
  ].join('\n');
}

function build(opts) {
  opts = opts || {};
  if (fs.existsSync(TMP)) fs.rmSync(TMP, { recursive: true, force: true });
  const src = path.join(TMP, 'src');
  fs.mkdirSync(src, { recursive: true });
  fs.writeFileSync(path.join(src, 'widget.rs'), moduleRs());
  fs.writeFileSync(path.join(src, 'threat_model.rs'), threatRs(opts.verification || [
    '        .with_verification("widget::a_real_test")',
  ].join('\n')));
  return src;
}

function run(src) {
  try {
    const out = execFileSync(process.execPath, [GATE], {
      env: Object.assign({}, process.env, { VERIF_KIND_SRC: src }),
      encoding: 'utf8',
    });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

// 1. Baseline: a single, real test citation.
//
//    DECLARED LIST STALE findings are EXPECTED here and are not the
//    subject of this case: the declared list names four real citations
//    that a synthetic tree does not contain, and the gate checks that
//    list in both directions on purpose. What must be absent is a
//    CITES-IMPL or an UNRESOLVED.
{
  const r = run(build());
  check('a plain test citation yields no CITES-IMPL and no UNRESOLVED',
    !/CITES IMPLEMENTATION/.test(r.out) && !/^  FINDING  UNRESOLVED/m.test(r.out) && /TEST\s+1/.test(r.out),
    'exit=' + r.code + '  out=' + JSON.stringify(r.out.slice(0, 200)));
}

// 2. A new CITES-IMPL that is not on the declared list.
{
  const r = run(build({
    verification: '        .with_verification("widget::production_helper; widget::a_real_test")',
  }));
  check('an undeclared CITES-IMPL is a finding',
    r.code === 1 && /CITES IMPLEMENTATION/.test(r.out) && /production_helper/.test(r.out),
    'exit=' + r.code + '  citesImpl=' + (/CITES IMPLEMENTATION/.test(r.out)) +
    '  hasName=' + (/production_helper/.test(r.out)) +
    '  head=' + JSON.stringify(r.out.slice(0, 160)));
}

// 3. A citation that resolves to nothing.
{
  const r = run(build({
    verification: '        .with_verification("widget::no_such_function")',
  }));
  check('an UNRESOLVED citation is a finding',
    r.code === 1 && /UNRESOLVED/.test(r.out), 'exit=' + r.code);
}

// 4. A module that does not exist at all.
{
  const r = run(build({
    verification: '        .with_verification("nosuchmodule::thing")',
  }));
  check('a missing module is UNRESOLVED, not a silent pass',
    r.code === 1 && /UNRESOLVED/.test(r.out), 'exit=' + r.code);
}

/*
 * 5. Multi-line literal. This is the defect that cost six real
 *    citations during the writing of the gate: a single-line regex
 *    reads `.with_verification("` and gives up.
 */
{
  const r = run(build({
    verification: [
      '        .with_verification(',
      '            "widget::other_production; \\',
      '             widget::a_real_test"',
      '        )',
    ].join('\n'),
  }));
  check('a multi-line verification literal is parsed',
    /non-suite citations\s*:\s*2/.test(r.out),
    'expected 2 citations, got: ' +
    ((r.out.match(/non-suite citations\s*:\s*(\d+)/) || [, 'not found'])[1]));
}

// 6. The real repository.
{
  let r;
  try {
    r = { code: 0, out: execFileSync(process.execPath, [GATE], { encoding: 'utf8' }) };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  check('real repository is green', r.code === 0, 'exit=' + r.code);
  const m = r.out.match(/TEST\s+(\d+)[\s\S]*?CITES-IMPL\s+(\d+)[\s\S]*?UNRESOLVED\s+(\d+)/);
  check('real repository counts are 30 TEST / 4 CITES-IMPL / 0 unresolved',
    m && m[1] === '30' && m[2] === '4' && m[3] === '0',
    m ? m[1] + ' / ' + m[2] + ' / ' + m[3] : 'no counts parsed');
  const cited = r.out.match(/CITES-IMPL\s+4\s+([^\n]*)/);
  check('the four CITES-IMPL are the named ones',
    cited && /banned_signal/.test(cited[1]) && /set_no_new_privs/.test(cited[1]),
    cited ? cited[1].slice(0, 90) : 'not found');
}

fs.rmSync(TMP, { recursive: true, force: true });

const bad = results.filter(r => !r.ok);
console.log('verification-kind-check-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);