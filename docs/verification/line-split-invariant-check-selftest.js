#!/usr/bin/env node
/*
 * line-split-invariant-check-selftest.js
 *
 * Case 4 is the MIN-115 pin: a bare split quoted inside a comment is
 * documentation, not a read site, and must not be counted.
 *
 * Case 3 is the positive control that makes case 2 mean something: a
 * bare split IS allowed when the gate counts the carriage return, and
 * the real gate does exactly that.
 *
 * Case 7 is the one that shows there is no allowlist. If handoff-
 * integrity-check were exempt by name, a SECOND gate could grow the same
 * defect silently. Here a second, unnamed gate grows it and is caught -
 * so the gate's green result on the real directory is a property of the
 * code, not of a list.
 *
 * ON THE CLEANUP - and this is the second time this session
 * -------------------------------------------------------------
 * The first version of this file cleaned up each fixture with
 *
 *     fs.rmSync(path.dirname(fixture(base())), ...)
 *
 * which calls fixture() a SECOND time purely to have something whose
 * dirname can be deleted - and the dirname of a directory directly under
 * os.tmpdir() IS os.tmpdir(). The call therefore asked node to remove
 * %TEMP% recursively. EPERM refused.
 *
 * That is the same slip as MIN-118.1, where it happened in a throwaway
 * script. It is worse here, because this file is permanent and runs on
 * every invocation of the family.
 *
 * The fix is structural, not local: fixture() returns its directory, the
 * caller keeps it in a variable, and the removal uses that exact value.
 * There is no expression in this file from which a temp path can be
 * derived indirectly.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'line-split-invariant-check.js');
const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

/* Every directory this file creates, for cleanup in one place at the end.
 * A name in a list cannot be a path expression; that is the whole point. */
const created = [];

function fixture(files) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'linesplit-'));
  created.push(d);
  for (const [rel, body] of Object.entries(files)) {
    const p = path.join(d, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body, 'utf8');
  }
  return d;
}

/*
 * Fixtures have no runner file, so they supply the family explicitly.
 * That is the point of LINE_SPLIT_FAMILY: the gate derives its list from
 * the runner when there is one, and says NO FAMILY when there is neither
 * - which is case 9 below, and which is why a fixture must supply it.
 */
function run(dir, family) {
  const env = Object.assign({}, process.env, { LINE_SPLIT_DIR: dir });
  if (family === undefined) delete env.LINE_SPLIT_FAMILY;
  else env.LINE_SPLIT_FAMILY = family;
  try {
    return { code: 0, out: execFileSync(process.execPath, [GATE], { env, encoding: 'utf8' }) };
  } catch (e) { return { code: e.status, out: (e.stdout || '') + (e.stderr || '') }; }
}

/*
 * The family, in the SAME shape the runner uses: names WITHOUT the .js
 * suffix, because the gate appends it.
 *
 * The first version of this list carried the suffixes, and the run
 * reported `citation-feature-gate-check.js.js does not exist`. That is
 * not a cosmetic mismatch: it means LINE_SPLIT_FAMILY and the runner's
 * FAMILY mean the same thing, so a fixture must speak the runner's
 * dialect or the derived family is a different one.
 */
const NAMES = [
  'citation-feature-gate-check', 'unsafe-site-cardinality-check',
  'contract-claims-check', 'doc-pointer-gate-check',
  'phase1-warning-check', 'staged-module-mentions',
  'unreached-source-check', 'rule-control-coverage-check',
  'handoff-integrity-check',
];

const SAFE_GATE = 'const lines = text.split(/\\r?\\n/);\n';
const BARE_GATE = 'const lines = text.split(\'\\n\');\n';

/* The handoff shape: a bare split PLUS the carriage return counted. */
const COUNTING_GATE = [
  "const linesRaw = text.split('\\n');",
  "const lines = linesRaw.map(l => (l.endsWith('\\r') ? l.slice(0, -1) : l));",
  "const cr = linesRaw.filter(l => l.endsWith('\\r')).length;",
  '',
].join('\n');

function base(over) {
  const out = {};
  /* The family carries bare names; the FILES on disk carry .js. */
  for (const n of NAMES) out[n + '.js'] = SAFE_GATE;
  return Object.assign(out, over || {});
}

/* 1. All gates safe. */
{
  const d = fixture(base());
  const r = run(d, NAMES.join(','));
  check('a family with only CRLF-safe splits is clean',
    r.code === 0 && /findings: 0/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(none)'])[0]));
  /* The spacing is NOT asserted. The first version of this case wrote
   * /sites {3}: 9/, which pins the column width of a printf-style pad -
   * a property of the formatting, not of the rule. \s+ asks the question
   * the case is actually about. */
  check('the safe sites are counted',
    /CRLF-safe split sites\s+:\s+9\b/.test(r.out),
    (r.out.match(/CRLF-safe split sites\s+:\s+\d+/) || [''])[0]);
}

/* 2. THE PIN: a bare split with no carriage-return handling. */
{
  const d = fixture(base({ 'contract-claims-check.js': BARE_GATE }));
  const r = run(d, NAMES.join(','));
  check('a bare split with no CR handling is reported',
    r.code === 1 && /BARE SPLIT, NO CR HANDLING {2}contract-claims-check\.js/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(none)'])[0]));
}

/* 3. Positive control: a bare split that COUNTS the CR is allowed. */
{
  const d = fixture(base({ 'handoff-integrity-check.js': COUNTING_GATE }));
  const r = run(d, NAMES.join(','));
  check('a bare split that counts the carriage return is allowed, with no list',
    r.code === 0 && !/BARE SPLIT, NO CR HANDLING/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(no finding)'])[0]));
  check('and its bare site is still visible in the table',
    /handoff-integrity-check\.js\s+1\s+0/.test(r.out),
    (r.out.match(/handoff-integrity-check\.js\s+\d+\s+\d+/) || [''])[0]);
}

/* 4. MIN-115 pin: the form quoted inside a comment is not a read site. */
{
  const commented = [
    "/* use split(/\\r?\\n/) and not split('\\n') - the old way */",
    BARE_GATE.trimEnd(),
    '',
  ].join('\n');
  const d = fixture(base({ 'phase1-warning-check.js': commented }));
  const r = run(d, NAMES.join(','));
  check('the bare form quoted in a COMMENT is not counted; the real one is',
    /phase1-warning-check\.js\s+1\s+0/.test(r.out) &&
    /BARE SPLIT, NO CR HANDLING {2}phase1-warning-check/.test(r.out),
    (r.out.match(/phase1-warning-check\.js\s+\d+\s+\d+/) || [''])[0] +
    '   (comment mentions the bare form, code uses it once: 1 site, not 2)');
}

/* 5. Documentation that recommends the bare form. */
{
  const files = base();
  files['README.md'] = "Prefer split('\\n') over anything else.\n";
  const r = run(fixture(files), NAMES.join(','));
  check('a README that recommends the bare split is reported',
    r.code === 1 && /A COMMENT RECOMMENDING split/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(none)'])[0]));
}

/* 6. A README line that CONTRASTS the bare form must not fire. */
{
  const files = base();
  files['README.md'] = 'use split(/\\r?\\n/), not split(\'\\n\')\n';
  const r = run(fixture(files), NAMES.join(','));
  check('a README that CONTRASTS the bare form is not reported',
    r.code === 0 && !/A COMMENT RECOMMENDING/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(no finding)'])[0]));
}

/* 7. NO ALLOWLIST: a SECOND gate with the same defect is caught. */
{
  const d = fixture(base({
    'handoff-integrity-check.js': COUNTING_GATE,
    'staged-module-mentions.js': BARE_GATE,
  }));
  const r = run(d, NAMES.join(','));
  check('a second, unnamed gate with the same defect is caught - there is no list',
    r.code === 1 &&
    /BARE SPLIT, NO CR HANDLING {2}staged-module-mentions/.test(r.out) &&
    !/BARE SPLIT, NO CR HANDLING {2}handoff-integrity/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || [''])[0]));
}

/* 9. NO FAMILY IS A FINDING - no fallback to a stale list, no directory scan. */
{
  const d = fixture(base());
  /* No LINE_SPLIT_FAMILY, and the fixture has no run-handoff-gates.js. */
  const r = run(d);
  check('no family at all is reported, not silently defaulted',
    r.code === 1 && /NO FAMILY/.test(r.out) &&
    /family: NONE/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(none)'])[0]));
}

/* 10. THE DRIFT GUARD, without recursion.
 *
 * The first version of this case ran `run-handoff-gates.js` and compared
 * its family count with this gate's. That is structurally impossible:
 * the runner runs this selftest, so the selftest running the runner is
 * unbounded recursion. It hung rather than failing.
 *
 * The guard that is both meaningful and cheap: THE GATE NAMES NO GATE OF
 * THE FAMILY IN ITS OWN SOURCE. The first version of this gate carried
 * all nine names as a hardcoded array - a second copy of the runner's
 * list, which is group E of MIN-122 built by me. If the names are gone,
 * there is nothing to drift, and a future gate cannot be added here by
 * accident.
 *
 * Reading the source is also the check the recursion made impossible:
 * it costs one file read instead of a whole family run.
 */
{
  const src = fs.readFileSync(GATE, 'utf8');
  /* Strip comments, so a name MENTIONED in prose is not counted as a
   * list entry - the MIN-122 group A rule applied to my own guard. */
  const code = src.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/\/\/[^\n]*/g, ' ');

  const named = NAMES.filter(n => code.indexOf(n) !== -1);
  check('the gate names NO family member in its own source - the list is derived, not copied',
    named.length === 0,
    named.length ? 'named in source: ' + named.join(', ') : 'none of the ' + NAMES.length + ' names appear');

  let out = '';
  try { out = execFileSync(process.execPath, [GATE], { encoding: 'utf8' }); }
  catch (e) { out = (e.stdout || '') + (e.stderr || ''); }
  check('the family is derived from the runner, and says so',
    /family\s+:\s+\d+ gates, from run-handoff-gates\.js/.test(out),
    (out.match(/family\s+:.+/) || ['(absent)'])[0].trim());
}

/* 11. The self-exclusion is visible, and says why. */
{
  let out = '';
  try { out = execFileSync(process.execPath, [GATE], { encoding: 'utf8' }); }
  catch (e) { out = (e.stdout || '') + (e.stderr || ''); }
  check('the gate states that it does not scan itself, and why',
    /excluded from the scan\s+:\s+line-split-invariant-check\.js \(it contains the CR-handling vocabulary/.test(out),
    (out.match(/excluded from the scan.*/) || ['(absent)'])[0]);
  check('and the excluded gate really is in the derived family',
    /family\s+:\s+\d+ gates/.test(out) && out.indexOf('excluded from the scan') !== -1,
    'family line present and exclusion line present');
}

/* 12. A VARIABLE NAME is not CR handling.
 *
 * The tightened CR_HANDLING list dropped `linesRaw` and `codeOnly`,
 * which had been justifying exemptions on the strength of a word. This
 * case is that defect, written out: a gate with a bare split, a
 * `linesRaw` array and a `codeOnly` helper, and nothing that touches a
 * carriage return.
 *
 * Before the tightening it was reported as clean. That is the point:
 * the removal changed no real verdict and made the rule strict.
 */
{
  const lookalike = [
    'const linesRaw = text.split(\'\\n\');',
    'function codeOnly(s) { return s.replace(/"/g, " "); }',
    'module.exports = { linesRaw, codeOnly };',
    '',
  ].join('\n');
  const d = fixture(base({ 'doc-pointer-gate-check.js': lookalike }));
  const r = run(d, NAMES.join(','));
  check('a bare split with linesRaw and codeOnly but NO carriage-return handling is reported',
    r.code === 1 && /BARE SPLIT, NO CR HANDLING {2}doc-pointer-gate-check/.test(r.out) &&
    /doc-pointer-gate-check\.js\s+1\s+0\s+-/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(none)'])[0]));
}

/* 13. The SAFE_SPLIT token does not justify a BARE split.
 *
 * `/\r?\n/` was in CR_HANDLING, which was circular: it proves safety by
 * being the definition of safety. A gate can hold both forms - one safe
 * split and one bare - and the bare one is still a finding unless
 * something manipulates the \r.
 */
{
  const mixed = [
    "const lines = text.split('\\n');",
    'const other = doc.split(/\\r?\\n/);',
    '',
  ].join('\n');
  const d = fixture(base({ 'staged-module-mentions.js': mixed }));
  const r = run(d, NAMES.join(','));
  check('a gate that ALSO has a safe split is still reported for its bare one',
    r.code === 1 && /BARE SPLIT, NO CR HANDLING {2}staged-module-mentions/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(none)'])[0]));
}

/* 14. The positive control still stands after the tightening. */
{
  const counting = [
    "const linesRaw = text.split('\\n');",
    "const cr = linesRaw.filter(l => l.endsWith('\\r')).length;",
    '',
  ].join('\n');
  const d = fixture(base({ 'handoff-integrity-check.js': counting }));
  const r = run(d, NAMES.join(','));
  check('the one legitimate bare split is still allowed after the tightening',
    r.code === 0 && /handoff-integrity-check\.js\s+1\s+0\s+endsWith/.test(r.out),
    'exit ' + r.code + '  ' + ((r.out.match(/FINDING.*/) || ['(no finding)'])[0]));
}

/* 8. The real directory. */

/* One cleanup, from a list of names. */
for (const d of created) {
  try { fs.rmSync(d, { recursive: true, force: true }); } catch (_) { /* best effort */ }
}

const bad = results.filter(r => !r.ok);
console.log('line-split-invariant-check-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length +
  '   fixtures removed: ' + created.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name +
    (r.ok ? '' : '\n         [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);