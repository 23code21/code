#!/usr/bin/env node
/*
 * unreached-source-check-selftest.js
 *
 * Six cases. Each asserts OUTPUT SHAPE, not just an exit code, and each
 * case that can be provoked has a mutation behind it - the four error
 * classes listed in the gate's header were all found by this kind of
 * disagreement, not by reading the output and liking it.
 *
 *   1. a fully wired crate -> no findings
 *   2. an unreached TREE -> UNREACHED TREE, naming the files
 *   3. an unreached FILE in a reached directory -> UNREACHED FILE
 *   4. a `mod` inside a STRING LITERAL must not count   <- the pin for
 *      the multi-line-string defect that produced five phantom
 *      "declared but missing" modules on the real tree
 *   5. lib.rs children resolve as DIRECTORY modules       <- the pin for
 *      the defect that made 149 top-level files look orphaned
 *   6. the real tree: the instrument's invariants hold on real input -
 *      no phantom declarations, self-consistent arithmetic, a timestamp,
 *      and one finding per classified group. The COUNTS are printed but
 *      not asserted: a concurrent session was wiring and unwiring studio
 *      modules while this file was written, and a pinned count would
 *      have gone red within the hour. That is MIN-108.5 again.
 */
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'unreached-source-check.js');
const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

/*
 * A synthetic crate. `files` maps a path under src/ to its content.
 * `cargo` is the manifest text; the default wires an [[example]].
 */
function makeCrate(dir, files, cargo) {
  for (const [rel, body] of Object.entries(files)) {
    const p = path.join(dir, 'src', rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
  fs.writeFileSync(path.join(dir, 'Cargo.toml'), cargo === undefined
    ? '[package]\nname = "fixture"\nversion = "0.0.0"\n'
    : cargo);
}

function runGate(crateDir) {
  try {
    const out = execFileSync(process.execPath, [GATE], {
      env: Object.assign({}, process.env, {
        UNREACHED_CRATE: crateDir,
        UNREACHED_SRC: path.join(crateDir, 'src'),
      }),
      encoding: 'utf8',
    });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

function fixture(name, files, cargo) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'unreached-' + name + '-'));
  makeCrate(d, files, cargo);
  return d;
}

/* 1. Everything wired. */
{
  const d = fixture('wired', {
    'lib.rs': 'pub mod alpha;\npub mod beta;\n',
    'alpha.rs': 'pub fn a() {}\n',
    'beta.rs': 'mod inner;\npub fn b() {}\n',
    'beta/inner.rs': 'pub fn inner() {}\n',
  });
  const r = runGate(d);
  check('a fully wired crate has no findings', r.code === 0 && /findings: 0/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  check('a fully wired crate reports every file reached',
    /\.rs files under src\/            : 4/.test(r.out) && /NOT reached\s+: 0/.test(r.out),
    (r.out.match(/\.rs files under src\/\s+: (\d+)/) || [, '?'])[1] + ' files, '
    + (r.out.match(/NOT reached\s+: (\d+)/) || [, '?'])[1] + ' unreached');
  fs.rmSync(d, { recursive: true, force: true });
}

/* 2. An unreached TREE: ghost/mod.rs exists, nothing declares it. */
{
  const d = fixture('tree', {
    'lib.rs': 'pub mod live;\n',
    'live.rs': 'pub fn live() {}\n',
    'ghost/mod.rs': 'mod part;\n',
    'ghost/part.rs': 'pub fn part() {}\n',
  });
  const r = runGate(d);
  check('an unreached TREE is reported as UNREACHED TREE',
    r.code === 1 && /UNREACHED TREE {2}ghost/.test(r.out), 'exit=' + r.code);
  check('the TREE finding names the files under it and their line count',
    /ghost\/mod\.rs exists but nothing reaches it/.test(r.out) &&
    /part\.rs/.test(r.out) && /never compiled \(\d+ lines\)/.test(r.out),
    (r.out.match(/UNREACHED TREE.*/) || [''])[0]);
  fs.rmSync(d, { recursive: true, force: true });
}

/* 3. An unreached FILE inside a REACHED directory. */
{
  const d = fixture('file', {
    'lib.rs': 'pub mod live;\n',
    'live/mod.rs': 'mod kept;\n',
    'live/kept.rs': 'pub fn kept() {}\n',
    'live/loose.rs': 'pub fn loose() {}\n',
  });
  const r = runGate(d);
  check('an undeclared file in a reached directory is UNREACHED FILE, not a TREE',
    r.code === 1 && /UNREACHED FILE {2}live\/ is a reached module/.test(r.out) &&
    /loose\.rs/.test(r.out) && !/UNREACHED TREE/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  fs.rmSync(d, { recursive: true, force: true });
}

/*
 * 4. THE MULTI-LINE-STRING PIN.
 *
 * The real defect: module_registry/tests.rs:277 opens a string with a
 * trailing backslash and then writes five `pub mod` lines as test data.
 * A line-at-a-time literal strip read each of them as a declaration and
 * reported five modules "declared but missing" - a compile error that
 * does not exist. The fix blanks literals across the whole file.
 *
 * Three shapes, because the defect had three forms:
 *   a) multi-line string (the real one)
 *   b) raw string r#"..."#
 *   c) single-line string
 * Each must be ignored, and a REAL declaration on a neighbouring line
 * must still be found - otherwise the fix would be "ignore everything".
 */
{
  const d = fixture('literal', {
    'lib.rs': [
      'pub mod alpha;',
      'pub mod beta;',
      'fn t() {',
      '    let src = "\\',
      'pub mod phantom_a;',
      '#[cfg(feature = \\"mod-phantom_b\\")]',
      'pub mod phantom_b;',
      'mod inline_mod { }',
      '";',
      '    let r = r#"',
      'pub mod phantom_c;',
      '"#;',
      '    let s = "pub mod phantom_d;";',
      '    let _ = (src, r, s);',
      '}',
      'pub mod gamma;',
    ].join('\n'),
    'alpha.rs': 'pub fn a() {}\n',
    'beta.rs': 'pub fn b() {}\n',
    'gamma.rs': 'pub fn g() {}\n',
  });
  const r = runGate(d);
  check('a `mod` inside a string literal is NOT a declaration',
    !/DECLARED BUT MISSING/.test(r.out) && !/phantom_[a-d]/.test(r.out),
    'exit=' + r.code + '  ' + ((r.out.match(/FINDING.*/) || [''])[0] || '(no finding)'));
  check('the REAL declarations beside the literals are still found',
    /findings: 0/.test(r.out) && /\.rs files under src\/            : 4/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/\.rs files under src\/\s+: (\d+)/) || [, '?'])[1] + ' files');
  fs.rmSync(d, { recursive: true, force: true });
}

/*
 * 5. THE DIRECTORY-MODULE PIN.
 *
 * `mod alpha;` inside lib.rs resolves to src/alpha.rs, NOT
 * src/lib/alpha.rs. Getting this backwards made 149 top-level files -
 * agent.rs, audit.rs, authorized_executor.rs among them - look orphaned
 * in the script that preceded this gate.
 *
 * The fixture puts the child at src/alpha.rs and asserts it is
 * reached; a `src/lib/alpha.rs` decoy asserts the two are not confused.
 */
{
  const d = fixture('dirmod', {
    'lib.rs': 'pub mod alpha;\n',
    'alpha.rs': 'mod inner;\n',
    'alpha/inner.rs': 'pub fn inner() {}\n',
    'lib/alpha.rs': 'pub fn decoy() {}\n',
  });
  const r = runGate(d);
  /*
   * The decoy is NOT a neutral artefact: `src/lib/alpha.rs` is a real
   * unreached file, because nothing declares `mod lib;`. My first
   * version of this case asserted `findings: 0` and failed - the gate
   * was right and the fixture was wrong.
   *
   * So the case now asserts BOTH halves, which is what makes it a test
   * of the rule rather than of the decoy:
   *   - src/alpha.rs and src/alpha/inner.rs are REACHED, which is the
   *     directory-module rule (they would be unreachable if children of
   *     lib.rs were looked up under lib/);
   *   - src/lib/alpha.rs is REPORTED, which shows it was not silently
   *     accepted as if it were the one lib.rs meant.
   */
  check('lib.rs children resolve as directory modules (src/alpha.rs, not src/lib/alpha.rs)',
    /\.rs files under src\/            : 4/.test(r.out) &&
    /NOT reached\s+: 1/.test(r.out) &&
    /UNREACHED TREE {2}lib\/ has no mod\.rs/.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/FINDING.*/) || [''])[0]);
  check('the decoy under lib/ is reported, not quietly accepted',
    r.code === 1 && /alpha\.rs/.test(r.out), 'exit=' + r.code);
  fs.rmSync(d, { recursive: true, force: true });
}

/*
 * 6. The real tree.
 *
 * This case USED to assert `trees === 4 && filesF === 3`, and went red
 * within the hour - a concurrent session wired `mod milo_studios;` into
 * lib.rs while unwiring `mod autofilm;` and `mod milo_studio;`, and the
 * count moved to 5 and 2.
 *
 * That is MIN-108.5 again, in a new disguise. There the pin was an
 * absolute literal (46); here it is relational, which felt clever, but
 * `4` and `3` are just as pinned as `46`. The lesson is not "use a
 * relation instead of a literal". The lesson is that a count pinned to
 * a tree somebody else is editing is wrong regardless of how it is
 * written.
 *
 * So this case now asserts properties of the INSTRUMENT on real input,
 * which survive the tree changing:
 *   - no phantom declarations (literal stripping works at scale)
 *   - the arithmetic is self-consistent (files == reached + unreached)
 *   - the finding count matches the classified group count
 *   - a timestamp is printed, so any number can be dated
 * Cases 1-5 pin the classification logic on fixtures.
 */
{
  let r;
  try {
    r = { code: 0, out: execFileSync(process.execPath, [GATE], { encoding: 'utf8' }) };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  /* Parse the integer that follows a LITERAL prefix on some output line.
   * The prefix is a plain string, not a regex - an earlier version took
   * a pre-escaped pattern and then escaped it again, so `.rs files`
   * never matched and the check reported files=-1 against a gate that
   * had printed 234. */
  const n = prefix => {
    for (const line of r.out.split('\n')) {
      const i = line.indexOf(prefix);
      if (i === -1) continue;
      const m = line.slice(i + prefix.length).match(/\d+/);
      if (m) return parseInt(m[0], 10);
    }
    return -1;
  };
  const files = n('.rs files under src/');
  const reached = n('reached transitively from roots');
  const unreached = n('NOT reached');
  check('the real tree: reached + unreached equals the file count',
    files > 0 && reached >= 0 && unreached >= 0 && reached + unreached === files - 1,
    'files=' + files + '  reached=' + reached + '  unreached=' + unreached
    + '  (lib.rs is excluded from the unreached set)');

  check('the real tree reports NO phantom declarations',
    !/DECLARED BUT MISSING/.test(r.out),
    (r.out.match(/DECLARED BUT MISSING.*/) || ['(none)'])[0]);

  check('the real tree carries a measurement timestamp',
    /measured at \d{4}-\d{2}-\d{2}T/.test(r.out),
    (r.out.match(/measured at \S+/) || ['(absent)'])[0]);

  /* Count the classified groups the way the gate prints them: one line
   * per group, indented two spaces, under a section header. */
  const groups = (r.out.match(/^ {2}\S.*?\d+ files, \d+ lines(?:$|: )/gm) || []).length;
  const phantoms = (r.out.match(/FINDING {2}DECLARED BUT MISSING/g) || []).length;
  const findings = (r.out.match(/^ {2}FINDING {2}/gm) || []).length;

  /*
   * This case asserted `findings === groups + phantoms`, which is the
   * same shape as the pin MIN-126 removed: it assumes every group is
   * also a finding.
   *
   * It stopped being true because the gate gained a legitimate case: a
   * group whose files all carry the VESTIGIAL-BINARY NOTE is REPORTED in
   * the table and produces NO finding, because a retired file is a
   * documented decision and a gate that fails on decisions rather than
   * defects has an exit code that stops meaning anything.
   *
   * So equality is the wrong shape. What is invariant in both worlds:
   *
   *   - no group is over-reported: findings never exceed groups + phantoms
   *   - every finding names a group: there are no extras
   *
   * The second half is the valuable one and is the half that was already
   * there, in the words "and no extras". It is now the whole assertion.
   */
  check('findings never outnumber the classified groups, and there are no extras',
    groups > 0 && findings <= groups + phantoms,
    'groups=' + groups + '  phantoms=' + phantoms + '  findings=' + findings +
    '   (a group whose files are all RETIRED is reported and produces no finding by design)');
  check('the real tree reports the current unreached total (printed, not pinned)',
    unreached >= 0,
    'unreached now: ' + unreached + '   (deliberately not asserted against a literal - '
    + 'the tree is being edited concurrently)');
}

/*
 * 7. LINE-ENDING INVARIANCE.
 *
 * MIN-110 measured a regex reading 1 of 125 `run:` keys because in
 * JavaScript `.` does not match a LineTerminator, and MIN-116 found a
 * gate of my own that yielded ZERO blocks on a CRLF document - a clean
 * bill of health from an instrument that read nothing.
 *
 * So this property is asserted here, by RUNNING the gate twice on the
 * same fixture, once LF and once CRLF, and comparing the outputs. A
 * static check cannot settle it: the audit that tried flagged all nine
 * gates and was wrong about this one, then flagged none and was wrong
 * about that.
 *
 * The fixture must contain a FINDING. An earlier version of this probe
 * declared every module it created, so both runs reported 0 - which a
 * gate that read nothing would also do.
 */
{
  const mk = crlf => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'unreached-crlf-'));
    const body = 'pub mod alpha;\n';
    const w = (rel, text) => {
      const p = path.join(d, 'src', rel);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, crlf ? text.replace(/\n/g, '\r\n') : text);
    };
    w('lib.rs', body);
    w('alpha.rs', 'pub fn a() {}\n');
    /* nothing declares ghost/, so it is an UNREACHED TREE: one finding */
    w('ghost/mod.rs', 'mod part;\n');
    w('ghost/part.rs', 'pub fn part() {}\n');
    fs.writeFileSync(path.join(d, 'Cargo.toml'), '[package]\nname="p"\nversion="0.0.0"\n');
    return d;
  };

  const lfDir = mk(false);
  const crlfDir = mk(true);
  const strip = s => s.split('\n').filter(l => !/measured at /.test(l)).join('\n');
  const lf = runGate(lfDir);
  const cr = runGate(crlfDir);

  const lfN = (lf.out.match(/findings:\s*(\d+)/) || [, '-1'])[1];
  const crN = (cr.out.match(/findings:\s*(\d+)/) || [, '-1'])[1];

  check('the same fixture gives the same findings with CRLF line endings',
    lfN === '1' && crN === '1' && lf.code === cr.code,
    'LF: exit ' + lf.code + ' findings ' + lfN + '   CRLF: exit ' + cr.code + ' findings ' + crN);

  check('the CRLF and LF runs produce byte-identical output (timestamp excluded)',
    strip(lf.out) === strip(cr.out),
    'byte sizes LF ' + strip(lf.out).length + '  CRLF ' + strip(cr.out).length);

  fs.rmSync(lfDir, { recursive: true, force: true });
  fs.rmSync(crlfDir, { recursive: true, force: true });
}

const bad = results.filter(r => !r.ok);
console.log('unreached-source-check-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);