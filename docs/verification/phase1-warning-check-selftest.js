#!/usr/bin/env node
/*
 * phase1-warning-check-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The gate is green on the real tree with 5 of 5 gated stages warning.
 * That is exactly the situation MIN-84 called decoration: a result that
 * has never been anything else proves nothing about the thing that
 * produced it.
 *
 * WHAT IT PROVES
 * --------------
 * Six cases against a synthetic crates/core tree:
 *
 *   1. real tree: 8 stages, 5 gated, all warning, 0 findings
 *   2. a gated stage whose warning is REMOVED is a finding
 *   3. the warning must be in that stage's OWN body - moving it to the
 *      next stage does not satisfy it  (the "borrowed warning" case)
 *   4. an always-compiled stage needs no warning and is not a finding
 *   5. a stage missing from STAGE_MODULE is a finding, not a silent pass
 *   6. a missing manifest is UNANALYSABLE, not exit 0
 *
 * Case 3 is the one that matters most. A body-scan bounded by "the next
 * top-level fn" can leak: without the bound, or with a bound that runs to
 * the end of the file, every stage would see the last stage's warning and
 * report 5 of 5 forever. That is a gate that cannot fail while looking
 * perfect.
 *
 * Exit 0 = all cases behaved as specified. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const GATE = path.join(__dirname, 'phase1-warning-check.js');
const results = [];

/*
 * A fixture manifest needs a section header AFTER `[features]`: the gate
 * ends the features block at the next `[...]` line.
 */
function makeFixture(dir, o) {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });
  /* `crlf` writes the same bytes with CRLF endings. Every pattern this
   * gate uses is unanchored (`pub mod X;`, `#[cfg(feature = ...)]`,
   * `mod tests {`), so the expectation is that the verdict does not
   * change - which is exactly what MIN-118 refused to assume. */
  const nl = o.crlf ? '\r\n' : '\n';
  const end = s => (o.crlf ? s.replace(/\n/g, '\r\n') : s);
  const features = o.features.map(f => '  ' + f + ' = []').join('\n');
  const defaultLine = o.defaultFeatures === null
    ? ''
    : '  default = [' + o.defaultFeatures.map(f => '"' + f + '"').join(', ') + ']\n';
  fs.writeFileSync(path.join(dir, 'Cargo.toml'), end(
    '[package]\nname = "fixture"\nversion = "0.0.0"\n\n' +
    '[features]\n' + defaultLine + features + '\n' +
    '[profile.dev]\nopt-level = 0\n'), 'utf8');
  fs.writeFileSync(path.join(dir, 'src', 'lib.rs'), end(o.lib), 'utf8');
  fs.writeFileSync(path.join(dir, 'src', 'phase1_proof.rs'), end(o.proof), 'utf8');
  void nl;
}

function runGate(coreDir) {
  const r = spawnSync(process.execPath, [GATE], {
    env: Object.assign({}, process.env, { PHASE1_CORE: coreDir }),
    encoding: 'utf8'
  });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

function stage(name, warn) {
  return 'pub fn ' + name + '() {\n' +
    (warn ? '    r.push_warning("boundary-shape probe only".to_string());\n' : '') +
    '    let x = 1;\n    x\n}\n\n';
}

function proofOf(stages, tail) {
  return 'pub struct R;\nimpl R { pub fn push_warning(&self, _s: String) {} }\n\n' +
    stages + (tail || '') + '#[cfg(test)]\nmod tests {\n}\n';
}

function runCase(name, fn) {
  let tmp;
  try {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'p1warn-'));
    const v = fn(tmp);
    results.push({ name, ok: v.ok, detail: v.detail });
  } catch (e) {
    results.push({ name, ok: false, detail: 'threw: ' + e.message });
  } finally {
    if (tmp) { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {} }
  }
}

/* `escape_suite` is the one stage name -> module name that cannot be
 * inferred; the gate declares it, so the fixture uses it too. */
const LIB_TWO = '#[cfg(feature = "mod-escape_suite")]\npub mod escape_suite;\npub mod kill_switch;\n';
const OPTS = { features: ['mod-escape_suite'], defaultFeatures: null };

/* ------------------------------------------------------------------ */

runCase('1. real tree: 8 stages, 5 gated, all warn, 0 findings', () => {
  const r = runGate(path.resolve(__dirname, '..', '..', 'crates', 'core'));
  const quiet = r.code === 0 && /findings: 0/.test(r.out);
  const five = /stages for a gated module    : 5/.test(r.out);
  const allWarn = /of those, warning present    : 5/.test(r.out);
  return {
    ok: quiet && five && allWarn,
    detail: 'exit ' + r.code + '; findings 0: ' + quiet + '; 5 gated: ' + five +
            '; 5 warn: ' + allWarn
  };
});

/* ------------------------------------------------------------------ */

runCase('2. removing a gated stage\'s warning is a finding', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p1warn-r'));
  try {
    /* Baseline: warn present -> quiet. */
    makeFixture(tmpDir, {
      features: OPTS.features, defaultFeatures: OPTS.defaultFeatures, lib: LIB_TWO,
      proof: proofOf(stage('suite_escape', true) + stage('suite_kill_switch_self_test', false))
    });
    const before = runGate(tmpDir);
    if (before.code !== 0) {
      return { ok: false, detail: 'precondition failed: warning fixture not quiet\n' + before.out.slice(0, 500) };
    }
    /* Remove it. */
    makeFixture(tmpDir, {
      features: OPTS.features, defaultFeatures: OPTS.defaultFeatures, lib: LIB_TWO,
      proof: proofOf(stage('suite_escape', false) + stage('suite_kill_switch_self_test', false))
    });
    const after = runGate(tmpDir);
    const fired = after.code === 1 && /STAGE WITHOUT WARNING/.test(after.out) &&
                  /suite_escape/.test(after.out);
    return {
      ok: fired,
      detail: 'baseline exit ' + before.code + '; after exit ' + after.code +
              '; STAGE WITHOUT WARNING: ' + /STAGE WITHOUT WARNING/.test(after.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('3. a LATER stage\'s warning does not satisfy this one', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p1warn-b'));
  try {
    /*
     * Order matters, and getting it wrong makes this case a decoration.
     *
     * The body scan runs FORWARD from a stage to the next top-level
     * `fn`. So the leak is: a silent stage that comes BEFORE a warning
     * stage absorbs its neighbour's `push_warning` and is reported as
     * warned. With the stages the other way round - warning first,
     * silent second - the forward scan cannot reach, and the case passes
     * whether or not the bound exists.
     *
     * I wrote it the wrong way round first and proved it useless by
     * deleting the bound: all 6 cases stayed green. That is the whole
     * reason a negative control is mutated and re-run rather than
     * watched once.
     */
    makeFixture(tmpDir, {
      features: ['mod-escape_suite', 'mod-injection_suite'],
      defaultFeatures: null,
      lib: '#[cfg(feature = "mod-escape_suite")]\npub mod escape_suite;\n' +
           '#[cfg(feature = "mod-injection_suite")]\npub mod injection_suite;\n',
      proof: proofOf(stage('suite_escape', false) + stage('suite_injection', true))
    });
    const r = runGate(tmpDir);
    /* suite_escape is silent and must be reported even though
     * suite_injection warns immediately after it. */
    const named = /STAGE WITHOUT WARNING\s+suite_escape/.test(r.out);
    const otherClean = !/STAGE WITHOUT WARNING\s+suite_injection/.test(r.out);
    return {
      ok: named && otherClean && r.code === 1,
      detail: 'exit ' + r.code + '; silent stage reported: ' + named +
              '; warning stage not falsely reported: ' + otherClean
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('4. an always-compiled stage needs no warning', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p1warn-n'));
  try {
    makeFixture(tmpDir, {
      features: OPTS.features, defaultFeatures: OPTS.defaultFeatures, lib: LIB_TWO,
      proof: proofOf(stage('suite_kill_switch_self_test', false) + stage('suite_threat_model', false))
    });
    const r = runGate(tmpDir);
    /* threat_model is not even in this fixture's lib.rs, so it is not
     * gated; neither stage should be reported. */
    return {
      ok: r.code === 0 && /findings: 0/.test(r.out),
      detail: 'exit ' + r.code + '; no finding for ungated stages: ' + !/STAGE WITHOUT WARNING/.test(r.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('5. an undeclared stage is a finding, not a silent pass', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p1warn-u'));
  try {
    makeFixture(tmpDir, {
      features: OPTS.features, defaultFeatures: OPTS.defaultFeatures, lib: LIB_TWO,
      proof: proofOf(stage('suite_brand_new_stage', true) + stage('suite_escape', true))
    });
    const r = runGate(tmpDir);
    const fired = r.code === 1 && /UNDECLARED STAGE/.test(r.out) &&
                  /suite_brand_new_stage/.test(r.out);
    return {
      ok: fired,
      detail: 'exit ' + r.code + '; UNDECLARED STAGE: ' + /UNDECLARED STAGE/.test(r.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('6. missing manifest is UNANALYSABLE, not exit 0', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p1warn-m'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'lib.rs'), 'pub mod a;\n', 'utf8');
    const r = runGate(tmpDir);
    return {
      ok: r.code === 1 && /UNANALYSABLE/.test(r.out),
      detail: 'exit ' + r.code + '; UNANALYSABLE: ' + /UNANALYSABLE/.test(r.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/*
 * 7. LINE-ENDING INVARIANCE.
 *
 * This gate reads `lib.rs` and `phase1_proof.rs` with `split('\n')` and
 * no CR strip. Every pattern it uses is unanchored, so it should be
 * invariant - and MIN-118 refused to let "should" stand, because the
 * same reasoning is what called a CRLF-blind document clean.
 *
 * The fixture carries TWO findings - one undeclared stage and one gated
 * stage without a warning - so the comparison is between two non-trivial
 * verdicts rather than between two zeroes.
 */
runCase('7. CRLF line endings do not change the verdict', () => {
  const mk = crlf => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'p1warn-x'));
    makeFixture(d, {
      crlf,
      features: ['mod-escape_suite'],
      defaultFeatures: null,
      lib: LIB_TWO,
      /* suite_escape is declared and gated but does NOT warn;
       * suite_mystery is not in STAGE_MODULE at all. */
      proof: proofOf(stage('suite_escape', false) + stage('suite_mystery', true)),
    });
    return d;
  };
  const lfDir = mk(false), crDir = mk(true);
  try {
    const a = runGate(lfDir);
    const b = runGate(crDir);
    const verdict = r => JSON.stringify({
      code: r.code,
      findings: (r.out.match(/findings:\s*(\d+)/) || [, '-1'])[1],
      lines: (r.out.match(/^\s+FINDING\s+.*$/gm) || []).map(s => s.replace(/\r/g, '').trim()),
    });
    const av = verdict(a), bv = verdict(b);
    return {
      ok: av === bv && (a.out.match(/findings:\s*(\d+)/) || [, '0'])[1] === '2',
      detail: 'LF ' + av.slice(0, 96) + '   CRLF identical: ' + (av === bv)
    };
  } finally {
    try { fs.rmSync(lfDir, { recursive: true, force: true }); } catch (_) {}
    try { fs.rmSync(crDir, { recursive: true, force: true }); } catch (_) {}
  }
});

/* ------------------------------------------------------------------ */

console.log('phase1-warning-check-selftest');
console.log('');
let pass = 0;
for (const r of results) {
  console.log((r.ok ? '  PASS  ' : '  FAIL  ') + r.name);
  console.log('        ' + r.detail);
  if (r.ok) pass++;
}
console.log('');
console.log('cases: ' + pass + '/' + results.length + ' green');
process.exit(pass === results.length ? 0 : 1);