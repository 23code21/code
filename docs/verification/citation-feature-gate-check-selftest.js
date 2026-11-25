#!/usr/bin/env node
/*
 * citation-feature-gate-check-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * A gate that has only ever been green is not evidence. It is a
 * decoration. `citation-feature-gate-check.js` was written in this pass
 * and had produced exactly one observation - "findings: 0" on the real
 * tree - before this file existed.
 *
 * Worse, the gate itself was defective twice before that measurement was
 * trustworthy (MIN-83.5): a naive global quote pairing, and a field
 * (`mitigation`) that is prose rather than a token list. A gate with no
 * negative controls cannot distinguish "correct" from "quietly looking
 * at nothing".
 *
 * WHAT IT PROVES
 * --------------
 * Six cases. Four drive the gate to a FINDING, one proves it stays
 * quiet in the opposite direction, and one proves it refuses to guess
 * when its inputs are missing.
 *
 * The important pair is 2 and 5:
 *
 *   2  a NEW citation on a gated module must be reported
 *   5  with that feature switched ON by `default`, the SAME citation
 *      must stop being reported as gated
 *
 * Together they show the classifier is reading `default = [...]` and
 * not merely pattern-matching `cfg(feature = ...)`. A gate that
 * reported every gated citation regardless of the default list would
 * pass case 2 and fail case 5. That is the whole point.
 *
 * Each case runs the REAL gate as a child process against a synthetic
 * `crates/core` tree, so nothing here depends on the real repository
 * and no real file is touched.
 *
 * Exit 0 = all cases behaved as specified. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const GATE = path.join(__dirname, 'citation-feature-gate-check.js');
const results = [];

/* ------------------------------------------------------------------ */
/* Fixture builder                                                      */
/* ------------------------------------------------------------------ */

/*
 * A fixture is a minimal crates/core: the manifest, the module
 * declarations, and the threat model.
 *
 * The manifest needs a section header AFTER `[features]`: the gate
 * terminates the features block on the next `[...]` line, so a
 * `[features]` table that runs to end-of-file would never be found.
 * `[profile.dev]` is there to be that terminator and nothing else.
 */
function makeFixture(dir, o) {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });

  const features = o.features.concat(['mod-escape_suite']).map(f => '  ' + f + ' = []').join('\n');
  const defaultLine = o.defaultFeatures === null
    ? ''
    : '  default = [' + o.defaultFeatures.map(f => '"' + f + '"').join(', ') + ']\n';

  fs.writeFileSync(path.join(dir, 'Cargo.toml'),
    '[package]\nname = "fixture"\nversion = "0.0.0"\n\n' +
    '[features]\n' + defaultLine + features + '\n' +
    '[profile.dev]\nopt-level = 0\n', 'utf8');

  /*
   * `escape_suite` is declared gated in every fixture, and every fixture
   * model carries one suite citation, because the shipped gate has
   * DECLARED_GATED_SUITE_MODULES = ['escape_suite'] and reports
   * DECLARED LIST UNCITED when nothing cites it.
   *
   * Without both halves the "clean" fixtures stop being clean, and
   * every precondition in every case fails for a reason that has
   * nothing to do with the case. That is the FOURTH time in two blocks
   * that a self-test failure turned out to be a correct finding about
   * an incomplete fixture (MIN-84.2, MIN-86.4, and now here twice).
   *
   * The alternative - dropping the declared suite module whenever a
   * fixture does not cite it - would make the declaration untestable,
   * which is worse: a declaration that cannot go stale is decoration.
   */
  fs.writeFileSync(path.join(dir, 'src', 'lib.rs'),
    '#[cfg(feature = "mod-escape_suite")]\npub mod escape_suite;\n' + (o.lib || ''), 'utf8');
  fs.writeFileSync(path.join(dir, 'src', 'threat_model.rs'), o.model, 'utf8');
}

/*
 * `.with_verification(` with one string per threat, then a `mod tests`
 * block so the model region is cut the way the gate cuts it.
 */
function makeModel(verificationArgs) {
  const threats = verificationArgs.map((v, i) =>
    '        .with_id("T-TEST-' + String(i).padStart(2, '0') + '")\n' +
    '        .with_verification("' + v + '")\n' +
    '        .with_mitigation("fixture::mitigation")\n' +
    '        .with_status(ThreatStatus::Mitigated),\n'
  ).join('');
  /* A suite citation in every fixture, so DECLARED_GATED_SUITE_MODULES
   * never reports UNCITED. See makeFixture's comment. The suite token is
   * appended to the FIRST threat rather than added as a second threat, so
   * that cases which assert on a threat's token count are unaffected. */
  const withSuite = threats.replace(
    /\.with_verification\("([^"]*)"\)/,
    (m, v) => '.with_verification("' + (v ? v + '; ' : '') + 'escape_suite::fixture_case")'
  );
  return 'pub fn fixture_threats() -> Vec<Threat> {\n    vec![\n' + withSuite +
    '    ]\n}\n\n#[cfg(test)]\nmod tests {\n}\n';
}

function runGate(coreDir) {
  const r = spawnSync(process.execPath, [GATE], {
    env: Object.assign({}, process.env, { FEATURE_GATE_CORE: coreDir }),
    encoding: 'utf8'
  });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

/* Pull out the block a heading introduces, up to the next blank line. */
function section(out, heading) {
  const i = out.indexOf(heading);
  if (i < 0) return '';
  const rest = out.slice(i + heading.length);
  const end = rest.search(/\n\s*\n/);
  return (end < 0 ? rest : rest.slice(0, end)).trim();
}

function runCase(name, fn) {
  let tmp;
  try {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfgfeat-'));
    const verdict = fn(tmp);
    results.push({ name, ok: verdict.ok, detail: verdict.detail });
  } catch (e) {
    results.push({ name, ok: false, detail: 'threw: ' + e.message });
  } finally {
    if (tmp) { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {} }
  }
}

/* ------------------------------------------------------------------ */
/* 1. Baseline: the real repository is quiet, for the right reason      */
/* ------------------------------------------------------------------ */

runCase('1. real tree: findings 0, and the one gated citation is the declared one', () => {
  const r = runGate(path.resolve(__dirname, '..', '..', 'crates', 'core'));
  const quiet = r.code === 0 && /findings: 0/.test(r.out);
  const named = /network_boundary::set_no_new_privs/.test(r.out);
  const detail = 'exit ' + r.code + '; findings 0: ' + quiet + '; declares the one citation: ' + named;
  return {
    ok: quiet && named,
    detail: detail + (quiet && named ? '' : '\n---\n' + r.out.slice(0, 700))
  };
});

/* ------------------------------------------------------------------ */
/* 2. NEGATIVE: a new citation on a gated module must be reported       */
/* ------------------------------------------------------------------ */

runCase('2. NEW GATED CITATION fires when an ungated module gains a gate', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfgfeat-n'));
  try {
    /*
     * The fixture must keep the gate's hardcoded DECLARED_GATED entry
     * satisfied, otherwise the gate is right to exit 1 with STALE and
     * the precondition below measures the wrong thing. My first
     * version of this case omitted it, and the FAIL it produced was a
     * correct finding about a wrong fixture - not a defect in the gate.
     */
    const withAlwaysGated = g =>
      '#[cfg(feature = "mod-network_boundary")]\npub mod network_boundary;\n' +
      (g ? '#[cfg(feature = "mod-always")]\npub mod always;\n' : 'pub mod always;\n');

    /* Baseline: one declared gated citation (quiet), plus a clean one. */
    makeFixture(tmpDir, {
      features: ['mod-network_boundary'],
      defaultFeatures: null,
      lib: withAlwaysGated(false),
      model: makeModel(['network_boundary::set_no_new_privs', 'always::thing'])
    });
    const before = runGate(tmpDir);
    if (before.code !== 0) {
      return { ok: false, detail: 'precondition failed: clean fixture not quiet\n' + before.out.slice(0, 600) };
    }

    /* Now gate `always` as well. The new citation must be reported. */
    makeFixture(tmpDir, {
      features: ['mod-network_boundary', 'mod-always'],
      defaultFeatures: null,
      lib: withAlwaysGated(true),
      model: makeModel(['network_boundary::set_no_new_privs', 'always::thing'])
    });
    const after = runGate(tmpDir);
    const fired = after.code === 1 && /NEW GATED CITATION/.test(after.out) &&
                  /always::thing/.test(after.out);
    return {
      ok: fired,
      detail: 'baseline exit ' + before.code + ' (quiet); after exit ' + after.code +
              '; NEW GATED CITATION: ' + /NEW GATED CITATION/.test(after.out) +
              '; names the new citation: ' + /always::thing/.test(section(after.out, 'citations on an off-by-default module'))
    };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
});

/* ------------------------------------------------------------------ */
/* 3. NEGATIVE: the declared list must not outlive its reason            */
/* ------------------------------------------------------------------ */

runCase('3. DECLARED LIST STALE fires when the module stops being gated', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfgfeat-s'));
  try {
    /* Cited and gated, so the baseline matches DECLARED_GATED ... */
    makeFixture(tmpDir, {
      features: ['mod-network_boundary'],
      defaultFeatures: null,
      lib: '#[cfg(feature = "mod-network_boundary")]\npub mod network_boundary;\npub mod other;\n',
      model: makeModel(['network_boundary::set_no_new_privs'])
    });
    const before = runGate(tmpDir);
    if (before.code !== 0) {
      return { ok: false, detail: 'precondition failed: gated declared citation already a finding\n' + before.out.slice(0, 500) };
    }

    /* ... now remove the gate. The declaration has outlived its reason. */
    makeFixture(tmpDir, {
      features: ['mod-unrelated'],
      defaultFeatures: null,
      lib: 'pub mod network_boundary;\npub mod other;\n',
      model: makeModel(['network_boundary::set_no_new_privs'])
    });
    const after = runGate(tmpDir);
    const fired = after.code === 1 && /DECLARED LIST STALE/.test(after.out);
    return {
      ok: fired,
      detail: 'exit ' + after.code + '; DECLARED LIST STALE: ' + /DECLARED LIST STALE/.test(after.out)
    };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
});

/* ------------------------------------------------------------------ */
/* 4. NEGATIVE: a deleted citation must also invalidate the declaration  */
/* ------------------------------------------------------------------ */

runCase('4. DECLARED LIST STALE fires when the citation is deleted entirely', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfgfeat-d'));
  try {
    /* Gated module exists, but nothing cites it any more. */
    makeFixture(tmpDir, {
      features: ['mod-network_boundary'],
      defaultFeatures: null,
      lib: '#[cfg(feature = "mod-network_boundary")]\npub mod network_boundary;\npub mod other;\n',
      model: makeModel(['other::thing'])
    });
    const r = runGate(tmpDir);
    const fired = r.code === 1 && /DECLARED LIST STALE/.test(r.out) &&
                  /no longer cited/.test(r.out);
    return {
      ok: fired,
      detail: 'exit ' + r.code + '; STALE: ' + /DECLARED LIST STALE/.test(r.out) +
              '; "no longer cited": ' + /no longer cited/.test(r.out)
    };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
});

/* ------------------------------------------------------------------ */
/* 5. THE OTHER DIRECTION: `default` must actually suppress a finding  */
/* ------------------------------------------------------------------ */

runCase('5. same citation is NOT gated when its feature is in `default`', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfgfeat-def'));
  try {
    const opts = {
      features: ['mod-network_boundary'],
      lib: '#[cfg(feature = "mod-network_boundary")]\npub mod network_boundary;\n',
      model: makeModel(['network_boundary::set_no_new_privs'])
    };

    /* No `default` -> gated. */
    makeFixture(tmpDir, Object.assign({ defaultFeatures: null }, opts));
    const off = runGate(tmpDir);
    const gatedList = section(off.out, 'citations on an off-by-default module');
    const listedWhenOff = /network_boundary/.test(gatedList);

    /* `default` includes it -> built by default, must NOT be listed. */
    makeFixture(tmpDir, Object.assign({ defaultFeatures: ['mod-network_boundary'] }, opts));
    const on = runGate(tmpDir);
    const gatedListOn = section(on.out, 'citations on an off-by-default module');

    const ok = listedWhenOff &&
               !/network_boundary/.test(gatedListOn) &&
               /default feature list\s*: mod-network_boundary/.test(on.out);

    /* The declaration is now stale, so exit is 1 - and that is correct.
     * The assertion is on the LIST, not the exit code. */
    return {
      ok: ok,
      detail: 'listed when off: ' + listedWhenOff +
              '; listed when on: ' + /network_boundary/.test(gatedListOn) +
              '; default line read back: ' +
              (/default feature list\s*: mod-network_boundary/.test(on.out))
    };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
});

/* ------------------------------------------------------------------ */
/* 6. Unanalysable input must be refused, not silently passed           */
/* ------------------------------------------------------------------ */

runCase('6. missing manifest reports UNANALYSABLE rather than exit 0', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfgfeat-x'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'lib.rs'), 'pub mod a;\n', 'utf8');
    const r = runGate(tmpDir);
    const refused = r.code === 1 && /UNANALYSABLE/.test(r.out);
    return { ok: refused, detail: 'exit ' + r.code + '; UNANALYSABLE: ' + /UNANALYSABLE/.test(r.out) };
  } finally {
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {}
  }
});

/* ------------------------------------------------------------------ */

/*
 * 7. THE REGRESSION PIN FOR A QUIET DEFECT
 *
 * T-SEC-02 in the real model contains a Rust line-continuation escape:
 * a backslash directly followed by a newline, inside the literal.
 *
 *     .with_verification(
 *         "model_fabric::...known_secret; \
 *          ...")
 *
 * A pattern of the form /"(?:[^"\\]|\\.)*"/ cannot span it, because `.`
 * does not match a newline in JavaScript without the `s` flag. The match
 * failed, T-SEC-02's ENTIRE verification field was never parsed, and the
 * gate counted 24 threats instead of 25 - no error, no warning, a
 * smaller and entirely believable number.
 *
 * This case asserts the COUNT, because that is the only thing that
 * changed and the only thing a reader would have noticed. Asserting the
 * token list instead would let the same regression back in through a
 * different path.
 */
runCase('7. line-continuation escape does not silently drop a threat', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'docptr-l'));
  try {
    const contModel =
      'pub fn fixture_threats() -> Vec<Threat> {\n    vec![\n' +
      '        .with_id("T-TEST-00")\n' +
      '        .with_verification("network_boundary::set_no_new_privs; plain::one; escape_suite::fixture_case")\n' +
      '        .with_status(ThreatStatus::Mitigated),\n' +
      '        .with_id("T-TEST-01")\n' +
      '        .with_verification(\n' +
      '            "cont::two; \\\n' +
      '             cont::three; escape_suite::fixture_case")\n' +
      '        .with_status(ThreatStatus::Mitigated),\n' +
      '    ]\n}\n\n#[cfg(test)]\nmod tests {\n}\n';

    /*
     * The fixture carries the declared token and a suite citation on
     * purpose, so the gate has no legitimate objection and `exit 0` is
     * assertable. My first version of this case omitted them and then
     * asserted exit 0 - which failed for a CORRECT reason (the declared
     * citation had gone stale) and told me nothing about the thing the
     * case exists to test. A case must isolate its own concern.
     */
    makeFixture(tmpDir, {
      features: ['mod-network_boundary', 'mod-plain', 'mod-cont'],
      defaultFeatures: null,
      lib: '#[cfg(feature = "mod-network_boundary")]\npub mod network_boundary;\npub mod plain;\npub mod cont;\n',
      model: contModel
    });

    const r = runGate(tmpDir);
    const m = /threats with verification refs : (\d+)/.exec(r.out);
    const counted = m ? parseInt(m[1], 10) : -1;
    /* Two threats, so two. If the line-continuation field is dropped
     * again this reads 1, and the gate stays quiet while being wrong. */
    const alsoQuiet = r.code === 0 && /findings: 0/.test(r.out);
    return {
      ok: counted === 2 && alsoQuiet,
      detail: 'threats counted: ' + counted + ' (expected 2); gate exit ' + r.code +
              ' with findings 0: ' + alsoQuiet + '; a drop would read 1 and stay silent'
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

console.log('citation-feature-gate-check-selftest');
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