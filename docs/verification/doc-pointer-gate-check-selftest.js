#!/usr/bin/env node
/*
 * doc-pointer-gate-check-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The first run of doc-pointer-gate-check.js reported exit 1 with two
 * findings, one of which was "DECLARED LIST STALE" for the very entry
 * it had just been written against. The cause was my own key format:
 * the scan produced `audit -> secret_broker` while DECLARED said
 * `audit.rs -> secret_broker`. The gate was correct that the declared
 * pointer did not appear; it was wrong about why.
 *
 * That is the second time in two blocks that a self-test failure
 * turned out to be a correct finding about a wrong input (the first
 * was the citation-feature-gate-check fixture in MIN-84.2). It is
 * cheap to fix and easy to regress, so these cases pin the shape.
 *
 * WHAT IT PROVES
 * --------------
 * Six cases against a synthetic crates/core tree:
 *
 *   1. a clean tree is quiet
 *   2. a cross-file pointer to a gated module is a finding
 *   3. a SELF-REFERENCE to a gated module is NOT a finding  <- the
 *      structural discriminator that separates secret_broker.rs:12's
 *      quotation from audit.rs:141's pointer
 *   4. the same pointer is NOT a finding once the feature is in
 *      `default` - the other direction, without which case 2 only
 *      proves the gate can shout
 *   5. a declared pointer that disappears is stale
 *   6. a missing manifest is UNANALYSABLE, not exit 0
 *
 * Case 3 is the one that matters. If it were allowed to fire, the
 * gate would report secret_broker.rs's quotation of audit.rs as a
 * defect - the MIN-72 shape, a detector that cannot tell a
 * comment from a citation.
 *
 * Exit 0 = all cases behaved as specified. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const GATE = path.join(__dirname, 'doc-pointer-gate-check.js');
const results = [];

function makeFixture(dir, o) {
  fs.mkdirSync(path.join(dir, 'src'), { recursive: true });

  const features = o.features.map(f => '  ' + f + ' = []').join('\n');
  const defaultLine = o.defaultFeatures === null
    ? ''
    : '  default = [' + o.defaultFeatures.map(f => '"' + f + '"').join(', ') + ']\n';

  /* `[features]` must be terminated by a later section header; the gate
   * ends the block at the next `[...]` line. */
  fs.writeFileSync(path.join(dir, 'Cargo.toml'),
    '[package]\nname = "fixture"\nversion = "0.0.0"\n\n' +
    '[features]\n' + defaultLine + features + '\n' +
    '[profile.dev]\nopt-level = 0\n', 'utf8');

  fs.writeFileSync(path.join(dir, 'src', 'lib.rs'),
    '#[cfg(feature = "mod-secret_broker")]\npub mod secret_broker;\npub mod audit;\n', 'utf8');

  for (const [name, body] of Object.entries(o.files)) {
    fs.writeFileSync(path.join(dir, 'src', name + '.rs'), body, 'utf8');
  }
}

function runGate(coreDir) {
  const r = spawnSync(process.execPath, [GATE], {
    env: Object.assign({}, process.env, { DOC_POINTER_CORE: coreDir }),
    encoding: 'utf8'
  });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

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
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'docptr-'));
    const v = fn(tmp);
    results.push({ name, ok: v.ok, detail: v.detail });
  } catch (e) {
    results.push({ name, ok: false, detail: 'threw: ' + e.message });
  } finally {
    if (tmp) { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {} }
  }
}

/* The declared entry the gate ships with, so fixtures can satisfy it
 * the way a real tree does. */
const DECLARED_BODY =
  'pub struct AuditEntry;\n' +
  'impl AuditEntry {\n' +
  '    /// Records an access. See `secret_broker` for the helper.\n' +
  '    pub fn new() -> Self { AuditEntry }\n' +
  '}\n';

const OPTS = { features: ['mod-secret_broker'], defaultFeatures: null };

/* ------------------------------------------------------------------ */

runCase('1. real tree: findings 0, one declared gated pointer', () => {
  const r = runGate(path.resolve(__dirname, '..', '..', 'crates', 'core'));
  const quiet = r.code === 0 && /findings: 0/.test(r.out);
  const declared = /audit\.rs -> secret_broker/.test(r.out);
  const selfQuoted = /secret_broker\.rs -> secret_broker/.test(r.out);
  return {
    ok: quiet && declared && selfQuoted,
    detail: 'exit ' + r.code + '; findings 0: ' + quiet + '; declared shown: ' + declared +
            '; quotation shown separately: ' + selfQuoted
  };
});

/* ------------------------------------------------------------------ */

runCase('2. cross-file pointer to a gated module is a finding', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'docptr-x'));
  try {
    /*
     * The new pointer must (a) target a GATED module and (b) not be the
     * declared entry. My first version pointed `other.rs` at `audit`,
     * which is ungated in the fixture's lib.rs - so there was no new
     * gated pointer and the case could not pass. The detail string I
     * wrote alongside it named the mistake before I ran it.
     */
    makeFixture(tmpDir, {
      features: OPTS.features, defaultFeatures: OPTS.defaultFeatures,
      files: {
        audit: DECLARED_BODY,
        policy: '/// Which credentials may be used. See `secret_broker`.\npub fn f() {}\n'
      }
    });
    const r = runGate(tmpDir);
    const fired = r.code === 1 && /NEW GATED POINTER/.test(r.out) &&
                  /policy\.rs -> secret_broker/.test(r.out);
    return {
      ok: fired,
      detail: 'exit ' + r.code + '; NEW GATED POINTER: ' + /NEW GATED POINTER/.test(r.out) +
              '; names policy.rs -> secret_broker: ' + /policy\.rs -> secret_broker/.test(r.out) +
              '; declared audit.rs entry NOT re-reported: ' +
              (!/NEW GATED CITATION|NEW GATED POINTER  audit\.rs/.test(r.out))
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('3. SELF-REFERENCE to a gated module is NOT a finding', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'docptr-s'));
  try {
    /* secret_broker.rs pointing at itself, with NO cross-file pointer. */
    makeFixture(tmpDir, {
      features: OPTS.features, defaultFeatures: OPTS.defaultFeatures,
      files: {
        secret_broker: '/// audit.rs says: See `secret_broker` for the helper.\npub fn f() {}\n',
        audit: '/// Audit entry. See `audit` for the shape.\npub struct AuditEntry;\n'
      }
    });
    const r = runGate(tmpDir);
    const selfSection = section(r.out, 'cross-file pointers naming an OFF-BY-DEFAULT module');
    const quotedSection = section(r.out, 'self-references to a gated module');
    /* The quotation must be LISTED, and must NOT be counted as a pointer.
     * The only remaining finding is the declared audit.rs entry going
     * stale, which is correct - this fixture has no audit.rs pointer. */
    const selfListed = /secret_broker\.rs -> secret_broker/.test(quotedSection);
    const notAPointer = !/secret_broker\.rs -> secret_broker/.test(selfSection);
    return {
      ok: selfListed && notAPointer && !/NEW GATED POINTER/.test(r.out),
      detail: 'quotation listed: ' + selfListed + '; excluded from pointer list: ' + notAPointer +
              '; NEW GATED POINTER raised: ' + /NEW GATED POINTER/.test(r.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('4. same pointer is NOT gated once the feature is in `default`', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'docptr-d'));
  try {
    const files = { audit: DECLARED_BODY };
    makeFixture(tmpDir, Object.assign({}, OPTS, { files: files }));
    const off = runGate(tmpDir);
    const offList = section(off.out, 'cross-file pointers naming an OFF-BY-DEFAULT module');
    const listedWhenOff = /audit\.rs -> secret_broker/.test(offList);

    makeFixture(tmpDir, Object.assign({}, OPTS, {
      defaultFeatures: ['mod-secret_broker'], files: files
    }));
    const on = runGate(tmpDir);
    const onList = section(on.out, 'cross-file pointers naming an OFF-BY-DEFAULT module');

    return {
      ok: listedWhenOff && !/secret_broker/.test(onList),
      detail: 'listed when off: ' + listedWhenOff + '; listed when on: ' + /secret_broker/.test(onList) +
              ' (exit ' + on.code + ' is correct here: the declaration went stale)'
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('5. declared pointer that disappears is stale', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'docptr-t'));
  try {
    makeFixture(tmpDir, {
      features: OPTS.features, defaultFeatures: OPTS.defaultFeatures,
      files: { audit: '/// Audit entry. See `audit` for the shape.\npub struct AuditEntry;\n' }
    });
    const r = runGate(tmpDir);
    const fired = r.code === 1 && /DECLARED LIST STALE/.test(r.out) &&
                  /audit\.rs -> secret_broker/.test(r.out);
    return {
      ok: fired,
      detail: 'exit ' + r.code + '; STALE: ' + /DECLARED LIST STALE/.test(r.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('6. missing manifest is UNANALYSABLE, not exit 0', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'docptr-u'));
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

/* ------------------------------------------------------------------ */

console.log('doc-pointer-gate-check-selftest');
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