#!/usr/bin/env node
/*
 * unsafe-site-cardinality-check-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The gate was green on the real tree with one declared exception. That
 * is the MIN-84 situation: a result that has never been anything else
 * proves nothing.
 *
 * Case 4 is the one that matters most. hardening/mod.rs:913 contains,
 * inside a doc comment, the literal text
 *
 *   /// `#[expect(unsafe_code, reason = "linux.seccomp_filter")]` is found by
 *
 * The first version of the gate counted it as a site and reported
 * `linux.seccomp_filter -> 2 sites`, which is exactly the MIN-72 shape:
 * a detector reading a doc comment that quotes a construct as if it were
 * the construct. Case 4 pins the one-line fix, and it is the only case
 * that would have caught it.
 *
 * Six cases:
 *   1. real tree: 13 ids, 14 sites, 1 declared shared, 0 findings
 *   2. an UNDECLARED id covering two sites is a finding
 *   3. the declared id dropping to one site is stale
 *   4. a quoted annotation inside a doc comment is NOT a site
 *   5. an unknown id is counted but not asserted
 *   6. a missing mod.rs is UNANALYSABLE
 *
 * Exit 0 = all cases behaved as specified. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const GATE = path.join(__dirname, 'unsafe-site-cardinality-check.js');
const results = [];

/* The gate requires `platform.geteuid` to be in the table, so every
 * fixture table includes it; otherwise case 1's precondition would
 * report DECLARED LIST STALE for an unrelated reason. */
function registry(ids) {
  return 'pub const UNSAFE_SITE_IDS: &[&str] = &[\n' +
    ids.map(i => '    "' + i + '",\n').join('') +
    '];\n';
}

function makeFixture(dir, ids, files) {
  fs.mkdirSync(path.join(dir, 'src', 'hardening'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'src', 'hardening', 'mod.rs'), registry(ids), 'utf8');
  for (const [name, body] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, 'src', name + '.rs'), body, 'utf8');
  }
}

function runGate(coreDir) {
  const r = spawnSync(process.execPath, [GATE], {
    env: Object.assign({}, process.env, { UNSAFE_ID_CORE: coreDir }),
    encoding: 'utf8'
  });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

function num(out, re) {
  const m = re.exec(out);
  return m ? parseInt(m[1], 10) : -1;
}

function runCase(name, fn) {
  let tmp;
  try {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'unsafeid-'));
    const v = fn(tmp);
    results.push({ name, ok: v.ok, detail: v.detail });
  } catch (e) {
    results.push({ name, ok: false, detail: 'threw: ' + e.message });
  } finally {
    if (tmp) { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch (_) {} }
  }
}

const ONE_SITE =
  '#[expect(unsafe_code, reason = "linux.prctl_no_new_privs")]\n' +
  '// SAFETY: documented.\n' +
  'unsafe { libc::prctl(1) }\n';
const SHARED_TWO =
  '#[expect(unsafe_code, reason = "platform.geteuid")]\n' +
  '// SAFETY: documented.\n' +
  'unsafe { libc::getuid() }\n\n' +
  '#[expect(unsafe_code, reason = "platform.geteuid")]\n' +
  '// SAFETY: documented.\n' +
  'unsafe { libc::geteuid() }\n';

/* ------------------------------------------------------------------ */

runCase('1. real tree: 13 ids, 14 sites, 1 shared, 0 findings', () => {
  const r = runGate(path.resolve(__dirname, '..', '..', 'crates', 'core'));
  const ids = num(r.out, /ids in UNSAFE_SITE_IDS\s*: (\d+)/);
  const sites = num(r.out, /real annotation sites\s*: (\d+)/);
  const shared = num(r.out, /ids declared as shared\s*: (\d+)/);
  return {
    ok: r.code === 0 && ids === 13 && sites === 14 && shared === 1 && /findings: 0/.test(r.out),
    detail: 'exit ' + r.code + '; ids ' + ids + ' (13); sites ' + sites + ' (14); shared ' + shared + ' (1)'
  };
});

/* ------------------------------------------------------------------ */

runCase('2. an UNDECLARED id covering two sites is a finding', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unsafeid-u'));
  try {
    makeFixture(tmpDir, ['platform.geteuid', 'linux.prctl_no_new_privs'], {
      'hardening/uid': SHARED_TWO,
      'sandbox_linux': ONE_SITE
    });
    /* Baseline: one id shared (declared), one single -> quiet. */
    const before = runGate(tmpDir);
    if (before.code !== 0) {
      return { ok: false, detail: 'precondition failed: baseline not quiet\n' + before.out.slice(0, 500) };
    }
    /* Now a second, undeclared id gets two sites. */
    makeFixture(tmpDir, ['platform.geteuid', 'linux.prctl_no_new_privs'], {
      'hardening/uid': SHARED_TWO,
      'sandbox_linux': ONE_SITE + ONE_SITE
    });
    const after = runGate(tmpDir);
    const fired = after.code === 1 && /UNEXPECTED CARDINALITY/.test(after.out) &&
                  /linux\.prctl_no_new_privs/.test(after.out);
    return {
      ok: fired,
      detail: 'baseline exit ' + before.code + '; after exit ' + after.code +
              '; UNEXPECTED CARDINALITY: ' + /UNEXPECTED CARDINALITY/.test(after.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('3. the declared id dropping to one site is stale', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unsafeid-s'));
  try {
    makeFixture(tmpDir, ['platform.geteuid', 'linux.prctl_no_new_privs'], {
      'hardening/uid':
        '#[expect(unsafe_code, reason = "platform.geteuid")]\n' +
        '// SAFETY: documented.\n' +
        'unsafe { libc::geteuid() }\n',
      'sandbox_linux': ONE_SITE
    });
    const r = runGate(tmpDir);
    const fired = r.code === 1 && /DECLARED LIST STALE/.test(r.out) &&
                  /platform\.geteuid/.test(r.out);
    return {
      ok: fired,
      detail: 'exit ' + r.code + '; DECLARED LIST STALE: ' + /DECLARED LIST STALE/.test(r.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

/*
 * THE PIN. hardening/mod.rs:913 quotes an attribute inside a doc
 * comment. If the comment filter is removed, that line counts as a
 * second site for `linux.seccomp_filter` and this case fails.
 */
runCase('4. a quoted annotation in a doc comment is NOT a site', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unsafeid-q'));
  try {
    makeFixture(tmpDir, ['platform.geteuid', 'linux.seccomp_filter'], {
      'hardening/uid': SHARED_TWO,
      'sandbox_linux':
        '/// How matching works: `#[expect(unsafe_code,\n' +
        '/// reason = "linux.seccomp_filter")]` is found by scanning backwards.\n' +
        '#[expect(unsafe_code, reason = "linux.seccomp_filter")]\n' +
        '// SAFETY: documented.\n' +
        'unsafe { libc::prctl(2) }\n'
    });
    const r = runGate(tmpDir);
    const sites = num(r.out, /real annotation sites\s*: (\d+)/);
    /* shared(2) + seccomp(1) = 3. The quote must not make it 4. */
    const multi = /UNEXPECTED CARDINALITY\s+id `linux\.seccomp_filter`/.test(r.out);
    return {
      ok: sites === 3 && !multi && r.code === 0,
      detail: 'exit ' + r.code + '; sites ' + sites + ' (expected 3); quote not counted as a site: ' + !multi
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('5. an unknown id is counted, not asserted; an unparseable one is printed', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unsafeid-k'));
  try {
    makeFixture(tmpDir, ['platform.geteuid'], {
      'hardening/uid': SHARED_TWO,
      /* A well-shaped id that is simply not in the table. */
      'other':
        '#[expect(unsafe_code, reason = "not.atable")]\n' +
        '// SAFETY: documented.\n' +
        'unsafe { libc::getpid() }\n',
      /* An id the SHAPE does not fit - three dots. My first gate
       * regex dropped this silently: it appeared nowhere at all, not
       * even as an unknown id. That silence is the whole point of this
       * case, so the fixture keeps the three-dot shape on purpose. */
      'odd':
        '#[expect(unsafe_code, reason = "not.in.the.table")]\n' +
        '// SAFETY: documented.\n' +
        'unsafe { libc::getppid() }\n'
    });
    const r = runGate(tmpDir);
    const counted = /ids used but not in the table : 1/.test(r.out);
    const named = /not\.atable/.test(r.out);
    const oddPrinted = /reason strings of unparseable shape: 1/.test(r.out) &&
                       /not\.in\.the\.table/.test(r.out);
    return {
      ok: counted && named && oddPrinted && r.code === 0 && /findings: 0/.test(r.out),
      detail: 'exit ' + r.code + '; unknown counted: ' + counted + '; named: ' + named +
              '; unparseable PRINTED (not dropped): ' + oddPrinted
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

runCase('6. missing mod.rs is UNANALYSABLE', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unsafeid-m'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    const r = runGate(tmpDir);
    return {
      ok: r.code === 1 && /UNANALYSABLE/.test(r.out),
      detail: 'exit ' + r.code + '; UNANALYSABLE: ' + /UNANALYSABLE/.test(r.out)
    };
  } finally { try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) {} }
});

/* ------------------------------------------------------------------ */

console.log('unsafe-site-cardinality-check-selftest');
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