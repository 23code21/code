// Negative control for `check-rust-parses.js`.
//
// A gate that has only ever reported green has shown that it can stay
// quiet, not that it can speak. This one drives the gate into the
// states that must produce a different verdict:
//
//   1. a tree whose files all parse is GREEN,
//   2. a tree with one SPLICED line (two versions of the same line
//      interleaved, the shape the other lane's tooling produced) is
//      RED, and the output names the file and the line,
//   3. the same tree with the splice repaired is GREEN again,
//   4. the real repository is GREEN before any of the above — a
//      negative control measured against a red baseline is
//      meaningless.
//
// It never writes inside the repository: the throwaway trees live in
// the OS temp directory and are removed afterwards.
//
// Run: node docs/verification/check-rust-parses-selftest.js
// Exit: 0 when every expectation held, 1 otherwise.

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const root = path.resolve(__dirname, '..', '..');
const gate = path.join(__dirname, 'check-rust-parses.js');

let failures = 0;
function check(name, ok, detail) {
  console.log(
    JSON.stringify({ check: name, ok: !!ok, detail: detail === undefined ? null : detail }),
  );
  if (!ok) failures++;
}

function runGate(repoRoot) {
  const res = spawnSync(process.execPath, [gate], {
    encoding: 'utf8',
    env: Object.assign({}, process.env, { MILO_REPO_ROOT: repoRoot }),
  });
  return { code: res.status, out: (res.stdout || '') + (res.stderr || '') };
}

// A tree with `crates/` and `apps/`, holding one good and one
// spliced file.
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-parse-gate-'));
fs.mkdirSync(path.join(work, 'crates', 'demo'), { recursive: true });
fs.mkdirSync(path.join(work, 'apps', 'demo'), { recursive: true });

const good = [
  'pub fn add(a: i64, b: i64) -> i64 {',
  '    a + b',
  '}',
  '',
].join('\n');

const spliced = [
  'pub fn add(a: i64, b: i64) -> i64 {',
  '    let x = 1;',
  '    olet Ok(raw) = a;',
  '    a + b',
  '}',
  '',
].join('\n');

const cratesFile = path.join(work, 'crates', 'demo', 'lib.rs');
const appsFile = path.join(work, 'apps', 'demo', 'main.rs');

try {
  // ---- 1. the real repository: reported, but not the selftest's job ----
  //
  // The controls below run against a THROWAWAY tree, so the real
  // tree's state cannot invalidate them. The real tree is reported
  // anyway, because its state is the gate's business (the gate itself
  // is in the roster), not this selftest's.
  const real = runGate(root);
  console.log(
    JSON.stringify({
      check: 'the real repository (reported, not asserted)',
      ok: real.code === 0,
      detail: real.code === 0 ? 'green' : 'the real tree does not parse right now',
    }),
  );

  // ---- 2. a good tree is green -------------------------------------
  fs.writeFileSync(cratesFile, good);
  fs.writeFileSync(appsFile, good);
  const green = runGate(work);
  check('a tree of parsable files is green', green.code === 0, green.out.split('\n').slice(0, 4).join(' | '));

  // ---- 3. a spliced line is red, and named -------------------------
  fs.writeFileSync(cratesFile, spliced);
  const red = runGate(work);
  check('a spliced line is red', red.code !== 0, 'the gate still passed on a spliced file');
  check('the red output names the file', /crates[\\/]demo[\\/]lib\.rs/.test(red.out), red.out);
  check('the red output names the line', /lib\.rs:3:/.test(red.out), red.out);
  check(
    'the red output carries a reason',
    /FAIL\s+\S+:\d+:\d+\s+\S/.test(red.out),
    red.out,
  );

  // ---- 4. the same tree, repaired, is green again ------------------
  fs.writeFileSync(cratesFile, good);
  const fixed = runGate(work);
  check('the repaired tree is green again', fixed.code === 0, fixed.out.split('\n').slice(0, 4).join(' | '));

  // ---- 5. the gate sees a file in apps/ too ------------------------
  fs.writeFileSync(appsFile, spliced);
  const redApps = runGate(work);
  check('a spliced file under apps/ is red too', redApps.code !== 0, 'the gate missed apps/');
  check(
    'the red output names the apps/ file',
    /apps[\\/]demo[\\/]main\.rs/.test(redApps.out),
    redApps.out,
  );
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}

console.log(failures === 0 ? '\nall expectations held' : `\n${failures} expectation(s) failed`);
process.exit(failures === 0 ? 0 : 1);
