#!/usr/bin/env node
/*
 * hardening-gate-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `hardening-gate-check.js` reports green on the current tree. That
 * proves nothing on its own: a gate whose assertion silently stopped
 * running also reports green, and this repository has a documented
 * history of exactly that. From the header of
 * `executor-gate-paths.js`:
 *
 *     "A gate that has only ever been seen green is not evidence of
 *      anything: three separate bugs in this file's own history
 *      (presence-not-value, a `$` anchor eaten by a newline, a fixed
 *      60-line window) each produced 'findings: 0' while the assertion
 *      underneath was not running."
 *
 * So this file injects synthetic violations into a THROWAWAY COPY of
 * the tree and asserts each one is caught. It never writes into the
 * repository.
 *
 * WHAT IT PROVES
 * --------------
 * Each case must make `hardening-gate-check.js` exit non-zero with a
 * message naming that specific violation. A gate that passes a
 * deliberately broken tree is worse than no gate, because it converts
 * a red build into a green one.
 *
 *   1. `unsafe` in an allowed file with no annotation
 *   2. `unsafe` annotated with an id that is NOT in the allowlist
 *   3. `unsafe` in a file that is not on the file allowlist
 *   4. `unsafe_code` downgraded to "warn"
 *   5. `#![deny(unsafe_code)]` removed from the crate root
 *   6. an id removed from the Rust table but not from the gate's copy
 *   7. an id added to the Rust table but not to the gate's copy
 *   8. `unsafe` inside strings / raw strings / comments is NOT flagged
 *      (the false-positive case — a noisy gate gets disabled, which is
 *      how a real regression gets through)
 *   9. control: an unmodified copy still passes
 *
 * Cases 6 and 7 are the reason the gate holds an independent copy of
 * the table. They are the "add an unsafe and its id in the same
 * commit" move that a self-referential audit structurally cannot
 * catch.
 *
 * PERFORMANCE NOTE
 * ----------------
 * The tree is copied ONCE and each case restores the file it patched.
 * Copying per case cost ~10 MB x 9 and pushed this file past a
 * two-minute CI timeout, which is how it was rewritten.
 *
 * Exit 0 = every case behaved as specified. Exit 1 = a gate did not
 * bite, or bit for the wrong reason.
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const GATE = path.join(__dirname, 'hardening-gate-check.js');

let failures = 0;
let checks = 0;

function ok(name) {
  checks++;
  process.stdout.write(`  ok    ${name}\n`);
}

function bad(name, detail) {
  checks++;
  failures++;
  process.stdout.write(`  FAIL  ${name}\n        ${detail}\n`);
}

function runGate(root) {
  const r = spawnSync(process.execPath, [GATE], {
    env: Object.assign({}, process.env, { HARDENING_GATE_ROOT: root }),
    encoding: 'utf8',
  });
  if (r.error) return { code: -1, stdout: 'spawn failed: ' + r.error.message };
  return {
    code: r.status === null ? -1 : r.status,
    stdout: (r.stdout || '') + (r.stderr || ''),
  };
}

// ---------------------------------------------------------------------------
// one sandbox, copied once
// ---------------------------------------------------------------------------
const SANDBOX = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-hardening-selftest-'));

function copyRsDir(srcRel, dstRel) {
  const src = path.join(REPO, srcRel);
  const dst = path.join(SANDBOX, dstRel);
  if (!fs.existsSync(src)) return;
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, e.name);
    const d = path.join(dst, e.name);
    if (e.isDirectory()) copyRsDir(path.join(srcRel, e.name), path.join(dstRel, e.name));
    else if (e.isFile() && e.name.endsWith('.rs')) {
      fs.mkdirSync(path.dirname(d), { recursive: true });
      fs.copyFileSync(s, d);
    }
  }
}

fs.copyFileSync(path.join(REPO, 'Cargo.toml'), path.join(SANDBOX, 'Cargo.toml'));
for (const dir of [
  path.join('crates', 'core', 'src'),
  path.join('crates', 'cli', 'src'),
  path.join('apps', 'desktop', 'src-tauri', 'src'),
]) {
  copyRsDir(dir, dir);
}

/** Apply `fn` to a sandbox file, returning a restore function. */
function patch(rel, fn) {
  const p = path.join(SANDBOX, rel);
  const before = fs.readFileSync(p, 'utf8');
  fs.writeFileSync(p, fn(before));
  return () => fs.writeFileSync(p, before);
}

const HARDENING_REL = fs.existsSync(
  path.join(SANDBOX, 'crates', 'core', 'src', 'hardening', 'mod.rs')
)
  ? path.join('crates', 'core', 'src', 'hardening', 'mod.rs')
  : path.join('crates', 'core', 'src', 'hardening.rs');

const LINUX_REL = path.join('crates', 'core', 'src', 'sandbox', 'linux.rs');
const TRUST_REL = path.join('crates', 'core', 'src', 'trust_graph.rs');
const LIB_REL = path.join('crates', 'core', 'src', 'lib.rs');

/** Assert the gate fails AND the message mentions `needle`. */
function expectFail(name, needle) {
  const { code, stdout } = runGate(SANDBOX);
  if (code === 0) {
    bad(name, 'the gate PASSED a tree that was deliberately broken');
    return;
  }
  if (needle && !stdout.includes(needle)) {
    bad(
      name,
      'the gate failed, but not for the expected reason.\n        expected a message containing: ' +
        needle +
        '\n        got: ' +
        stdout.trim().split('\n').slice(0, 5).join(' | ')
    );
    return;
  }
  ok(name);
}

// ---------------------------------------------------------------------------
process.stdout.write('hardening gate self-test\n\n');

// 9. control FIRST, before anything is patched.
{
  const { code, stdout } = runGate(SANDBOX);
  if (code === 0) ok('control: an unmodified copy still passes');
  else bad('control: an unmodified copy still passes', stdout.trim());
}

// 1.
{
  const restore = patch(LINUX_REL, (s) =>
    s + '\nfn _selftest() { let _ = unsafe { std::ptr::read(null as *const u8) }; }\n'
  );
  expectFail('catches an unannotated unsafe in an allowed file', 'undeclared `unsafe`');
  restore();
}

// 2.
{
  const restore = patch(LINUX_REL, (s) =>
    s +
      '\nfn _selftest() {\n    #[expect(unsafe_code, reason = "linux.something_new")]\n' +
      '    let _ = unsafe { std::ptr::read(null as *const u8) };\n}\n'
  );
  expectFail('catches an unsafe with an id that is not allowlisted', 'not in the independent allowlist');
  restore();
}

// 3.
{
  const restore = patch(TRUST_REL, (s) =>
    s + '\nfn _selftest() { let _ = unsafe { std::ptr::read(null as *const u8) }; }\n'
  );
  expectFail('catches an unsafe in a non-allowlisted file', 'undeclared `unsafe`');
  restore();
}

// 4.
{
  const restore = patch('Cargo.toml', (s) => s.replace('unsafe_code = "deny"', 'unsafe_code = "warn"'));
  expectFail('catches `unsafe_code = "warn"`', 'not enforcement');
  restore();
}

// 5.
{
  const restore = patch(LIB_REL, (s) =>
    s.replace(/#!\[\s*deny\s*\(\s*unsafe_code\s*\)\s*\]/, '// removed by self-test')
  );
  expectFail('catches a missing `#![deny(unsafe_code)]`', 'deny(unsafe_code)');
  restore();
}

// 6. id dropped from the Rust table only.
{
  const restore = patch(HARDENING_REL, (s) => s.replace('    "platform.geteuid",\n', ''));
  expectFail('catches an id dropped from the Rust table only', 'no longer contains');
  restore();
}

// 7. id added to the Rust table only.
{
  const restore = patch(HARDENING_REL, (s) =>
    s.replace(
      '    "platform.geteuid",',
      '    "platform.geteuid",\n    "platform.something_smuggled_in",'
    )
  );
  expectFail('catches an id added to the Rust table only', 'this gate does not know');
  restore();
}

// 8. false positives must NOT be reported.
{
  const restore = patch(TRUST_REL, (s) =>
    s +
      '\nfn _selftest_strings() {\n' +
      '    let a = "unsafe { not real }";\n' +
      '    let b = r#"unsafe fn also_not_real() {}"#;\n' +
      "    // unsafe impl Nope {}\n" +
      '    /* unsafe { also not real } */\n' +
      '    let _ = (a, b);\n}\n'
  );
  const { code, stdout } = runGate(SANDBOX);
  if (code === 0) ok('does not flag unsafe inside strings, raw strings or comments');
  else bad('does not flag unsafe inside strings, raw strings or comments', stdout.trim());
  restore();
}

// ---------------------------------------------------------------------------
fs.rmSync(SANDBOX, { recursive: true, force: true });

process.stdout.write(`\n${checks - failures}/${checks} case(s) behaved as specified\n`);
if (failures === 0) {
  process.stdout.write('hardening gate self-test: PASS\n');
  process.exit(0);
}
process.stdout.write(`hardening gate self-test: FAIL (${failures} case(s))\n`);
process.exit(1);