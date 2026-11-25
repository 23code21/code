// Negative controls for `check-use-resolves.js`.
//
// A gate nobody has tried to break is a gate nobody knows is working. This
// plants each defect class in a scratch copy of `crates/core/src`, runs the
// real checker against it, and asserts the checker behaves as specified —
// including for the classes it must NOT report, because a checker that fires
// on legal Rust is worse than no checker at all: it gets switched off, and
// then it protects nothing.
//
// Run: node docs/verification/check-use-resolves-selftest.js
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const REAL = path.join(REPO, 'crates', 'core', 'src');
const GATE = path.join(__dirname, 'check-use-resolves.js');

let pass = 0;
let fail = 0;

function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

// ---- one scratch tree, copied once -----------------------------------------
//
// The first version rebuilt the scratch per control and copied all ~160
// source files each time, turning a sub-second gate into a two-minute suite
// — long enough that the suite itself gets skipped, which is the worst
// outcome a gate's own self-test can have. Controls add and remove their own
// `zz_selftest_*` files instead.
const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-use-selftest-'));
const SRC = path.join(DIR, 'crates', 'core', 'src');
const PRISTINE_LIB = fs.readFileSync(path.join(REAL, 'lib.rs'), 'utf8');

function build() {
  fs.mkdirSync(SRC, { recursive: true });
  for (const e of fs.readdirSync(REAL, { withFileTypes: true })) {
    if (e.isDirectory()) {
      fs.mkdirSync(path.join(SRC, e.name), { recursive: true });
      for (const f of fs.readdirSync(path.join(REAL, e.name))) {
        if (f.endsWith('.rs')) fs.copyFileSync(path.join(REAL, e.name, f), path.join(SRC, e.name, f));
      }
    } else {
      fs.copyFileSync(path.join(REAL, e.name), path.join(SRC, e.name));
    }
  }
}
build();

// The gate copy has to sit at `<scratch>/docs/verification/`, the SAME depth
// it occupies in the repository, because it resolves `crates/core/src` from
// `__dirname/../..`. Beside the scratch tree it resolved up to `<tmp>/crates`
// and every control failed on a missing lib.rs rather than on the behaviour
// under test.
const GATE_COPY = path.join(DIR, 'docs', 'verification', 'gate.js');
fs.mkdirSync(path.dirname(GATE_COPY), { recursive: true });
fs.copyFileSync(GATE, GATE_COPY);

function run() {
  try {
    const out = execFileSync(process.execPath, [GATE_COPY], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

/** Wipe planted files, restore lib.rs, then plant what this control needs. */
function plant(files, extraLibLines) {
  for (const e of fs.readdirSync(SRC)) {
    if (e.startsWith('zz_selftest')) fs.rmSync(path.join(SRC, e), { recursive: true, force: true });
  }
  fs.writeFileSync(path.join(SRC, 'lib.rs'),
    PRISTINE_LIB + '\n' + (extraLibLines || []).join('\n') + '\n');
  for (const [rel, body] of Object.entries(files)) {
    const p = path.join(SRC, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
}

// ---- 0. the unplanted tree is clean -----------------------------------------
{
  const r = run();
  check('control: the real tree has no unresolved name in a default build',
    r.code === 0, r.out.trim().split('\n').slice(-5).join('\n        '));
}

// ---- 1. a renamed pub fn IS caught ------------------------------------------
{
  plant({ 'zz_selftest_a.rs': 'pub fn alpha() {}\npub fn gamma() {}\n',
          'zz_selftest_b.rs': 'use crate::zz_selftest_a::{alpha, beta};\npub fn go() { let _ = alpha(); let _ = beta(); }\n' },
        ['pub mod zz_selftest_a;', 'pub mod zz_selftest_b;']);
  const r = run();
  check('a renamed pub fn is caught', r.code === 1 && /does not export\s+beta/.test(r.out), 'exit=' + r.code);
}

// ---- 2. a dropped `pub use` re-export IS caught -----------------------------
{
  plant({ 'zz_selftest_c.rs': 'pub fn delta() {}\n',
          'zz_selftest_d.rs': 'pub use crate::zz_selftest_c::delta as renamed;\n',
          'zz_selftest_e.rs': 'use crate::zz_selftest_d::{delta};\npub fn go() { let _ = delta(); }\n' },
        ['pub mod zz_selftest_c;', 'pub mod zz_selftest_d;', 'pub mod zz_selftest_e;']);
  const r = run();
  check('a dropped `pub use` re-export is caught',
    r.code === 1 && /does not export\s+delta/.test(r.out), 'exit=' + r.code);
}

// ---- 3. `pub(crate)` must NOT be a false positive ---------------------------
{
  plant({ 'zz_selftest_f.rs': 'pub(crate) fn epsilon() {}\npub fn zeta() {}\n',
          'zz_selftest_g.rs': 'use crate::zz_selftest_f::{epsilon, zeta};\npub fn go() { let _ = epsilon(); let _ = zeta(); }\n' },
        ['pub mod zz_selftest_f;', 'pub mod zz_selftest_g;']);
  const r = run();
  check('a `pub(crate)` import is NOT reported', r.code === 0, 'exit=' + r.code);
}

// ---- 4. a private item reached from a CHILD module is NOT a false positive ---
{
  plant({ 'zz_selftest_h.rs':
    'fn private_helper() -> u8 { 1 }\npub fn outer() -> u8 { private_helper() }\n\n' +
    'mod inner_tests {\n    use crate::zz_selftest_h::private_helper;\n' +
    '    pub fn t() -> u8 { private_helper() }\n}\n' },
    ['pub mod zz_selftest_h;']);
  const r = run();
  check('a private item imported by a DESCENDANT module is NOT reported',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.split('\n').slice(0, 4).join('\n        '));
}

// ---- 5. `self` must NOT be a false positive ---------------------------------
{
  plant({ 'zz_selftest_i.rs': 'pub fn iota() {}\n',
          'zz_selftest_j.rs': 'use crate::zz_selftest_i::{self, iota};\npub fn go() { let _ = iota(); }\n' },
        ['pub mod zz_selftest_i;', 'pub mod zz_selftest_j;']);
  const r = run();
  check('`use crate::m::{self, Item}` is NOT reported', r.code === 0, 'exit=' + r.code);
}

// ---- 6. an unresolved name in a FEATURE-GATED tree is informational only -----
{
  plant({ 'zz_selftest_k/mod.rs': 'pub fn present() {}\n',
          'zz_selftest_k/use_me.rs': 'use crate::zz_selftest_k::{present, absent};\npub fn go() { let _ = present(); let _ = absent(); }\n' },
        ['#[cfg(feature = "mod-zz_selftest_k")]', 'pub mod zz_selftest_k;']);
  const r = run();
  check('an unresolved name in a staged tree is reported but does NOT fail the run',
    r.code === 0 && /staged/.test(r.out), 'exit=' + r.code + '\n        ' + r.out.split('\n').slice(0, 4).join('\n        '));
}

// ---- 7. a comment naming a missing symbol must NOT be reported --------------
{
  plant({ 'zz_selftest_l.rs': 'pub fn kappa() {}\n',
          'zz_selftest_m.rs':
            '// use crate::zz_selftest_l::{kappa, phantom};\n' +
            '/* use crate::zz_selftest_l::phantom_in_comment; */\n' +
            'use crate::zz_selftest_l::kappa;\npub fn go() { let _ = kappa(); }\n' },
        ['pub mod zz_selftest_l;', 'pub mod zz_selftest_m;']);
  const r = run();
  check('a commented-out import is NOT reported', r.code === 0, 'exit=' + r.code);
}

fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);