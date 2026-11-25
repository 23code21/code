// Negative controls for `check-provider-refs.js`.
//
// The gate answers "does every `capabilities::X` the video provider reaches
// for actually exist" - the question that was answered "no" three times in
// ninety minutes while two files were rewritten at once.
//
// A gate nobody has tried to break is a gate nobody knows is working, and
// this one has a direction that is easy to get backwards: reporting names
// that DO exist (a false positive) is worse than reporting nothing, because
// a gate that cries wolf gets switched off and then protects nothing.
//
// The gate resolves its tree from `__dirname/../..`, so the copy has to sit
// at the same depth it occupies in the repository.
//
// Every control APPENDS to a file rather than editing a line: the text these
// files are edited into changes under us, and a control whose anchor moved
// would either exit(2) or - worse - quietly plant nothing.
//
// Run: node docs/verification/check-provider-refs-selftest.js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const GATE = path.join(__dirname, 'check-provider-refs.js');

let pass = 0;
let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-provider-refs-selftest-'));
const P = (...parts) => path.join(DIR, ...parts);

const VS = 'crates/core/src/video_studio/';
const FILES = [
  VS + 'capabilities.rs',
  VS + 'provider.rs',
  VS + 'mod.rs',
  VS + 'jobs.rs',
  VS + 'store.rs',
  VS + 'pricing.rs',
  VS + 'media.rs',
  VS + 'chat.rs',
];
for (const rel of FILES) {
  const dst = P(...rel.split('/'));
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(path.join(REPO, rel), dst);
}

const GATE_COPY = P('docs', 'verification', 'gate.js');
fs.mkdirSync(path.dirname(GATE_COPY), { recursive: true });
fs.copyFileSync(GATE, GATE_COPY);

const PRISTINE = {};
for (const rel of FILES) PRISTINE[rel] = fs.readFileSync(P(...rel.split('/')), 'utf8');

function restore() {
  for (const rel of FILES) fs.writeFileSync(P(...rel.split('/')), PRISTINE[rel]);
}

function append(rel, text) {
  const p = P(...rel.split('/'));
  fs.appendFileSync(p, text);
}

function run() {
  try {
    const out = execFileSync(process.execPath, [GATE_COPY], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

// ---- 0. the unplanted tree is green -----------------------------------------
{
  restore();
  const r = run();
  check('control: the real video_studio tree is green',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 1. a reference to a name that does not exist is caught ----------------
{
  restore();
  append(VS + 'provider.rs',
    '\nconst SELFTEST_REF: &str = crate::video_studio::capabilities::PHANTOM_CONSTANT_MISSING;\n');
  const r = run();
  check('a reference to a name that does not exist is caught',
    r.code === 1 && /PHANTOM_CONSTANT_MISSING/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 2. a dead identity constructor is caught ------------------------------
//
// The second direction: a constructor that exists and that nothing calls is
// a second definition of a fact that already has one, and the two will
// disagree.
{
  restore();
  append(VS + 'capabilities.rs',
    '\npub fn selftest_dead_identity(_x: u8) -> u8 { 0 }\n');
  const r = run();
  check('an identity constructor nothing calls is caught',
    r.code === 1 && /DEAD/.test(r.out) && /selftest_dead_identity/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 3. a NON-braced `pub use` re-export is NOT a false positive ----------
//
// The gap the controls found: the gate collected only braced re-exports
// (`pub use a::{B, C as D};`), so a name reachable only through
// `pub use path::Name as Alias;` - of which the crate has eight - was
// reported MISSING.
{
  restore();
  append(VS + 'capabilities.rs',
    '\nconst SELFTEST_INNER: &str = "x";\npub use self::SELFTEST_INNER as SELFTEST_ALIAS;\n');
  append(VS + 'provider.rs',
    '\nconst SELFTEST_REF: &str = crate::video_studio::capabilities::SELFTEST_ALIAS;\n');
  const r = run();
  check('a name reachable only through a non-braced `pub use` is NOT reported',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 4. a braced `pub use` re-export is NOT a false positive ---------------
{
  restore();
  append(VS + 'capabilities.rs',
    '\nconst SELFTEST_INNER2: &str = "x";\npub use self::{SELFTEST_INNER2 as SELFTEST_ALIAS2};\n');
  append(VS + 'provider.rs',
    '\nconst SELFTEST_REF: &str = crate::video_studio::capabilities::SELFTEST_ALIAS2;\n');
  const r = run();
  check('a name reachable only through a braced `pub use` is NOT reported',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 5. a name used only in a COMMENT is not a reference -------------------
{
  restore();
  append(VS + 'provider.rs',
    '\n// capabilities::SELFTEST_ONLY_IN_A_COMMENT\n');
  const r = run();
  check('a name that appears only in a comment is NOT reported',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);