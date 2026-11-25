// Negative controls for `check-studio-ipc-args.js`.
//
// The gate is the only thing standing between the Studios window and a
// runtime "missing field", so it has to be shown that it can fail. Each
// control plants one defect in a scratch copy of the tree and asserts the
// gate reports it.
//
// The scratch tree is built once and each control edits it in place. The
// gate copy sits at `<scratch>/docs/verification/gate.js` - the same depth it
// occupies in the repository - because it resolves the tree from
// `__dirname/../..`.
//
// Run: node docs/verification/check-studio-ipc-args-selftest.js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const GATE = path.join(__dirname, 'check-studio-ipc-args.js');

let pass = 0;
let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-studio-ipc-args-selftest-'));
const P = (...parts) => path.join(DIR, ...parts);

const FILES = [
  'apps/desktop/src-tauri/src/studio.rs',
  'apps/desktop/src-tauri/src/main.rs',
  'apps/desktop/ui/milo-studios.js',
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

function edit(rel, from, to) {
  const p = P(...rel.split('/'));
  const t = fs.readFileSync(p, 'utf8');
  if (!t.includes(from)) {
    console.error('control anchor not found in ' + rel + ': ' + from);
    process.exit(2);
  }
  fs.writeFileSync(p, t.split(from).join(to));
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
  check('control: the real tree is green',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 1. a key in snake_case is caught ---------------------------------------
//
// The exact shape of the bug this gate exists for: `shotId` is what serde
// expects after `rename_all = "camelCase"`, and `shot_id` is what a
// hand-written call would send.
{
  restore();
  edit('apps/desktop/ui/milo-studios.js',
    "act('milo_studio_shot_decide', { shotId: id, decision: 'approve' })",
    "act('milo_studio_shot_decide', { shot_id: id, decision: 'approve' })");
  const r = run();
  check('a snake_case payload key is caught',
    r.code === 1 && /has no field "shot_id"/.test(r.out) && /requires "shotId"/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-5).join('\n        '));
}

// ---- 2. a dropped required key is caught -----------------------------------
{
  restore();
  edit('apps/desktop/ui/milo-studios.js',
    "act('milo_studio_shot_decide', { shotId: id, decision: 'approve' })",
    "act('milo_studio_shot_decide', { shotId: id })");
  const r = run();
  check('a dropped required key is caught',
    r.code === 1 && /requires "decision"/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-5).join('\n        '));
}

// ---- 3. a typo'd key is caught ----------------------------------------------
{
  restore();
  edit('apps/desktop/ui/milo-studios.js',
    "act('milo_studio_shot_lock', { shotId: id, locked: !shot.locked })",
    "act('milo_studio_shot_lock', { shotId: id, lockd: !shot.locked })");
  const r = run();
  check('a typo in a payload key is caught',
    r.code === 1 && /has no field "lockd"/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-5).join('\n        '));
}

// ---- 4. a renamed command is caught ----------------------------------------
{
  restore();
  edit('apps/desktop/src-tauri/src/studio.rs',
    'pub async fn milo_studio_shot_lock(',
    'pub async fn milo_studio_shot_pin(');
  const r = run();
  check('a command renamed on the Rust side is caught',
    r.code === 1 && /milo_studio_shot_lock is called by the window/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-5).join('\n        '));
}

// ---- 5. a field made required on the Rust side is caught -------------------
//
// The other direction: the window was already right, and the backend grew a
// required field. The call now fails at runtime, and only this gate says so.
{
  restore();
  edit('apps/desktop/src-tauri/src/studio.rs',
    'pub struct ShotLockArgs {\n    project_id: i64,\n    shot_id: i64,\n    locked: bool,\n}',
    'pub struct ShotLockArgs {\n    project_id: i64,\n    shot_id: i64,\n    locked: bool,\n    reason: String,\n}');
  const r = run();
  check('a newly required Rust field is caught',
    r.code === 1 && /requires "reason"/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-5).join('\n        '));
}

fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);