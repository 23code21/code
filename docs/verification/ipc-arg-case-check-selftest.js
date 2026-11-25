// Negative controls for `ipc-arg-case-check.js`.
//
// The gate had NO self-test, and this lane changed it twice: it now sees
// through an `invoke` WRAPPER, and it no longer accepts an `args`-wrapped
// payload for a command that wants TOP-LEVEL keys. Both changes can only be
// trusted if the gate is shown to fail when it should.
//
// The scratch tree has the REAL Rust (so the command signatures are real) and
// STUB UI modules, so every finding in a control comes from the fixture and
// nothing else. The fixture lives in `milo-studios.js` because the gate's
// module list is fixed and that name is in it.
//
// Run: node docs/verification/ipc-arg-case-check-selftest.js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const GATE = path.join(__dirname, 'ipc-arg-case-check.js');

let pass = 0;
let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-arg-case-selftest-'));
const UI = path.join(DIR, 'apps', 'desktop', 'ui');
fs.mkdirSync(UI, { recursive: true });

// The real Rust, so the signatures are the shipped ones.
//
// The junction points at `src-tauri`, NOT at `src`: the gate reads
// `apps/desktop/src-tauri/src/main.rs`, so linking `src-tauri` to `src`
// would look for `src/src/main.rs`, find nothing, and leave the gate
// VACUOUS - `commands_in_rust: 0` and every control green for the wrong
// reason. The controls caught that, which is what they are for.
const realShell = path.join(REPO, 'apps', 'desktop', 'src-tauri');
fs.symlinkSync(realShell, path.join(DIR, 'apps', 'desktop', 'src-tauri'), 'junction');

// The gate copy, at the depth it expects.
const gateDir = path.join(DIR, 'docs', 'verification');
fs.mkdirSync(gateDir, { recursive: true });
fs.copyFileSync(GATE, path.join(gateDir, 'gate.js'));

// Stub UI modules: everything the gate scans, empty except the one under
// test. A finding in a control is then the fixture's and only the fixture's.
const MODULES = ['ide.js', 'ide-engineering.js', 'video-studio.js', 'video-generator.js',
                 'milo-studios-launch.js', 'milo-studios.js'];
for (const m of MODULES) fs.writeFileSync(path.join(UI, m), '');

const FIXTURE = 'milo-studios.js';
function fixture(body) { fs.writeFileSync(path.join(UI, FIXTURE), body); }

function run() {
  try {
    const out = execFileSync(process.execPath, [path.join(gateDir, 'gate.js')],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

// ---- 0. the stub tree is green ---------------------------------------------
{
  fixture('');
  const r = run();
  check('control: an empty tree is green',
    r.code === 0 && /"t1-no-snake-top-level-keys",true/.test(r.out) &&
      /"t2-top-level-keys-match-signature",true/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 1. a camelCase top-level key is accepted ------------------------------
//
// `tts_speak(text: String)` - the JS key is `text`, the Rust param is `text`.
// The top-level rule is the default, and it must stay silent here.
{
  fixture("invoke('tts_speak', { text: 'hallo' });\n");
  const r = run();
  check('a correct top-level key is accepted',
    r.code === 0 && /"t2-top-level-keys-match-signature",true/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 2. a snake_case top-level key is caught -------------------------------
{
  fixture("invoke('tts_speak', { some_text: 'hallo' });\n");
  const r = run();
  check('a snake_case top-level key is caught',
    r.code === 1 && /"t1-no-snake-top-level-keys",false/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 3. a wrong top-level key is caught ------------------------------------
{
  fixture("invoke('tts_speak', { wrong: 'hallo' });\n");
  const r = run();
  check('a wrong top-level key is caught',
    r.code === 1 && /"t2-top-level-keys-match-signature",false/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 4. the WRAPPER hiding a top-level key is caught -----------------------
//
// The load-bearing control for this lane's change.
//
// The module wraps its payload in `args`, so the real payload is
// `{ args: { text: 'hallo' } }` - and `tts_speak` wants `text` at the TOP
// level. At runtime that resolves to no argument: InvalidArgs.
//
// The gate must SEE it. If the wrapper detection were wrong - if it
// classified every wrapped call as a struct payload and skipped it - this
// control would be green and the defect invisible.
{
  fixture([
    'function invoke(cmd, args) {',
    '  return TAURI.core.invoke(cmd, { args: args || {} });',
    '}',
    "invoke('tts_speak', { text: 'hallo' });",
    '',
  ].join('\n'));
  const r = run();
  check('a wrapper that hides a top-level key from a top-level command is caught',
    r.code === 1 && /"t2-top-level-keys-match-signature",false/.test(r.out) &&
      /sends 'args'/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 5. the WRAPPER with a struct command is accepted ---------------------
//
// The other direction, so control 4 cannot be satisfied by "always red".
// `billing_topup_quote(state, args: TopupArgs)` takes a struct, so
// `{ args: {…} }` is CORRECT, and the inner keys are the sibling gate's
// business.
{
  fixture([
    'function invoke(cmd, args) {',
    '  return TAURI.core.invoke(cmd, { args: args || {} });',
    '}',
    "invoke('billing_topup_quote', { amount: 1 });",
    '',
  ].join('\n'));
  const r = run();
  check('a wrapper with a struct command is accepted',
    r.code === 0 && /"t2-top-level-keys-match-signature",true/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 6. an args-wrapped payload to a NO-PAYLOAD command is accepted -------
//
// `milo_studio_overview` takes only `state`. An extra key in the payload is
// harmless, and the gate must not invent a finding there.
{
  fixture([
    'function invoke(cmd, args) {',
    '  return TAURI.core.invoke(cmd, { args: args || {} });',
    '}',
    "invoke('milo_studio_overview', {});",
    '',
  ].join('\n'));
  const r = run();
  check('an args-wrapped payload to a command with no payload is accepted',
    r.code === 0 && /"t2-top-level-keys-match-signature",true/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);