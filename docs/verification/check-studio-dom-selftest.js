// Negative controls for `check-studio-dom.js`.
//
// The gate is the one that says "the window would throw on first use" and
// "elements render unstyled" - the two failures that survive review because
// they look deliberate. A gate nobody has tried to break is a gate nobody
// knows is working.
//
// The gate takes the UI directory as a positional argument, so each control
// gets a scratch copy of that directory and nothing else. The scratch also
// holds `../src-tauri/src/studio.rs`, because the gate reads the backend
// from there to check the command names.
//
// Run: node docs/verification/check-studio-dom-selftest.js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const GATE = path.join(__dirname, 'check-studio-dom.js');

let pass = 0;
let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-studio-dom-selftest-'));
const UI = path.join(DIR, 'ui');
const RUST = path.join(DIR, 'src-tauri', 'src');
fs.mkdirSync(UI, { recursive: true });
fs.mkdirSync(RUST, { recursive: true });

const FILES = [
  ['apps/desktop/ui/milo-studios.html', path.join(UI, 'milo-studios.html')],
  ['apps/desktop/ui/milo-studios.js', path.join(UI, 'milo-studios.js')],
  ['apps/desktop/ui/milo-studios.css', path.join(UI, 'milo-studios.css')],
  // The workbench page. The gate reads it for the ids the studio is
  // mounted into, so a scratch without it knows fewer ids than the real
  // tree and the control "the real window is green" fails for a reason
  // that has nothing to do with the window.
  ['apps/desktop/ui/ide.html', path.join(UI, 'ide.html')],
  ['apps/desktop/src-tauri/src/studio.rs', path.join(RUST, 'studio.rs')],
];
for (const [rel, dst] of FILES) fs.copyFileSync(path.join(REPO, rel), dst);

const PRISTINE = {};
for (const [, dst] of FILES) PRISTINE[dst] = fs.readFileSync(dst, 'utf8');

function restore() {
  for (const [, dst] of FILES) fs.writeFileSync(dst, PRISTINE[dst]);
}

function edit(dst, fn) {
  const t = fs.readFileSync(dst, 'utf8');
  const after = fn(t);
  if (after === t) { console.error('control edited nothing in ' + dst); process.exit(2); }
  fs.writeFileSync(dst, after);
}

function run() {
  try {
    const out = execFileSync(process.execPath, [GATE, UI], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

const HTML = path.join(UI, 'milo-studios.html');
const JS = path.join(UI, 'milo-studios.js');
const CSS = path.join(UI, 'milo-studios.css');
const RS = path.join(RUST, 'studio.rs');

// ---- 0. the unplanted tree is green -----------------------------------------
{
  restore();
  const r = run();
  check('control: the real window is green',
    r.code === 0, 'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 1. an id the script asks for is not in the markup ---------------------
{
  restore();
  edit(HTML, (t) => t.replace(/id="ms-title"/, 'id="ms-title-renamed"'));
  const r = run();
  check('an id the script asks for and the markup lacks is caught',
    r.code === 1 && /asked for but not present\s+1/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 2. a class the script applies has no rule ----------------------------
{
  restore();
  edit(JS, (t) => t.replace("'ms-empty'", "'ms-empty ms-class-with-no-rule'"));
  const r = run();
  check('a class with no rule in the stylesheet is caught',
    r.code === 1 && /applied but not defined in css\s+1/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 3. a UTF-8 BOM is caught ----------------------------------------------
{
  restore();
  edit(JS, (t) => '\uFEFF' + t);
  const r = run();
  check('a UTF-8 BOM on the window script is caught',
    r.code === 1 && /starts with a UTF-8 BOM/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 4. a command the window names is not implemented ----------------------
//
// The helper-call direction: the window routes most actions through
// `act(cmd, …)`, which a regex that only matches `invoke('…')` cannot see.
{
  restore();
  edit(JS, (t) => t.replace("'milo_studio_overview'", "'milo_studio_overview', 'milo_studio_not_implemented'"));
  const r = run();
  check('a command the window names and the backend lacks is caught',
    r.code === 1 && /named but not implemented\s+1/.test(r.out) &&
      /milo_studio_not_implemented/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-6).join('\n        '));
}

// ---- 5. a missing file is refused, not silently passed --------------------
{
  restore();
  fs.rmSync(CSS);
  const r = run();
  check('a missing window file is refused with its own exit code',
    r.code === 2, 'exit=' + r.code);
  fs.copyFileSync(path.join(REPO, 'apps/desktop/ui/milo-studios.css'), CSS);
}

fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);