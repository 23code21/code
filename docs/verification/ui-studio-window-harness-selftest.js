// Negative controls for `ui-studio-window-harness.js`.
//
// The harness runs the window. That is the only way to know it works - and
// it is also the easiest way to write a check that cannot fail, because a
// DOM shim can be made permissive enough to let anything through.
//
// So: each control plants ONE defect, runs the REAL harness against it, and
// asserts the harness reports it. A control that had to be weakened to pass
// would have hidden the finding it was written to surface.
//
// The window is copied to a temp file and mutated there. The real file is
// never touched.
//
// Run: node docs/verification/ui-studio-window-harness-selftest.js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const HERE = __dirname;
const REPO = path.resolve(HERE, '..', '..');
const UI = path.join(REPO, 'apps', 'desktop', 'ui');
const HARNESS = path.join(HERE, 'ui-studio-window-harness.js');

let pass = 0;
let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-studio-window-selftest-'));
const PRISTINE = fs.readFileSync(path.join(UI, 'milo-studios.js'), 'utf8');

/** Write a mutated copy of the window and run the harness against it. */
function run(mutate) {
  const p = path.join(DIR, 'milo-studios.js');
  const src = mutate ? mutate(PRISTINE) : PRISTINE;
  if (mutate && src === PRISTINE) {
    console.error('control edited nothing - the anchor moved');
    process.exit(2);
  }
  fs.writeFileSync(p, src);
  try {
    const out = execFileSync(process.execPath, [HARNESS], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
      env: Object.assign({}, process.env, { MILO_STUDIO_WINDOW_SCRIPT: p }),
    });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

// The harness must be told which script to run. The stock harness reads the
// real file, so the selftest needs a way in. The environment variable is the
// hook; the harness reads it and falls back to the real file.
const harnessSrc = fs.readFileSync(HARNESS, 'utf8');
if (!harnessSrc.includes('MILO_STUDIO_WINDOW_SCRIPT')) {
  console.error('the harness has no script hook - the selftest cannot plant anything');
  process.exit(2);
}

// ---- 0. the real window is green -------------------------------------------
{
  const r = run(null);
  check('control: the real window is green',
    r.code === 0 && /the window boots, renders/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 1. a window that throws at MODULE SCOPE is caught --------------------
//
// Not inside `boot()`: `boot()` catches its own failures, so a throw in
// there is swallowed and shows a toast (control 2). A throw at module scope
// is not caught by anything, and the harness must see it.
{
  const r = run((s) => 'throw new Error("planted module-scope failure");\n' + s);
  check('a window that throws while booting is caught',
    r.code === 1 && /threw while booting/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 2. a window that fails inside boot and shows a toast is caught -------
//
// `boot()` catches its own failures, so a broken window does not throw - it
// shows a toast. A harness that only watched for exceptions would call that
// a pass.
{
  const r = run((s) => s.replace('async function boot() {', 'async function boot() {\n  throw new Error("planted inner failure");'));
  check('a window that fails inside boot and toasts is caught',
    r.code === 1 && /failure toast|without calling the backend/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 3. a window that never calls the backend is caught -------------------
{
  const r = run((s) => s.replace('async function boot() {', 'async function boot() {\n  return;'));
  check('a window that never calls the backend is caught',
    r.code === 1 && /without calling the backend/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 4. a window that renders a resolution the tier rejects is caught ----
//
// The hardcoded `480p` the eco tier rejects with a 400. The window is
// supposed to replace the select's options with the capability list; this
// control takes that away.
{
  const r = run((s) => s.replace('    clear(resSel);', '    // planted: the select keeps its hardcoded options'));
  check('a resolution the tier rejects staying in the list is caught',
    r.code === 1 && /resolution list holds only what the tier accepts/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 5. a window with its own brief limit is caught -----------------------
//
// The limit is the core's number. A window that carries its own - as it did,
// at 8000 against the core's 4000 - silently discards half the prompt.
{
  const r = run((s) => s.replace('caps().maxBriefChars', '8000'));
  check('a window with its own brief limit is caught',
    r.code === 1 && /brief limit is the core limit/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 6. a window that renders the wrong budget is caught ------------------
//
// The fixture's ledger says 4.20 EUR spent. A window that renders something
// else is not showing the ledger, and the whole point of the budget is that
// it does.
{
  const studioSrc = fs.readFileSync(path.join(REPO, 'apps', 'desktop', 'src-tauri', 'src', 'studio.rs'), 'utf8');
  const p = path.join(DIR, 'studio.rs');
  fs.writeFileSync(p, studioSrc.replace('spent_micros: 4_200_000,', 'spent_micros: 9_900_000,'));
  // The harness reads the studio.rs next to the script it is told to run.
  const r = (() => {
    try {
      const out = execFileSync(process.execPath, [HARNESS], {
        encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
        env: Object.assign({}, process.env, {
          MILO_STUDIO_WINDOW_SCRIPT: path.join(DIR, 'milo-studios.js'),
          MILO_STUDIO_STUDIO_RS: p,
        }),
      });
      return { code: 0, out };
    } catch (e) {
      return { code: e.status === undefined ? -1 : e.status, out: (e.stdout || '') + (e.stderr || '') };
    }
  })();
  check('a budget that does not match the ledger is caught',
    r.code === 1 && /budget is rendered from the ledger/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 7. a window that stops checking the brief length is caught ---------
//
// The engine refuses a brief under twelve characters. A window that does not
// check it creates a production that halts on its first tick, with the
// refusal arriving from the backend instead of the form.
{
  const r = run((s) => s.replace('if (brief.length < 12) {', 'if (false) {'));
  check('a window without the brief length check is caught',
    r.code === 1 && /refused in the form|refused brief never reaches/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 8. a window that sends a resolution the tier rejects is caught ------
{
  const r = run((s) => s.replace("resolution: $('ms-new-res').value,", "resolution: '480p',"));
  check('a window sending a resolution the tier rejects is caught',
    r.code === 1 && /resolution is one the tier accepts/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 9. a module that cannot fetch its markup is caught -----------------
//
// The surface path fetches `milo-studios.html` and imports its root into
// the panel host. If the fetch cannot succeed, the studio never mounts and
// the workbench shows an empty panel. The harness has to see that.
{
  const r = run((s) => s.replace("fetch('milo-studios.html'", "fetch('milo-studios-missing.html'"));
  check('a module that cannot fetch its markup is caught',
    r.code === 1 && /mounts into the workbench/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 10. a window that hides the credit balance is caught -------------
//
// The balance is the one number that stops a render. A window that does
// not state it next to the budget lets a user plan a film that cannot be
// rendered.
{
  const r = run((s) => s.replace("w.textContent = 'guthaben ' + euro(wallet) +", "w.textContent = '' + euro(wallet) +"));
  check('a window that hides the credit balance is caught',
    r.code === 1 && /credit balance is stated/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

// ---- 11. a station that cannot be built is caught -------------------------
//
// The window swallows a broken station into a note ("The view could not be
// built: ..."), so a station that throws looks like a station that is merely
// empty. The harness walks every station and has to catch that note.
{
  const r = run((s) => s.replace(
    /RENDER\.shots = function shotsStation\(\) \{/,
    "RENDER.shots = function shotsStation() { throw new Error('this station is broken');"));
  check('a station that cannot be built is caught',
    r.code === 1 && /every station of the window can be built/.test(r.out),
    'exit=' + r.code + '\n        ' + r.out.trim().split('\n').slice(-8).join('\n        '));
}

fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);