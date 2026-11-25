// Negative controls for `studio-integration-check.js`.
//
// The gate is the one that says "the Studios surface is wired to the
// backend". A gate nobody has tried to break is a gate nobody knows is
// working, and this one had two of its checks go red for a reason that
// was NOT a defect: the window was translated to English while the gate
// was being written, and the checks asserted UI COPY rather than
// BEHAVIOUR. A control that only proves the copy is asserted would have
// caught that - and would have been wrong to.
//
// So the controls below plant BEHAVIOURAL defects: a command that does
// not exist, a log that is not rendered, a class no rule matches, an
// archive that cannot be undone, a station with no renderer.
//
// The gate reads its files relative to `process.cwd()`, so each control
// gets a scratch copy of the tree it needs and runs the gate there.
//
// Run: node docs/verification/studio-integration-check-selftest.js
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const REPO = path.resolve(__dirname, '..', '..');
const GATE = path.join(__dirname, 'studio-integration-check.js');

let pass = 0;
let fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fail++; console.log('FAIL  ' + name + (detail ? '\n        ' + detail : '')); }
}

const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-studio-integration-selftest-'));

// Every file the gate reads.
const FILES = [
  'apps/desktop/src-tauri/src/studio.rs',
  'apps/desktop/src-tauri/src/main.rs',
  'apps/desktop/src-tauri/tauri.conf.json',
  'apps/desktop/ui/milo-studios.js',
  'apps/desktop/ui/milo-studios.html',
  'apps/desktop/ui/milo-studios.css',
  'apps/desktop/ui/ide.js',
  // The workbench stylesheet: the gate reads it too, because a class may
  // be defined there rather than in the studio's own stylesheet.
  'apps/desktop/ui/ide.css',
  // The app's entry page and the bundle icons: the launch-readiness
  // checks look for them.
  'apps/desktop/ui/index.html',
  'apps/desktop/src-tauri/icons/32x32.png',
  'apps/desktop/src-tauri/icons/128x128.png',
  'apps/desktop/src-tauri/icons/icon.ico',
  'crates/core/src/module_registry.rs',
  'crates/core/Cargo.toml',
  'crates/core/src/milo_studio/mod.rs',
  'crates/core/src/milo_studio/store.rs',
  'crates/core/src/milo_studio/domain.rs',
  // The engine: the gate reads it to prove the shot wire carries the
  // provider's own percentage instead of a constant. A fixture without it
  // made the gate throw rather than fail, which is a broken control.
  'crates/core/src/milo_studio/engine.rs',
];
for (const rel of FILES) {
  const dst = path.join(DIR, rel);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(path.join(REPO, rel), dst);
}

const PRISTINE = {};
for (const rel of FILES) PRISTINE[rel] = fs.readFileSync(path.join(DIR, rel), 'utf8');

function restore() {
  for (const rel of FILES) fs.writeFileSync(path.join(DIR, rel), PRISTINE[rel]);
}

function edit(rel, fn) {
  const p = path.join(DIR, rel);
  const before = fs.readFileSync(p, 'utf8');
  const after = fn(before);
  if (after === before) {
    console.log('        (the mutation changed nothing - the control is broken)');
  }
  fs.writeFileSync(p, after);
}

// Runs the gate in the scratch tree. Returns the failing check names.
function runGate() {
  let out = '';
  try {
    out = execFileSync(process.execPath, [GATE], { cwd: DIR, encoding: 'utf8' });
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
  }
  return out.split('\n')
    .filter((l) => l.startsWith('FAIL '))
    .map((l) => l.slice(5).trim());
}

// A control: mutate, the gate must go red naming that check, then the
// tree is restored and the gate must be green again.
function control(name, rel, fn, expectedCheckFragment) {
  restore();
  edit(rel, fn);
  const failed = runGate();
  const fired = failed.some((f) => f.includes(expectedCheckFragment));
  check(name + ' - the gate goes red', fired,
    'failed checks were: ' + (failed.length ? failed.join(' | ') : '(none)'));
  restore();
  const clean = runGate();
  check(name + ' - and green again when restored', clean.length === 0,
    'still failing: ' + clean.join(' | '));
}

// A control for a MISSING file. Editing a file does not make it absent,
// and a gate that checks existence cannot be proved by a mutation that
// only changes its content.
function controlMissing(name, rel, expectedCheckFragment) {
  restore();
  const p = path.join(DIR, rel);
  const saved = fs.readFileSync(p);
  fs.unlinkSync(p);
  const failed = runGate();
  const fired = failed.some((f) => f.includes(expectedCheckFragment));
  check(name + ' - the gate goes red', fired,
    'failed checks were: ' + (failed.length ? failed.join(' | ') : '(none)'));
  fs.writeFileSync(p, saved);
  const clean = runGate();
  check(name + ' - and green again when restored', clean.length === 0,
    'still failing: ' + clean.join(' | '));
}

// The real tree must be green to begin with. If it is not, every control
// below is measuring noise.
const real = (() => {
  let out = '';
  try {
    out = execFileSync(process.execPath, [GATE], { cwd: REPO, encoding: 'utf8' });
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
  }
  return out.split('\n').filter((l) => l.startsWith('FAIL '));
})();
check('the real tree is green', real.length === 0, 'failing: ' + real.join(' | '));

control('a command the window calls does not exist',
  'apps/desktop/src-tauri/src/studio.rs',
  (s) => s.replace(/pub async fn milo_studio_overview\(/, 'pub async fn milo_studio_overview_removed('),
  'every command the window calls is defined');

control('the audit trail is not on the wire',
  'apps/desktop/src-tauri/src/studio.rs',
  (s) => s.replace(/    activity: Vec<ActivityWire>,/, '    agent_runs: Vec<ActivityWire>,'),
  'the decision log arrives as `activity`');

control('the audit trail is built from the action-row classes',
  'apps/desktop/ui/milo-studios.js',
  (s) => s.replace(/el\('div', 'ms-log'\)/g, "el('div', 'ms-acts')"),
  'the audit trail uses the log classes');

control('a class the window applies has no rule',
  'apps/desktop/ui/milo-studios.js',
  (s) => s.replace(/RENDER\.quality = function quality\(\)/,
    'RENDER.quality = function quality() { const unused = el(\'div\', \'ms-no-such-rule\');'),
  'every class the window applies is defined in a stylesheet');

control('an aspect ratio the window asks for does not exist',
  'apps/desktop/ui/milo-studios.css',
  (s) => s.replace(/\.ar-916 \{[^}]*\}\n?/, ''),
  'every aspect ratio the window can ask for exists in the stylesheet');

control('a station has no renderer',
  'apps/desktop/ui/milo-studios.js',
  (s) => s.replace(/RENDER\.quality = function quality\(\)/, 'RENDER.qualityX = function quality()'),
  'every station has a renderer');

control('the archive cannot be brought back',
  'apps/desktop/ui/milo-studios.js',
  (s) => s.replace(/restoreArchived\(/g, 'restoreArchivedDisabled('),
  'archived productions are listed and can be brought back');

control('archiving no longer asks first',
  'apps/desktop/ui/milo-studios.js',
  // Anchored on the ARCHIVE confirm, not the first `if (!window.confirm(` in
  // the file: a regex replaces the first match, and the delete confirm
  // comes earlier - so an unanchored mutation would have changed the
  // wrong function and the control would have proved nothing.
  (s) => s.replace(
    /if \(!window\.confirm\('Production "' \+ title \+ '" for real\? It disappears/,
    "if (false && !window.confirm('Production \" + title + '\" for real? It disappears"),
  'archiving says what it does before it does it');
control('a running production can be archived out from under its driver',
  'apps/desktop/src-tauri/src/studio.rs',
  (s) => s.replace(/if state\.studio_runtime\.is_running\(args\.project_id\)\.await \{\s*return Err\("Die Produktion läuft gerade\. Bitte zuerst anhalten, dann archivieren\."\.into\(\)\);\s*\}/, ''),
  'a running production cannot be archived out from under its driver');

control('the window looks up an element the page does not have',
  'apps/desktop/ui/milo-studios.js',
  (s) => s.replace(/\$\('ms-project-list'\)/, "$('ms-no-such-element')"),
  'every element the window looks up exists in the page');

control('a studio command is defined but never registered',
  'apps/desktop/src-tauri/src/main.rs',
  (s) => s.replace(/            studio::milo_studio_project_unarchive,\n/, ''),
  'every defined studio command is registered');

// --- launch readiness ------------------------------------------------------
// A blank window on launch is not a compile error, so these are the
// checks that would catch it.
control('the window page carries an inline script the CSP forbids',
  'apps/desktop/ui/milo-studios.html',
  (s) => s.replace('</body>', '<script>window.x = 1;</script></body>'),
  'the window page has no inline script, style or handler');

controlMissing('the app has no entry page',
  'apps/desktop/ui/index.html',
  'the entry page and the bundle icons exist');
control('the studio window points at a page that does not ship',
  'apps/desktop/src-tauri/src/main.rs',
  (s) => s.replace(/STUDIO_WINDOW_URL: &str = "milo-studios\.html"/,
    'STUDIO_WINDOW_URL: &str = "milo-studios-missing.html"'),
  'the studio window is a page of the frontend bundle');

control('the app is behind a login gate',
  'apps/desktop/ui/ide.js',
  (s) => s.replace(/invoke\('vault_open_local'\)/, 'invoke(\'vault_open_local_DISABLED\')'),
  'the app has no login gate in front of it');

control('an unconfigured provider shows only a description, not the instruction',
  'apps/desktop/ui/milo-studios.js',
  (s) => s.replace(
    /providerReady[\s\S]{0,300}?\? String\(c\.disclosure \|\| r\.reason \|\| 'not configured'\)\s*:\s*String\(r\.reason \|\| c\.disclosure \|\| 'not configured'\)/,
    "providerReady ? String(c.disclosure || r.reason || 'not configured') : String(c.disclosure || 'not configured')"),
  'an unconfigured provider shows the instruction, not just a description');

// --- the reasons the backend sends ----------------------------------------
// The window used to compose a reason of its own for every cause, so a
// locked shot claimed to be about the budget. These controls prove the
// checks above can still go red.
control('the window composes the regeneration reason itself again',
  'apps/desktop/ui/milo-studios.js',
  (s) => s.replace('regen.title = shot.canRegenerateReason',
    "regen.title = 'The budget or the retry limit does not allow another generation.'"),
  'the regenerate button shows the reason the backend sent');

control('the command and the window no longer share one predicate',
  'crates/core/src/milo_studio/domain.rs',
  (s) => s.replace('pub fn regeneration_refusal', 'fn regeneration_refusal_removed'),
  'the command and the window share ONE regeneration predicate');

control('the shot wire hardcodes the progress again',
  'apps/desktop/src-tauri/src/studio.rs',
  (s) => s.replace('progress: s.progress,', 'progress: None,'),
  'the shot wire carries the provider percentage, not a constant');

control('the export button shows the production\'s reason again',
  'apps/desktop/ui/milo-studios.js',
  (s) => s.replace('v.exportBlockedReason ||', 'v.blockedReason ||'),
  "the export button shows the export's own reason");

control('the progress meter is collapsed to zero width again',
  'apps/desktop/ui/milo-studios.css',
  (s) => s.replace('.ms-meter {\n  display: flex;', '.ms-meter > i { width: 0; }\n.ms-meter {\n  display: flex;'),
  'the progress meter is not collapsed to zero width');

// The window rendered as a black rectangle because the page background
// overlay paints above it. These controls remove the two properties that
// prevent that.
control('the window drops below the page background overlay',
  'apps/desktop/ui/milo-studios.css',
  (s) => s.replace(/(\.ms-root \{[\s\S]*?)position:\s*relative;\s*\n\s*z-index:\s*1;/, '$1'),
  'the studio window is above the page background overlay');

control('the root no longer fills the window',
  'apps/desktop/ui/milo-studios.css',
  (s) => s.replace(/(\.ms-root \{[\s\S]*?)flex:\s*1;\s*\n\s*min-width:\s*0;\s*\n\s*width:\s*100%;/, '$1'),
  'the studio root fills the window');

restore();
fs.rmSync(DIR, { recursive: true, force: true });

console.log('');
console.log(fail ? fail + ' control(s) failed' : 'all ' + pass + ' controls green');
process.exit(fail ? 1 : 0);