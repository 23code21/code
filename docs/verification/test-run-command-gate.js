// During a run, may the user send anything from the composer?
//
// Two sources disagreed, and the disagreement was invisible:
//
//   * `send_message` in main.rs documents the contract it implements:
//     "Slash arms never touch the run guard (`try_start_run` / `end_run`):
//     they answer inline without claiming the mission run slot, which is
//     what lets `/status` and `/diff` work while a run".
//   * `send()` in ide.js refused everything while running, so `/status`
//     and `/diff` were refused during a run for a reason the backend does
//     not share - and the refusal read as "everything is busy", which is
//     not what was true.
//
// The rule is three lines, so it is extracted and pinned rather than
// described. The composer's placeholder is part of the same claim: if
// `/status` works, the surface has to say so, or the capability is
// undiscoverable and its absence reads as absence.
const fs = require('fs');
const path = require('path');

const UI = process.argv[2] || path.resolve(__dirname, '..', '..', 'apps', 'desktop', 'ui');
const js = fs.readFileSync(path.join(UI, 'ide.js'), 'utf8');

let pass = 0;
const fails = [];
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
}

// The guard must be the conjunction it claims: running AND not a command.
ok('the run guard exempts `/`-commands',
  /if \(state\.isRunning && !isCmd\) \{ blocked\(\); return; \}/.test(js));
ok('isCmd is computed once, before the guard',
  (js.match(/const isCmd = text\.startsWith\('\/'\);/g) || []).length === 1);

// Scope, carefully. `send()` is the only place the exemption belongs.
// The other four unconditional blocks guard workspace and vault
// *mutations* - pickFolder, unbindWorkspace, and the two `Sperren`
// entries - and those must stay refused during a run, because rebinding
// a directory or locking the vault under an in-flight agent is a
// different act from asking it a question.
//
// The first version of this check asserted that no unconditional block
// existed anywhere, and failed on exactly these four. The code was
// right and the assertion was too broad.
const sendFn = (() => {
  const i = js.indexOf('async function send()');
  if (i === -1) return '';
  let depth = 0, started = false;
  for (let k = js.indexOf('{', i); k < js.length; k++) {
    if (js[k] === '{') { depth++; started = true; }
    else if (js[k] === '}') { depth--; if (started && depth === 0) return js.slice(i, k + 1); }
  }
  return '';
})();
ok('send() was isolated', sendFn.length > 0);
ok('send() has no unconditional run block',
  !/if \(state\.isRunning\) \{ blocked\(\); return; \}/.test(sendFn));
ok('send() still refuses a plain prompt while running',
  /state\.isRunning && !isCmd/.test(sendFn));

// And the mutations must remain blocked, counted by name.
for (const [name, re] of [
  ['pickFolder', /async function pickFolder\(\)[\s\S]{0,400}?if \(state\.isRunning\) \{ blocked\(\); return; \}/],
  ['unbindWorkspace', /async function unbindWorkspace\(\)[\s\S]{0,400}?if \(state\.isRunning\) \{ blocked\(\); return; \}/],
]) {
  ok(name + ' stays blocked during a run', re.test(js));
}

// A plain prompt is still refused. Fail-closed must not move.
const guard = js.match(/const isCmd = text\.startsWith\('\/'\);\s*\n\s*if \(state\.isRunning && !isCmd\)/);
ok('the guard sits directly after the isCmd definition', !!guard);

// The placeholder has to tell the user, or the capability is invisible
// and a refusal still looks like a refusal.
// The RUN placeholder, found by the code that sets it - not by a phrase.
//
// It used to be found by its German prefix ("? 'Milo arbeitet ..."), and
// when the surface was translated the gate could not find the string at
// all and reported "not found" for a placeholder that was still correct.
// A check that pins a language is a check that a translation breaks.
//
// Anchoring on the code is also MORE precise: it names the run
// placeholder specifically, rather than any string that happens to start
// with a particular phrase.
const ph = js.match(/els\.input\.placeholder = state\.isRunning\s*\?\s*'([^']*)'/);
ok('the run placeholder mentions `/`', !!ph && ph[1].includes('/'), ph ? ph[1] : 'not found');
ok('and it uses the typographic ellipsis, not three dots',
  !!ph && /\u2026/.test(ph[1]) && !ph[1].includes('...'));

// A run cannot be stopped from the surface, and the surface has to say
// so. Silence reads as an oversight; naming the absence reads as a
// decision. The harness `ui-runstate-harness.js` calls this
// `t6-no-fake-stop` and requires "an honest notice, no invented
// cancel" - so this asserts the statement exists and that no cancel
// control was fabricated alongside it.
ok('the run placeholder states that there is no stop',
  !!ph && /(kein Stop|no stop)/i.test(ph[1]), ph ? ph[1] : 'not found');
ok('no cancel/abort control was invented to cover for it',
  !/invoke\('(cancel_run|abort_run|stop_run|kill_switch)'/.test(js));

// The backend contract the rule rests on must still say what it said.
// The backend contract the rule rests on must still say what it said.
// Resolved from the repo root, not from the UI directory: `UI` is
// `apps/desktop/ui`, so two `..` land in `apps/` and the third path
// segment produced `apps/apps/...`.
const ROOT = path.resolve(UI, '..', '..', '..');
const mr = fs.readFileSync(path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src', 'main.rs'), 'utf8');
ok('the backend still documents the inline-slash contract',
  /Slash arms never touch the run guard/.test(mr));
ok('and still names the commands that rely on it',
  /`\/status` and `\/diff` work while a run/.test(mr));

// A tab may run in the background while the focused one is free; the
// guard reads the focused tab's state, so it must not consult the tab
// list. (Regression guard: `state.isRunning` vs a cross-tab lookup.)
ok('the guard uses the focused chat state, not a tab scan',
  !/if \(state\.isRunning && !isCmd\) \{[^}]*tabs\.(find|some)/.test(js));

console.log('');
if (fails.length) {
  console.log('FAILED (' + fails.length + '):');
  for (const f of fails) console.log('  ' + f);
  process.exitCode = 1;
} else {
  console.log('all assertions passed (' + pass + ')');
}