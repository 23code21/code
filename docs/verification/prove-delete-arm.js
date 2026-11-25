// Prove `test-delete-arm.js` can fail.
//
// A green check that cannot go red is worse than no check: it buys the
// appearance of evidence. So every assertion gets the defect it is
// supposed to detect planted in front of it, and the gate has to name
// that assertion.
//
// Runs against a COPY. The real ide.js is read-only here by construction.
//
// The first run of this file proved only 11 of 15. Two of the four gaps
// were its own bugs, not the gate's: anchors were written with bare "\n"
// against a CRLF file, so two mutations silently never applied (SKIP), and
// one target name was missing the gate's leading "and". That is why the
// line ending is now taken from the file instead of being assumed - a
// proof harness that quietly skips is the exact thing being guarded against.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps', 'desktop', 'ui');
const TMP = path.join(require('os').tmpdir(), 'milo-delete-arm-proof');
const GATE = path.join(ROOT, 'docs', 'verification', 'test-delete-arm.js');
const pristine = fs.readFileSync(path.join(UI, 'ide.js'), 'utf8');

const EOL = pristine.includes('\r\n') ? '\r\n' : '\n';
const nl = (s) => s.split('\n').join(EOL);

fs.rmSync(TMP, { recursive: true, force: true });
fs.mkdirSync(TMP, { recursive: true });

function runGate() {
  try {
    const out = execFileSync('node', [GATE, TMP], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    return { code: 0, out: String(out) };
  } catch (e) {
    return {
      code: e.status === undefined ? -1 : e.status,
      out: String(e.stdout || '') + String(e.stderr || ''),
    };
  }
}

const MUTATIONS = [
  {
    name: 'the arm becomes a latch again (no expiry)',
    mustGoRed: 'the arm expires on the clock',
    from: 'if (Date.now() - state.pendingDeleteAt > DELETE_ARM_MS) {',
    to: 'if (false) {',
  },
  {
    name: 'the bare comparison comes back',
    mustGoRed: 'the bare latching comparison is gone',
    from: 'if (!deleteArmed(c)) {',
    to: 'if (state.pendingDelete !== c.id) {',
  },
  {
    name: 'timestamp left undefined -> NaN check, never expires',
    mustGoRed: 'the timestamp is initialised to a number',
    from: 'pendingDeleteAt: 0,',
    to: 'pendingDeleteAt: undefined,',
  },
  {
    name: 'the arm is set but never stamped',
    mustGoRed: 'the arm is stamped when it is set',
    from: 'state.pendingDeleteAt = Date.now();',
    to: 'state.pendingDeleteAt = state.pendingDeleteAt;',
  },
  {
    name: 'the window constant is gone',
    mustGoRed: 'the arm window is declared as a named constant',
    from: 'const DELETE_ARM_MS = 3200;',
    to: 'const DELETE_ARM_MS = 3200',
  },
  {
    name: 'window outruns its own notice',
    mustGoRed: 'the window and the notice last exactly as long',
    from: 'const DELETE_ARM_MS = 3200;',
    to: 'const DELETE_ARM_MS = 9000;',
  },
  {
    name: 'the notice no longer names the way out',
    mustGoRed: 'the notice names the way out',
    from: "notice('Click Delete again to confirm. Esc cancels.', 3200);",
    to: "notice('Click Delete again to confirm.', 3200);",
  },
  {
    name: 'arming no longer re-renders (state invisible)',
    mustGoRed: 'arming re-renders, so the button can show it',
    from: '    renderSetup();\n    renderHistory();\n    return;',
    to: '    return;',
  },
  {
    name: 'the button title drops the armed state',
    mustGoRed: 'the trash button title states the armed state',
    from: "deleteArmed(c) ? 'Click again to delete · Esc cancels' : 'Delete this chat'",
    to: "'Delete this chat'",
  },
  {
    name: 'Escape no longer disarms',
    mustGoRed: 'Escape clears the armed delete',
    from: 'else if (state.pendingDelete !== null) {\n      state.pendingDelete = null;\n      renderSetup();\n      renderHistory();\n    }\n    else {',
    to: 'else {',
  },
  {
    name: 'the unbind disarm disappears too',
    mustGoRed: 'and the unbind disarm is still there beside it',
    from: 'armed.confirmUnbind = false; refreshWorkspace();',
    to: 'armed.confirmUnbind = false;',
  },
  {
    name: 'Escape disarms the delete BEFORE the dialogs',
    mustGoRed: 'and only then disarms the pending delete',
    from: "if (!els.consent.classList.contains('hidden')) answerConsent(false);",
    to: "if (state.pendingDelete !== null) { state.pendingDelete = null; renderSetup(); }\n    else if (!els.consent.classList.contains('hidden')) answerConsent(false);",
  },
  {
    name: 'the clone dialog loses the key',
    mustGoRed: 'Escape dismisses the dialogs first, in that order',
    from: "else if (!els.clone.classList.contains('hidden')) closeClone();",
    to: '',
  },
  {
    name: 'the delete silently stops working',
    mustGoRed: 'the second click still deletes',
    from: "await invoke('delete_chat', { chatId: c.id });",
    to: '/* nothing */',
  },
  {
    name: 'a second delete path appears',
    mustGoRed: 'exactly one delete path exists',
    from: "await invoke('delete_chat', { chatId: c.id });",
    to: "await invoke('delete_chat', { chatId: c.id }); await invoke('delete_chat', { chatId: c.id });",
  },
  {
    name: 'a native confirm() dialog is reached for',
    mustGoRed: 'no native confirm() was reached for',
    from: 'async function removeChat(c) {',
    to: 'async function removeChat(c) {\n  if (!window.confirm("really?")) return;',
  },
  {
    name: 'the guard falls back to the focused chat again',
    mustGoRed: "and never falls back to the focused chat's run state",
    from: 'const busy = !!(victim && victim.running);',
    to: 'const busy = tabById(c.id) ? tabById(c.id).running : state.isRunning;',
  },
  {
    name: 'the guard reads the FOCUSED tab instead of the row',
    mustGoRed: 'the guard reads the tab of the chat being deleted',
    from: 'const victim = tabById(c.id);',
    to: 'const victim = tabById(state.activeTab);',
  },
  {
    name: 'a run in ANOTHER chat re-blocks the delete',
    mustGoRed: "and never falls back to the focused chat's run state",
    from: 'const busy = !!(victim && victim.running);',
    to: 'const busy = !!(victim && victim.running) || state.isRunning;',
  },
  {
    name: 'the run guard stops blocking',
    mustGoRed: 'the run guard still comes first',
    from: 'if (busy) { blocked(); return; }',
    to: 'if (false) { blocked(); return; }',
  },
  {
    name: 'the arm is not cleared before the delete',
    mustGoRed: 'the arm is cleared before the delete, not after',
    from: 'state.pendingDelete = null;\n  try {',
    to: 'try {',
  },
];

fs.writeFileSync(path.join(TMP, 'ide.js'), pristine, 'utf8');
const base = runGate();
console.log('baseline (unmutated copy): exit=' + base.code
  + (base.code === 0 ? '   GREEN, as required' : '   PROBLEM: already red\n' + base.out));
console.log('line ending taken from the file: ' + JSON.stringify(EOL));
// Why the gate strips comments before its negative checks. Without this the
// reasoning above the guard - which NAMES state.isRunning - would trip it,
// and the fix would have been to weaken the assertion instead of to make it
// say what it means.
const rawSpan = (pristine.match(/async function removeChat\(c\) \{[\s\S]*?\n\}/) || [''])[0];
const mentionsInProse = rawSpan.includes('state.isRunning');
console.log('the guard span mentions state.isRunning in prose (comments '
  + 'must be stripped or the negative check is a lie): ' + mentionsInProse);
console.log('');
if (base.code !== 0) process.exit(1);

let bad = 0;
for (const m of MUTATIONS) {
  const from = nl(m.from);
  if (!pristine.includes(from)) {
    console.log('NOT PROVEN ' + m.name);
    console.log('          anchor absent from source: ' + JSON.stringify(m.from.slice(0, 70)));
    bad++;
    continue;
  }
  fs.writeFileSync(path.join(TMP, 'ide.js'), pristine.replace(from, nl(m.to)), 'utf8');
  const r = runGate();
  const redOnTarget = r.code !== 0 && r.out.includes('FAIL  ' + m.mustGoRed);
  console.log((redOnTarget ? 'PROVEN     ' : 'NOT PROVEN ') + m.name);
  if (redOnTarget) {
    const names = [];
    r.out.split('\n').forEach((l) => {
      if (l.startsWith('FAIL  ')) {
        const n = l.replace(/^FAIL\s+/, '').split(' - ')[0];
        if (names.indexOf(n) === -1) names.push(n);
      }
    });
    console.log('            also caught: ' + names.filter((n) => n !== m.mustGoRed).join(', '));
  } else {
    console.log('            exit=' + r.code + ', expected red on: ' + m.mustGoRed);
    bad++;
  }
}

fs.writeFileSync(path.join(TMP, 'ide.js'), pristine, 'utf8');
console.log('\n' + (MUTATIONS.length - bad) + '/' + MUTATIONS.length
  + ' mutations proven capable of turning the gate red');
process.exit(bad === 0 ? 0 : 1);