// May an armed irreversible delete be disarmed?
//
// `removeChat()` arms on the first click of the trash icon and deletes on
// the second. The arm was a bare `state.pendingDelete !== c.id` comparison,
// which is not a confirm - it is a latch. Four consequences, all from the
// code, none of them visible on screen:
//
//   1. No lifetime. The notice said "click Delete again" for 3.2s; the
//      armed state had none. Click the trash again ten minutes later and the
//      chat is gone, on a click the user reads as "arm", not "confirm".
//   2. Global, not per-view. Arm chat X, switch projects, come back later -
//      X is still armed. The same latch, one layer out.
//   3. Escape did not disarm it, while Escape *does* disarm the workspace
//      unbind (`tab.confirmUnbind`). The house already had the answer for
//      exactly this worry and this flag did not use it.
//   4. The armed state was invisible. A transient toast is not a control:
//      look away for a second and nothing on screen says a delete is waiting.
//
// So this pins the disarm path and, just as important, that the delete is
// still reachable - disarming an arm is not the same as disarming the action.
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

// ---- the arm has a lifetime ------------------------------------------------
ok('the arm window is declared as a named constant',
  /const DELETE_ARM_MS = \d+;/.test(js));
ok('`deleteArmed()` exists and is what gates the second click',
  /function deleteArmed\(c\) \{/.test(js) && /if \(!deleteArmed\(c\)\) \{/.test(js));

// The bare comparison is the defect: it can never expire. Assert it is gone,
// not merely that something better was added next to it.
ok('the bare latching comparison is gone',
  !/if \(state\.pendingDelete !== c\.id\) \{/.test(js));
ok('the arm expires on the clock',
  /Date\.now\(\) - state\.pendingDeleteAt > DELETE_ARM_MS/.test(js));

// `Date.now() - undefined` is NaN, and `NaN > 3200` is false: an arm whose
// timestamp was never stamped would silently never expire - the latch, back
// again, wearing a lifetime check. So the initial value has to be a number.
ok('the timestamp is initialised to a number, not left undefined',
  /pendingDeleteAt: 0,/.test(js),
  'with `undefined`, NaN > DELETE_ARM_MS is false and the arm never expires');
ok('the arm is stamped when it is set',
  /state\.pendingDeleteAt = Date\.now\(\);/.test(js));

// ---- the announcement and the state end together ----------------------------
// A window longer than its own notice leaves an armed state nobody was told
// about; shorter and the button still reads "armed" after the message is gone.
const win = (js.match(/const DELETE_ARM_MS = (\d+);/) || [])[1];
const noticeMs = (js.match(/Click Delete again to confirm\. Esc cancels\.', (\d+)\)/) || [])[1];
ok('the window and the notice last exactly as long',
  !!win && !!noticeMs && win === noticeMs,
  'window=' + win + 'ms notice=' + noticeMs + 'ms');
ok('the notice names the way out',
  /Click Delete again to confirm\. Esc cancels\./.test(js));

// ---- the armed state is visible, not only toasted --------------------------
ok('arming re-renders, so the button can show it',
  /if \(!deleteArmed\(c\)\) \{[\s\S]{0,400}?renderSetup\(\);/.test(js));
ok('the trash button title states the armed state',
  /deleteArmed\(c\) \? 'Click again to delete · Esc cancels' : 'Delete this chat'/.test(js));

// ---- Escape disarms, like the unbind it now sits beside --------------------
ok('Escape clears the armed delete',
  /else if \(state\.pendingDelete !== null\) \{\s*state\.pendingDelete = null;\s*renderSetup\(\);/.test(js));
ok('and the unbind disarm is still there beside it',
  /armed\.confirmUnbind = false; refreshWorkspace\(\);/.test(js));

// Escape must not swallow the dialogs. A dialog is the thing actually in
// front of the user, so it gets the key first and the armed delete gets
// whatever is left.
//
// Order, not presence. The first version of this check asked only that all
// four calls appear somewhere in the chain - and a chain that disarmed the
// delete *before* the consent dialog passed it, while taking Escape away
// from the dialog. That is the defect this assertion exists to prevent, so
// it compares positions.
const chainM = js.match(/if \(e\.key === 'Escape'\) \{[\s\S]{0,900}?confirmUnbind/);
const chain = chainM ? chainM[0] : '';
const at = (s) => chain.indexOf(s);
ok('Escape dismisses the dialogs first, in that order',
  !!chain
  && at('answerConsent(false)') >= 0
  && at('closePalette()') > at('answerConsent(false)')
  && at('closeClone()') > at('closePalette()')
  && at('closeServerDialog()') > at('closeClone()'),
  'chain: ' + JSON.stringify(chain.slice(0, 60)));
ok('and only then disarms the pending delete',
  at('state.pendingDelete !== null') > at('closeServerDialog()'),
  'the armed delete branch sits at index ' + at('state.pendingDelete !== null')
  + ', the last dialog at ' + at('closeServerDialog()'));

// ---- the delete is still reachable -----------------------------------------
// The failure mode of over-fixing: an arm that can never be completed is a
// delete that silently stopped working.
ok('the second click still deletes',
  /invoke\('delete_chat', \{ chatId: c\.id \}\)/.test(js));
ok('the arm is cleared before the delete, not after',
  /state\.pendingDelete = null;\s*try \{\s*await invoke\('delete_chat'/.test(js));
ok('the run guard still comes first',
  /const busy = !!\(victim && victim\.running\);\s*if \(busy\) \{ blocked\(\); return; \}[\s\S]{0,140}?deleteArmed/.test(js));

// ---- the guard is scoped to the row being deleted ---------------------------
// `list_chats` returns the whole history and only chats opened in this
// window have a tab, so "no tab" is the normal case for most rows in this
// view. The guard used to fall back to `state.isRunning` there, which is
// the FOCUSED chat's run state: a run in the focused project then refused
// to delete every other chat, idle ones included. That contradicts the
// comment directly above the guard and is stricter than the backend, which
// refuses only `is_chat_running(chat_id)`.
//
// Comments are stripped for these two, because the reasoning *above* the
// guard names `state.isRunning` in prose. An assertion that cannot tell a
// mention from a use is not an assertion.
const code = js
  .replace(/\/\*[\s\S]*?\*\//g, '')
  .replace(/^[ \t]*\/\/.*$/gm, '');
const removeChat = code.match(/async function removeChat\(c\) \{[\s\S]*?\n\}/);

ok('the guard reads the tab of the chat being deleted',
  !!removeChat && /const victim = tabById\(c\.id\);\s*const busy = !!\(victim && victim\.running\);/.test(removeChat[0]));
ok('and never falls back to the focused chat\'s run state',
  !!removeChat && !/state\.isRunning/.test(removeChat[0]),
  'a global fallback here refuses idle chats behind an unrelated run');
ok('exactly one delete path exists',
  (js.match(/invoke\('delete_chat'/g) || []).length === 1);

// The file's own rule: irreversible actions ask inline, never a native dialog.
ok('no native confirm() was reached for',
  !/(^|[^a-zA-Z])confirm\(/.test(js));

console.log('\n' + pass + ' passed, ' + fails.length + ' failed');
if (fails.length) {
  console.log('FAIL  ' + fails.join('\nFAIL  '));
  process.exit(1);
}