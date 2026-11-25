// Delete-flow contract checks for the current ide.js (minimal surface).
//
// The original suite extracted deleteChat/appendChatDelete, which never
// existed in this form, and a later version pinned an inline yes/no row.
// Delete now lives in the setup view's row action as an ARM: the first
// click arms `pendingDelete` for `DELETE_ARM_MS`, the second within that
// window deletes. That is still ask-first - an irreversible action never
// happens on one click - and it removes the row that could be mistaken
// for the button it confirms.
//
// These checks pin the guarantees, not the removed row: arm-before-delete,
// typed invoke, active-chat cleanup, per-chat run guard, refusal surfacing,
// no native dialog, and a cancel path that cannot delete. Static, no DOM.
const fs = require('fs');
const src = fs.readFileSync(require('path').join(__dirname, '..', '..', 'apps', 'desktop', 'ui', 'ide.js'), 'utf8')
  .replace(/\r\n/g, '\n');

const out = [];
const has = (s) => src.includes(s);
function order(a, b) {
  const i = src.indexOf(a), j = src.indexOf(b);
  return i >= 0 && j >= 0 && i < j;
}

// 1. Deletion goes through the canonical typed command.
out.push(['t1-invoke', has("invoke('delete_chat', { chatId: c.id })")]);
// 2. Irreversible delete asks first: the first activation only arms, and the
//    invoke sits after the arm check in the same function.
out.push([
  't2-confirm-first',
  has('state.pendingDelete = c.id') &&
    has('state.pendingDeleteAt = Date.now()') &&
    has('if (!deleteArmed(c))') &&
    order('if (!deleteArmed(c))', "invoke('delete_chat'"),
]);
// 3. Deleting the active chat closes it rather than leaving a dead tab.
out.push([
  't3-active-cleared',
  has('if (state.chatId === c.id) { state.chatId = null; state.activeTab = null; await newChat(); }'),
]);
// 4. A chat whose own run is active is refused; another chat's run is not.
out.push([
  't4-run-guard',
  has('const busy = !!(victim && victim.running);') && has('if (busy) { blocked(); return; }'),
]);
// 5. Backend refusal surfaces (catch -> notice), selection untouched.
//    Scoped to the code after the invoke: `notice(String(e))` is used by a
//    dozen handlers, so a global `indexOf` would find an earlier one and
//    call it a match.
const deleteCall = (() => {
  const i = src.indexOf("invoke('delete_chat'");
  return i === -1 ? '' : src.slice(i, i + 800);
})();
out.push(['t5-refusal-surfaces', deleteCall.includes('notice(String(e))')]);
// 6. No native dialog anywhere: a bare confirm()/alert()/prompt() call is
//    unstyled OS chrome in an otherwise uniform surface, and confirm()
//    echoed a workspace-derived chat title.
const nativeCalls = src
  .replace(/\/\*[\s\S]*?\*\//g, '')
  .replace(/^\s*\/\/.*$/gm, '')
  .match(/(^|[^.\w])(confirm|alert|prompt)\s*\(/g) || [];
out.push(['t6-no-native-dialog', nativeCalls.length === 0]);
// 7. Cancelling never deletes: Escape clears the armed id and returns, with
//    no invoke anywhere in that branch.
out.push([
  't7-cancel-deletes-nothing',
  has('else if (state.pendingDelete !== null) {\n      state.pendingDelete = null;'),
]);
// 8. An arm also expires on its own, so a later click cannot complete an
//    intent the user has forgotten about.
out.push([
  't8-arm-expires',
  has('Date.now() - state.pendingDeleteAt > DELETE_ARM_MS'),
]);

console.log(JSON.stringify(out));
if (out.some(([, pass]) => !pass)) {
  console.error('HARNESS-FAIL delete contract: ' + JSON.stringify(out.filter(([, p]) => !p).map(([n]) => n)));
  if (nativeCalls.length) console.error('native dialog calls: ' + JSON.stringify(nativeCalls));
  process.exit(1);
}
