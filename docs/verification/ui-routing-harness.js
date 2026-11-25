// Routing contract checks for the current ide.js (minimal surface).
//
// These pin BEHAVIOUR, not a particular call spelling: the previous version
// required `invoke('ide_snapshot')` with no arguments, which fails the moment
// the call grows its required `{ chatId }`, and required the helper name
// `appendStream(ev.delta)`, which was inlined into the `message` case. Both
// refactors kept the contract - a ticket that cannot name its chat is worse,
// not better - so the assertions below look for the guarantee instead.
//
// The old suite extracted handleCommandResult with panel renderers, which no
// longer exist (results render inline via addSystem). These checks pin the
// CURRENT contract: every backend->frontend event has a listener, results
// render as text, exec-confirm resolves through the typed command.
const fs = require('fs');
const src = fs.readFileSync(require('path').join(__dirname, '..', '..', 'apps', 'desktop', 'ui', 'ide.js'), 'utf8');

const out = [];
const has = (s) => src.includes(s);
// The call site, when the exact argument object matters. Scoped to the
// function that owns it so an unrelated `reviewId` cannot satisfy the check.
const sliceAround = (needle, before = 0, after = 600) => {
  const i = src.indexOf(needle);
  return i === -1 ? '' : src.slice(Math.max(0, i - before), i + after);
};
const execCall = sliceAround("invoke('confirm_review_exec'");

// 1. command-result renders (ok and error alike) as system text.
out.push(['t1-result-renders', has("listen('command-result'") && has('addSystem(r.ok ?')]);
// 2. exec-confirm-required opens a card that resolves via the typed command.
out.push(['t2-exec-card', has("listen('exec-confirm-required'") && has("invoke('confirm_review_exec'")]);
// 3. exec resolve passes the slot identity (reviewId) AND the chat that owns
//    it, which is what makes the fail-closed guard able to reject a mismatch.
out.push([
  't3-exec-identity',
  /reviewId\s*:\s*id/.test(execCall) && /chatId\s*:\s*state\.chatId/.test(execCall),
]);
// 4. agent run events stream into the conversation (message/thinking/diff).
out.push([
  't4-stream',
  has("listen('agent-event'") && has("case 'message'") && has('node.textContent += delta'),
]);
// 5. consent/plan gates answer through the consent channel. Ideas without an
//    id are refused rather than answered, so `request_id` must be carried into
//    the record and checked before the invoke.
out.push([
  't5-consent-channel',
  has("invoke('consent_response'") &&
    has('tab.pendingConsent = consentRecord(ev)') &&
    has('rec.id === undefined'),
]);
// 6. approval-engine tickets resolve through ide_snapshot + ide_respond_approval.
//    Both calls now carry the chat; matching the prefix, not the empty-parens
//    spelling, is what lets them carry it.
out.push([
  't6-approval-engine',
  has("invoke('ide_snapshot'") && has("invoke('ide_respond_approval'"),
]);

console.log(JSON.stringify(out));
if (out.some(([, pass]) => !pass)) { console.error('HARNESS-FAIL routing contract'); process.exit(1); }
