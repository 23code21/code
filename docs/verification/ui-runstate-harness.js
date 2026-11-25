// Run-state contract checks for the current ide.js (minimal surface).
//
// The old suite extracted runAgentPrompt/setRunState/killPty/..., which no
// longer exist. These checks pin the CURRENT contract: slash answers inline
// without the run flag (no stuck "Working"), plain messages take the flag and
// release it on run-complete or typed refusal.
//
// Two pins moved because the implementation got better, not because the
// contract did:
//   * boot reconcile reads the tab's own `running` field (`setRunning(!!tab.running)`)
//     instead of probing `is_running` and then guessing; the probe could disagree
//     with the field the tab list was rendered from.
//   * the "Stop is not available in this build" notice described a button that
//     no longer exists. The honest state is that no stop control is rendered at
//     all, so the check asserts its absence instead of pinning its apology.
const fs = require('fs');
const src = fs.readFileSync(require('path').join(__dirname, '..', '..', 'apps', 'desktop', 'ui', 'ide.js'), 'utf8');

const out = [];
const has = (s) => src.includes(s);
const count = (s) => src.split(s).length - 1;
const after = (needle, size = 400) => {
  const i = src.indexOf(needle);
  return i === -1 ? '' : src.slice(i, i + size);
};

// 1. Exactly one unconditional entry: the plain-message send path. Boot
//    reconcile derives the flag from the focused tab's own `running` field.
out.push([
  't1-entry-sites',
  count('setRunning(true)') === 1 && has('setRunning(!!tab.running);'),
]);
// 2. That entry sits behind the slash check: a `/` command never takes it.
out.push([
  't2-slash-exempt',
  has("const isCmd = text.startsWith('/');") &&
    src.indexOf("const isCmd = text.startsWith('/');") < src.indexOf('if (!isCmd) setRunning(true);'),
]);
// 3. Slash stays available during runs; plain messages wait.
out.push(['t3-slash-during-run', has('state.isRunning && !isCmd')]);
// 4. Completion releases the flag.
out.push(['t4-complete-releases', has("listen('agent-run-complete'") && has('setRunning(false)')]);
// 5. Typed refusals release the flag (no stuck state on ok:false+error).
//    Scoped to the non-ok branch: the catch path releases earlier and would
//    satisfy a global substring search without proving this one runs.
out.push([
  't5-refusal-releases',
  after('if (res && res.ok === false) {').includes('setRunning(false)'),
]);
// 6. No fake stop control plane: nothing in the shell offers to stop an agent
//    run, and the only "Stopp" affordance is a model pull, whose
//    `model_pull_cancel` really exists.
out.push([
  't6-no-fake-stop',
  !has("invoke('stop_run'") && !has("invoke('cancel_run'") && has("invoke('model_pull_cancel'"),
]);

console.log(JSON.stringify(out));
if (out.some(([, pass]) => !pass)) { console.error('HARNESS-FAIL runstate contract'); process.exit(1); }
