// Is `behind` wired into the supervisor's recovery, and does the
// roadmap still tell the truth about it?
//
// The roadmap says: "OFFEN bleibt allein die Supervisor-Verdrahtung
// (Recovery konsultiert `behind` nicht; Eingriff ins Retry-/
// Stagnation-Verhalten bewusst nicht blind vorgenommen - eigener
// Slice mit Supervisor-Test-Proof)."
// That reads like a five-line wiring task. It is not, and the reason is
// structural, so it is worth pinning rather than rediscovering:
//
//   `progress_snapshot` takes THREE inputs -
//     counts: &BTreeMap<NodeStatus, usize>   <- the DAG's node census
//     elapsed_secs: u64
//     budget_secs: u64                       <- a run-level budget
//   and `TaskSupervisor` supplies none of them. It holds no `TaskDag`
//   handle, no `NodeStatus` census and no budget concept at all.
//
// So the slice needs an architectural decision first: does the
// supervisor gain a DAG handle, and whose budget is "behind" measured
// against? A per-task notion of being behind would be a *different
// quantity* from the DAG's run trajectory, and quietly inventing one
// would be the shadow-architecture failure this project forbids.
//
// The check therefore pins two things: the arithmetic's contract (so a
// future change to `behind` is visible), and the roadmap's claim - which
// FAILS if the wiring appears while the document still says it is
// absent, because a stale "OPEN" line is how a real change goes
// unnoticed.
const fs = require('fs');
const path = require('path');

const ROOT = process.argv[2] || path.resolve(__dirname, '..', '..');
const dag = fs.readFileSync(path.join(ROOT, 'crates/core/src/task_dag.rs'), 'utf8');
const sup = fs.readFileSync(path.join(ROOT, 'crates/core/src/task_supervisor.rs'), 'utf8');
const epic = fs.readFileSync(path.join(ROOT, 'docs/EPIC_MAP.md'), 'utf8');

let pass = 0;
const fails = [];
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
}

// --- the arithmetic (closed, and should stay closed and coherent) ------
ok('ProgressSnapshot carries `behind`',
  /pub struct ProgressSnapshot \{[\s\S]*?pub behind: bool,/.test(dag));
ok('and carries the failed count the recipe asked to be visible',
  /pub failed: usize,/.test(dag));

const fnBody = (() => {
  const i = dag.indexOf('pub fn progress_snapshot');
  if (i === -1) return '';
  const open = dag.indexOf('{', i);
  let depth = 0;
  for (let k = open; k < dag.length; k++) {
    if (dag[k] === '{') depth++;
    else if (dag[k] === '}') { depth--; if (depth === 0) return dag.slice(i, k + 1); }
  }
  return '';
})();
ok('progress_snapshot exists', fnBody.length > 0);
ok('it takes elapsed and budget', /elapsed_secs: u64/.test(fnBody) && /budget_secs: u64/.test(fnBody));
ok('it takes a node census keyed by NodeStatus',
  /counts: &BTreeMap<NodeStatus, usize>/.test(fnBody));
ok('behind compares observed against expected with a tolerance',
  /observed_fraction\s*\+\s*PROGRESS_TOLERANCE\s*<\s*expected_fraction/.test(fnBody),
  'the tolerance is what keeps a nearly-finished run from reading as late');
ok('an empty DAG is never behind', /let behind = total > 0 &&/.test(fnBody));
ok('no budget means no lag to be behind',
  /if budget_secs == 0 \{\s*1\.0/.test(fnBody));
ok('fractions are clamped', (fnBody.match(/\.clamp\(0\.0, 1\.0\)/g) || []).length >= 2);

// --- the wiring (absent, and structurally so) -------------------------
// Strip comments before asking whether a symbol is referenced. The
// supervisor's only two occurrences of the word "behind" are English
// prose - "work queued behind it" - in two doc comments. Without this
// the check concluded the supervisor *does* consult `behind`, which is
// the exact inverse of the truth, and then reported the roadmap as
// stale for correctly describing it.
function stripComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
             .replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));
}

const supCode = stripComments(sup);
const hasDagHandle = /Arc<TaskDag>|TaskDag/.test(supCode);
const hasBudget = /budget_secs|budget/.test(supCode);
const consultsBehind = /progress_snapshot|ProgressSnapshot|\bbehind\b/.test(supCode);

console.log('');
console.log('  supervisor holds a TaskDag handle: ' + hasDagHandle);
console.log('  supervisor has a budget concept:    ' + hasBudget);
console.log('  supervisor consults behind:         ' + consultsBehind);
console.log('');

if (consultsBehind) {
  // The wiring exists. The roadmap must not still call it absent, or the
  // one change this slice was waiting for would go unrecorded.
  const claimsAbsent = /Supervisor[- ]Verdrahtung \(Recovery konsultiert\s+`behind` nicht/.test(epic);
  ok('wiring exists, so the roadmap no longer claims it absent', !claimsAbsent,
    'EPIC_MAP.md still says the supervisor does not consult `behind`');
} else {
  ok('wiring genuinely absent (as the roadmap says)', !consultsBehind);
  // The structural claim has to keep being true, or the reason the slice
  // is blocked has changed and the roadmap needs a different note.
  ok('and it is blocked for the stated structural reason: no DAG handle',
    !hasDagHandle, 'the supervisor now holds a TaskDag handle - re-read the slice');
  ok('and no budget concept', !hasBudget,
    'the supervisor now has a budget concept - re-read the slice');
}

console.log('');
if (fails.length) {
  console.log('FAILED (' + fails.length + '):');
  for (const f of fails) console.log('  ' + f);
  process.exitCode = 1;
} else {
  console.log('all static checks passed (' + pass + ')');
  console.log('NOTE: not a build. No cargo command was run.');
}