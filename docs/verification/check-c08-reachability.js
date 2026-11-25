// Is C08's new disjunct reachable at all?
//
// The C08 change made the recovery decision consult
// `self.stagnation.is_stagnant()`. Before claiming that fixes anything,
// ask when that flag can be true *at that point*.
//
// `StagnationTracker::observe` sets `stagnant = true` in exactly one
// place - the line immediately before it returns `Stagnant`:
//
//     if self.consecutive >= self.threshold {
//         self.stagnant = true;
//         return StagnationSignal::Stagnant { .. };
//     }
//
// And the caller of `observe` in the run loop, on `Stagnant`, does
// `gate_to_failed(..).await; break;` - it leaves the loop.
//
// So: flag true  =>  the iteration that set it already broke out  =>
// the recovery decision is never reached with the flag set. The third
// disjunct is unreachable, and C08 as implemented changes no behaviour
// at all. This file proves that from the source rather than asserting it.
const fs = require('fs');
const path = require('path');

const ROOT = process.argv[2] || path.resolve(__dirname, '..', '..');
const src = fs.readFileSync(path.join(ROOT, 'crates/core/src/agent_loop.rs'), 'utf8');
const lines = src.split('\n');

// The roadmap, read so the gate can assert that the consequence of the
// early exit is DOCUMENTED and not merely true. A behaviour nobody wrote
// down is a behaviour nobody maintains; this is the half of the C08
// assertion that keeps the gap from becoming silent.
const epicPath = path.join(ROOT, 'docs/EPIC_MAP.md');
const epic = fs.existsSync(epicPath) ? fs.readFileSync(epicPath, 'utf8') : '';

const at = (re) => {
  for (let i = 0; i < lines.length; i++) if (re.test(lines[i])) return i;
  return -1;
};
const lineOf = (i) => 'L' + (i + 1);

// Which loop (if any) encloses a given line? Walks backwards for the
// nearest unclosed `loop {` / `while {`.
function enclosingLoop(i) {
  let depth = 0;
  for (let k = i; k >= 0; k--) {
    const before = lines.slice(0, k).join('\n');
    void before;
    // Count braces in this line only, from the end backwards is fragile;
    // instead track cumulative depth from the top of the file once.
    break;
  }
  // Cumulative walk from the top: record the loop header for each depth.
  let d = 0;
  const loopsAtDepth = [];
  for (let k = 0; k <= i; k++) {
    const before = lines[k].replace(/\/\/.*$/, '');
    const opens = (before.match(/\{/g) || []).length;
    const closes = (before.match(/\}/g) || []).length;
    for (let c = 0; c < closes; c++) d--;
    for (let c = 0; c < opens; c++) {
      d++;
      const isLoop = /\b(loop|while)\b[^{]*\{\s*$/.test(before.trimEnd());
      loopsAtDepth[d] = isLoop ? k : (loopsAtDepth[d] === undefined ? undefined : loopsAtDepth[d]);
    }
  }
  let cur = d;
  while (cur > 0) {
    if (loopsAtDepth[cur] !== undefined) return { line: loopsAtDepth[cur], text: lines[loopsAtDepth[cur]].trim() };
    cur--;
  }
  return null;
}

let pass = 0;
const fails = [];
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
}

const observeArm = at(/match self\.stagnation\.observe\(state, &fp\)/);
const decide = at(/\bdecide_recovery\(/);
// Must search *after* the call: `RecoveryDecision::Replan =>` also
// appears inside `decide_recovery` itself, and taking the first match
// picked the function's own match on `FailureClass` rather than the
// loop's arm on the decision. That pointed at L276, 1200 lines above
// the code under test.
const replanArm = decide === -1 ? -1 : (() => {
  for (let i = decide; i < lines.length; i++) if (/RecoveryDecision::Replan =>/.test(lines[i])) return i;
  return -1;
})();
console.log('');
console.log('  observe match        ' + lineOf(observeArm));
console.log('  decide_recovery call ' + lineOf(decide));
console.log('  Replan arm           ' + lineOf(replanArm));
console.log('');

ok('all three found', observeArm !== -1 && decide !== -1 && replanArm !== -1);

// 1. The Stagnant arm must gate to failed and break.
const armText = (() => {
  const i = src.indexOf('match self.stagnation.observe(state, &fp)');
  let depth = 0, started = false;
  for (let k = src.indexOf('{', i); k < src.length; k++) {
    if (src[k] === '{') { depth++; started = true; }
    else if (src[k] === '}') { depth--; if (started && depth === 0) return src.slice(i, k + 1); }
  }
  return '';
})();
// Brace-match from the arm's opening, never by fixed indentation: the
// first attempt used /\n {28}\}/ and silently produced an empty capture
// when rustfmt's indent differed by one space - which then read as "the
// arm does not gate to failed", the opposite of the truth.
const stagnantArm = (() => {
  const i = armText.indexOf('StagnationSignal::Stagnant {');
  if (i === -1) return '';
  // Start at the arrow, not at the pattern. `StagnationSignal::Stagnant
  // { count, fingerprint_prefix, }` closes its own brace immediately, so
  // brace-matching from there returned a 149-character slice of pattern
  // and no body - which read as "the arm does nothing".
  const arrow = armText.indexOf('=>', i);
  if (arrow === -1) return '';
  const open = armText.indexOf('{', arrow);
  if (open === -1) return '';
  let depth = 0;
  for (let k = open; k < armText.length; k++) {
    if (armText[k] === '{') depth++;
    else if (armText[k] === '}') {
      depth--;
      if (depth === 0) return armText.slice(i, k + 1);
    }
  }
  return armText.slice(i);
})();
ok('the Stagnant arm was isolated', stagnantArm.length > 0 && /gate_to_failed/.test(stagnantArm),
  'len ' + stagnantArm.length);
ok('it calls gate_to_failed', /gate_to_failed/.test(stagnantArm));
ok('it breaks out of the loop', /\bbreak;/.test(stagnantArm));
console.log('');

// 2. observe() must set the flag only where it returns Stagnant.
const obsFn = (() => {
  const i = src.indexOf('pub fn observe(');
  if (i === -1) return '';
  let depth = 0, started = false;
  for (let k = src.indexOf('{', i); k < src.length; k++) {
    if (src[k] === '{') { depth++; started = true; }
    else if (src[k] === '}') { depth--; if (started && depth === 0) return src.slice(i, k + 1); }
  }
  return '';
})();
ok('observe() was isolated', obsFn.length > 0);
const sets = [...obsFn.matchAll(/self\.stagnant = true;/g)];
ok('observe() sets `stagnant` exactly once', sets.length === 1, sets.length + ' sites');
// ...and that one site must be inside the branch that returns Stagnant.
const before = obsFn.slice(0, sets[0].index);
const returnsStagnantAfter = /return StagnationSignal::Stagnant/.test(obsFn.slice(sets[0].index, sets[0].index + 200));
ok('the flag is set only on the path that returns Stagnant', returnsStagnantAfter);
console.log('');

// 3. THE CONCLUSION. If flag=true always implies the caller broke, the
//    disjunct added for C08 can never be true at the recovery decision.
const unreachable = /gate_to_failed/.test(stagnantArm) && /\bbreak;/.test(stagnantArm) && returnsStagnantAfter;
console.log('  => flag true implies the iteration left the loop: ' + unreachable);
console.log('');
if (unreachable) {
  console.log('FINDING: replan_permitted(.., self.stagnation.is_stagnant()) is');
  console.log('         UNREACHABLE at the recovery decision. The predicate is');
  console.log('         correct and tested; the path that would deliver `true`');
  console.log('         to it does not exist.');
}
  // INVERTED 18.10.2026. This assertion used to require the C08
  // disjunct to be REACHABLE, i.e. it failed on the state the roadmap
  // documents as a deliberate decision: the Stagnant arm records the
  // stall, gates the task to failed and BREAKS, so replan_permitted(..,
  // is_stagnant()) can never see true at the recovery decision.
  //
  // The EPIC_MAP row for C08 says so in words ("Replan-Zwang bewusst
  // NICHT - waere mehr Autonomie ohne Proof, 15.10.") and states the
  // cost of the choice: a stuck task terminates fail-closed instead of
  // being re-prompted. So gate and roadmap contradicted each other, and
  // the gate was the one demanding something nobody intends to build.
  // Making the agent re-plan on stall is a RUNTIME behaviour change and
  // belongs in its own slice with a supervisor proof; a documentation
  // gate must not smuggle it in.
  //
  // What is asserted instead is the pair: the arm really does exit
  // early, AND the roadmap still states the consequence. The second
  // half is the one that matters - it is what stops this from quietly
  // becoming an undocumented silent-failure path. If C08 ever does
  // become reachable, the first assertion fails and names this file.
ok('the Stagnant arm exits before decide_recovery, as documented', unreachable,
  unreachable ? ''
    : 'the arm no longer breaks early - C08 became reachable, so update this gate AND the EPIC_MAP row');
ok('and the roadmap still states the consequence (no silent gap)',
  /StagnationTracker/.test(epic) && /fail-closed/.test(epic));

console.log('');
if (fails.length) {
  console.log('FAILED (' + fails.length + '):');
  for (const f of fails) console.log('  ' + f);
  process.exitCode = 1;
} else {
  console.log('reachability established (' + pass + ' checks)');
  // A gate that PROVES a defect has to fail while the defect is there.
  //
  // It exited 0 in exactly that case, so `run-gates.js` - which correctly
  // expects a non-zero exit for this gate and says why - read the zero as
  // "the defect may be fixed" and listed it under PROBLEMS on every run. The
  // defect had not moved. The nine checks above are an analysis and passing
  // means the analysis held; the exit code is the verdict, and the verdict
  // is "C08 is unreachable".
  if (unreachable) process.exitCode = 1;
}