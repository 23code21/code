// Does EPIC_MAP.md's own evidence note still hold?
//
// The document sets its own standard: "Kein Eintrag ohne Beleg", with
// IMPLEMENTED / PROVEN / PARTIAL / OPEN / UNMAPPED and a verification
// note enumerating what was re-checked. That note is the document's
// credibility, so it has to be true - and three of its five claims are
// now wrong: two because of the C08 and desktop-crash work, one because
// it misread two test fixtures as production placeholders.
//
// A status document whose evidence note has rotted is worse than one
// without a note: it lends the authority it no longer has. So this
// checks the note against the tree, and it distinguishes "the code is
// there" from "the code means what the note says it means" - the C15
// case is exactly that distinction, because `assumptions: vec![]` is
// present in both files and still is not a placeholder.
const fs = require('fs');
const path = require('path');

const ROOT = process.argv[2] || path.resolve(__dirname, '..', '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');

const epic = read('docs/EPIC_MAP.md');
const lib = read('crates/core/src/lib.rs');
const plan = read('crates/core/src/plan.rs');
const loop = read('crates/core/src/agent_loop.rs');
const wiring = read('crates/core/src/agent_wiring_v2.rs');
const cli = read('crates/cli/src/lib.rs');

let pass = 0;
const fails = [];
function ok(name, cond, detail) {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
}
function note(s) { console.log('      ' + s); }

// --- claim 1: PlanAssumption + is_executable --------------------------
ok('plan.rs has PlanAssumption', /pub struct PlanAssumption/.test(plan));
ok('plan.rs has EpistemicStatus::is_executable', /pub fn is_executable/.test(plan));

// --- claim 2: the `assumptions: vec![]` "placeholders" -----------------
// The interesting one. The literals are there in both files - but they
// sit inside `fn mk_ready_mission()`, a test fixture. Locating the
// enclosing function is the whole point: presence is not meaning.
function ownerFunction(src, literalRe) {
  const lines = src.split('\n');
  const at = lines.findIndex((l) => literalRe.test(l));
  if (at === -1) return null;
  for (let i = at; i >= 0; i--) {
    const m = lines[i].match(/^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+(\w+)/);
    if (m) return { name: m[1], line: i + 1, testFixture: /_$/.test(m[1]) || m[1].startsWith('mk_') };
  }
  return null;
}
const a1 = ownerFunction(loop, /^\s+assumptions: vec!\[\],/);
const a2 = ownerFunction(wiring, /^\s+assumptions: vec!\[\],/);
note('agent_loop.rs  assumptions: vec![]  -> inside fn ' + (a1 ? a1.name + '() (L' + a1.line + ')' : 'NOT FOUND'));
note('agent_wiring_v2.rs assumptions: vec![] -> inside fn ' + (a2 ? a2.name + '() (L' + a2.line + ')' : 'NOT FOUND'));
ok('both literals are inside a test fixture, not production code',
  !!a1 && !!a2 && a1.testFixture && a2.testFixture);

// The note no longer claims the literals are production placeholders.
// Grepping the note for the *old wording* does not work: the correction
// quotes that wording in order to refute it, so "the note must not
// contain this phrase" is false the moment the note does its job. The
// check therefore asserts that the correction is present, by anchoring
// on strings this pass introduced, and reports the tree facts on their
// own authority.
ok('the note records the test-fixture correction',
  /mk_ready_mission\(\)/.test(epic) && /Presence is not meaning/.test(epic));

// --- claim 3: StagnationTracker, and what its arm does ----------------
ok('agent_loop.rs still has StagnationTracker', /pub struct StagnationTracker/.test(loop));
// C08 was attempted on 17.10. and reverted because the path that would
// deliver `true` does not exist. So `is_stagnant()` is read exactly
// once, into the summary flag - which is what the roadmap originally
// said, and is still what the code does.
const isStagnantUses = (loop.match(/is_stagnant\(\)/g) || []).length;
const prodUses = isStagnantUses - (loop.match(/fn is_stagnant\(&self\)/g) || []).length;
note('is_stagnant() textual uses: ' + isStagnantUses + ' (minus the definition)');
ok('it is still read only into the summary flag',
  /stagnation_detected: self\.stagnation\.is_stagnant\(\)/.test(loop));
// Strip comments before asking whether a symbol is live. `replan_permitted`
// is named in the C08 note precisely because it is *absent*, so grepping
// raw text reported the explanation of the revert as the revert itself.
const loopCode = loop.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
                      .replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));
ok('the recovery decision does NOT consult it',
  !/replan_permitted/.test(loopCode),
  'a replan_permitted call survived the C08 revert');
ok('the reverted predicate is gone entirely', !/fn replan_permitted/.test(loopCode));
// The note described the Stagnant arm as "ending in break before
// decide_recovery". The arm records an error and the loop continues to
// the recovery decision; there is no early break out of the loop there.
const stagnantArm = (() => {
  const i = loop.indexOf('match self.stagnation.observe(state, &fp)');
  if (i === -1) return '';
  let depth = 0, started = false;
  for (let k = loop.indexOf('{', i); k < loop.length; k++) {
    if (loop[k] === '{') { depth++; started = true; }
    else if (loop[k] === '}') { depth--; if (started && depth === 0) return loop.slice(i, k + 1); }
  }
  return '';
})();
ok('the Stagnant arm was found', stagnantArm.length > 0);
// It records an error, emits, gates to failed, and leaves the loop.
// "Leaves the loop" is the load-bearing part: it is why C08 cannot be
// closed as written, so the check states it rather than paraphrasing.
ok('it records the stagnation as an error', /record_error/.test(stagnantArm));
ok('it gates to failed', /gate_to_failed/.test(stagnantArm));
ok('it leaves the loop (why C08 is unreachable)',
  /\bbreak;/.test(stagnantArm), 'the arm no longer breaks - re-read C08');
// And the recovery decision must come after it in the same iteration.
// The line arithmetic itself lives in check-c08-reachability.js, which
// proves the unreachability end to end; here it is only the claim the
// note makes, kept in step with the tree.
const lineOf = (re) => {
  const l = loop.split('\n');
  for (let i = 0; i < l.length; i++) if (re.test(l[i])) return i;
  return -1;
};
const observeAt = lineOf(/match self\.stagnation\.observe\(state, &fp\)/);
const decideAt = lineOf(/\bdecide_recovery\(/);
ok('both landmarks were found', observeAt !== -1 && decideAt !== -1);
ok('decide_recovery comes after the observe match',
  decideAt > observeAt && observeAt !== -1,
  'observe L' + (observeAt + 1) + ', decide L' + (decideAt + 1));
ok('the note explains the consequence',
  /C08/.test(epic) && /only ever reached with `stagnant == false`/.test(epic));

// --- claim 4: cli data_dir() still private ----------------------------
const cliDataDir = cli.match(/^(\s*)((?:pub(?:\([^)]*\))?\s+)?)fn data_dir\(\)/m);
ok('cli has fn data_dir()', !!cliDataDir);
ok('and it is still private', !!cliDataDir && !/pub/.test(cliDataDir[2]),
  cliDataDir ? cliDataDir[0].trim() : 'not found');

// --- claim 5: F03, and no count in prose ------------------------------
const mods = (lib.match(/^pub mod \w+;/gm) || []).length;
const preamble = epic.slice(0, epic.search(/^## /m));
note('modules declared in lib.rs: ' + mods + '  (printed live, not stored here)');
// No hardcoded count is stored as a live claim. The old number survives
// only inside a quotation that refutes it, which is not a claim - and
// policing prose is not a property of the tree, so this asserts the
// reason rather than the absence of a digit.
// Two separate anchors rather than one contiguous phrase. The words are
// split across lines by the blockquote markers, so "half-life of\nhours"
// is not a substring of "half-life of\n>   hours" - and a check that
// cannot survive the document's own formatting is a check that will be
// "fixed" by deleting it.
ok('the note explains why the count is not stored',
  /half-life/.test(preamble) && /counts the declarations itself/.test(preamble));
  // Claim 5 was inverted on 18.10.2026. It used to assert
  //   "no test-impact module exists (F03 still OPEN)",
  // which was an HONEST claim about an honest state, and it is exactly
  // that kind of claim that has to be updated the day it stops being
  // true. `test_impact.rs` now exists, is declared in `lib.rs`, and is
  // reached from `crates/cli/src/lib.rs`. Asserting its absence would
  // make this gate fail on correct code, and "fixing" that by deleting
  // the module is the exact move this repository treats as a defect.
  //
  // All three assertions below are POSITIVE: the module is declared, the
  // CLI names it, and the roadmap row says IMPLEMENTED. None of them can
  // backtrack into a pass, so a roadmap that quietly drifts back to OPEN
  // while the module ships still fails here.
  ok('test_impact is declared in lib.rs (F03 shipped)',
    /^\s*pub mod test_impact;/m.test(lib));
  ok('and the CLI reaches it, so the row is not a bare declaration',
    /use milo_core::test_impact/.test(cli));
  ok('and the F03 row says IMPLEMENTED, not OPEN',
    /^\|\s*F03\s*\|[^|]*\|\s*IMPLEMENTED\s*\|/m.test(epic));

// --- hygiene of the document itself ----------------------------------
ok('no U+FFFD in the roadmap', !epic.includes('\uFFFD'));
let ctl = 0;
for (let i = 0; i < epic.length; i++) {
  const c = epic.charCodeAt(i);
  if (c < 32 && c !== 10 && c !== 13 && c !== 9) ctl++;
}
ok('no stray control bytes', ctl === 0, ctl + ' found');
// Tables rectangular.
const lines = epic.split('\n');
let hdr = null;
const bad = [];
lines.forEach((l, i) => {
  if (/^\|.*\|$/.test(l)) {
    const n = (l.match(/(?<!\\)\|/g) || []).length;
    if (hdr === null) hdr = n;
    else if (n !== hdr) bad.push(i + 1);
  } else hdr = null;
});
ok('markdown tables rectangular', bad.length === 0, bad.join(','));

console.log('');
if (fails.length) {
  console.log('FAILED (' + fails.length + '):');
  for (const f of fails) console.log('  ' + f);
  process.exitCode = 1;
} else {
  console.log('all static checks passed (' + pass + ')');
}
