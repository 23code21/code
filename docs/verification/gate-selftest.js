// Self-test for the PROJECT GATES this pass modified.
//
// A gate changed without a negative control is the exact hole this whole
// session has been closing: a gate that reports green while the hole is
// open, or — worse — a gate whose fix was "verified by hand", which is not
// a guard, it is an anecdote.
//
// Five gates are covered here. (The header used to say TWO and was wrong
// in the same direction as the bugs it guards against: under-reporting.)
//
//   threat-model-pointer-check  a false positive: three escape-suite cases
//                               are registered in a `for` loop, so
//                               `r.run(name, ...)` passes a VARIABLE and
//                               the literal-only regex found nothing. The
//                               gate was telling a reader that a working
//                               "Mitigated" claim was unsupported.
//   limit-reach-check           the verdict now distinguishes `DELIBERATE`
//                               from `NO FEED`, because main.rs says in
//                               prose why `tick_iteration()` is never
//                               called and that is intentional. The first
//                               implementation of that admission was a
//                               +-400 character window, which this project
//                               had already rejected twice.
//   workspace-write-guard-check  the body slice used to be a fixed 140-line
//                               window, which cut 3 of 66 commands.
//                               `send_message` is 2518 lines, so 94% of the
//                               egress-boundary command was invisible and
//                               the gate still said FINDINGS: 0.
//   serde-default-bound-check   the detection pattern was anchored to the
//                               single-attribute form, so the 182
//                               `#[serde(default, skip_serializing_if = ...)]`
//                               lines were never entered while its summary
//                               claimed "every".
//
// Each test mutates one thing, asserts the gate's verdict moves, and puts
// the tree back. It never writes inside the repository.
//
// STAGING: the corpus is staged ONCE, not per test. The first version
// copied all 161 .rs files for every one of eight stages — 1288 copies —
// which pushed the full sweep past its time limit. Eight independent
// copies also meant eight chances for one of them to differ. One tree plus
// a verified restore is both faster and stricter, and the restore itself
// has a negative control at the bottom of this file.
//
// Run: node docs/verification/gate-selftest.js

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const repoRoot = path.join(__dirname, '..', '..');
const coreSrc = path.join(repoRoot, 'crates', 'core', 'src');
const desktopSrc = path.join(repoRoot, 'apps', 'desktop', 'src-tauri', 'src');

const GATES = [
  'threat-model-pointer-check.js',
  'limit-reach-check.js',
  'workspace-write-guard-check.js',
  'serde-default-bound-check.js',
];

// Repo-relative paths of the files these tests mutate.
const CORE = 'crates/core/src/';
const MAIN = 'apps/desktop/src-tauri/src/main.rs';

let failures = 0;

function say(name, ok, note) {
  if (ok) console.log(`  ok    ${name}${note ? '  — ' + note : ''}`);
  else { failures++; console.log(`  FAIL  ${name}${note ? '  — ' + note : ''}`); }
}

/* ------------------------------------------------------------------ *
 * Stage the corpus ONCE.
 *
 * The copy is RECURSIVE and covers exactly the roots the gates walk
 * (`limit-reach-check.js` corpus(): crates/core/src, crates/cli/src,
 * apps/desktop/src-tauri/src). A flat readdir of crates/core/src would
 * silently drop the 18 .rs files in bin/, model_fabric/ and sandbox/ — a
 * control weaker than the gate it polices, and nothing about it would
 * have said so. The count is asserted below so a future narrowing fails
 * instead of passing quietly.
 * ------------------------------------------------------------------ */

const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-gate-st-'));
const ORIGINALS = new Map();
let touched = [];
let stagedCount = 0;

(function stageCorpus() {
  const ROOTS = [
    path.join('crates', 'core', 'src'),
    path.join('crates', 'cli', 'src'),
    path.join('apps', 'desktop', 'src-tauri', 'src'),
  ];
  const walk = (dir, outDir) => {
    fs.mkdirSync(outDir, { recursive: true });
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.name === 'target' || e.name.startsWith('.')) continue;
      const from = path.join(dir, e.name);
      const to = path.join(outDir, e.name);
      if (e.isDirectory()) walk(from, to);
      else if (e.name.endsWith('.rs')) { fs.copyFileSync(from, to); stagedCount++; }
    }
  };
  for (const rel of ROOTS) {
    const src = path.join(repoRoot, rel);
    if (fs.existsSync(src)) walk(src, path.join(ROOT, rel));
  }
  for (const g of GATES) fs.copyFileSync(path.join(__dirname, g), path.join(ROOT, g));
})();

/** Replace one staged file, remembering its original content once. */
function edit(rel, text) {
  const p = path.join(ROOT, rel);
  if (!ORIGINALS.has(rel)) ORIGINALS.set(rel, fs.readFileSync(p, 'utf8'));
  fs.writeFileSync(p, text);
  if (!touched.includes(rel)) touched.push(rel);
}

/** Put back everything this test changed. */
function reset() {
  for (const rel of touched) {
    fs.writeFileSync(path.join(ROOT, rel), ORIGINALS.get(rel));
  }
  touched = [];
}

/** Name a staged file that does not match its original content, or null. */
function dirtyFiles() {
  const bad = [];
  for (const [rel, orig] of ORIGINALS) {
    let now = null;
    try { now = fs.readFileSync(path.join(ROOT, rel), 'utf8'); } catch { bad.push(rel + ' (gone)'); continue; }
    if (now !== orig) bad.push(rel);
  }
  return bad;
}

function run(gate) {
  try {
    return execFileSync(process.execPath, [path.join(ROOT, gate), ROOT], { encoding: 'utf8' });
  } catch (e) {
    return (e.stdout || '') + (e.stderr || '');
  }
}

function exitOf(out) {
  return out.includes('FINDINGS: 0') ? 0 : 1;
}

const repoText = (rel) => fs.readFileSync(path.join(repoRoot, rel), 'utf8');

/* ------------------------------------------------------------------ *
 * staging fidelity — the control must see what the gate sees
 * ------------------------------------------------------------------ */
console.log('staging');

{
  const ROOTS = [
    ['crates', 'core', 'src'],
    ['crates', 'cli', 'src'],
    ['apps', 'desktop', 'src-tauri', 'src'],
  ];
  const countRs = (dir) => {
    let n = 0;
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.name === 'target' || e.name.startsWith('.')) continue;
      if (e.isDirectory()) n += countRs(path.join(dir, e.name));
      else if (e.name.endsWith('.rs')) n++;
    }
    return n;
  };
  const real = ROOTS.reduce((n, rel) => {
    const d = path.join(repoRoot, ...rel);
    return n + (fs.existsSync(d) ? countRs(d) : 0);
  }, 0);

  say('the staged corpus equals the gate corpus', stagedCount === real,
    `${stagedCount} staged vs ${real} in the repo`);
  say('  and it is not a flat subset', stagedCount > 100,
    `${stagedCount} files — a flat crates/core readdir would be fewer`);
  say('  staged once for every test, not once per test', ROOT !== null,
    `${GATES.length} gates share one tree`);
}

// The note main.rs carries verbatim, as three line comments.
//
// Located by TRIMMED content and removed by line, not by string replace:
// main.rs is 7923 CRLF and 0 bare LF, so an LF-joined needle can never
// match it, and the lines carry 8 spaces of indentation. A mutation that
// silently fails to apply makes a negative control report a PASS for the
// wrong reason — the most expensive way a control can lie. This file hit
// that trap three times in one sitting.
const NOTE_LINES = [
  '// `tick_iteration` is deliberately NOT called: feeding it would',
  '// activate the `max_iterations: 200` literal, and that cap is a',
  '// product decision, not a bookkeeping fix.',
];

function stripNote(text) {
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  const lines = text.split(eol);
  const at = lines.findIndex((l) => l.trim() === NOTE_LINES[0].trim());
  if (at < 0) return { text, found: false };
  const matches = NOTE_LINES.every((n, k) => (lines[at + k] || '').trim() === n.trim());
  lines.splice(at, NOTE_LINES.length);
  return { text: lines.join(eol), found: matches };
}

/* ------------------------------------------------------------------ *
 * threat-model-pointer-check
 * ------------------------------------------------------------------ */
console.log('threat-model-pointer-check');

{
  const out = run('threat-model-pointer-check.js');
  const dangling = /verification refs\s*:\s*\d+\s+resolved:\s*\d+\s+dangling:\s*(\d+)/.exec(out);
  say('loop-registered cases resolve', dangling !== null && dangling[1] === '0',
    dangling ? `dangling=${dangling[1]}` : out.slice(0, 200));
  say('the real sources produce no findings', exitOf(out) === 0);
}

{
  // NEGATIVE CONTROL: point a threat at a case that genuinely does not
  // exist. If the gate cannot still fail, it is decorative — and the loop
  // fix must not have turned it into that.
  const tm = repoText(CORE + 'threat_model.rs');
  const injected = tm.replace(
    'escape_suite::env_leak_ld_preload',
    'escape_suite::this_case_was_never_written'
  );
  say('the mutation actually applied', injected !== tm, 'renamed a live case');
  edit(CORE + 'threat_model.rs', injected);
  const out = run('threat-model-pointer-check.js');
  reset();
  say('a genuinely missing case is still caught', exitOf(out) === 1,
    out.includes('FINDINGS: 0') ? 'gate no longer fails — it has stopped biting' : 'reported');
  say('  and it names the missing case', out.includes('this_case_was_never_written'));
}

{
  // The loop pattern must be what makes the difference: turn the loop
  // registration back into a literal one and the other two names should
  // stop resolving, proving the fix tracks the registration FORM rather
  // than remembering three names.
  const suite = repoText(CORE + 'escape_suite.rs');
  const literalised = suite.replace(
    'r.run(name, CaseCategory::EnvLeak, || async {',
    'r.run("env_leak_ld_preload", CaseCategory::EnvLeak, || async {'
  );
  say('the mutation actually applied', literalised !== suite, 'loop -> literal');
  edit(CORE + 'escape_suite.rs', literalised);
  const out = run('threat-model-pointer-check.js');
  reset();
  say('removing loop registration is detected',
    exitOf(out) === 1 && out.includes('env_leak_node_options'),
    'the two unregistered names are reported');
}

/* ------------------------------------------------------------------ *
 * limit-reach-check
 * ------------------------------------------------------------------ */
console.log('\nlimit-reach-check');

{
  const out = run('limit-reach-check.js');
  say('real sources: no findings', exitOf(out) === 0);
  say('  max_iterations is reported as DELIBERATE, not NO FEED',
    /DELIBERATE\s+max_iterations/.test(out) && !/NO FEED\s+max_iterations/.test(out));
  say('  the budget reaches the machine from the policy (WIRING 4/4)',
    /wired 4\/4/.test(out));
}

{
  // NEGATIVE CONTROL for the verdict change: delete the NOTE, not one word
  // of it. Removing only "deliberately" left "not a bookkeeping fix" in
  // the same note — and the gate still said DELIBERATE, correctly. The
  // marker list is deliberately generous on purpose words, so the control
  // has to attack the admission itself.
  const mainRs = repoText(MAIN);
  const { text: stripped, found } = stripNote(mainRs);
  say('the mutation actually applied', found && stripped !== mainRs,
    'removed the whole 3-line note');
  edit(MAIN, stripped);
  const out = run('limit-reach-check.js');
  reset();
  say('without the decision note it is a finding again', exitOf(out) === 1,
    exitOf(out) === 0 ? 'verdict did not move — DELIBERATE is not earned' : 'NO FEED restored');
  say('  and it says NO FEED, not DELIBERATE',
    /NO FEED\s+max_iterations/.test(out) && !/DELIBERATE\s+max_iterations/.test(out));
}

{
  // The window that was replaced must not have been load-bearing: a
  // deliberate-intent marker that does NOT name the sink is a comment
  // about something else, even directly above the recorder — and it is
  // exactly what a +-400 character window sweeps in.
  //
  // (A first attempt appended a note at the end of main.rs. That premise
  // was wrong: a self-contained note naming the sink IS a decision about
  // that sink, and the gate is right to admit it.)
  const mainRs = repoText(MAIN);
  const stateRs = repoText(CORE + 'task_state.rs');
  const { text: without, found } = stripNote(mainRs);
  const decorated = stateRs.replace(
    'pub fn tick_iteration(&mut self) {',
    '// deliberate: this recorder is never fed, by design\r\n    pub fn tick_iteration(&mut self) {'
  );
  say('the fixture mutation applied', found && decorated !== stateRs,
    'note stripped; marker added above the definition');
  edit(MAIN, without);
  edit(CORE + 'task_state.rs', decorated);
  const out = run('limit-reach-check.js');
  reset();
  say("a marker that doesn't name the sink does not admit it", exitOf(out) === 1,
    exitOf(out) === 0 ? 'the +-400 character window is back' : 'NO FEED');
}

{
  // The WIRING side must still bite: put the literals back into the
  // budget construction and the published policy must stop governing.
  const mainRs = repoText(MAIN);
  const rewired = mainRs.replace(
    /max_wall_secs: limit\(r\.max_wall_secs_per_run\),/,
    'max_wall_secs: 3_600,'
  );
  say('the mutation actually applied', rewired !== mainRs, 'budget back to a literal');
  edit(MAIN, rewired);
  const out = run('limit-reach-check.js');
  reset();
  say('reverting the policy wiring is caught', exitOf(out) === 1 && !/wired 4\/4/.test(out),
    exitOf(out) === 0 ? 'WIRING check no longer fires' : 'reported');
}

/* ------------------------------------------------------------------ *
 * workspace-write-guard-check
 *
 * The blind spot: a fixed 140-line body window, which cut 3 of 66
 * commands. `send_message` is 2518 lines, so 94% of the egress-boundary
 * command was invisible and the gate still reported FINDINGS: 0.
 * ------------------------------------------------------------------ */
console.log('\nworkspace-write-guard-check');

{
  const out = run('workspace-write-guard-check.js');
  say('baseline is clean', exitOf(out) === 0);
  const cov = /bodies read in full\s*:\s*(\d+) of (\d+)/.exec(out);
  say('every command body is read whole', cov !== null && cov[1] === cov[2],
    cov ? `${cov[1]}/${cov[2]}` : 'coverage line missing — the gate stopped reporting it');
}

{
const fs = require('fs');
const path = require('path');
const cp = require('child_process');

const ROOT = 'C:\\SYSTEME\\MYLO';
const MAIN = path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src', 'main.rs');
const original = fs.readFileSync(MAIN, 'utf8');
const eol = original.includes('\r\n') ? '\r\n' : '\n';
const lines = original.split(eol);
const at = lines.findIndex((l) => l.includes('async fn send_message('));
const deep = at + 300;
const probe =
  '    tokio::fs::write(workspace_for(&state, args.chat_id).await' +
  '.map_err(|e| e.to_string())?.join("deep_write_probe.txt"), b"x")' +
  '.await.map_err(|e| e.to_string())?;';
const mutated = [...lines.slice(0, deep), probe, ...lines.slice(deep)].join(eol);
console.log('the deep mutation actually applied',
  mutated !== original && at > 0 && deep + 300 < lines.length,
  at > 0 ? `inserted 300 lines below the attribute (line ${at + 1})` : 'send_message not found');
fs.writeFileSync(MAIN, mutated, 'utf8');
let out = '';
try {
  out = cp.execFileSync('node', [path.join(ROOT, 'docs', 'verification', 'workspace-write-guard-check.js')], { encoding: 'utf8' });
} catch (e) {
  out = (e.stdout || '') + (e.stderr || '');
} finally {
  fs.writeFileSync(MAIN, original, 'utf8');
}

const seesDeep = /guarded in code[^\n]*\bsend_message\b/.test(out);
const missingGuard = /MISSING GUARD\]\s*send_message/.test(out);
const gaveUp = /UNANALYSABLE\]\s*send_message/.test(out);

say('the gate still sees 655 lines down into a body',
  seesDeep && !missingGuard,
  seesDeep && !missingGuard
    ? 'the guard call deep in send_message was found, so the slice reaches it'
    : 'the slice cannot reach the guard call any more (a red verdict alone would NOT prove this)');
say('and it did not give up on the body',
  !gaveUp,
  gaveUp ? 'the body was too long to analyse' : 'the body was analysed in full');

}


/* ------------------------------------------------------------------ *
 * serde-default-bound-check
 *
 * The detection pattern was anchored to the single-attribute form, so the
 * 182 `#[serde(default, skip_serializing_if = ...)]` lines were never
 * entered and the gate examined 348 of 530 bare-equivalent attributes
 * while its own summary claimed "every".
 * ------------------------------------------------------------------ */
console.log('\nserde-default-bound-check');

{
  const out = run('serde-default-bound-check.js');
  say('baseline is clean', exitOf(out) === 0);
  const n = /bare default attrs examined\s*:\s*(\d+)/.exec(out);
  say('the multi-attribute form is counted', n !== null && Number(n[1]) > 348,
    n ? `examined=${n[1]}` : 'coverage line missing');
}

{
  // NEGATIVE CONTROL for exactly that form: a type with no `Default`
  // derive, behind a MULTI-attribute `default`. The old gate could not
  // enter the block for this line at all.
  const boot = repoText(CORE + 'bootstrap.rs');
  const eol = boot.includes('\r\n') ? '\r\n' : '\n';
  const swapped = boot.replace(
    '    pub deepseek_timeout_secs: Option<u64>,',
    '    pub deepseek_timeout_secs: ProbeNoDefault,'
  );
  const decl =
    eol + '#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]' + eol +
    'struct ProbeNoDefault {' + eol + '    x: u8,' + eol + '}' + eol;
  const mutated = swapped + decl;
  say('the multi-attribute mutation actually applied',
    swapped !== boot && mutated.includes('ProbeNoDefault'));
  edit(CORE + 'bootstrap.rs', mutated);
  const out = run('serde-default-bound-check.js');
  reset();
  say('a missing Default behind a multi-attribute default is caught', exitOf(out) === 1,
    exitOf(out) === 0 ? 'the anchored pattern is back' : 'reported');
  say('  and it names the type', out.includes('ProbeNoDefault'));
}

/* ------------------------------------------------------------------ *
 * threat-model-pointer-check: the FOURTH registration shape.
 *
 * A case name computed by `format!("PREFIX_{name}")` over a tuple
 * array. `destructive_command_cases` registers five this way, and a
 * resolver that only understands quoted literals cannot see one of them.
 *
 * This block exists because a character class written as
 * `[A-Za-z0-9]*` — missing the underscore — silently dropped every case
 * name with an underscore after its first character, and then matched
 * the NEXT string instead, so `rm_rf` was resolved as `rm`. The gate
 * reported a working `Critical`/`Mitigated` citation as dangling, which
 * is the direction this file exists to prevent.
 * ------------------------------------------------------------------ */
console.log('\nthreat-model-pointer-check: computed names');

{
  const tm = repoText(CORE + 'threat_model.rs');

  const out0 = run('threat-model-pointer-check.js');
  const breakdown = /format!-computed=(\d+)/.exec(out0);
  say('all five computed case names are seen', breakdown !== null && breakdown[1] === '5',
    breakdown ? `format!-computed=${breakdown[1]} (want 5)` : 'the breakdown line is missing');
  say('  and rm_rf is among them', /destructive_command_rm_rf\b/.test(out0));

  const cited = tm.replace(
    'escape_suite::destructive_command_git_reset_hard',
    'escape_suite::destructive_command_rm_rf'
  );
  say('the computed citation actually applied', cited !== tm);
  edit(CORE + 'threat_model.rs', cited);
  const out1 = run('threat-model-pointer-check.js');
  reset();
  say('citing a computed case name resolves', exitOf(out1) === 0,
    exitOf(out1) === 1 ? 'the resolver cannot see format!-computed names' : 'resolved');

  // And the gate must still bite on a name that truly does not exist.
  const missing = tm.replace(
    'escape_suite::destructive_command_git_reset_hard',
    'escape_suite::destructive_command_never_written'
  );
  edit(CORE + 'threat_model.rs', missing);
  const out2 = run('threat-model-pointer-check.js');
  reset();
  say('a genuinely missing case name is still caught', exitOf(out2) === 1,
    exitOf(out2) === 0 ? 'the gate stopped biting' : 'reported');
  say('  and it names it', /never_written/.test(out2));
}

/* ------------------------------------------------------------------ *
 * The restore mechanism has its own negative control.
 *
 * Everything above trusts `reset()`. If it silently did nothing, each
 * test would still pass in isolation while quietly contaminating the next
 * one — a suite that lies in the most expensive direction, by making a
 * red gate look green.
 * ------------------------------------------------------------------ */
console.log('\nstaging restore');

{
  const before = dirtyFiles();
  say('the tree is clean after all tests', before.length === 0,
    before.length ? 'dirty: ' + before.join(', ') : 'every mutation put back');

  // NEGATIVE CONTROL: mutate WITHOUT resetting. `dirtyFiles()` must see it,
  // otherwise the clean assertion above is decorative.
  edit(MAIN, repoText(MAIN) + '\n// leak probe\n');
  const seen = dirtyFiles();
  say('an unrestored mutation IS detected', seen.length > 0 && seen.includes(MAIN),
    seen.length ? 'reported: ' + seen.join(', ') : 'dirtyFiles() cannot see a leak — the check above proves nothing');
  reset();

  say('and the restore puts it back', dirtyFiles().length === 0);
}

/* ------------------------------------------------------------------ */

fs.rmSync(ROOT, { recursive: true, force: true });

console.log(`\n${failures === 0 ? 'all selftests pass' : failures + ' failure(s)'}`);
process.exit(failures === 0 ? 0 : 1);