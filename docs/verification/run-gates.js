/*
 * run-gates.js - the single roster entry point of docs/verification.
 *
 * WHAT THIS IS. A table of the checks that can answer a yes/no question about
 * the repository, plus how to invoke each one. Everything that cannot be
 * answered that way is deliberately NOT here (see "deliberately outside"
 * below), and the summary at the end says how much of the directory the
 * roster actually covers - the number is printed by this script rather than
 * written down in a document that could drift.
 *
 * HOW TO RUN.
 *   node docs/verification/run-gates.js            the roster
 *   node docs/verification/run-gates.js --sweep    ALSO run the ~60 scripts the
 *                                                 roster skips, and classify
 *                                                 the result (green / needs
 *                                                 arguments / red)
 *
 * ONE ENTRY PER CHECK, never a count. A gate is named with the relation it
 * asserts; `expectFail: true` means a non-zero exit is the CORRECT answer
 * today and `why` has to say which defect that is, so that a gate which
 * starts passing is noticed instead of quietly turning green.
 *
 * Sequential on purpose. Parallel node processes against a machine that is also
 * running cargo produce contention artefacts that read exactly like check
 * failures.
 *
 * NOTE ON THIS HEADER. It was rewritten on 19.10.2026 after a shell one-liner
 * truncated the first lines of this file. The mechanism below it is the
 * original, byte for byte; only the prose above changed, and it was rewritten
 * from the surviving code rather than guessed.
 *
 * DELIBERATELY OUTSIDE THE ROSTER, asserted nowhere else:
 *   * `*-selftest.js`, `prove-*.js` and `_probe*.js` - negative tests *of*
 *     the gates, plus one-off debugging scratch. Several contain, by
 *     construction, the defects the gates hunt; running them as gates is
 *     nonsense. The `prove-*.js` files are run by hand, next to the gate
 *     they justify: each case mirrors the source tree and they take minutes,
 *     which is a different job from "is the repo green right now".
 *   * the legacy `ui-*-harness.js` DOM harnesses - documented in the
 *     README as currently red on purpose and wired into no CI step.
 *   * staging/pairing helpers (`apply-staged-*`, `settle-staged-*`,
 *     `gen-staged-*`, `fn-pair.js`) - they write or diff state rather
 *     than assert anything.
 */
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const HERE = __dirname;
const ROOT = path.join(HERE, '..', '..');
const UI = path.join(ROOT, 'apps', 'desktop', 'ui');

// `args`: how to invoke. 'none' | 'repo' | 'ui' | 'uiFile'
// `expectFail`: non-zero is the correct answer today, and `why` says so.
const GATES = [
  { file: 'ui-surface-check.js', args: 'none', what: 'shell markup, ids, IPC targets, CSS/CSP' },
  { file: 'ipc-args-struct-check.js', args: 'none', what: 'args-payload contract against main.rs' },
  { file: 'ipc-arg-case-check.js', args: 'none', what: 'top-level IPC parameter casing' },
  { file: 'unwired-modules.js', args: 'none', what: 'modules production cannot reach' },
  { file: 'unwired-commands.js', args: 'none', what: 'registered IPC commands the surface never calls (survey, `--selftest` plants one)' },
  { file: 'reachability-check.js', args: 'none', what: 'transitive reachability from live entrypoints' },
  { file: 'link-rule-check.js', args: 'none', what: 'ONE predicate decides whether a path component is a link (protects the 18.10. consolidation)' },
  { file: 'serde-default-bound-check.js', args: 'none', what: 'every #[serde(default)] field type implements Default' },
  { file: 'workflow-gate-failopen-check.js', args: 'none', what: 'a CI step that feeds an aggregator can actually fail, and retries no cargo command with a weaker scope' },
  { file: 'workflow-gate-failopen-selftest.js', args: 'none', what: 'the workflow fail-open checker can actually go red (20 checks, incl. the shipped F-002 shape)' },
  { file: 'identifier-class-check.js', args: 'none', what: 'no identifier truncated at its first underscore' },
  { file: 'claim-check.js', args: 'none', what: 'doc comments claiming consumers that do not exist' },
  { file: 'fixed-defects-present.js', args: 'none', what: 'the fixes of the hardening pass are still in the tree (regression guard against a silent revert by another session)' },
  { file: 'encoding-check.js', args: 'none', what: 'text integrity of the source tree' },
  { file: 'check-dom-ids.js', args: 'none', what: 'markup ids and the els map agree' },
  { file: 'lint-undefined.js', args: 'uiFileIde', what: 'no called identifier is undeclared (ide.js)' },
  { file: 'lint-undefined.js', args: 'uiFileEng', what: 'no called identifier is undeclared (ide-engineering.js)' },
  { file: 'check-epic-evidence.js', args: 'none', what: "the roadmap's own evidence note is true" },
  { file: 'check-epic-evidence-points.js', args: 'none', what: 'every Beleg cell still resolves' },
  { file: 'check-c07.js', args: 'none', what: 'progress arithmetic contract and C07 status' },
  { file: 'event-payload-check.js', args: 'none', what: 'agent-event enum contract, and every emit payload covers the UI reads' },
  { file: 'fix-integrity-check.js', args: 'none', what: 'every fix recorded in docs/WORKBENCH_UI_HANDOFF.md is still present' },
  { file: 'command-bar-check.js', args: 'none', what: 'the command surfaces (slash menu + palette) read a real CommandEntry registry and never the field the backend renamed away (runs the real source)' },
  { file: 'command-surface-contract-check.js', args: 'none', what: 'the backend registry and the frontend surface FIT: every command the backend ships is visible, unavailable ones keep their reason, names are verbatim' },
  { file: 'check-rust-parses.js', args: 'none', what: 'every Rust file in the workspace still parses (a spliced line breaks the build for everyone; rustfmt names the file and the line in seconds)' },
  { file: 'check-rust-parses-selftest.js', args: 'none', what: 'the parse gate can actually go red (9 controls: a spliced line under crates/ and under apps/, the repaired tree, the real tree)' },
  { file: 'check-splice-shape.js', args: 'none', what: 'the spliced lines are not just found but CLASSIFIED (duplicate block, shifted struct head, flattened indent, lost binding, lost initialiser)' },
  { file: 'check-splice-shape-selftest.js', args: 'none', what: 'the splice classifier can actually go red (one file per damage class, and the right class named)' },
  { file: 'check-section-order-check.js', args: 'none', what: 'the command sections are ordered by the backend\'s sectionOrder, and the frontend keeps no list of section names' },
  { file: 'check-memory-arm.js', args: 'none', what: 'the /memory arm: it reads the real store, writes nothing outside the data directory, and refuses with the backend\'s reason' },
  { file: 'check-memory-arm-selftest.js', args: 'none', what: 'the /memory gate can actually go red (the arm without the store, the arm writing into the repository, the arm inventing a scope)' },
  { file: 'ipc-arg-case-check-selftest.js', args: 'none', what: 'the arg-case gate can actually go red (7 controls, incl. a wrapper that hides a top-level key from a command that wants one)' },
  { file: 'ipc-response-fields-check.js', args: 'none', what: 'fields the UI reads off an IPC result exist on the Rust struct' },
  { file: 'ipc-response-fields-selftest.js', args: 'none', what: 'the IPC checker\'s own discovery paths still find reads (runs it against fixtures)' },
  { file: 'ipc-response-fields-revert-matrix.js', args: 'none', what: 'every IPC-checker fix is load-bearing: reverting it must turn the selftest red' },
  { file: 'test-shortcuts.js', args: 'ui', what: 'no tab advertises an unbound shortcut' },
  { file: 'test-sections.js', args: 'ui', what: 'section order is a hint; unrouted sections are disclosed' },
  { file: 'test-run-command-gate.js', args: 'ui', what: '`/`-commands survive a run; mutations do not' },
  { file: 'test-delete-arm.js', args: 'ui', what: 'an armed irreversible delete can be disarmed, and still completes' },
  { file: 'check-engineering-mount.js', args: 'none', what: 'the engineering add-on is mounted and the contract document says so' },
  { file: 'check-silent-truncation.js', args: 'ui', what: 'every capped list says what it hid - not just the one that was fixed' },
  { file: 'check-replay-export-arms.js', args: 'none', what: 'the /replay and /export arms keep the properties that made them promotable: the store is read, nothing is re-executed, the export lands in the data directory, and the recorder still flushes' },
  { file: 'check-rollback-arm.js', args: 'none', what: 'the /rollback arm keeps the properties that made it promotable: it goes through the workspace-write gate, the undo stack owns the restore, and the count is never guessed' },
  { file: 'check-compare-arm.js', args: 'none', what: 'the /compare arm uses core semantic-diff engine, reads workspace-contained paths only, and the engine stays wired (not staged, not gated)' },
  { file: 'check-commit-arm.js', args: 'none', what: 'the /commit arm goes through the workspace-write gate, stages the files the agent changed (not the whole tree), and never invents an author' },
  { file: 'check-entry-shim.js', args: 'none', what: 'the desktop actually reaches ide.html (frontendDist -> index.html -> meta refresh)' },
  { file: 'check-rail-reachability.js', args: 'none', what: 'SURVEY: every rail target setView can actually open, and every panel has a target' },
  { file: 'check-shortcut-reach.js', args: 'none', what: 'a bound digit reaches a real destination; an unbound one claims nothing and eats nothing' },
  { file: 'placeholder-survey.js', args: 'none', what: 'SURVEY: rendered numbers and statuses that no backend payload could have sent' },
  { file: 'check-stale-panel.js', args: 'none', what: 'a failed load empties the panel before appending to it, so no stale list survives an error' },
  { file: 'check-addon-state-boundary.js', args: 'none', what: 'an add-on reads the host state live: no factory capture, no copy, no write, and it is installed with `state`' },
  { file: 'check-return-contract.js', args: 'none', what: 'a return value the host reads as a boolean is a boolean on every path - a bare `return;` writes the diff twice' },
  {
    file: 'check-ui-api-surface.js', args: 'none',
    what: 'every name a UI add-on publishes is called by the host that stored it',
  },
  { file: 'empty-state-survey.js', args: 'none', what: 'SURVEY: fetching panels that paint a list without an empty branch' },
  {
    file: 'check-c08-reachability.js', args: 'none',
    what: 'proves C08 is UNREACHABLE, so a non-zero exit is the correct answer today',
    expectFail: true,
    why: 'the Stagnant arm gates to failed and breaks before decide_recovery, so replan_permitted(.., stagnant) can never be true. C08 stays open until that changes.',
  },
  // --- Milo Studios (added 19.10.2026) -------------------------------------
  // These were written outside this roster and therefore never ran when
  // another lane ran the gates. A gate only its author runs is a gate
  // nobody trusts; they belong here with the rest.
  { file: 'check-studio-chain.js', args: 'none', what: 'the Studios rail button reaches a window that reaches studio.rs and milo_core' },
  { file: 'check-studio-ipc-args.js', args: 'none', what: 'every Studios payload key is a real camelCase field of its Rust args struct, and every required field is sent' },
  { file: 'check-studio-ipc-args-selftest.js', args: 'none', what: 'the Studios payload-key gate can actually go red (6 controls, both directions)' },
  { file: 'ui-studio-window-harness.js', args: 'none', what: 'the Studios window BOOTS: it is executed against a DOM, and it must render the title, the budget, the stages and the shot counters, and offer only what the tier accepts' },
  { file: 'ui-studio-window-harness-selftest.js', args: 'none', what: 'the window harness can actually go red (7 controls: a module-scope throw, a failure inside boot, a window that never calls the backend, a rejected resolution, a window-owned brief limit, and a budget that does not match the ledger)' },
  { file: 'check-studio-dom-selftest.js', args: 'none', what: 'the Studios DOM gate can actually go red (6 controls, incl. the BOM check that was dead)' },
  { file: 'check-studio-chain-selftest.js', args: 'none', what: 'the Studios chain gate can actually go red (8 controls, both directions)' },
  { file: 'check-studio-dom.js', args: 'none', what: 'the Studios window ids, classes and IPC command names agree with the script' },
  { file: 'check-provider-refs-selftest.js', args: 'none', what: 'the provider-reference gate can actually go red (6 controls, incl. a non-braced pub use and a comment-only reference)' },
  { file: 'check-provider-refs.js', args: 'none', what: 'every video-provider reference resolves, and there is one identity constructor' },
{ file: 'ui-module-contract-check-selftest.js', args: 'none', what: 'the UI module-contract gate can actually go red (3 controls: an undefined call, a call into a later-loaded file, and the clean tree)' },
{ file: 'ui-module-contract-check.js', args: 'none', what: 'every function the UI calls is defined in the UI, and no file calls a later-loaded file at the top level' },
  {
    file: 'studio-integration-check.js', args: 'none',
    what: 'the Studios surface end to end: the rail reaches the window, every command and wire field agrees, the run is really started, the clip plays and keeps its position, the audit trail is a log, and the archive can be undone',
  },
  {
    file: 'studio-integration-check-selftest.js', args: 'none',
    what: 'the Studios integration gate can actually go red (11 behavioural controls)',
  },
  {
    file: 'check-doc-code-claims.js', args: 'none',
    what: 'the documents still name code that exists - a contract that names a function which does not exist is not a contract',
  },
  { file: 'check-use-resolves.js', args: 'none', what: 'every use-crate import in milo-core resolves to a real path' },
  { file: 'check-use-resolves-selftest.js', args: 'none', what: 'the use-resolves checker can actually go red (8 controls)' },
  { file: 'check-module-trees-selftest.js', args: 'none', what: 'the module-trees gate can actually go red (6 controls, incl. the reachability check that could not fire)' },
  { file: 'check-module-trees.js', args: 'none', what: 'exactly ONE film tree is in the default build, and it is reachable' },
];

function argvFor(kind) {
  switch (kind) {
    case 'none': return [];
    case 'repo': return [ROOT];
    case 'ui': return [UI];
    case 'uiFileIde': return [path.join(UI, 'ide.js')];
    case 'uiFileEng': return [path.join(UI, 'ide-engineering.js')];
    default: throw new Error('unknown invocation kind: ' + kind);
  }
}

let pass = 0;
const problems = [];
const expected = [];

for (const g of GATES) {
  const p = path.join(HERE, g.file);
  if (!fs.existsSync(p)) {
    problems.push({ g, why: 'file not found: ' + g.file });
    continue;
  }
  let code = 0;
  let out = '';
  try {
    out = execFileSync('node', [p, ...argvFor(g.args)], { encoding: 'utf8', maxBuffer: 1 << 26 });
    code = 0;
  } catch (e) {
    out = (e.stdout || '') + (e.stderr || '');
    code = typeof e.status === 'number' ? e.status : -1;
  }
  if (g.expectFail) {
    if (code !== 0) { expected.push(g); pass++; }
    else problems.push({ g, why: 'expected non-zero (it proves a defect) but it passed - the defect may be fixed; re-read the note' });
  } else if (code === 0) {
    pass++;
  } else {
    problems.push({ g, code, tail: out.trim().split('\n').slice(-4).join('\n     ') });
  }
  // Sequential on purpose: parallel node processes against a machine that
  // is also running cargo produce contention artefacts that read exactly
  // like check failures.
  //
  // `Atomics.wait` sleeps in THIS process. The previous form spawned
  // `node -e "setTimeout(...)"` per gate, and on a machine already at
  // 1 GB free that child died with STATUS_STACK_OVERFLOW (0xC00000FD) -
  // the runner then reported the crash instead of the roster. A gate
  // runner must not need a fresh process to pause.
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 120);
}

const hereScripts = fs.readdirSync(HERE).filter((f) => f.endsWith('.js'));
const covered = new Set(GATES.map((g) => g.file));
const notCovered = hereScripts.filter((f) => !covered.has(f));
const selfTests = notCovered.filter((f) => /selftest|^_/.test(f));
const legacyHarnesses = notCovered.filter((f) => /^ui-.*-harness\.js$|^ui-harness-tally\.js$/.test(f));
// The residual is NOT labelled "helpers". The first version called it
// that and the label was wrong in the other direction: the bucket holds
// genuine standalone checks (`command-registry-check.js`,
// `invoke-target-check.js`, `ipc-response-check.js`,
// `limit-reach-check.js`, ...) alongside real staging utilities. Calling
// 38 real checks "helpers" is as much an overclaim as calling 18 of 77
// "all of them". It is counted and left uncharacterised.
const other = notCovered.filter((f) => !selfTests.includes(f) && !legacyHarnesses.includes(f));

// That "left uncharacterised" was a decision, and it had a cost: a bucket of
// 40+ unexamined scripts reads like 40+ unchecked obligations, and nobody could
// tell whether they pass. Running them costs about a minute and answers it. On
// 18.10. the result was 39 green and three that take arguments - `probe-
// literals.js <file.rs>`, `fn-pair.js <fn> <a> <b>` and `gate-invocations.js`,
// which exists precisely because running every script with the repo root makes
// argument-taking tools die with EISDIR, "indistinguishable from a gate
// reporting a real finding" (its own header). Zero broken, zero silently dead.
//
// So this runner now measures the bucket instead of only counting it. It is a
// survey: the exit code does not change, because a red script in this bucket is
// usually a tool asked the wrong question rather than a finding.
function probeResidual(list) {
  let green = 0;
  const failed = [];
  const needsArgs = [];
  for (const f of list) {
    const p = path.join(HERE, f);
    if (!fs.statSync(p).isFile()) continue;
    let code = 0;
    let out = '';
    try {
      out = execFileSync(process.execPath, [p], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120000 });
    } catch (e) {
      code = e.status === undefined ? -1 : e.status;
      out = String(e.stdout || '') + String(e.stderr || '');
    }
    // A usage line or an argv read means the script was asked a question it
    // was not written to answer. That is not a finding.
    if (code !== 0 && (/usage:/i.test(out) || /\bARG NOT A FILE\b/.test(out))) needsArgs.push(f);
    else if (code === 0) green++;
    else failed.push(f + ' (exit ' + code + ')');
  }
  return { green, failed, needsArgs };
}
// A script that WRITES is not a gate, whatever its exit code.
//
// This cost a real edit today: running every script to answer "are these
// healthy?" executed `settle-staged-ledger.js`, which sets `MILO_LEDGER_OUT=1`
// itself and regenerates `crates/core/src/module_registry.rs`. Two rows were
// added for modules the ledger had never seen, marked `REPLACE:` - and because
// `Cargo.toml` was not edited in the same pass, those rows turned an open
// question ("unaccounted for") into a false claim ("listed as staged"). Both
// rows were removed again; see the README for the timeline.
//
// `gate-invocations.js` documents the mirror image - the wrong ARGUMENT makes
// a healthy tool look red. Here the right arguments make a WRITER look like a
// check. The sweep names them rather than counting them as green.
const WRITERS = ['apply-staged-ledger.js', 'apply-staged-purposes.js', 'settle-staged-ledger.js'];

console.log('gates run: ' + GATES.length + '   green: ' + pass + '   expected non-zero: ' + expected.length);
console.log('coverage : ' + GATES.length + ' of ' + hereScripts.length +
  ' scripts in this directory');
console.log('           not run: ' + selfTests.length + ' selftests/probes, ' +
  legacyHarnesses.length + ' legacy DOM harnesses (red by design), ' +
  other.length + ' other checks not run here (see this file\'s header)');
// The residual, counted - and measured on request, never by default.
//
// Measuring it inside the roster cost more than the roster: the bucket holds
// ~40 real gates, several of them scanning the whole crate, and the run passed
// fifteen minutes without finishing. A roster that cannot terminate is not a
// roster, so the sweep moved behind `--sweep`, which also keeps the two costs
// apart - a green gate list you get in seconds, and an answer about the
// bucket you pay for deliberately.
if (process.argv.includes('--sweep')) {
  const residual = probeResidual(other);
  console.log('           residual measured: ' + residual.green + ' green, ' +
    residual.needsArgs.length + ' need arguments (not gates), ' +
    residual.failed.length + ' red');
  if (WRITERS.some((w) => other.includes(w))) {
    console.log('           of which WRITERS (run only on purpose, not as checks): '
      + WRITERS.filter((w) => other.includes(w)).join(', '));
  }
  if (residual.failed.length) {
    console.log('           residual red: ' + residual.failed.join(', '));
  }
} else {
  console.log('           measured on request: node run-gates.js --sweep');
}
console.log('');
for (const g of expected) console.log('EXPECTED  ' + g.file + '\n          ' + g.why);
if (problems.length) {
  console.log('');
  console.log('PROBLEMS (' + problems.length + '):');
  for (const p of problems) {
    console.log('  ' + p.g.file + '  exit=' + (p.code === undefined ? '-' : p.code) + '  - ' + (p.g.what || ''));
    if (p.why) console.log('     ' + p.why);
    if (p.tail) console.log('     ' + p.tail);
  }
  console.log('');
  console.log('FAIL');
  process.exitCode = 1;
} else {
  console.log('');
  console.log('all gates green');
}