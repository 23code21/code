// Fix-integrity verification (read-only, no Rust toolchain).
//
// A pass over this repository found and fixed fourteen defects that had
// no test guarding them, and left four more documented rather than fixed
// (see docs/WORKBENCH_UI_HANDOFF.md). Several of the fixes live in code
// paths no test can reach without a build, and several were overwritten
// and reinstated more than once while two sessions worked the same files.
//
// This script makes the fourteen verifiable without compiling anything.
// It asserts each fix is still present, and asserts the structural
// invariants each fix depends on -- so a future edit that silently
// reverts one shows up here rather than at the next build.
//
// It does NOT assert anything about runtime behaviour. It is a presence
// and shape check, nothing more, and it is not a substitute for
// `cargo test`. Run it and read the failures; a green result means the
// fixes are in the file, not that they work.
//
// Run from anywhere:  node docs/verification/fix-integrity-check.js

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');

// `// ...` comments are blanked, not removed, so every offset stays valid.
//
// This checker resolves `milo_core::` PATHS, and a path written in a comment
// is prose. Without this, documenting a module that has just been deleted --
// which is exactly what the comment above `mod studio;` does, and what the
// reader most needs -- is enough to fail the build for naming it.
const stripLineComments = (src) => src.replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));

const be = read('apps/desktop/src-tauri/src/main.rs');
const aw = read('crates/core/src/agent_wiring_v2.rs');
const ag = read('crates/core/src/agent.rs');
const tp = read('crates/core/src/team_policy.rs');
const ts = read('crates/core/src/task_state.rs');
const lb = read('crates/core/src/lib.rs');
const ih = read('apps/desktop/ui/ide.html');
const ij = read('apps/desktop/ui/ide.js');
const ie = read('apps/desktop/ui/ide-engineering.js');
const ec = read('apps/desktop/ui/ide-engineering.css');

let failures = 0;
function check(name, ok, detail) {
  if (!ok) failures++;
  console.log(JSON.stringify({
    check: name, ok, detail: detail === undefined ? null : detail,
  }));
}

// ---------------------------------------------------------------------------
// 1-3. Workspace rights are enforced, not merely displayed.
// ---------------------------------------------------------------------------
// The defect: `resolve_effective_policy` was called every run and its
// result used in exactly two places -- the bridge for display, and the
// attestation as a `policy_chain` artifact. It was never consulted, so a
// rights panel reading "deny git" changed nothing.

check('rights gate uses the canonical decision function',
  be.includes('policy_decision_for(p, tool)'),
  'desktop must call the same fn the CLI runner does');

check('Route is the fail-safe fallback',
  /PolicyDecision::Route\s*=>\s*\{\s*\}/.test(be),
  'no policy / unmapped tool / send failure must fall through to Route');

// The decision function is public in core so the desktop can share it. If
// this regresses, the desktop no longer compiles.
// Whitespace-normalised on both sides, because the claim is "this function
// exists, is public, and takes these two parameters" - not "rustfmt has
// never been run on this file". A 96-character signature is exactly what
// `rustfmt` wraps, and it did, and this guard went red on a signature that
// had not changed. See guard-fragility-check.js.
const aflat = aw.replace(/\s+/g, ' ');
check('core policy_decision_for is public',
  aflat.includes(
    'pub fn policy_decision_for(policy: &EffectivePolicy, call: &ToolCall) -> PolicyDecision'
      .replace(/\s+/g, ' ')));

check('PolicyDecision still derives PartialEq',
  /#\[derive\([^)]*PartialEq[^)]*\)\]\s*\n\s*pub enum PolicyDecision/.test(aw),
  'the desktop compares decisions with ==');

check('PolicyDecision keeps Allow/Deny/Route',
  /\n\s+Allow,\s*\n\s+Deny,\s*\n\s+Route,/.test(aw));

// Second defect this exposed: `policy_decision_for` is fail-closed, and
// the UI sent rules only for kinds the user had toggled while claiming
// unset meant "the system default applies". Unset meant deny, silently.
check('unconfigured kinds are written as explicit denies',
  be.includes('fn rights_default_denies(') && be.includes('rights_default_denies(&covered)'));

check('defaulted kinds are reported to the caller',
  be.includes('defaulted_denied'),
  'the UI must be able to say which capabilities the publish turned off');

check('rights regression tests present',
  (be.match(/fn rights_default_denies_/g) || []).length === 4,
  'covers / excludes / partition / deny-not-allow');

// The function returns a static slice, so label() must be &'static.
// Both spellings count: `&'static [RuleKind]` and `&'static [Self]` are
// the same type, and `Self` is the form this crate's `clippy::use_self`
// lint asks for. Demanding one spelling would flag correct code.
check('RuleKind::all() is a static slice',
  /pub fn all\(\) -> &'static \[(RuleKind|Self)\]/.test(tp));

check('RuleKind::label() returns &\'static str',
  (tp.match(/pub fn label\(&self\) -> &'static str/g) || []).length >= 3,
  'rights_default_denies pushes kind.label() into Vec<&\'static str>');

// ---------------------------------------------------------------------------
// 5-6. The task machine was never moved.
// ---------------------------------------------------------------------------
// TaskMachine::new starts in Discovering. The desktop only ever called
// record_tool_calls / record_tokens on it, so every bridge snapshot said
// "discovering" for the whole run -- including for runs that had died.

// Neither the line breaks nor the adjacency are part of the claim. Both
// edges have to be there; where they sit relative to each other, and how
// `rustfmt` chose to lay them out, is not the thing being asserted.
//
// The previous guard matched
//     '(TaskState::Planning, "prompt"), (TaskState::Executing, "model")'
// as ONE literal. A concurrent session reformatted the same two transitions
// from a single line into a two-line array - the code unchanged, the guard
// red - so a correct implementation was reported as the defect it exists to
// prevent. That is the same lesson as a substring match on a negated
// sentence: assert the structure, not the typography.
const beFlat = be.replace(/\s+/g, ' ');
check('task machine advances out of Discovering',
  beFlat.includes('(TaskState::Planning, "prompt")')
  && beFlat.includes('(TaskState::Executing, "model")'));

check('failed runs are marked Failed',
  be.includes('TransitionCause::GiveUp {'));

// Executing -> Completed is NOT a legal edge, so a successful run must be
// left alone rather than walked through a phase chain it never performed.
check('no fabricated Completed transition',
  !/transition\(\s*TaskState::Completed/.test(be),
  'only Testing/Verifying/ReadyForReview may reach Completed');

// ---------------------------------------------------------------------------
// 7. Benchmark records were returned in push order.
// ---------------------------------------------------------------------------
// Per-model files arrive sorted by FILENAME and bench_last.json is
// appended last regardless of age, so a stale report could outrank a
// newer one. recorded_at was on every record; nothing ordered by it.

check('bench records ordered by recency',
  be.includes('records.sort_by(|a, b| {') &&
  be.includes('b["recorded_at"].as_i64().unwrap_or(0)'));

// ---------------------------------------------------------------------------
// 8. The Plugins tab advertised capabilities that never fire.
// ---------------------------------------------------------------------------
// `hooks` meant DECLARED. Nothing enforced it: specs_from_manifest has no
// caller and no HookRunner is ever constructed. Declared and effective are
// different facts and belong in different fields.

check('hooks_enforced is reported beside hooks',
  be.includes('"hooks_enforced": false'));

// ---------------------------------------------------------------------------
// 9. TTS cancel-and-store was two separate lock acquisitions.
// ---------------------------------------------------------------------------
// Two runs finishing at once -- ordinary now that per-tab runs are
// isolated -- could both spawn and both store, leaving one unstoppable.

check('TTS cancel and store share one guard',
  /let mut slot = voice_slot\(\)\.lock\(\)\.await;[\s\S]{0,400}?slot\.take\(\)[\s\S]{0,600}?\*slot = Some\(/.test(be));

// ---------------------------------------------------------------------------
// 10-11. The engineering module was unstyled and unmounted.
// ---------------------------------------------------------------------------
// 24 of 31 classes it applies had no rule anywhere: the styles appended to
// ide.css had been removed by a rewrite. Separately the mount was
// unguarded, so a throw from the optional module would stop the whole
// workbench from starting.

check('engineering stylesheet is linked from ide.html',
  ih.includes('ide-engineering.css'));

check('engineering stylesheet exists as its own file',
  ec.length > 4000,
  'it must not live in ide.css, which has been rewritten wholesale before');

// Collect every class the module actually applies to an element.
const applied = new Set();
for (const m of ie.matchAll(/el\('(?:div|button|span|pre|h2)',\s*'([a-z0-9 _-]+)'/g)) {
  m[1].split(' ').filter(Boolean).forEach((c) => applied.add(c));
}
for (const m of ie.matchAll(/classList\.(?:add|toggle)\('([a-z0-9 _-]+)'\)/g)) {
  m[1].split(' ').filter(Boolean).forEach((c) => applied.add(c));
}

// Every class the module applies must actually be styled. Six of them
// (.btn, .view, .sheet, .tag, .empty, .nav-btn) are shared components the
// workbench surface already defines, so a class counts as styled if EITHER
// stylesheet has a rule for it.
const idecss = read('apps/desktop/ui/ide.css');
const styled = (c) => {
  const esc = c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp('\\.' + esc + '\\s*[\\{,]');
  return re.test(ec) || re.test(idecss);
};
const unstyled = [...applied].filter((c) => !styled(c));
check('every class the engineering module applies is styled',
  unstyled.length === 0,
  unstyled.length ? unstyled.join(', ')
                  : applied.size + ' classes, all defined');

// The mount must not be able to stop the app from booting.
check('engineering mount is guarded',
  /if \(MOUNT_ENGINEERING_VIEWS\)[\s\S]{0,600}?\btry \{[\s\S]{0,400}?installEngineeringViews/.test(ij) &&
  /catch[\s\S]{0,200}?state\.eng = null/.test(ij),
  'an optional add-on must never abort boot()');

// ---------------------------------------------------------------------------
// 12. pending_exec was one global slot, so tab B's confirm consumed tab A's
// human gate.
// ---------------------------------------------------------------------------

check('pending_exec is keyed per chat',
  beFlat.includes('pending_exec: Arc<Mutex<HashMap<ChatId, PendingExec>>>'));

// The confirm path must take THIS tab's slot, and must consume nothing when
// the dialog does not name its chat.
//
// Asserted as the property, scoped to `confirm_review_exec`, and not as the
// spelling it used to have. It once read
// `let confirming = match args.chat_id.or(focused)`; that fallback has been
// removed outright, because a dialog left behind in a background tab could
// otherwise be answered from whichever tab the user happened to be in — and
// answering here merges a branch or removes a file. A check pinned to the
// old shape would now fail a *stronger* implementation, which is the wrong
// way round.
const confirmBody = (() => {
  const at = be.indexOf('async fn confirm_review_exec(');
  if (at < 0) return '';
  const open = be.indexOf('{', at);
  let d = 0;
  for (let i = open; i < be.length; i++) {
    if (be[i] === '{') d++;
    else if (be[i] === '}') { d--; if (d === 0) return be.slice(open, i + 1); }
  }
  return '';
})();
check('confirm takes only the confirming chat\'s slot',
  confirmBody.length > 0
    && /let confirming = args\.chat_id\s*;/.test(confirmBody)
    && !/\.or\(focused\)/.test(confirmBody)
    && /state\.pending_exec\.lock\(\)\.await\.remove\(&confirming\)/.test(confirmBody),
  'the confirm path must require the dialog\'s chat and consume no fallback slot');

check('confirm refuses a tab-identity mismatch',
  be.includes('if confirming != pending.chat_id'));

// ---------------------------------------------------------------------------
// 13-14. The agent advertised tools it cannot run, and the system prompt
// instructed the model to call them.
// ---------------------------------------------------------------------------
// standard_tools() is a static list of all 22 tools. who_calls, impact_of
// and memory_write are backed by fields no shipped surface ever sets, so
// every such call could only answer "not configured".

check('tool advertisement is filtered',
  ag.includes('tools_json.retain'));

check('system prompt carries a capability note',
  ag.includes('Not available in this session'));

check('both read one shared capability list',
  (ag.match(/self\.unavailable_capabilities\(\)/g) || []).length === 2,
  'the filter and the prompt note must not be able to drift apart');

check('capability regression tests present',
  ag.includes('fn unconfigured_capabilities_are_reported') &&
  ag.includes('fn reported_capabilities_are_real_advertised_tool_names') &&
  ag.includes('fn filter_removes_exactly_the_unavailable_tools'),
  'the third pins that the advertised names still exist in standard_tools()');

// ---------------------------------------------------------------------------
// Structural invariants the fixes depend on.
// ---------------------------------------------------------------------------

const declared = [...lb.matchAll(/^pub mod (\w+);/gm)].map((m) => m[1]);
check('lib.rs declares a sane number of modules',
  declared.length > 100, declared.length);

const srcdir = path.join(ROOT, 'crates/core/src');
const files = fs.readdirSync(srcdir).filter((f) => f.endsWith('.rs')).map((f) => f.slice(0, -3));
for (const d of fs.readdirSync(srcdir)) {
  if (fs.existsSync(path.join(srcdir, d, 'mod.rs'))) files.push(d);
}
const absent = ['main', 'embedded_kernel', 'router', 'phase1_contract_tests', 'phase1_integration_tests'];
const dangling = declared.filter((m) => !fs.existsSync(path.join(srcdir, m + '.rs')) &&
                                      !fs.existsSync(path.join(srcdir, m, 'mod.rs')));
check('no declared module lacks a file', dangling.length === 0, dangling.join(', '));

const dropped = [...new Set(files)].filter(
  (f) => f !== 'lib' && !declared.includes(f) && !absent.includes(f));
check('no module file lacks a declaration', dropped.length === 0, dropped.join(', '));

// Every milo_core:: path a consumer uses must be a declared module, or the
// crate does not compile. This is the check that matters most after the
// lib.rs reconstruction.
const unresolved = [];
for (const consumer of [
  'apps/desktop/src-tauri/src/main.rs',
  'crates/cli/src/lib.rs',
  'crates/cli/src/main.rs',
]) {
  const p = path.join(ROOT, consumer);
  if (!fs.existsSync(p)) continue;
  for (const m of stripLineComments(read(consumer)).matchAll(/milo_core::(\w+)/g)) {
    if (!declared.includes(m[1])) unresolved.push(consumer + ':' + m[1]);
  }
}
check('every milo_core:: reference resolves to a declared module',
  unresolved.length === 0, unresolved.join(', '));

// The gate and the three commands added alongside it must all be registered.
// Parse the handler list by shape rather than by stripping comments: the
// block mixes `//` and `/* */` comments with the bare identifiers, and a
// comment stripper that misses one kind silently inflates the count.
const handlerStart = be.indexOf('tauri::generate_handler![');
const handlerEnd = be.indexOf('])', handlerStart);
if (handlerStart < 0 || handlerEnd < 0) {
  check('handler list is parseable', false, 'generate_handler! not found');
} else {
  const registered = be.slice(handlerStart, handlerEnd)
    .split('\n')
    .map((l) => l.trim().replace(/,$/, ''))
    // A registration may be module-qualified (`studio_ipc::cmd`) now that
    // the desktop has command modules. The old filter demanded a bare
    // snake_case name, so qualified entries were dropped before the
    // comparison and ten commands that ARE registered read as missing.
    .filter((l) => /^(?:[a-z_][a-z0-9_]*::)*[a-z_][a-z0-9_]*$/.test(l));
  // Pair each attribute with the function it actually decorates, rather
  // than counting the attribute text. A count of `#[tauri::command]`
  // includes occurrences inside comments - `list_commands` carries one in
  // prose explaining why it is async - and that made this check report
  // "67 defined / 66 registered" for a tree where all 66 match exactly.
  // A mention in a comment is not followed by a `fn`, so pairing is immune
  // in a way that both counting and comment-stripping are not.
// Definitions come from the WHOLE desktop crate, not from main.rs.
  // main.rs registers commands declared in sibling modules as
  // `studio_ipc::milo_studios_overview`, and a definitions list read
  // from main.rs alone cannot see them - which made this report
  // "84 defined / 85 registered" on a tree where every registration
  // resolves. A gate that invents a missing registration teaches
  // people to add one that was never needed.
  const desktopSrcDir = path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src');
  const desktopSources = (() => {
    try {
      return fs.readdirSync(desktopSrcDir, { withFileTypes: true })
        .filter((e) => e.isFile() && e.name.endsWith('.rs'))
        .map((e) => fs.readFileSync(path.join(desktopSrcDir, e.name), 'utf8'))
        .join('\n');
    } catch (_) {
      return be;
    }
  })();
  const defined = [...desktopSources.matchAll(
    /#\[tauri::command\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([a-z]+\))?\s+)?(?:async\s+)?fn\s+([a-z_][a-z0-9_]*)/g,
  )].map((m) => m[1]);
  // A registration written as `module::command` names the same command;
  // compare on the last segment so a qualified entry still matches its
  // definition.
  const registeredNames = registered.map((r) => r.split('::').pop());
  check('every tauri command is registered exactly once',
    defined.length === registeredNames.length && defined.every((c) => registeredNames.includes(c)),
    defined.length + ' defined / ' + registered.length + ' registered'
      + (defined.filter((c) => !registeredNames.includes(c)).length
          ? '; missing: ' + defined.filter((c) => !registered.includes(c)).join(', ') : ''));
  check('no command is registered twice',
    new Set(registered).size === registered.length,
    registered.length + ' entries, ' + new Set(registered).size + ' unique');

  for (const c of ['workspace_rights', 'chat_running', 'tts_stop', 'model_pull']) {
    check('command present and registered: ' + c,
      defined.includes(c) && registered.includes(c));
  }
}

// ---------------------------------------------------------------------------
// Run status vs machine phase.
//
// `TaskMachine.state` is the last phase ENTERED, not a run outcome, and the
// desktop cannot legally reach `completed` from `executing`. Rendering the
// machine state as the run's status is how a finished run came to read
// "Lauf: executing". Two distinct facts, so two guards: the Tasks view must
// keep them apart, and the base surface must treat the run's own
// `finished_at_unix` as an end-of-run signal so a successful run cannot
// leave the spinner up.
// ---------------------------------------------------------------------------

const engMounted = /const MOUNT_ENGINEERING_VIEWS = true;/.test(ij);
check('engineering views are mounted',
  engMounted,
  'the add-on is wired and guarded; leaving it false hides six views and their command bars');

const tasksFn = (ie.match(/function renderTasks\(snap\)\s*\{[\s\S]*?\n  \}/) || [''])[0];
// BOTH wordings are accepted. The surface speaks English now, but the
// check is about the SHAPE - the Tasks view must name the machine phase
// as its own row, separate from the run outcome - and a check that
// hard-codes one language stops being about the shape the moment the
// surface is translated.
check('run status and machine phase are separate facts',
  tasksFn.includes('finished_at_unix') && /Letzte Phase|Last phase/.test(tasksFn),
  'the Tasks view must not present the machine phase as the run outcome');
check('a real terminal outcome still wins over the end stamp',
  tasksFn.includes('completed|failed|rolled_back'),
  'a run that did reach a terminal state must report that state');

check('the run end stamp clears the working indicator',
  /if \(state\.isRunning && snap\.run && snap\.run\.finished_at_unix\)/.test(ij),
  'a successful run stays `executing`, so the machine state alone leaves the spinner up');

// A declared capability that cannot act has to say so in both branches.
// Pushing `hooks` only when enforced made it disappear instead.
check('hooks is reported with the same not-active suffix as rules',
  /if \(e\.hooks\) bits\.push\('hooks' \+ \(e\.hooks_enforced \? '' : ' \(not active\)'\)\)/.test(ij),
  'a declared-but-dead hook must be visible, not silently omitted');

// Unconfigured rights kinds resolve to deny, so the label must not read as
// "permitted unless you object".
check('an unset rights kind is labelled as blocked',
  /'denied · default'/.test(ij),
  'unset means deny; a bare "Standard" next to a locked switch reads as allowed');

// ---------------------------------------------------------------------------
// Credits.
//
// `billing::consume` has no caller in the workspace. Credits can be granted;
// a run never spends any. So the per-run cost line is a real measurement
// that is NOT billed, and the balance only moves on purchase. Both halves
// used to imply otherwise - a comment claiming the figure "is the same
// figure the credits view charges", and a balance a user would expect to
// watch fall.
// ---------------------------------------------------------------------------

// Matched as whole sentences, not as a bare phrase: the corrected comment
// still contains the phrase "the credits view charges", inside a negation.
// Matching the phrase alone would flag the fix as the defect.
check('the run cost is not described as billed',
  !/the same figure the credits view charges/.test(ij)
    && !/makes the number on the invoice checkable/.test(ij)
    && /It is NOT the figure the credits view charges/.test(ij),
  'billing::consume has no caller, so no run cost is charged and there is no invoice');
check('the balance says what actually moves it',
  /The balance changes through purchases and through the runs you make/.test(ij)
    && /every metered run is charged/.test(ij),
  'the balance moves with purchases AND with metered runs, and the card says so');
// The sentence is only true if the mechanism behind it exists. The
// metering module is the one path between a run and the ledger, so the
// check looks for its callers rather than for a promise in prose.
const meteringCallers = [];
{
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const q = path.join(dir, e.name);
      if (e.isDirectory()) { walk(q); continue; }
      if (!e.name.endsWith('.rs')) continue;
      const body = fs.readFileSync(q, 'utf8');
      if (/MeteringGate::open|metering::MeteringGate/.test(body)) {
        if (!/crates[\\/]core[\\/]src[\\/]metering\.rs/.test(q)) meteringCallers.push(q);
      }
    }
  };
  walk(path.join(ROOT, 'crates'));
  walk(path.join(ROOT, 'apps'));
}
check('the runs that move the balance have a path to the ledger',
  meteringCallers.length > 0,
  'the surface says every metered run is charged; found no caller of the metering gate');

let consumeCallers = [];
for (const root of ['crates', 'apps']) {
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) { walk(p); continue; }
      if (!e.name.endsWith('.rs')) continue;
      // fs.readFileSync directly: `read()` takes a path relative to ROOT,
      // and this walker already holds an absolute one.
      let body;
      try { body = fs.readFileSync(p, 'utf8'); } catch (_) { continue; }
      for (const m of body.matchAll(/(?:^|[^.\w])(?:billing::)?consume\s*\(/g)) {
        // The definition itself, and `Reader::consume` in mcp.rs, are not spends.
        const around = body.slice(Math.max(0, m.index - 20), m.index + 20);
        if (/pub async fn consume\s*\(/.test(around)) continue;
        if (/reader\s*\)?\s*\.\s*consume|\breader\b/.test(around)) continue;
        consumeCallers.push(p + ' @' + m.index);
      }
    }
  };
  walk(path.join(ROOT, root));
}
check('nothing spends credits',
  consumeCallers.length === 0,
  'expected no caller of billing::consume; found ' + consumeCallers.length + ': ' + consumeCallers.slice(0, 4).join(', '));

// ---------------------------------------------------------------------------
// Mounted add-ons and the surfaces that must follow them.
//
// The engineering module pushes six views into VIEWS and draws six rail
// buttons. Two host-side lists are written as literals of the eight base
// views, and both used to go stale the moment the module mounted: the
// Ctrl+K palette could open eight of fourteen destinations, and the digit
// tooltips were derived by counting rather than by asking the host.
// ---------------------------------------------------------------------------

const extraIds = [...ie.matchAll(/\{\s*id:\s*'([a-z_]+)'/g)].map((m) => m[1]);
check('the palette reaches every mounted view',
  /registerViewItems/.test(ij) && /ctx\.registerViewItems\(EXTRA_VIEWS\.map/.test(ie),
  'a rail button the palette cannot open is a destination that under-reports');

const keyMax = Number((ij.match(/const VIEW_KEY_MAX = (\d+);/) || [, ''])[1]);
const keyRange = (ij.match(/\/\^\[1-(\d)\]\$\//) || [, ''])[1];
check('digit tooltips match the chords the handler accepts',
  keyMax > 0 && Number(keyRange) === keyMax && /viewShortcut/.test(ij),
  'a tooltip advertising Strg+N for an unhandled chord is a control that lies');

// Fourteen rail buttons in a `#rail` that cannot scroll: on a short window
// the last buttons - and `.rail-foot`, which is placed by `margin-top:
// auto` - are clipped with nothing to scroll to.
const railNav = (idecss.match(/\.rail-nav\s*\{([^}]*)\}/) || [, ''])[1];
check('the rail can scroll its own buttons',
  /overflow-y\s*:\s*auto/.test(railNav) && /min-height\s*:\s*0/.test(railNav),
  'a growing rail needs somewhere to scroll, or it clips its own footer');

// ---------------------------------------------------------------------------
// Command registry contract, backend <-> frontend.
//
// `command_registry::CommandEntry` is `#[serde(rename_all = "camelCase")]`
// and carries `name, args, help, section, label, ok, reason?, needsArg`.
// The UI read `c.group` and keyed availability off the string
// "Unavailable". Since that rename `c.group` has been `undefined`, which
// fails quietly in the worst possible way:
//
//   * `sectionsFor` groups by `c.group`, so no group ever matches and
//     `commandBarFor` returns null - EVERY command bar on EVERY view
//     renders empty, silently.
//   * `isStub` / `isStubCommand` are `c.group === 'Unavailable'`, so
//     always false - the sixteen unavailable commands would show in Ctrl+K
//     as ordinary enabled entries that answer `ok = false`.
//
// Nothing in the existing UI checkers can catch that: they verify invoke
// targets and event payload shapes, not registry field names. These guards
// pin the two halves of the contract to each other.
// ---------------------------------------------------------------------------

const cr = read('crates/core/src/command_registry.rs');
check('the registry is camelCase and has no "group" field',
  /#\[serde\(rename_all = "camelCase"\)\]\s*\n\s*pub struct CommandEntry/.test(cr)
    && /pub section: &'static str/.test(cr)
    && /pub ok: bool/.test(cr)
    && !/pub group: /.test(cr),
  'the frontend reads section/ok; a rename here must be made there too');
check('a command carries its real section even when unavailable',
  /section:\s*id\.section\(\)\.label\(\)/.test(cr),
  'section is a location, availability is a separate field');
// The command buttons that read `section` are gone: the commands live in
// the palette and in the slash menu now, and neither of them groups by a
// section. What the check is really about is that the surface reads the
// fields the backend SENDS - so it is the absence of `c.group` that
// matters, and it is checked across every surface file.
const surface = ij + ie;
check('the frontend groups by the field the backend sends',
  !/\bc\s*\.\s*group\b/.test(surface) && !/\bc\.group\b/.test(surface),
  'reading c.group makes every command list empty without any error');
check('availability is read from the backend flag, not a magic string',
  /return !!c && c\.ok === false;/.test(ij) && /c\.ok === false/.test(ij),
  'a stub must be disabled everywhere it appears, and only where the backend says so');
check('the refusal sentence comes from the backend',
  /c\.reason/.test(ij),
  'help describes what a command would do; reason says why it will not');
check('no surface still keys on the "Unavailable" section',
  !/\.group === 'Unavailable'/.test(ij) && !/\.group === 'Unavailable'/.test(ie)
    && !/g === 'Unavailable'/.test(ie),
  'availability is a field now; a section name cannot carry it');
check('the palette hides unavailable commands as well',
  /if \(isStubCommand\(c\)\) continue;/.test(ij),
  'bars show an unavailable command disabled; the palette omits it. Both must agree');

// Two "this has no caller" claims that live in comments, and rot silently.
//
// `pty_resize` was one of them. It had genuinely been implemented, scoped
// and registered with no caller - and then the engineering module grew
// `fitTo`, which measures the rendered box and calls it. The comment kept
// saying "with no caller" while the function below it disproved the
// sentence. A comment that describes a defect is still a claim, and the
// failure mode is a reader who believes it and re-derives work already
// done.
//
// The other, `combined_rules`, is still true - verified: the only calls
// are inside `#[cfg(test)]`, the earlier occurrences are comments. It is
// pinned here so the claim cannot decay the same way.

// Where does the cfg(test) module start in a Rust file?
function firstTestModuleLine(src) {
  const m = /#\[cfg\(test\)\]/.exec(src);
  if (!m) return Infinity;
  return src.slice(0, m.index).split('\n').length;
}
function callSites(src, name) {
  // A call, not a definition and not prose.
  const out = [];
  const re = new RegExp('\\b' + name + '\\s*\\(', 'g');
  let m;
  while ((m = re.exec(src)) !== null) {
    const before = src.slice(Math.max(0, m.index - 40), m.index);
    if (/\bfn\s+$/.test(before) || /^[^\n]*\/\//.test(src.slice(0, m.index).split('\n').pop())) continue;
    out.push(src.slice(0, m.index).split('\n').length);
  }
  return out;
}

const ext = read('crates/core/src/extension.rs');
const extTest = firstTestModuleLine(ext);
const combinedCalls = callSites(ext, 'combined_rules');
check('combined_rules really has no production caller',
  combinedCalls.length > 0 && combinedCalls.every((l) => l > extTest),
  'calls at lines ' + combinedCalls.join(', ') + '; test module starts at ' + extTest);

check('pty_resize really has a caller now',
  /\.\s*\n?\s*invoke\(\s*'pty_resize'/.test(ie) || /invoke\(\s*'pty_resize'/.test(ie),
  'the terminal geometry fix depends on this command being reachable');
check('the pty_resize comment records that it is closed',
  /CLOSED\.\s*`fitTo` below now calls it/.test(ie),
  'a comment claiming "no caller" beside a function that calls it is a claim that rots');

// ---------------------------------------------------------------------------

console.log(JSON.stringify({
  summary: true, failures, note: 'presence and shape only -- not a substitute for cargo test',
}));
process.exit(failures === 0 ? 0 : 1);