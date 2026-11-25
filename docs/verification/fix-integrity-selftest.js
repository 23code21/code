// Self-test of fix-integrity-check.js and reachability-check.js.
//
// A checker that only ever passes is decoration. This builds an isolated
// fixture tree in a temp directory, copies the two checkers into it,
// and proves each one FAILS when the property it guards is broken and
// PASSES when it is intact.
//
// The fixture is a throwaway tree, never the repository. An earlier
// version of this work mutated the real source to run the same
// negative test, which is exactly how a file was destroyed once. This
// writes only under os.tmpdir() and removes it on the way out, so the
// worst case is a stale temp directory.
//
// Run from anywhere:  node docs/verification/fix-integrity-selftest.js

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const HERE = __dirname;
let pass = 0;
let fail = 0;

function t(name, cond, detail) {
  if (cond) { pass++; console.log('  ok   ' + name); }
  else { fail++; console.log('  FAIL ' + name + (detail ? '  <- ' + detail : '')); }
}

// --- fixture --------------------------------------------------------------
// A miniature tree containing every marker the two checkers look for, so
// a run against the pristine fixture must be green. If it is not, the
// checker and the fixture have drifted and every result below is void.

const FIXTURE = {
  'apps/desktop/src-tauri/src/main.rs': [
    '#[tauri::command]',
    'async fn workspace_rights(state: X) {}',
    '#[tauri::command]',
    'async fn chat_running(state: X) {}',
    '#[tauri::command]',
    'async fn tts_stop() {}',
    '#[tauri::command]',
    'async fn model_pull(state: X) {}',
    'pending_exec: Arc<Mutex<HashMap<ChatId, PendingExec>>>,',
    'policy_decision_for(p, tool)',
    'PolicyDecision::Route => {}',
    'defaulted_denied',
    'fn rights_default_denies(',
    'rights_default_denies(&covered)',
    'fn rights_default_denies_covers_all_kinds() {}',
    'fn rights_default_denies_excludes_configured() {}',
    'fn rights_default_denies_partitions_the_kinds() {}',
    'fn rights_default_denies_never_yields_allow() {}',
    '(TaskState::Planning, "prompt"), (TaskState::Executing, "model")',
    'TransitionCause::GiveUp {',
    'records.sort_by(|a, b| {',
    'b["recorded_at"].as_i64().unwrap_or(0)',
    '"hooks_enforced": false',
    'let mut slot = voice_slot().lock().await;',
    'slot.take()',
    '*slot = Some(tokio::spawn(async move {}));',
    'async fn confirm_review_exec(state: X, args: ConfirmExecArgs) {',
    'let confirming = args.chat_id;',
    'state.pending_exec.lock().await.remove(&confirming)',
    'if confirming != pending.chat_id',
    '}',
    'tauri::generate_handler![',
    '  workspace_rights,',
    '  chat_running,',
    '  tts_stop,',
    '  model_pull,',
    '])',
    'c.group = "Unavailable".into();',
    'let mut c = cmd("/status", "", "x");',
  ].join('\n'),
  'crates/core/src/agent_wiring_v2.rs': [
    '#[derive(Debug, Clone, Copy, PartialEq, Eq)]',
    'pub enum PolicyDecision {',
    '  Allow,',
    '  Deny,',
    '  Route,',
    '}',
    'pub fn policy_decision_for(policy: &EffectivePolicy, call: &ToolCall) -> PolicyDecision {',
    '    todo!()',
    '}',
  ].join('\n'),
  'crates/core/src/agent.rs': [
    'fn unavailable_capabilities(&self) -> Vec<&\'static str> { vec![] }',
    'let a = self.unavailable_capabilities();',
    'let b = self.unavailable_capabilities();',
    'tools_json.retain(|t| true);',
    'let gate = milo_core::metering::MeteringGate::open(',
    '"Not available in this session, do not call them"',
    'fn unconfigured_capabilities_are_reported() {}',
    'fn reported_capabilities_are_real_advertised_tool_names() {}',
    'fn filter_removes_exactly_the_unavailable_tools() {}',
  ].join('\n'),
  'crates/core/src/team_policy.rs': [
    'pub struct Rule { pub kind: RuleKind, pub effect: RuleEffect }',
    'impl RuleEffect { pub fn label(&self) -> &\'static str { "x" } }',
    'impl RuleKind { pub fn label(&self) -> &\'static str { "x" } }',
    'impl PolicyScope { pub fn label(&self) -> &\'static str { "x" } }',
    'impl RuleKind { pub fn all() -> &\'static [RuleKind] { &[] } }',
    '#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]',
    'pub enum RuleKind {}',
  ].join('\n'),
  'crates/core/src/task_state.rs': [
    'pub fn transition(&mut self, to: TaskState, cause: TransitionCause) -> Result<()> { Ok(()) }',
    'GiveUp {',
    'Advance { from_step: String }',
  ].join('\n'),
  'crates/core/src/tools.rs': 'pub fn describe(&self) -> String { String::new() }',
  'crates/core/src/ide_bridge.rs': 'pub async fn push_timeline(&self, a: &str, b: &str, c: &str, summary: impl Into<String>) {}',
  'crates/core/src/billing.rs': [
    'pub const CREDIT_FEE_BPS: u64 = 500;',
    'pub async fn consume(dir: &Path, amount_micros: i64, reason: &str) -> Result<()> { Ok(()) }',
    'pub async fn grant(dir: &Path, amount_micros: i64) -> Result<()> { Ok(()) }',
  ].join('\n'),
  'crates/core/src/extension.rs': [
    'pub fn combined_rules(&self, max_bytes: usize) -> String { String::new() }',
    '#[cfg(test)]',
    'mod tests {',
    '  async fn combined_rules_bounded() {',
    '    let r = reg.combined_rules(1_024);',
    '  }',
    '}',
  ].join('\n'),
  'crates/core/src/command_registry.rs': [
    '#[serde(rename_all = "camelCase")]',
    'pub struct CommandEntry {',
    "    pub name: &'static str,",
    "    pub args: &'static str,",
    "    pub help: &'static str,",
    "    pub section: &'static str,",
    "    pub label: &'static str,",
    '    pub ok: bool,',
    "    #[serde(skip_serializing_if = \"Option::is_none\")]",
    "    pub reason: Option<&'static str>,",
    "    pub needs_arg: bool,",
    '}',
    'fn build(id: CommandId) -> Self {',
    '    CommandEntry { section: id.section().label(), ok: id.status().ok(), ..Default::default() }',
    '}',
  ].join('\n'),
  'crates/cli/src/lib.rs': 'use milo_core::agent::Agent;',
  'crates/cli/src/main.rs': 'use milo_core::agent::Agent;',
  'apps/desktop/ui/ide.html': '<link rel="stylesheet" href="ide-engineering.css" />',
  'apps/desktop/ui/ide.js': [
    'async function boot() {',
    '  if (MOUNT_ENGINEERING_VIEWS) {',
    '    // guarded',
    '    try {',
    '      state.eng = installEngineeringViews({});',
    '    } catch (err) {',
    '      state.eng = null;',
    '    }',
    '  }',
    '}',
    'const MOUNT_ENGINEERING_VIEWS = true;',
    'const VIEW_KEY_MAX = 9;',
    "if (mod && !e.shiftKey && /^[1-9]$/.test(e.key)) { setView(VIEWS[Number(e.key) - 1]); }",
    'function viewShortcut(id) { return 0; }',
    'const extraViewItems = [];',
    '  registerViewItems: (items) => { extraViewItems.push(...items); },',
    "if (state.isRunning && snap.run && snap.run.finished_at_unix) { setRunning(false); finishRun(); }",
    "if (e.hooks) bits.push('hooks' + (e.hooks_enforced ? '' : ' (not active)'));",
    "? 'denied · default'",
    'if (isStubCommand(c)) continue;',
    'return !!c && c.ok === false;',
    // The refusal sentence comes from the backend, and the commands live
    // in the palette and the slash menu now - so the surface that reads
    // `reason` is this one.
    "if (c.ok === false) return String(c.reason || 'Not available in this build.');",
    '// It is NOT the figure the credits view charges.',
    "els.planBody.appendChild(el('p', 'sheet-hint', 'The balance changes through purchases and through the runs you make: every metered run is charged, and the charges are listed below.'));",
  ].join('\n'),
  'apps/desktop/ui/ide-engineering.js': [
    "el('div', 'cmdbar'); el('div', 'ev-row'); el('span', 't'); classList.add('off');",
    "// CLOSED. `fitTo` below now calls it",
    ".invoke('pty_resize', { args: { id: p.id, rows: r, cols: c } })",
    'const VIEW_SECTIONS = {\n  chat: [\'Session\', \'Plan\', \'Changes\', \'Quality\', \'Security\'],\n};',
    "const isStub = (c) => !!c && c.ok === false;",
    'const g = c && c.section;',
    'b.title = stub ? String(c.reason || c.help) : c.help;',
    'function renderTasks(snap) {',
    '  const m = snap.machine;',
    '  const st = String(m.state || \'\').toLowerCase();',
    '  const terminal = /^(completed|failed|rolled_back)$/.test(st);',
    '  const finished = !!(snap.run && snap.run.finished_at_unix);',
    "  rows.push(kv('Lauf', terminal ? m.state : (finished ? 'beendet' : 'läuft')));",
    "  if (!terminal) rows.push(kv('Letzte Phase', m.state));",
    '  }',
    'if (typeof ctx.registerViewItems === \'function\') {',
    '  ctx.registerViewItems(EXTRA_VIEWS.map((v) => ({ label: v.label })));',
    '}',
    '// Nothing is exempt: availability is a field, not a section.',
    'if (!g || routed.has(g)) continue;',
    "{ id: 'tasks', label: 'Aufgaben', icon: 'M3 6.5h2v2H3z' },",
  ].join('\n'),
  'apps/desktop/ui/ide-engineering.css':
    '.cmdbar {}\n.ev-row {}\n.t {}\n.cmd.off {}\n' +
    // The checker requires >4000 bytes, to stop the module's styles being
    // folded back into ide.css. Padding is fine; the point is the file.
    Array.from({ length: 120 }, (_, i) =>
      '.eng-pad-' + i + ' { color: #000; background: #fff; border: 0; }\n').join(''),
  'apps/desktop/ui/ide.css':
    '.btn {}\n.view {}\n.sheet {}\n.tag {}\n.empty {}\n.nav-btn {}\n' +
    '.rail-nav {\n  display: flex;\n  min-height: 0;\n  overflow-y: auto;\n}\n',
};

function build(root) {
  for (const [rel, body] of Object.entries(FIXTURE)) {
    const p = path.join(root, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body, 'utf8');
  }
  fs.mkdirSync(path.join(root, 'crates/core/src'), { recursive: true });

  // lib.rs declares a realistic module set. The FIXTURE already supplies
  // real content for several of these -- writing a stub over them would
  // silently clobber the markers the checker is supposed to find, which
  // is exactly the failure this selftest caught the first time round.
  const provided = new Set(Object.keys(FIXTURE)
    .map((f) => f.slice('crates/core/src/'.length))
    .filter((f) => f.endsWith('.rs') && !f.slice(0, -3).includes('/'))
    .map((f) => f.slice(0, -3)));

  const mods = ['agent', 'agent_wiring_v2', 'team_policy', 'task_state', 'tools',
    'ide_bridge', 'billing', 'model_fabric', 'sandbox', 'command_registry', 'extension'];
  for (const m of mods) {
    if (provided.has(m)) continue;          // FIXTURE content wins
    fs.writeFileSync(path.join(root, `crates/core/src/${m}.rs`), '// fixture\n', 'utf8');
  }
  for (const d of ['model_fabric', 'sandbox']) {
    fs.mkdirSync(path.join(root, `crates/core/src/${d}`), { recursive: true });
    fs.writeFileSync(path.join(root, `crates/core/src/${d}/mod.rs`), '// fixture\n', 'utf8');
  }

  // Pad to a realistic crate size so the "declares a sane number of
  // modules" floor is exercised rather than trivially satisfied.
  for (let i = 0; i < 110; i++) {
    fs.writeFileSync(path.join(root, `crates/core/src/filler_${i}.rs`), '// fixture\n', 'utf8');
  }
  fs.writeFileSync(path.join(root, 'crates/core/src/lib.rs'),
    mods.concat(Array.from({ length: 110 }, (_, i) => `filler_${i}`))
      .map((m) => `pub mod ${m};`).join('\n') + '\n', 'utf8');

  const dst = path.join(root, 'docs/verification');
  fs.mkdirSync(dst, { recursive: true });
  fs.copyFileSync(path.join(HERE, 'fix-integrity-check.js'), path.join(dst, 'fix-integrity-check.js'));
  fs.copyFileSync(path.join(HERE, 'reachability-check.js'), path.join(dst, 'reachability-check.js'));
}

function run(root, script) {
  // spawnSync, not execFileSync: several of these checkers *report* a
  // finding and still exit 0, so a success that throws away stdout makes
  // the finding invisible to every assertion below.
  const r = require('child_process').spawnSync(
    process.execPath, [path.join(root, 'docs/verification', script)],
    { cwd: root, encoding: 'utf8' });
  return { code: r.status === null ? -1 : r.status, out: (r.stdout || '') + (r.stderr || '') };
}

function failingChecks(out) {
  return out.split('\n')
    .filter((l) => l.startsWith('{'))
    .map((l) => { try { return JSON.parse(l); } catch (_) { return null; } })
    .filter((o) => o && !o.summary && o.ok === false)
    .map((o) => o.check + (o.detail ? ' (' + o.detail + ')' : ''));
}

function report(out) {
  const f = failingChecks(out);
  return f.length ? f.join('\n        ') : (out || '').slice(-400);
}

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fixselftest-'));
console.log('fixture: ' + root);
console.log('');
try {
  build(root);

  console.log('pristine fixture');
  let r = run(root, 'fix-integrity-check.js');
  t('fix-integrity passes on an intact tree', r.code === 0,
    r.code === 0 ? '' : 'exit ' + r.code + '\n        ' + report(r.out));
  r = run(root, 'reachability-check.js');
  t('reachability passes on an intact tree', r.code === 0, 'exit ' + r.code);

  console.log('');
  console.log('each guard must actually fire');

  // One deliberate break per invariant. If a mutation leaves the checker
  // green, that check is decorative and must be deleted or rewritten.
  const mutations = [
    ['rights gate removed', 'apps/desktop/src-tauri/src/main.rs',
      'policy_decision_for(p, tool)', 'todo!()'],
    ['fail-safe Route arm removed', 'apps/desktop/src-tauri/src/main.rs',
      'PolicyDecision::Route => {}', 'PolicyDecision::Route => { return; }'],
    ['defaulted denies dropped', 'apps/desktop/src-tauri/src/main.rs',
      'defaulted_denied', '"nothing"'],
    ['task machine never advances', 'apps/desktop/src-tauri/src/main.rs',
      '(TaskState::Planning, "prompt"), (TaskState::Executing, "model")', 'TaskState::Executing'],
    ['bench recency sort removed', 'apps/desktop/src-tauri/src/main.rs',
      'records.sort_by(|a, b| {', 'records.sort_by(|_a, _b| {'],
    ['hooks_enforced dropped', 'apps/desktop/src-tauri/src/main.rs',
      '"hooks_enforced": false', '"hooks_enforced": true'],
    ['pending_exec back to one global slot', 'apps/desktop/src-tauri/src/main.rs',
      'pending_exec: Arc<Mutex<HashMap<ChatId, PendingExec>>>,', 'pending_exec: Option<PendingExec>,'],
    ['confirm loses tab identity guard', 'apps/desktop/src-tauri/src/main.rs',
      'if confirming != pending.chat_id', ''],
    ['confirm falls back to the focused tab again', 'apps/desktop/src-tauri/src/main.rs',
      'let confirming = args.chat_id;',
      'let confirming = match args.chat_id.or(focused) { Some(c) => c, None => focused };'],
    ['pty_resize loses its caller', 'apps/desktop/ui/ide-engineering.js',
      ".invoke('pty_resize', { args: { id: p.id, rows: r, cols: c } })", ''],
    ['the CLOSED note reverts to a stale claim', 'apps/desktop/ui/ide-engineering.js',
      '// CLOSED. `fitTo` below now calls it',
      '// `pty_resize` was implemented, correctly scoped and registered, with no caller.'],
    ['stylesheet unlinked', 'apps/desktop/ui/ide.html',
      'ide-engineering.css', ''],
    ['mount left unguarded', 'apps/desktop/ui/ide.js',
      'try {\n      state.eng = installEngineeringViews({});', 'state.eng = installEngineeringViews({});'],
    ['tool advertisement unfiltered', 'crates/core/src/agent.rs',
      'tools_json.retain', 'let _ = tools_json;'],
    ['prompt capability note removed', 'crates/core/src/agent.rs',
      'Not available in this session', 'nothing here'],
    ['policy decision made private again', 'crates/core/src/agent_wiring_v2.rs',
      'pub fn policy_decision_for', 'fn policy_decision_for'],
    ['PartialEq dropped from PolicyDecision', 'crates/core/src/agent_wiring_v2.rs',
      '#[derive(Debug, Clone, Copy, PartialEq, Eq)]', '#[derive(Debug, Clone, Copy)]'],
    ['a module is deleted from lib.rs', 'crates/core/src/lib.rs',
      'pub mod billing;', ''],
    ['engineering views unmounted again', 'apps/desktop/ui/ide.js',
      'const MOUNT_ENGINEERING_VIEWS = true;',
      'const MOUNT_ENGINEERING_VIEWS = false;'],
    ['run status collapsed back into the machine phase', 'apps/desktop/ui/ide-engineering.js',
      "kv('Letzte Phase', m.state)", ''],
    ['machine phase used as the run outcome', 'apps/desktop/ui/ide-engineering.js',
      'const finished = !!(snap.run && snap.run.finished_at_unix);', 'const finished = false;'],
    ['successful runs can strand the spinner', 'apps/desktop/ui/ide.js',
      'if (state.isRunning && snap.run && snap.run.finished_at_unix)',
      'if (state.isRunning && snap.nothingHere)'],
    ['dead hooks go silent again', 'apps/desktop/ui/ide.js',
      "if (e.hooks) bits.push('hooks' + (e.hooks_enforced ? '' : ' (not active)'));",
      "if (e.hooks_enforced) bits.push('hooks');"],
    ['unset rights reads as permitted', 'apps/desktop/ui/ide.js',
      "'denied · default'", "'Standard'"],
    ['palette stops reaching the mounted views', 'apps/desktop/ui/ide.js',
      'registerViewItems:', 'unusedThing:'],
    ['the add-on stops registering its views', 'apps/desktop/ui/ide-engineering.js',
      'ctx.registerViewItems(EXTRA_VIEWS.map', 'nothing('],
    ['a tooltip advertises a chord the handler rejects', 'apps/desktop/ui/ide.js',
      'const VIEW_KEY_MAX = 9;', 'const VIEW_KEY_MAX = 4;'],
    // Two mutations that used to live here ("the false stub claim comes
    // back", "a view starts claiming the Unavailable section") were
    // deleted with the guards they tested. Both were about routing stubs
    // away from the bars, which was only necessary while the registry
    // overwrote a command's section with a magic value. It no longer does,
    // so there is nothing left to regress. An orphaned test for a
    // removed check is worse than no test: it passes without meaning
    // anything.
    ['the bars group by a field the backend does not send', 'apps/desktop/ui/ide-engineering.js',
      'const g = c && c.section;', 'const g = c && c.group;'],
    ['availability is read from a section name again', 'apps/desktop/ui/ide-engineering.js',
      'const isStub = (c) => !!c && c.ok === false;',
      "const isStub = (c) => !!c && c.group === 'Unavailable';"],
    ['the palette stops filtering unavailable commands', 'apps/desktop/ui/ide.js',
      'return !!c && c.ok === false;', "return !!c && c.group === 'Unavailable';"],
    ['the refusal sentence stops coming from the backend', 'apps/desktop/ui/ide.js',
      "String(c.reason || 'Not available in this build.')", "String('Not available in this build.')"],
    ['the registry renames the field again', 'crates/core/src/command_registry.rs',
      '#[serde(rename_all = "camelCase")]', '#[serde(rename_all = "snake_case")]'],
    ['a command stops carrying its real section', 'crates/core/src/command_registry.rs',
      'section: id.section().label()', 'section: "Unavailable".into()'],
    ['the registry grows a "group" field', 'crates/core/src/command_registry.rs',
      "    pub section: &'static str,", "    pub group: &'static str,"],
    ['the rail can no longer scroll', 'apps/desktop/ui/ide.css',
      '  overflow-y: auto;\n}\n', '}\n'],
    ['the run cost is claimed to be billed', 'apps/desktop/ui/ide.js',
      'It is NOT the figure the credits view charges',
      'It is the same figure the credits view charges'],
    ['the balance hint disappears', 'apps/desktop/ui/ide.js',
      'The balance changes through purchases', 'The balance'],
    ['something starts spending credits', 'crates/core/src/agent.rs',
      'fn unavailable_capabilities(&self)',
      'billing::consume(dir, 1, "x");\nfn unavailable_capabilities(&self)'],
  ];

  // The inverse: edits that LOOK like a regression but are not. A checker
  // that flags these is wrong, and a checker that would miss a real spend
  // because of them is also wrong. Both directions need pinning.
  const mustStayGreen = [
    ['a Reader::consume is not a credit spend', 'crates/core/src/agent.rs',
      'fn unavailable_capabilities(&self)',
      'reader.consume(take);\nfn unavailable_capabilities(&self)'],
    ['a grant is not a credit spend', 'crates/core/src/agent.rs',
      'fn unavailable_capabilities(&self)',
      'billing::grant(dir, 1).await;\nfn unavailable_capabilities(&self)'],
    // The exact shape that produced a false positive once: an attribute
    // named in prose is not a command. It must not change the count.
    ['a #[tauri::command] mentioned in a comment is not a command',
      'apps/desktop/src-tauri/src/main.rs',
      'c.group = "Unavailable".into();',
      '// It is async because it is a `#[tauri::command]`.\nc.group = "Unavailable".into();'],
  ];
  for (const [label, rel, from, to] of mutations) {
    const p = path.join(root, rel);
    const before = fs.readFileSync(p, 'utf8');
    if (!before.includes(from)) {
      t(label, false, 'mutation anchor not found in ' + rel);
      continue;
    }
    fs.writeFileSync(p, before.split(from).join(to), 'utf8');
    const res = run(root, 'fix-integrity-check.js');
    fs.writeFileSync(p, before, 'utf8');   // always restore
    t(label + ' is detected', res.code !== 0,
      res.code === 0 ? 'checker stayed green - that check is decorative' : '');
  }

  for (const [label, rel, from, to] of mustStayGreen) {
    const p = path.join(root, rel);
    const before = fs.readFileSync(p, 'utf8');
    if (!before.includes(from)) {
      t(label, false, 'mutation anchor not found in ' + rel);
      continue;
    }
    fs.writeFileSync(p, before.split(from).join(to), 'utf8');
    const res = run(root, 'fix-integrity-check.js');
    fs.writeFileSync(p, before, 'utf8');
    t(label + ' does not raise a false alarm', res.code === 0,
      res.code === 0 ? '' : 'over-reported:\n        ' + report(res.out));
  }

  console.log('');
  console.log('reachability');
  {
    // A declaration naming a module that has no file at all. Deleting a
    // declaration would not test this -- that leaves an undeclared file,
    // which is a different (and separately checked) condition.
    const p = path.join(root, 'crates/core/src/lib.rs');
    const before = fs.readFileSync(p, 'utf8');
    fs.writeFileSync(p, before + 'pub mod does_not_exist;\n', 'utf8');
    const res = run(root, 'reachability-check.js');
    fs.writeFileSync(p, before, 'utf8');
    t('a declaration pointing at no file is reported',
      res.code !== 0 || /does_not_exist/.test(res.out),
      'exit ' + res.code + (res.code === 0 ? ' and name absent from output' : ''));
  }
  {
    // A module referenced only by another dead module is still dead.
    const core = path.join(root, 'crates/core/src');
    fs.writeFileSync(path.join(core, 'deadleaf.rs'), 'use crate::deadhub::Thing;\n', 'utf8');
    fs.writeFileSync(path.join(core, 'deadhub.rs'), 'use crate::agent::Agent;\n', 'utf8');
    fs.writeFileSync(path.join(core, 'lib.rs'),
      fs.readFileSync(path.join(core, 'lib.rs'), 'utf8') +
      'pub mod deadleaf;\npub mod deadhub;\n', 'utf8');
    const res = run(root, 'reachability-check.js');
    const namesBoth = /deadleaf[\s\S]*deadhub|deadhub[\s\S]*deadleaf/.test(res.out || '');
    t('transitively dead modules are listed as dead', namesBoth,
      namesBoth ? '' : (res.out || '').slice(0, 400));
  }
} finally {
  try { fs.rmSync(root, { recursive: true, force: true }); } catch (_) {}
}

console.log('');
console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail === 0 ? 0 : 1);