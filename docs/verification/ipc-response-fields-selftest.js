// ipc-response-fields-selftest.js
//
// WHY THIS EXISTS
//
// The checker in this directory grew four discovery paths in one pass -
// hand-offs into module state, guarded-default aliases, element bindings for
// `Vec<T>`, and one interprocedural hop into the mounted module. Each was
// proven once by hand, with an injection and a hash-verified restore. A
// hand-run injection is a snapshot: it does not run again, and it does not
// tell you whether a later edit to the *scoping* broke a path that was
// working.
//
// Worse, four of the bugs found in that same pass were silent in the
// dangerous direction. `splitTopLevel` split on a comma inside a doc comment
// and dropped `pub args`. The comment strip was anchored in a way that never
// matches in a CRLF file. `rename_all = "camelCase"` was read with
// `[a-z_]+`, so the capital `C` broke it. Every one of them produced a
// checker that ran, printed a summary, and was wrong - and two of them made
// it report findings that did not exist.
//
// So: the checker is run here as a child process against synthetic sources,
// and its output is asserted on. Not a copy of its logic - the copy would be
// a second implementation, and the bugs above were all in implementations.
//
// WHAT IS ASSERTED
//
// Each case is a fixture that must produce a specific verdict, including the
// cases that must produce NO finding. A guard that only ever asserts "the
// checker is green" cannot tell a working check from a checker that stopped
// checking, which is the failure that actually happened here.
//
// Run:  node docs/verification/ipc-response-fields-selftest.js

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

// `MILO_CHECKER` points the selftest at a mutated COPY, used by
// ipc-response-fields-revert-matrix.js. It is opt-in and never inferred from
// the presence of a file: an interrupted matrix run leaves its copy behind,
// and a selftest that quietly picked that up would verify the wrong code and
// report green.
const CHECKER = process.env.MILO_CHECKER
  || path.join(__dirname, 'ipc-response-fields-check.js');

let pass = 0;
const failures = [];
const notes = [];

function t(name, ok, detail) {
  if (ok) { pass++; return; }
  failures.push(name + (detail ? ' - ' + detail : ''));
}

// --- the fixture tree --------------------------------------------------------

// Stale trees from a killed run are removed first.
//
// This matters more than it looks. Every selftest in this directory builds a
// temp tree, and several of them copy the repository into it. A run that is
// killed by a timeout leaves its tree behind, and `finally` is exactly the
// thing that does not run then. On this machine that had accumulated to 762
// directories and 15 GB of a drive that had reached zero free - which is how
// a passing matrix turned into "Es steht nicht genug Speicherplatz".
//
// The trees carry the OWNING PID, and only trees whose owner is dead are
// removed. The first version swept every `milo-ipc-*` directory and the
// selftest went flaky immediately - the revert matrix runs it thirteen
// times, so one invocation's sweep deleted a tree another invocation was
// still reading, and the checker failed with an fs error rather than a
// verdict. A cleanup that can delete a live tree is a new bug, not a fix.
const STALE = 'milo-ipc-' + process.pid + '-';

function pidAlive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
}

function sweepStale() {
  let n = 0;
  let bytes = 0;
  let entries;
  try { entries = fs.readdirSync(os.tmpdir(), { withFileTypes: true }); } catch (_) { return; }
  for (const e of entries) {
    if (!e.isDirectory()) continue;
    const m = /^milo-ipc-(\d+)-/.exec(e.name);
    if (!m) continue;
    if (pidAlive(parseInt(m[1], 10))) continue;
    const p = path.join(os.tmpdir(), e.name);
    try {
      for (const f of fs.readdirSync(p, { withFileTypes: true, recursive: true })) {
        if (f.isFile()) bytes += fs.statSync(path.join(f.parentPath || f.path, f.name)).size;
      }
      fs.rmSync(p, { recursive: true, force: true, maxRetries: 3 });
      n++;
    } catch (_) { /* in use, or already gone */ }
  }
  if (n) console.log('  swept ' + n + ' stale fixture tree(s) from dead runs ('
    + Math.round(bytes / 1048576) + ' MB)');
}

/**
 * Writes a tree and runs the real checker against it.
 *
 * `main` is the whole of `main.rs`, `core` a map of crate files, `ui` a map
 * of UI files. Returns the checker's combined output.
 */
function run(main, core, ui, tauriExtra) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), STALE));
  try {
    fs.mkdirSync(path.join(root, 'apps/desktop/src-tauri/src'), { recursive: true });
    for (const [f, s] of Object.entries(tauriExtra || {})) {
      const dest = path.join(root, 'apps/desktop/src-tauri/src', f);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, s);
    }
    fs.mkdirSync(path.join(root, 'apps/desktop/ui'), { recursive: true });
    fs.mkdirSync(path.join(root, 'crates/core/src'), { recursive: true });
    fs.writeFileSync(path.join(root, 'apps/desktop/src-tauri/src/main.rs'), main);
    for (const [f, s] of Object.entries(core)) {
      // `beta/mod.rs` is a nested module, and the parent has to exist before
      // the file can be written to it.
      const dest = path.join(root, 'crates/core/src', f);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, s);
    }
    for (const [f, s] of Object.entries(ui)) {
      fs.writeFileSync(path.join(root, 'apps/desktop/ui', f), s);
    }
    let out = '';
    let code = 0;
    try {
      out = execFileSync(process.execPath, [CHECKER], {
        env: Object.assign({}, process.env, { MILO_ROOT: root }),
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (e) {
      out = String(e.stdout || '') + String(e.stderr || '');
      code = e.status === undefined ? -1 : e.status;
    }
    return { out, code };
  } finally {
    // Best effort. On Windows the child's stdio pipes can still be open when
    // this runs, and `rmSync` then fails on a handle it cannot close - so
    // `maxRetries`, then give up quietly. The PID-scoped sweep at the end of
    // the next run collects whatever is left, which is the whole reason the
    // trees carry their owner's PID.
    try {
      fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    } catch (_) { /* the sweep will get it */ }
  }
}

// CRLF on purpose. Every path below is broken by a stray `\r` unless the
// checker handles it, and that is the single most common way it was broken
// here: `split('\n')` leaves the `\r`, so `lines[i] === '}'` never holds and
// `/^...$/.replace()` silently does nothing.
const CRLF = '\r\n';
function rs(lines) { return lines.join(CRLF) + CRLF; }

// A struct whose every field carries a doc comment, two of which contain a
// comma and one of which contains a quoted string - the three shapes that
// broke the field parser.
const ROW = rs([
  '#[derive(Serialize)]',
  'pub struct Row {',
  '    /// Machine name, with a comma, and a quoted "value" inside.',
  '    pub name: String,',
  '    /// Arg template, "" when none.',
  '    pub args: String,',
  '/// Indented comment.',
  '    pub hidden: String,',
  '    #[serde(skip_serializing_if = "Option::is_none")]',
  '    pub maybe: Option<String>,',
  '}',
]);

// A camelCase struct: the wire name must not be snake_case.
const CAMEL = rs([
  '#[derive(Serialize)]',
  '#[serde(rename_all = "camelCase")]',
  'pub struct Camel {',
  '    /// Position of the entry.',
  '    pub section_order: usize,',
  '    /// Whether an argument is needed.',
  '    pub needs_arg: bool,',
  '}',
]);

function mainWith(bodies, prelude) {
  return rs([
    '// fixture',
    'struct AppState;',
    ...(prelude || []),
    '',
    ...bodies.flatMap((b) => [
      '#[tauri::command]',
      'async fn ' + b[0] + '(state: State<\'_, AppState>) -> Result<' + b[1] + ', String> {',
      '    let _ = &state;',
      '    Ok(' + (b[2] || 'Default::default()') + ')',
      '}',
      '',
    ]),
  ]);
}

// --- 1. the struct parser must see every field --------------------------------
//
// Four separate bugs hid here. Each fixture below breaks one of them, and
// the assertion is that the field IS known - proven by asking for a field
// the struct does not have and requiring the checker to name `name`,
// `sectionOrder` and `maybe` as what it does have.

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'async function go() {',
      '  const d = await invoke(\'get_row\');',
      '  if (d.nope) return;',
      '}',
    ]) }
  );
  t('doc comment with a comma does not swallow the next field',
    /get_row.*no such field \(sends: [^)]*\bname\b/.test(r.out), firstLine(r.out));
  t('doc comment with a quoted string does not desynchronise the parser',
    /sends: [^)]*\bargs\b/.test(r.out), firstLine(r.out));
  t('indented doc comment does not hide its field',
    /sends: [^)]*\bhidden\b/.test(r.out), firstLine(r.out));
  t('a skip_serializing_if field is still offered on the wire',
    /sends: [^)]*\bmaybe\b/.test(r.out), firstLine(r.out));
  t('a field that cannot exist is a finding',
    r.code === 1 && /FAIL get_row/.test(r.out), 'exit ' + r.code);
}

// --- 2. rename_all = "camelCase" ---------------------------------------------
//
// `[a-z_]+` cannot match the capital C, so the attribute was never found and
// every camelCase struct reported snake_case. The UI reads `c.sectionOrder`.

{
  const r = run(
    mainWith([['list_camel', 'Vec<Camel>']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': CAMEL },
    { 'ide.js': rs([
      'async function go() {',
      '  const all = await invoke(\'list_camel\');',
      '  for (const c of all) { if (c.section_order) return; }',
      '}',
    ]) }
  );
  t('rename_all camelCase is read (capital C breaks [a-z_]+)',
    /sends: [^)]*sectionOrder/.test(r.out), firstLine(r.out));
  t('a snake_case read of a camelCase field is a finding',
    /FAIL list_camel.*section_order/.test(r.out), firstLine(r.out));
}

// --- 3. a Vec<T> binds an array, not the element ----------------------------
//
// `state.chats.length` was reported as a field ChatRow cannot send. It is
// `Array.prototype`. This is the assertion that keeps that from coming back.

{
  const r = run(
    mainWith([['list_rows', 'Vec<Row>']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'const state = { rows: [] };',
      'async function go() {',
      '  state.rows = await invoke(\'list_rows\');',
      '  render();',
      '}',
      'function render() {',
      '  const all = state.rows || [];',
      '  if (all.length === 0) return;',
      '  for (const r of all) { if (r.nope) return; }',
      '}',
    ]) }
  );
  t('reading .length off an array payload is not a struct field read',
    !/FAIL list_rows.*\.length/.test(r.out), firstLine(r.out));
  t('a for..of element read that cannot exist is still a finding',
    /FAIL list_rows.*element\.nope/.test(r.out), firstLine(r.out));
}

// --- 4. a hand-off into module state ------------------------------------------
//
// `state.tools = data` then `const d = state.tools` in another function. The
// binding's own scope holds no reads, so this reported zero while counting as
// covered.

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'const state = { tools: null };',
      'async function go() {',
      '  let data;',
      '  try { data = await invoke(\'get_row\'); } catch (e) { return; }',
      '  state.tools = data;',
      '  render();',
      '}',
      'function render() {',
      '  const d = state.tools;',
      '  if (d.nope) return;',
      '}',
    ]) }
  );
  t('a hand-off into state is followed across functions',
    /FAIL get_row.*state\.tools\.nope/.test(r.out), firstLine(r.out));
}

// --- 5. a guarded-default alias ----------------------------------------------
//
// `const all = Array.isArray(x) ? x : []` is a rename, not a projection, and
// it is the idiom throughout the UI.

{
  const r = run(
    mainWith([['list_rows', 'Vec<Row>']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'const state = { rows: [] };',
      'async function go() {',
      '  state.rows = await invoke(\'list_rows\');',
      '  render();',
      '}',
      'function render() {',
      '  const all = Array.isArray(state.rows) ? state.rows : [];',
      '  for (const c of all) { if (c.nope) return; }',
      '}',
    ]) }
  );
  t('a guarded-default alias carries the payload',
    /FAIL list_rows.*element\.nope/.test(r.out), firstLine(r.out));
}

// --- 6. one hop across files ---------------------------------------------------
//
// The mounted module gets the same `state` object as its mount context, so
// `ctx.state.commands` is a read of what `state.commands` holds.

{
  const r = run(
    mainWith([['list_rows', 'Vec<Row>']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    {
      'ide.js': rs([
        'const state = { rows: [] };',
        'async function go() {',
        '  state.rows = await invoke(\'list_rows\');',
        '  mountAll();',
        '}',
        'function mountAll() {',
        '  check(state.rows);',
        '}',
        'function check(registry) {',
        '  for (const c of registry) { if (c.nope) return; }',
        '}',
      ]),
      'mod.js': rs([
        'export function build(ctx) {',
        '  function mountAll() {',
        '    checkUnrouted(ctx.state.rows);',
        '  }',
        '  function checkUnrouted(registry) {',
        '    // a comment with an apostrophe: the reader\'s own words',
        '    for (const c of registry) { if (c.nope2) return; }',
        '  }',
        '  return { mountAll };',
        '}',
      ]),
    }
  );
  t('a holder handed to a function in another file is followed',
    /FAIL list_rows.*element\.nope2/.test(r.out), firstLine(r.out));
  t('a holder handed to a function in the SAME file is followed too',
    /FAIL list_rows.*element\.nope\b/.test(r.out), firstLine(r.out));
}

// --- 6b. a projection is not a hand-off ---------------------------------------
//
// `state.workspace = info && info.path ? info.path : null;` stores a STRING.
// Reading it as though it held the `get_workspace` payload made the one-hop
// follow a path value used in two hundred places, and compare every field of
// every payload in the file against `WorkspaceInfo` - twenty findings, none
// of them real.

{
  const WS = rs([
    '#[derive(Serialize)]',
    'pub struct WorkspaceInfo {',
    '    /// The path on disk.',
    '    pub path: String,',
    '    pub exists: bool,',
    '}',
  ]);
  const r = run(
    mainWith([['get_workspace', 'WorkspaceInfo']]),
    { 'lib.rs': rs(['pub mod ws;']), 'ws.rs': WS },
    { 'ide.js': rs([
      'const state = { workspace: null };',
      'async function go() {',
      '  const info = await invoke(\'get_workspace\');',
      '  state.workspace = info && info.path ? info.path : null;',
      '  use(state.workspace);',
      '}',
      'function use(p) {',
      '  if (p.nope) return;',
      '}',
    ]) }
  );
  t('a projection into a holder is not treated as a hand-off',
    !/FAIL get_workspace.*state\.workspace/.test(r.out), firstLine(r.out));
  t('the field that IS read off the payload is still read',
    !/FAIL get_workspace.*info/.test(r.out), firstLine(r.out));
}

// --- 6c. the callee's scope is its body, not the rest of the file ----------------
//
// Scoping a module-level callee by line number falls back to "the rest of the
// file", so a same-named variable in a sibling function is read as a field of
// the payload. One unguarded rule did exactly that and produced twenty
// findings in a single run.

{
  const r = run(
    mainWith([['list_rows', 'Vec<Row>']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'const state = { rows: [] };',
      'async function go() {',
      '  state.rows = await invoke(\'list_rows\');',
      '  check(state.rows);',
      '}',
      'function check(registry) {',
      '  return registry.length;',
      '}',
      'function sibling() {',
      '  const registry = [{ nope: 1 }];',
      '  if (registry.nope) return;',
      '}',
    ]) }
  );
  t('a same-named local in a SIBLING function is not a field read',
    !/FAIL list_rows/.test(r.out), firstLine(r.out));
}

// --- 6d. an alias on a function's first line ------------------------------------
//
// `const tools = state.tools;` as the opening statement of a function. If the
// line number for it is one too high, the scope walk starts on the `}` that
// closes the previous function, finds no enclosing opener, and falls back to
// "the rest of the file" - so `other()`'s own `tools.nope` is reported as a
// field of the payload.

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'const state = { tools: null };',
      'async function go() {',
      '  let data;',
      '  try { data = await invoke(\'get_row\'); } catch (e) { return; }',
      '  state.tools = data;',
      '  use();',
      '}',
      'function use() {',
      '  const tools = state.tools;',
      '  return tools.name;',
      '}',
      'function other() {',
      '  const tools = { nope: 1 };',
      '  return tools.nope;',
      '}',
    ]) }
  );
  t('an alias bound on a function\'s first line is scoped to that function',
    !/FAIL get_row/.test(r.out), firstLine(r.out));
}

// --- 6e. the hop applies to a non-list payload too -----------------------------
//
// Only a `Vec<T>` hop was tested, and a `Vec<T>` hop goes through
// `elementReads`, which takes the region directly. The plain-object hop goes
// through `readsOf`, and reverting that made no test fail.

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'const state = { tools: null };',
      'async function go() {',
      '  let data;',
      '  try { data = await invoke(\'get_row\'); } catch (e) { return; }',
      '  state.tools = data;',
      '  paint(state.tools);',
      '}',
      'function paint(row) {',
      '  // the reader\'s own words } close nothing, and this apostrophe',
      '  // is not a string delimiter',
      "  const label = 'a } brace inside a real string';",
      '  if (row.nope) return;',
      '}',
      'function sibling() {',
      '  const row = { other: 1 };',
      '  return row.other;',
      '}',
    ]) }
  );
  // The finding is attributed through the HOLDER, not through the callee's
  // parameter name: `row` is one function away from the `invoke`, and the
  // message names the holder the payload actually lands in.
  t('a non-list holder handed to a function is followed',
    /FAIL get_row: .*state\.tools\.nope/.test(r.out), firstLine(r.out));
  // The two mutations that must be caught by this fixture specifically:
  // ignoring the callee\'s region (which pulls in `sibling`\'s own `row`)
  // and treating the comment\'s apostrophe as a string (which swallows every
  // brace after it, so `row.nope` is never reached).
  t('the callee\'s scope is its body, not the rest of the file',
    !/FAIL get_row: .*state\.tools\.other/.test(r.out), firstLine(r.out));
}

// --- 12. two structs with one name ----------------------------------------------
//
// The real bug: `structs` is a Map keyed by the bare name, so with 81 names
// declared more than once in this crate the checker silently kept whichever
// file the walk reached last. `video_cancel` returns a bare `JobRecord`, and
// the cloud-agents one and the video-studio one have nothing in common - so
// which one it got was a property of a directory listing, not of the code.

const REC_ALPHA = rs([
  '#[derive(Serialize)]',
  'pub struct Rec {',
  '    /// Only alpha has this.',
  '    pub alpha_field: String,',
  '}',
]);
const REC_BETA = rs([
  '#[derive(Serialize)]',
  'pub struct Rec {',
  '    /// Only beta has this.',
  '    pub beta_field: String,',
  '}',
]);

{
  // The `use` statement says which module the name came from, so the
  // checker can settle it instead of refusing.
  const r = run(
    mainWith([['get_rec', 'Rec']], ['use milo_core::beta::Rec;']),
    {
      'lib.rs': rs(['pub mod alpha;', 'pub mod beta;']),
      'alpha.rs': REC_ALPHA,
      'beta/mod.rs': REC_BETA,
    },
    { 'ide.js': rs([
      'async function go() {',
      '  const r = await invoke(\'get_rec\');',
      '  if (r.beta_field) return;',
      '}',
    ]) }
  );
  t('the import statement settles a duplicated struct name',
    !/no type named Rec/.test(r.out) && !/declared more than once/.test(r.out), firstLine(r.out));
}

{
  // Same two structs, no import: nothing says which module, so nothing is
  // claimed. Refusing is the honest answer; picking one is the original bug.
  const r = run(
    mainWith([['get_rec', 'Rec']]),
    {
      'lib.rs': rs(['pub mod alpha;', 'pub mod beta;']),
      'alpha.rs': REC_ALPHA,
      'beta/mod.rs': REC_BETA,
    },
    { 'ide.js': rs([
      'async function go() {',
      '  const r = await invoke(\'get_rec\');',
      '  if (r.beta_field) return;',
      '}',
    ]) }
  );
  t('a duplicated name with nothing to disambiguate it is refused',
    /declared more than once/.test(r.out), firstLine(r.out));
}

{
  // And the binding must be to the RIGHT one, not merely to some one of them.
  const r = run(
    mainWith([['get_rec', 'Rec']], ['use milo_core::beta::Rec;']),
    {
      'lib.rs': rs(['pub mod alpha;', 'pub mod beta;']),
      'alpha.rs': REC_ALPHA,
      'beta/mod.rs': REC_BETA,
    },
    { 'ide.js': rs([
      'async function go() {',
      '  const r = await invoke(\'get_rec\');',
      '  if (r.alpha_field) return;',
      '}',
    ]) }
  );
  t('a field of the OTHER struct of that name is a finding',
    /FAIL get_rec.*alpha_field/.test(r.out), firstLine(r.out));
}

// --- 13. a read written through a key-indexing helper -------------------------
//
//     function pick(obj, keys) { if (obj[k] !== undefined) return obj[k]; }
//     pick(view, 'id')          // reads view.id - no dot anywhere
//
// The studio surface touches every project field this way - 39 calls - so a
// misspelled key was invisible, and four commands reported zero reads while
// counting as covered.

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'function pick(obj, keys) {',
      '  if (obj[keys] !== undefined) return obj[keys];',
      '}',
      'async function go() {',
      '  const view = await invoke(\'get_row\');',
      '  if (pick(view, \'nope\')) return;',
      '}',
    ]) }
  );
  t('pick(view, "field") is a field read of the payload',
    /FAIL get_row.*nope/.test(r.out), firstLine(r.out));
}

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'function pick(obj, keys) {',
      '  if (obj[keys] !== undefined) return obj[keys];',
      '}',
      'async function go() {',
      '  const view = await invoke(\'get_row\');',
      '  if (pick(view, [\'name\', \'nope2\'])) return;',
      '}',
    ]) }
  );
  t('pick(view, ["a","b"]) reads every key in the list',
    /FAIL get_row.*nope2/.test(r.out), firstLine(r.out));
}

{
  // Not a key reader: `helper(obj, keys)` that does not index by key must
  // not be read as one, or every string argument becomes a field read.
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'function helper(obj, keys) {',
      '  return keys;',
      '}',
      'async function go() {',
      '  const view = await invoke(\'get_row\');',
      '  helper(view, \'not_a_field\');',
      '}',
    ]) }
  );
  t('a helper that does not index by key is not treated as one',
    !/FAIL get_row/.test(r.out), firstLine(r.out));
}

// --- 14. one hop from a plain local -------------------------------------------
//
//     const v = await invoke('milo_studio_plan_apply', ...);
//     adopt(v);                  // adopt's `view` parameter
//
// The holder walk only knew `state.X`. Three studio commands were checked
// with zero reads for this reason alone.

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'async function go() {',
      '  const v = await invoke(\'get_row\');',
      '  adopt(v);',
      '}',
      'function adopt(view) {',
      '  if (view.nope) return;',
      '}',
    ]) }
  );
  t('a local passed to a function is followed one hop',
    /FAIL get_row.*nope/.test(r.out), firstLine(r.out));
}

{
  // Bounded to the binding's own function: a same-named local in another
  // function is not this payload.
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'async function go() {',
      '  const v = await invoke(\'get_row\');',
      '  adopt(v);',
      '}',
      'function adopt(view) {',
      '  return view.name;',
      '}',
      'function unrelated() {',
      '  const v = { other: 1 };',
      '  adopt(v);',
      '}',
    ]) }
  );
  t('a same-named local in another function is not followed',
    !/FAIL get_row/.test(r.out), firstLine(r.out));
}

// --- 15. a command declared outside main.rs -----------------------------------
//
//     apps/desktop/src-tauri/src/studio.rs
//         #[tauri::command]
//         pub async fn milo_studio_overview(...) -> Result<OverviewWire, String>
//     apps/desktop/src-tauri/src/main.rs
//         studio::milo_studio_overview,        // inside generate_handler!
//
// Scanning `main.rs` alone left nine of the studio commands invisible: the UI
// invoked them, so they counted as "invoked", and no verdict, no limit and no
// hole mentioned them at all. It surfaced only because a new assertion counts
// the buckets and 38 + 42 + 1 did not add up to 87.

{
  const r = run(
    rs(['// fixture', 'struct AppState;', 'mod studio;', '']),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'async function go() {',
      '  const d = await invoke(\'studio_overview\');',
      '  if (d.nope) return;',
      '}',
    ]) },
    { 'studio.rs': rs([
      'use crate::AppState;',
      '#[tauri::command]',
      'pub async fn studio_overview(state: State<\'_, AppState>) -> Result<Row, String> {',
      '    let _ = &state;',
      '    Ok(Row::default())',
      '}',
    ]) }
  );
  t('a command declared outside main.rs is found and checked',
    /FAIL studio_overview/.test(r.out), firstLine(r.out));
}

// --- 7. an ambiguous callee is skipped, not guessed ---------------------------
//
// Two declarations of the same name: the parameter index could mean two
// different things, so nothing is claimed.

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'const state = { tools: null };',
      'async function go() {',
      '  let data;',
      '  try { data = await invoke(\'get_row\'); } catch (e) { return; }',
      '  state.tools = data;',
      '}',
      'function check(a) { if (a.nope) return; }',
      'function check(b) { if (b.nope2) return; }',
      'check(state.tools);',
    ]) }
  );
  t('two declarations of a callee yield no claim rather than a wrong one',
    !/FAIL get_row/.test(r.out), firstLine(r.out));
}

// --- 8. a holder written by two commands is ambiguous -------------------------
//
// `state.rights` receives both commands' results. Its reads cannot be
// attributed to either, and inventing an attribution is how a harness starts
// crying wolf.

{
  const r = run(
    mainWith([['get_row', 'Row'], ['get_row2', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'const state = { tools: null };',
      'async function a() {',
      '  let data;',
      '  try { data = await invoke(\'get_row\'); } catch (e) { return; }',
      '  state.tools = data;',
      '  use();',
      '}',
      'async function b() {',
      '  let data;',
      '  try { data = await invoke(\'get_row2\'); } catch (e) { return; }',
      '  state.tools = data;',
      '  use();',
      '}',
      'function use() {',
      '  const d = state.tools;',
      '  if (d.nope) return;',
      '}',
    ]) }
  );
  t('a holder written by two commands is left unclaimed',
    !/FAIL get_row/.test(r.out), firstLine(r.out));
}

// --- 9. a green command that could never fail is named -------------------------
//
// The failure this file exists to prevent: a command that resolves its type,
// finds a binding, and compares nothing - while counting as covered.

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'async function go() {',
      '  const d = await invoke(\'get_row\');',
      '  notify(String(d));',
      '}',
    ]) }
  );
  t('a command with no collectable reads is named, not counted as covered',
    /NO field reads could be collected/.test(r.out) && /get_row -> Row/.test(r.out),
    firstLine(r.out));
}

// --- 10. nothing checked is itself a failure -----------------------------------
//
// A checker with no commands to compare reports green. That is the shape of
// "nothing was tested" and it must not pass.

{
  const r = run(
    rs(['// fixture with no commands at all', 'struct AppState;']),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs(['const x = 1;']) }
  );
  t('a run with nothing checked fails rather than reporting clean',
    r.code === 1 && /nothing resolved/.test(r.out), 'exit ' + r.code);
}

// --- 11. an optional field is a note, not a failure ---------------------------

{
  const r = run(
    mainWith([['get_row', 'Row']]),
    { 'lib.rs': rs(['pub mod rows;']), 'rows.rs': ROW },
    { 'ide.js': rs([
      'async function go() {',
      '  const d = await invoke(\'get_row\');',
      '  if (d.maybe) return;',
      '}',
    ]) }
  );
  t('a read of a skippable field is a note and not a failure',
    r.code === 0 && /note get_row.*optional field/.test(r.out), 'exit ' + r.code);
}

function firstLine(out) {
  const lines = String(out).split(/\r?\n/);
  const interesting = lines.filter((s) => /FAIL |note |not checked|silent hole|no such field/.test(s));
  if (interesting.length) return interesting.slice(0, 3).join(' / ').slice(0, 260);
  const l = lines.filter((s) => s.trim())[0];
  return l ? l.slice(0, 160) : '(no output)';
}

// --- report --------------------------------------------------------------------

console.log('IPC response fields - selftest');
sweepStale();
console.log('  ' + pass + ' passed, ' + failures.length + ' failed');
for (const f of failures) console.log('  FAIL ' + f);
for (const n of notes) console.log('  note ' + n);
process.exit(failures.length ? 1 : 0);