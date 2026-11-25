// IPC argument-case contract (tauri 2.x) for ide.js <-> main.rs.
//
// WHY THIS EXISTS
// `#[tauri::command]` has no `rename_all` in this project, so
// tauri-macros keeps its default `ArgumentCase::Camel`: the JS key for a
// Rust parameter is `to_lower_camel_case()` of that name
// (tauri-macros src/command/wrapper.rs, `argument_case` default Camel).
// At runtime the lookup is a SINGLE key:
// `InvokeBody::Json(v) => match v.get(self.key)` (tauri src/ipc/command.rs)
// — there is no snake_case fallback.
//
// Consequence, which this file pins:
//   * top-level command parameters are addressed in camelCase
//     (`chat_id: ChatId`  <-  invoke('select_chat', { chatId }) )
//   * a payload passed as an `args` struct is a DIFFERENT contract: its
//     keys follow that struct's own `#[serde(rename_all)]`, and fall back
//     to the declared snake_case field names when it has none.
//
// A previous UI generation sent `chat_id` at top level for
// select_chat/delete_chat/set_workspace/clear_workspace. Under the rule
// above that resolves to no argument and fails with InvalidArgs.
//
// UNVERIFIED: not executed in the pass that wrote it. Run separately:
//   node docs/verification/ipc-arg-case-check.js
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..', '..');
const uiDir = path.join(root, 'apps', 'desktop', 'ui');
// Every module the shell actually loads: ide.html loads ide.js as a
// module script, and ide.js imports ./ide-engineering.js — so its
// invokes are just as live as the ones in ide.js. A silent skip here is
// exactly the failure class this file exists for, so the module set is
// explicit and each finding carries its file.
// The legacy surface (app.js + index.html + style.css) is documented as
// not shipped and is deliberately not scanned.
const UI_MODULES = [
  'ide.js',
  'ide-engineering.js',
  'video-studio.js',
  'video-generator.js',
  'milo-studios-launch.js',
  'milo-studios.js',
];
const jsSources = UI_MODULES
  .map((f) => path.join(uiDir, f))
  .filter((p) => fs.existsSync(p))
  .map((p) => ({ file: path.basename(p), source: fs.readFileSync(p, 'utf8') }));
// Scope-rot guard: any .js in the ui dir outside the scanned set (and
// not the documented legacy surface app.js, see index.html) would be
// checked by nobody. Loud on stderr, never silent.
const unscannedUiJs = fs
  .readdirSync(uiDir)
  .filter((f) => f.endsWith('.js') && f !== 'app.js' && UI_MODULES.indexOf(f) === -1);
if (unscannedUiJs.length) {
  console.error('NOTE ui module(s) outside the scanned set: ' + unscannedUiJs.join(', '));
}
const be = ['studio.rs', 'main.rs']
  .map((f) => path.join(root, 'apps', 'desktop', 'src-tauri', 'src', f))
  .filter((f) => fs.existsSync(f))
  .map((f) => fs.readFileSync(f, 'utf8'))
  .join('\n');

// Tauri injects these; they are never JS keys.
const INJECTED = new Set(['state', 'app', 'window', 'webview']);

// --- Rust side: top-level params per command ---------------------------------
// Params are read from the balanced parenthesised list that follows the
// command name, across line breaks. Only the outermost list counts.
const rustParams = new Map();
{
  const re = /async fn ([a-z_0-9]+)\s*\(/g;
  let m;
  while ((m = re.exec(be)) !== null) {
    const name = m[1];
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = -1;
    for (let i = open; i < be.length; i++) {
      if (be[i] === '(') depth++;
      else if (be[i] === ')') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    if (end < 0) continue;
    const inner = be.slice(open + 1, end);
    const names = [];
    const pr = /([a-z_][a-z_0-9]*)\s*:\s*[A-Za-z_]/g;
    let p;
    while ((p = pr.exec(inner)) !== null) if (!INJECTED.has(p[1])) names.push(p[1]);
    rustParams.set(name, names);
  }
}

// The t2 check models tauri-macros' DEFAULT argument case (Camel). A
// command that overrides it (`#[tauri::command(rename_all = ...)]`)
// would silently move the target key; that is not modelled here, so it
// must be caught loudly instead of skipped.
const commandAttrWithParams = [...be.matchAll(/#\[tauri::command\s*\(/g)].length;

// The macro's key transform, verbatim in intent.
const toLowerCamel = (s) =>
  s.split('_')
    .map((part, i) =>
      i === 0 ? part : part.charAt(0).toUpperCase() + part.slice(1)
    )
    .join('');

// --- JS side: top-level keys per invoke -------------------------------------
// Balanced-brace walk so nested `args` payloads are never mistaken for
// top-level keys. Every loaded module is scanned; findings carry the file.
const invocations = [];
for (const { file, source: js } of jsSources) {
  // Does this module send an args-struct payload?
  //
  // Two ways to write one: at the call site (`invoke('c', { args: {…} })`),
  // or through a local wrapper that adds the key on the way to Tauri. The
  // second is what the Studios window does, and the gate could not see it,
  // so it reported the inner keys as top-level ones - sixteen false
  // findings, every one of them a key that is really inside the struct.
  //
  // The signature of a wrapper: a local `function invoke(` that forwards to
  // the Tauri core with an `args` key.
  const argsWrapped =
    /function\s+invoke\s*\(/.test(js) &&
    /core\.invoke\s*\(\s*[A-Za-z_$][A-Za-z0-9_$]*\s*,\s*\{\s*args\s*:/.test(js);
  const re = /invoke\(\s*'([a-z_0-9]+)'\s*,\s*\{/g;
  let m;
  while ((m = re.exec(js)) !== null) {
    const cmd = m[1];
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let end = -1;
    for (let i = open; i < js.length; i++) {
      if (js[i] === '{') depth++;
      else if (js[i] === '}') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    if (end < 0) continue;
    const body = js.slice(open + 1, end);
    const keys = [];
    let d = 0;
    for (let i = 0; i < body.length; i++) {
      const c = body[i];
      if (c === '{' || c === '[') { d++; continue; }
      if (c === '}' || c === ']') { d--; continue; }
      if (d !== 0) continue;
      const km = /^\s*([A-Za-z_][A-Za-z_0-9]*)\s*:/.exec(body.slice(i));
      if (km) { keys.push(km[1]); i += km[0].length - 1; }
    }
    // In a wrapped module the real payload is `{ args: {…} }`, so the
    // effective top-level key is `args` and the inner keys belong to the
    // struct - a different contract, owned by ipc-args-struct-check.js.
    invocations.push({ cmd, keys: argsWrapped ? ['args'] : keys, file, argsWrapped });
  }
}

// --- checks -----------------------------------------------------------------
const snakeTopLevel = [];
for (const inv of invocations) {
  for (const k of inv.keys) {
    if (k.indexOf('_') !== -1) snakeTopLevel.push(`${inv.file}: ${inv.cmd} -> ${k}`);
  }
}

// For every invoked command whose Rust signature has a snake_case
// top-level param, the JS must use the camelCase key.
const wrongKey = [];
const structPayload = [];
for (const inv of invocations) {
  const params = rustParams.get(inv.cmd);
  if (!params) continue;
  const expected = params.map(toLowerCamel);
  if (inv.keys.includes('args')) {
    // A payload wrapped in `args` is CORRECT only for a command that takes
    // an `args` struct - or one that takes no payload at all.
    if (params.includes('args') || params.length === 0) {
      structPayload.push(inv.cmd);
      continue;
    }
    // The command wants TOP-LEVEL keys and the payload is wrapped, so the
    // lookup finds no argument at all: InvalidArgs at runtime. This was
    // skipped unconditionally, which is how a call like this stayed
    // invisible.
    wrongKey.push(`${inv.file}: ${inv.cmd} sends 'args', signature wants [${expected.join(', ')}]`);
    continue;
  }
  for (const k of inv.keys) {
    if (!expected.includes(k)) wrongKey.push(`${inv.file}: ${inv.cmd} sends '${k}', signature wants [${expected.join(', ')}]`);
  }
}

const out = [
  ['t1-no-snake-top-level-keys', snakeTopLevel.length === 0],
  ['t2-top-level-keys-match-signature', wrongKey.length === 0],
  ['t3-no-unmodelled-command-attribute-params', commandAttrWithParams === 0],
];

console.log(JSON.stringify({
  commands_in_rust: rustParams.size,
  ui_dir_unscanned: unscannedUiJs,
  invocations_with_object_payload: invocations.length,
  struct_payload_commands: structPayload.length,
  command_attr_params: commandAttrWithParams,
}));
console.log(JSON.stringify(out));

if (snakeTopLevel.length || wrongKey.length || commandAttrWithParams) {
  console.error('HARNESS-FAIL ipc arg case');
  if (snakeTopLevel.length) console.error('snake_case top-level keys: ' + JSON.stringify(snakeTopLevel));
  if (wrongKey.length) console.error('wrong top-level keys: ' + JSON.stringify(wrongKey));
  if (commandAttrWithParams) {
    console.error(
      commandAttrWithParams +
        ' `#[tauri::command(...)]` attribute(s) carry parameters; the camelCase default is ' +
        'not guaranteed for these — model the override before trusting t2'
    );
  }
  process.exit(1);
}
