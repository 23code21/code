// Payload-key contract for the Milo Studios window.
//
// WHY THIS EXISTS
// Every `milo_studio_*` command takes ONE args struct (`ProjectArgs`,
// `ShotArgs`, ...) and every one of those structs is
// `#[serde(rename_all = "camelCase")]`. So the JSON key the window sends is
// the camelCase of a Rust FIELD name - not a parameter name, and not a
// snake_case field name. `shot_id` becomes `shotId`; `budget_micros` becomes
// `budgetMicros`.
//
// A key that does not match is not a warning, it is a failed call: serde
// reports "missing field" and Tauri turns that into an error the user sees
// as a button that does nothing. That is not hypothetical - the window spoke
// `studios_*` to a backend speaking `milo_studio_*` for a whole afternoon,
// and `budgetEuros` was silently dropped for the same reason.
//
// The two failure modes, both checked here:
//   MISSING - a required field (no `#[serde(default)]`) the call does not
//             provide. The call fails.
//   TYPO    - a key that is not a field of that command's struct. serde
//             ignores unknown fields, so a typo does not announce itself -
//             it removes a required field, and the call fails with a
//             message about the OTHER key.
//
// The `act()` helper in the window merges `projectId` into every payload
// before it is sent, so a call through `act` provides that key too. The
// helper is READ, not assumed: the gate finds the object literal it merges
// in and uses those keys.
//
// Run: node docs/verification/check-studio-ipc-args.js
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..', '..');
const read = (p) => fs.readFileSync(path.join(root, p), 'utf8');

const studio = read('apps/desktop/src-tauri/src/studio.rs');
const main = read('apps/desktop/src-tauri/src/main.rs');
const win = read('apps/desktop/ui/milo-studios.js');

// ---------------------------------------------------------------------------
// Rust side: commands and their args structs
// ---------------------------------------------------------------------------

/** Balanced-parenthesis slice after an opening paren. */
function balanced(src, open) {
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    if (src[i] === '(') depth++;
    else if (src[i] === ')') {
      depth--;
      if (depth === 0) return src.slice(open + 1, i);
    }
  }
  return '';
}

/** Balanced-brace slice after an opening brace. */
function balancedBrace(src, open) {
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') {
      depth--;
      if (depth === 0) return src.slice(open + 1, i);
    }
  }
  return '';
}

// command name -> args struct name (null when the command takes no payload)
const commands = new Map();
{
  const re = /#\[tauri::command[^\]]*\][\s\S]{0,400}?(?:async\s+)?fn\s+([a-z_0-9]+)\s*\(/g;
  let m;
  while ((m = re.exec(studio)) !== null) {
    const open = m.index + m[0].length - 1;
    const params = balanced(studio, open);
    const structMatch = /\bargs\s*:\s*([A-Z][A-Za-z0-9]*)/.exec(params);
    commands.set(m[1], structMatch ? structMatch[1] : null);
  }
}

// struct name -> [{ name, optional }]
const structs = new Map();
{
  const re = /struct\s+([A-Z][A-Za-z0-9]*)\s*\{/g;
  let m;
  while ((m = re.exec(studio)) !== null) {
    const body = balancedBrace(studio, studio.indexOf('{', m.index));
    const fields = [];
    let optional = false;
    for (const raw of body.split('\n')) {
      const line = raw.trim();
      if (!line || line.startsWith('//')) continue;
      if (line.startsWith('#[')) {
        if (/serde\(default/.test(line)) optional = true;
        continue;
      }
      const fm = /^([a-z_][a-z_0-9]*)\s*:\s*/.exec(line);
      if (fm) {
        fields.push({ name: fm[1], optional });
        optional = false;
      }
    }
    structs.set(m[1], fields);
  }
}

/** Tauri's `rename_all = "camelCase"` transform, as applied to a field name. */
const camel = (s) =>
  s
    .split('_')
    .map((part, i) => (i === 0 ? part : part.charAt(0).toUpperCase() + part.slice(1)))
    .join('');

/** The JS key a struct field is expected to arrive under. */
function expectedKeys(structName) {
  const fields = structs.get(structName) || [];
  const out = new Map(); // key -> { optional }
  for (const f of fields) out.set(camel(f.name), { optional: f.optional });
  return out;
}

// ---------------------------------------------------------------------------
// JS side: the helpers that inject keys, and the call sites
// ---------------------------------------------------------------------------

/**
 * The top-level keys of an object body.
 *
 * A tokenizer, not a regex over the text, because the three shapes that
 * matter all defeat a naive split:
 *   - several keys in one comma-separated chunk (`a: 1, b: 2`) - a single
 *     `exec` per chunk reads only the first;
 *   - shorthand properties (`{ projectId: X, action }`) - the key has no
 *     colon at all, and `action` is exactly the key `ControlArgs` requires;
 *   - a ternary inside a value (`flag ? a : b`) - `a :` looks like a key
 *     unless the scan knows it is inside a value.
 *
 * So: split the body at depth 0 on commas, tracking brace, paren and bracket
 * depth together, and read the first identifier of each chunk - with a colon
 * after it, or with nothing after it at all (shorthand).
 */
function topLevelKeys(body) {
  const chunks = [];
  let cur = '';
  let depth = 0;
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch === '{' || ch === '(' || ch === '[') {
      depth++;
      cur += ch;
      continue;
    }
    if (ch === '}' || ch === ')' || ch === ']') {
      depth--;
      cur += ch;
      continue;
    }
    if (ch === ',' && depth === 0) {
      chunks.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  chunks.push(cur);

  const keys = [];
  for (const chunk of chunks) {
    const t = chunk.trim();
    if (!t) continue;
    const withColon = /^([A-Za-z_$][A-Za-z_0-9$]*)\s*:/.exec(t);
    if (withColon) { keys.push(withColon[1]); continue; }
    // Shorthand: the whole chunk is the key.
    const shorthand = /^([A-Za-z_$][A-Za-z_0-9$]*)$/.exec(t);
    if (shorthand) { keys.push(shorthand[1]); continue; }
    // A spread (`...rest`) contributes keys we cannot know statically.
    if (/^\.\.\./.test(t)) keys.push('...' + t.replace(/^\.\.\./, '').trim());
  }
  return keys;
}

// A helper is a function that calls `invoke(<variable>, ...)`. The keys it
// merges in are read from the object literal it merges.
const helpers = new Map(); // helper name -> injected keys[]
{
  const re = /(?:async\s+)?function\s+([A-Za-z_0-9$]+)\s*\(([^)]*)\)/g;
  let m;
  while ((m = re.exec(win)) !== null) {
    const bodyStart = win.indexOf('{', m.index + m[0].length - 1);
    if (bodyStart < 0) continue;
    const body = balancedBrace(win, bodyStart);
    const inv = /invoke\(\s*[A-Za-z_0-9$]+\s*,\s*Object\.assign\(\s*\{/.exec(body);
    if (!inv) continue;
    const objBody = balancedBrace(body, inv.index + inv[0].length - 1);
    helpers.set(m[1], topLevelKeys(objBody));
  }
}

// Call sites: `invoke('cmd', { ... })` and `helper('cmd', { ... })`.
const calls = [];
{
  const re = /(?:invoke|([A-Za-z_0-9$]+))\(\s*'([a-z_0-9]+)'\s*,\s*\{/g;
  let m;
  while ((m = re.exec(win)) !== null) {
    const helper = m[1] || null;
    const cmd = m[2];
    const open = m.index + m[0].length - 1;
    const obj = balancedBrace(win, open);
    const line = win.slice(0, m.index).split('\n').length;
    calls.push({ cmd, helper, keys: topLevelKeys(obj), line });
  }
}

// ---------------------------------------------------------------------------
// The checks
// ---------------------------------------------------------------------------

const findings = [];
let checked = 0;

for (const call of calls) {
  if (!call.cmd.startsWith('milo_studio_')) continue;
  checked++;

  const structName = commands.get(call.cmd);
  if (structName === undefined) {
    findings.push(
      `${call.cmd} is called by the window (milo-studios.js:${call.line}) but no ` +
      '`#[tauri::command]` declares it - the call fails with "command not found"'
    );
    continue;
  }

  const injected = call.helper ? (helpers.get(call.helper) || []) : [];
  const provided = new Set([...call.keys, ...injected]);

  if (structName === null) {
    // A command that takes no payload. Extra keys are ignored by Tauri.
    continue;
  }

  const expected = expectedKeys(structName);

  for (const key of provided) {
    if (!expected.has(key)) {
      findings.push(
        `${call.cmd} (${structName}) has no field "${key}" - the window sends it ` +
        `at milo-studios.js:${call.line}; serde ignores unknown keys, so this ` +
        'is a typo that quietly removes whatever it was meant to be'
      );
    }
  }

  for (const [key, info] of expected) {
    if (!info.optional && !provided.has(key)) {
      findings.push(
        `${call.cmd} (${structName}) requires "${key}" and the call at ` +
        `milo-studios.js:${call.line} does not send it - the call fails with ` +
        '"missing field"'
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

console.log('studio commands declared : ' + commands.size);
console.log('window call sites checked: ' + checked);
console.log('helpers that inject keys : ' + [...helpers.keys()].sort().join(', '));

if (findings.length) {
  console.error('HARNESS-FAIL studios payload-key contract');
  for (const f of findings) console.error('  ' + f);
  process.exit(1);
}
console.log('every studios payload key matches its Rust struct field');
