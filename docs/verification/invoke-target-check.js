// IPC command-TARGET contract (static): every command the UI invokes
// must exist as a `#[tauri::command]` function in main.rs.
//
// WHY THIS EXISTS
// `invoke('name')` for a name Tauri does not know fails at runtime
// with "command not found" — a dead button. The other four contract
// harnesses all ASSUME the target exists:
//   * ipc-arg-case skips commands it cannot find in the signature map,
//   * ipc-args-struct only reports "no args struct" when a payload was
//     sent at all,
//   * ipc-response only checks commands whose return type it parsed,
//   * event-payload only covers events.
// None of them fails on `invoke('typo')` itself. This file does — and
// nothing more, so it stays cheap and exact.
//
// Tests:
//   t1 — every `invoke('x')` in the loaded UI modules targets a
//        `#[tauri::command]` fn in main.rs. FAILS on unknown names,
//        with every call site's file:line.
//   t2 — declared commands the UI never invokes are reported in the
//        summary as `declared_never_invoked_from_ui` (INFORMATIONAL:
//        commands may be called by tests or other clients).
//
// Limits (static): scans run on the raw source, so a command name
// inside a comment or string would count (documented, not silently
// ignored — keep comments free of `invoke('...')` examples). A command
// invoked through a variable (`invoke(CMD.x)`) is invisible to both
// scans; such a name can only appear in the t2 information list, never
// as a t1 failure. Command detection is anchored on
// `#[tauri::command]` directly before the fn; doc comments between
// attribute and fn are allowed. Both scans fail loudly if they find
// nothing, so a broken pattern cannot go green.
//
// UNVERIFIED as a runtime claim: static source check, no build. Run:
//   node docs/verification/invoke-target-check.js
// Optional positional paths pin js / main.rs (negative-test use).
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..', '..');
const cliPaths = process.argv.slice(2).filter((a) => !a.startsWith('-'));
// Same module set as the other contract harnesses: every module the
// shell loads (ide.html -> ide.js -> ./ide-engineering.js). The legacy
// surface (app.js + index.html + style.css) is deliberately not
// scanned. A CLI js path pins the scan to one file (negative tests).
// Every module the shell loads, across BOTH pages:
//   ide.html            -> ide.js -> ./ide-engineering.js
//                                  -> ./milo-studios-launch.js
//   milo-studios.html   -> milo-studios.js   (the Studios window)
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
const uiDir = path.join(root, 'apps', 'desktop', 'ui');
const jsSources = cliPaths[0]
  ? [{ file: path.basename(cliPaths[0]), raw: fs.readFileSync(cliPaths[0], 'utf8') }]
  : UI_MODULES.map((f) => path.join(uiDir, f))
      .filter((p) => fs.existsSync(p))
      .map((p) => ({ file: path.basename(p), raw: fs.readFileSync(p, 'utf8') }));
const srcDir = path.join(root, 'apps', 'desktop', 'src-tauri', 'src');
const rsPath = cliPaths[1] || path.join(srcDir, 'main.rs');
const rs = fs.readFileSync(rsPath, 'utf8');

// Every Rust file of the shell, not just main.rs.
//
// `milo_studio_*` are declared `#[tauri::command]` in `studio.rs` and
// REGISTERED from main.rs as `studio::milo_studio_overview`. Reading
// main.rs alone would call every one of them unknown - a false positive
// whose only cure is to distrust the gate, and the gate is right: the
// question is whether the command exists, not which file holds it.
//
// The scope-rot guard below still holds the line in the other
// direction: a .js in the ui dir that is not in the scanned set is
// reported, so this cannot quietly become "scan everything".
const shellRs = cliPaths[1]
  ? [rs]
  : fs.readdirSync(srcDir)
      .filter((f) => f.endsWith('.rs'))
      .map((f) => fs.readFileSync(path.join(srcDir, f), 'utf8'));

// Scope-rot guard: any .js in the ui dir outside the scanned set (and
// not the documented legacy surface app.js, see index.html) would be
// checked by nobody. Loud on stderr, never silent.
const unscannedUiJs = fs
  .readdirSync(uiDir)
  .filter((f) => f.endsWith('.js') && f !== 'app.js' && UI_MODULES.indexOf(f) === -1);
if (unscannedUiJs.length) {
  console.error('NOTE ui module(s) outside the scanned set: ' + unscannedUiJs.join(', '));
}

// Commands: `#[tauri::command]` (bare or with parameters) followed by
// the function; doc comments may sit between.
const declared = new Map(); // name -> line
{
  const re = /#\[tauri::command(?:\s*\([^)]*\))?\][\s\S]{0,400}?\b(?:async\s+)?fn\s+([a-z_0-9]+)\s*\(/g;
  for (const src of shellRs) {
    let m;
    while ((m = re.exec(src)) !== null) {
      if (!declared.has(m[1])) declared.set(m[1], src.slice(0, m.index).split('\n').length);
    }
  }
}

// Invokes: `invoke('name'` — matches `ctx.invoke(` too (substring), and
// both single- and double-quoted payloads are irrelevant here because
// only the name literal is read.
const invoked = new Map(); // name -> [ "file:line", ... ]
let invokeSites = 0;
for (const src of jsSources) {
  const re = /(?<![\w$])invoke\(\s*'([a-z_0-9]+)'/g;
  let m;
  while ((m = re.exec(src.raw)) !== null) {
    invokeSites++;
    const line = src.raw.slice(0, m.index).split('\n').length;
    const list = invoked.get(m[1]) || [];
    list.push(src.file + ':' + line);
    invoked.set(m[1], list);
  }
}

const findings = [];
const unknown = [];
for (const [name, sites] of invoked) {
  if (!declared.has(name)) unknown.push(name + ' (' + sites.join(', ') + ')');
}
if (unknown.length) {
  findings.push(
    'UI invokes command(s) with no `#[tauri::command]` in main.rs — at runtime ' +
      'these fail with "command not found": ' + unknown.join('; ')
  );
}
if (invokeSites === 0) findings.push('no invoke sites found — the scan lost its target');
if (declared.size === 0) {
  findings.push('no `#[tauri::command]` fns found — the scan lost its target');
}

const declaredNeverInvoked = [...declared.keys()]
  .filter((n) => !invoked.has(n))
  .sort();

console.log(
  JSON.stringify({
    ui_modules: jsSources.map((s) => s.file),
    ui_dir_unscanned: unscannedUiJs,
    invoke_sites: invokeSites,
    distinct_invoked: invoked.size,
    distinct_declared: declared.size,
    declared_never_invoked_from_ui: declaredNeverInvoked,
  })
);
console.log(JSON.stringify([['t1-every-invoked-command-is-declared', unknown.length === 0]]));
if (findings.length) {
  console.error('HARNESS-FAIL invoke target contract');
  for (const f of findings) console.error('  ' + f);
  process.exit(1);
}
