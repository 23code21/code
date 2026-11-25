// Command RESPONSE contract for the loaded UI modules (ide.js +
// ide-engineering.js, which ide.js imports) <-> main.rs (static).
//
// The fourth silent-failure class after top-level params
// (`ipc-arg-case-check.js`), `args` structs
// (`ipc-args-struct-check.js`) and events (`event-payload-check.js`):
// what a command RETURNS. `invoke('x')` yields an untyped object;
// `const r = await invoke('x'); r.credits_label` reads a key that may
// not exist under that name — serde renamed it, or it never existed —
// and `undefined` flows into the UI with no error on either side.
//
// Test:
//   t1 — for every `VAR = await invoke('cmd', ...)` where VAR is not
//        reassigned between the call and the end of its enclosing
//        function and `cmd` returns a parsed STRUCT (unwrapping
//        Option/Box/Arc), every `VAR.<field>` / `VAR?.<field>` read and
//        destructured key within that scope must be a wire key of that
//        struct (per its own `rename_all`; `#[serde(skip)]` fields
//        excluded).
//
// Not checked, and listed loudly instead of skipped silently:
//   * names assigned different values within the same scope,
//   * responses assigned to properties (`state.billing = await ...`),
//   * promise-chain handlers (`invoke('x').then((r) => r.field)`),
//   * `Vec<Struct>` returns (element reads), `serde_json::Value`
//     returns (no static keys) and struct returns this file cannot
//     resolve,
//   * reads inside template literals (the masker blanks their
//     contents — the count is reported).
// JS builtin method names (`map`/`length`/... ) are excluded from t1
// and reported separately: they indicate the value is used as an
// array/string even though the Rust side returns a struct — treat the
// list as "verify by hand", not as proof.
//
// Implementation: both sources are lexically masked first (see the
// other ipc harnesses), so a read inside a comment or string is never
// collected and brace/angle matching cannot be fooled.
//
// UNVERIFIED as a runtime claim: static source contract check. Run
// separately (no dependencies, any cwd):
//   node docs/verification/ipc-response-check.js
// Options: `--verbose` prints every eligible command with its keys and
// reads; two positional paths pin the scan to one JS file and one
// main.rs (negative-test use).
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..', '..');
const cliPaths = process.argv.slice(2).filter((a) => !a.startsWith('-'));
const verbose = process.argv.includes('--verbose');
// Every module the shell loads is a live IPC client: ide.html loads
// ide.js as a module script, and ide.js imports ./ide-engineering.js.
// The legacy surface (app.js + index.html + style.css) is documented as
// not shipped and is deliberately not scanned. A CLI js path pins the
// scan to one file (negative tests).
// Every module the shell loads, across BOTH pages:
//   ide.html          -> ide.js -> ./ide-engineering.js
//                                -> ./milo-studios-launch.js
//   milo-studios.html -> milo-studios.js   (the Studios window)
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
const jsSources = cliPaths[0]
  ? [{ file: path.basename(cliPaths[0]), raw: fs.readFileSync(cliPaths[0], 'utf8') }]
  : UI_MODULES.map((f) => path.join(root, 'apps', 'desktop', 'ui', f))
      .filter((p) => fs.existsSync(p))
      .map((p) => ({ file: path.basename(p), raw: fs.readFileSync(p, 'utf8') }));
// Scope-rot guard: any .js in the ui dir outside the scanned set (and
// not the documented legacy surface app.js, see index.html) would be
// checked by nobody. Loud on stderr, never silent.
const uiDir = path.join(root, 'apps', 'desktop', 'ui');
const unscannedUiJs = fs
  .readdirSync(uiDir)
  .filter((f) => f.endsWith('.js') && f !== 'app.js' && UI_MODULES.indexOf(f) === -1);
if (unscannedUiJs.length) {
  console.error('NOTE ui module(s) outside the scanned set: ' + unscannedUiJs.join(', '));
}
// EVERY Rust file of the shell, not just main.rs.
//
// The `milo_studio_*` commands are declared `#[tauri::command]` in
// `studio.rs` and REGISTERED from main.rs as `studio::milo_studio_overview`.
// Reading main.rs alone meant the gate did not know what any of them
// returns, so it could not check a single field the window reads off a
// studio result - which is the check that catches the window reading a
// field the Rust does not have.
//
// ORDER: `studio.rs` first, `main.rs` LAST, so every name main.rs
// declares keeps exactly the value it has today. The only cross-file
// collision is `derive_title`, a private helper in both files and not a
// command. `is_running` is a private method AND a command in main.rs;
// the command is written last there, so it already wins, and putting
// main.rs last keeps it that way.
//
// A CLI Rust path still pins the scan to one file, for the negative tests.
const rustDir = path.join(root, 'apps', 'desktop', 'src-tauri', 'src');
const beRaw = cliPaths[1]
  ? fs.readFileSync(cliPaths[1], 'utf8')
  : ['studio.rs', 'main.rs']
      .map((f) => path.join(rustDir, f))
      .filter((f) => fs.existsSync(f))
      .map((f) => fs.readFileSync(f, 'utf8'))
      .join('\n');

/** Replace comment and string-literal contents with spaces (indices
 *  kept); the literal spans are recorded so quoted names stay
 *  readable. Same masker as the sibling ipc harnesses. */
function maskInfo(text, opts) {
  const out = text.split('');
  const comments = [];
  const literals = [];
  const blank = (from, to) => {
    for (let i = from; i < to; i++) if (out[i] !== '\n') out[i] = ' ';
  };
  const unescape = (s) => s.replace(/\\([\s\S])/g, '$1');
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    const c2 = text[i + 1];
    if (c === '/' && c2 === '/') {
      let j = text.indexOf('\n', i);
      if (j < 0) j = text.length;
      comments.push([i, j]);
      blank(i, j);
      i = j;
      continue;
    }
    if (c === '/' && c2 === '*') {
      let j = text.indexOf('*/', i + 2);
      j = j < 0 ? text.length : j + 2;
      comments.push([i, j]);
      blank(i, j);
      i = j;
      continue;
    }
    if (opts.rust && c === 'r' && (c2 === '"' || c2 === '#')) {
      const m = /^r(#*)"/.exec(text.slice(i));
      if (m) {
        const hashes = m[1];
        const close = '"' + hashes;
        const start = i + m[0].length;
        let j = text.indexOf(close, start);
        j = j < 0 ? text.length : j + close.length;
        literals.push({ start: i, end: j, value: text.slice(start, j - close.length) });
        blank(i, j);
        i = j;
        continue;
      }
    }
    if (!opts.rust && c === '/') {
      let p = i - 1;
      while (p >= 0 && /\s/.test(text[p])) p--;
      let prev = p >= 0 ? text[p] : '';
      let regexOk = p < 0 || '([{,;=:!&|?+-*%^~<>'.includes(prev);
      if (!regexOk && /[A-Za-z_$]/.test(prev)) {
        let w = p;
        while (w >= 0 && /[A-Za-z_$0-9]/.test(text[w])) w--;
        regexOk = [
          'return', 'typeof', 'case', 'in', 'of', 'new', 'delete', 'void',
          'instanceof', 'do', 'else', 'yield', 'await',
        ].includes(text.slice(w + 1, p + 1));
      }
      if (regexOk) {
        let j = i + 1;
        let inClass = false;
        let closed = false;
        while (j < text.length) {
          const rc = text[j];
          if (rc === '\\') {
            j += 2;
            continue;
          }
          if (rc === '\n') break;
          if (rc === '[') inClass = true;
          else if (rc === ']') inClass = false;
          else if (rc === '/' && !inClass) {
            closed = true;
            break;
          }
          j++;
        }
        if (closed) {
          blank(i, j + 1);
          i = j + 1;
          continue;
        }
      }
    }
    if (c === '"' || c === '`' || c === "'") {
      if (opts.rust && c === "'") {
        const m = /^'(\\.|[^'\\])'/.exec(text.slice(i));
        if (!m) {
          i++;
          continue;
        }
        blank(i, i + m[0].length);
        i += m[0].length;
        continue;
      }
      let j = i + 1;
      while (j < text.length) {
        if (text[j] === '\\') {
          j += 2;
          continue;
        }
        if (text[j] === c) break;
        j++;
      }
      j = Math.min(j + 1, text.length);
      literals.push({ start: i, end: j, value: unescape(text.slice(i + 1, j - 1)) });
      blank(i, j);
      i = j;
      continue;
    }
    i++;
  }
  return { masked: out.join(''), comments, literals };
}

const beInfo = maskInfo(beRaw, { rust: true });
const be = beInfo.masked;

function matchBrace(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}
function matchParen(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}
const lineAt = (text, index) => text.slice(0, index).split('\n').length;
const toLowerCamel = (s) =>
  s
    .split('_')
    .map((part, i) => (i === 0 ? part : part.charAt(0).toUpperCase() + part.slice(1)))
    .join('');

// --- Rust: struct -> { renameAll, fields, skipped } --------------------------
const structs = new Map();
// rename_all values the wire-key model below actually covers
// (camelCase -> lowerCamel, everything else -> as written). Anything
// else means the model is wrong for that struct and must fail loudly.
const unmodelledRenameAlls = new Set();
{
  const re = /struct\s+([A-Za-z_][A-Za-z_0-9]*)\s*(?:<[^>{}]*>)?\s*\{/g;
  let m;
  while ((m = re.exec(be)) !== null) {
    const name = m[1];
    const brace = be.indexOf('{', m.index);
    const end = matchBrace(be, brace);
    if (end < 0) continue;
    // Attribute block walk-back (masked text; rename_all value from raw).
    let attrStart = m.index;
    for (;;) {
      while (attrStart > 0 && /\s/.test(be[attrStart - 1])) attrStart--;
      if (be.slice(attrStart - 3, attrStart) === 'pub') {
        attrStart -= 3;
        continue;
      }
      if (be[attrStart - 1] === ']') {
        let d = 0;
        let k = attrStart - 1;
        for (; k >= 0; k--) {
          if (be[k] === ']') d++;
          else if (be[k] === '[') {
            d--;
            if (d === 0) break;
          }
        }
        if (k < 1 || be[k - 1] !== '#') break;
        attrStart = k - 1;
        continue;
      }
      break;
    }
    const ren = beRaw.slice(attrStart, m.index).match(/rename_all\s*=\s*"([^"]+)"/);
    const body = be.slice(brace + 1, end);
    const bodyRaw = beRaw.slice(brace + 1, end);
    const fields = [];
    const skipped = [];
    let depth = 0;
    let segStart = 0;
    const pushSegment = (from, to) => {
      const seg = body.slice(from, to).trim();
      const segRaw = bodyRaw.slice(from, to).trim();
      const stripped = seg.replace(/^(?:#\[[^\]]*\]\s*)*/, '');
      const fm = /^(?:pub\s+)?([a-z_][a-z_0-9]*)\s*:/.exec(stripped);
      if (!fm) return;
      if (/#\[serde\([^\]]*skip[^\]]*\)\]/.test(segRaw)) skipped.push(fm[1]);
      else fields.push(fm[1]);
    };
    for (let i = 0; i < body.length; i++) {
      const c = body[i];
      if (c === '{' || c === '(' || c === '[') depth++;
      else if (c === '}' || c === ')' || c === ']') depth--;
      else if (c === ',' && depth === 0) {
        pushSegment(segStart, i);
        segStart = i + 1;
      }
    }
    pushSegment(segStart, body.length);
    const renameAll = ren ? ren[1] : 'none';
    if (renameAll !== 'camelCase' && renameAll !== 'snake_case' && renameAll !== 'none') {
      unmodelledRenameAlls.add(`${name} (rename_all=${renameAll})`);
    }
    structs.set(name, { renameAll, fields, skipped });
  }
}
const wireKey = (st, field) => (st.renameAll === 'camelCase' ? toLowerCamel(field) : field);

// --- Rust: fn -> response type ----------------------------------------------
// fn name -> { line, kind: 'struct'|'vec'|'dynamic'|'other'|'none', type, elem }
const fnReturns = new Map();
{
  const re = /(?:pub\s+)?(?:async\s+)?fn\s+([a-z_0-9]+)\s*\(/g;
  let m;
  while ((m = re.exec(be)) !== null) {
    const name = m[1];
    const open = be.indexOf('(', m.index);
    const close = matchParen(be, open);
    if (close < 0) continue;
    let p = close + 1;
    while (p < be.length && /\s/.test(be[p])) p++;
    if (be.slice(p, p + 2) !== '->') continue;
    p += 2;
    let brace = -1;
    for (let i = p; i < be.length; i++) {
      if (be[i] === '{') {
        brace = i;
        break;
      }
      if (be[i] === ';') break;
    }
    if (brace < 0) continue;
    const typeText = be.slice(p, brace).trim();
    fnReturns.set(name, { line: lineAt(be, m.index), type: typeText });
  }
}
/** Unwrap Option/Box/Arc/Rc once at a time; classify the innermost. */
function classifyReturn(fnName) {
  const rec = fnReturns.get(fnName);
  if (!rec) return { kind: 'none', reason: 'no -> return type found' };
  const m = /^(?:[A-Za-z_][A-Za-z_0-9]*::)*Result\s*</.exec(rec.type);
  if (!m) return { kind: 'other', reason: `return type pattern: ${rec.type.slice(0, 60)}` };
  const lt = rec.type.indexOf('<', m[0].length - 1);
  let depth = 0;
  let inner = '';
  for (let i = lt; i < rec.type.length; i++) {
    const c = rec.type[i];
    if (c === '<') {
      depth++;
      if (depth === 1) continue;
    }
    if (c === '>') {
      depth--;
      if (depth === 0) break;
    }
    if (depth >= 1) inner += c;
  }
  // First top-level comma split of the Result arguments.
  let d = 0;
  let first = inner;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i];
    if (c === '<' || c === '(' || c === '[') d++;
    else if (c === '>' || c === ')' || c === ']') d--;
    else if (c === ',' && d === 0) {
      first = inner.slice(0, i);
      break;
    }
  }
  let t = first.trim();
  for (;;) {
    const wm = /^(?:Option|Box|Arc|Rc|Mutex)\s*</.exec(t);
    if (!wm) break;
    const lt2 = t.indexOf('<');
    let dep = 0;
    let inn = '';
    for (let i = lt2; i < t.length; i++) {
      const c = t[i];
      if (c === '<') {
        dep++;
        if (dep === 1) continue;
      }
      if (c === '>') {
        dep--;
        if (dep === 0) break;
      }
      if (dep >= 1) inn += c;
    }
    t = inn.trim();
  }
  const vm = /^Vec\s*<(.+)>\s*$/.exec(t);
  if (vm) return { kind: 'vec', elem: vm[1].trim() };
  if (/^(?:serde_json::)*Value$/.test(t)) return { kind: 'dynamic', type: t };
  if (/^[A-Za-z_][A-Za-z_0-9]*$/.test(t)) {
    if (structs.has(t)) return { kind: 'struct', name: t };
    const prim = [
      'String', 'bool', 'u8', 'u16', 'u32', 'u64', 'usize', 'i8', 'i16', 'i32', 'i64', 'isize',
      'f32', 'f64', 'char',
    ];
    if (prim.includes(t)) return { kind: 'primitive', type: t };
    return { kind: 'unknown', type: t };
  }
  return { kind: 'other', reason: `resolved type: ${t.slice(0, 60)}` };
}

// --- JS: single-assignment responses -> reads -------------------------------
const METHOD_NAMES = new Set([
  'length', 'map', 'filter', 'find', 'findIndex', 'forEach', 'some', 'every', 'reduce',
  'join', 'split', 'slice', 'substring', 'substr', 'includes', 'indexOf', 'lastIndexOf',
  'startsWith', 'endsWith', 'trim', 'trimStart', 'trimEnd', 'toLowerCase', 'toUpperCase',
  'charAt', 'replace', 'match', 'search', 'concat', 'sort', 'reverse', 'flat', 'flatMap',
  'then', 'catch', 'finally', 'toString', 'valueOf', 'push', 'pop', 'shift', 'unshift',
  'splice', 'toFixed', 'entries', 'keys', 'values', 'size', 'has', 'get', 'set', 'add',
  'toISOString', 'padStart', 'padEnd',
]);

// One pass per loaded module; all state below is per-file on purpose —
// a name reused in another module is a different binding.
function analyzeJs(jsFile, jsRaw) {
  const jsInfo = maskInfo(jsRaw, { rust: false });
  const js = jsInfo.masked;
const candidates = new Map(); // var -> { sites: [{index, line, cmd}], mixed }
const nonAttr = {
  propertyAssignment: [],
};
{
  // Every `await invoke(` occurrence with the literal command name.
  // Both `invoke(...)` (imported function) and `ctx.invoke(...)` (the
  // view-module ctx API) are real IPC calls.
  const invRe = /await\s+(?:[A-Za-z_$][A-Za-z_0-9$]*\.)?invoke\s*\(/g;
  let im;
  while ((im = invRe.exec(js)) !== null) {
    const lit = jsInfo.literals.find((l) => l.start >= im.index + im[0].length);
    if (!lit || js.slice(im.index + im[0].length, lit.start).trim() !== '') continue;
    const cmd = lit.value;
    if (!/^[a-z_0-9]+$/.test(cmd)) continue;
    // Walk back over `VAR = ` right before `await`.
    let p = im.index - 1;
    while (p >= 0 && /\s/.test(js[p])) p--;
    if (js[p] !== '=' || js[p - 1] === '=' || js[p + 1] === '=') continue;
    p--;
    while (p >= 0 && /\s/.test(js[p])) p--;
    let e = p + 1;
    while (p >= 0 && /[A-Za-z_$0-9]/.test(js[p])) p--;
    const target = js.slice(p + 1, e);
    if (!/^[A-Za-z_$][A-Za-z_0-9$]*$/.test(target)) continue;
    const before = js[p];
    if (before === '.') {
      nonAttr.propertyAssignment.push({ cmd, line: lineAt(js, im.index) });
      continue;
    }
    const rec = candidates.get(target) || { sites: [], mixed: false };
    rec.sites.push({ index: im.index, line: lineAt(js, im.index), cmd });
    rec.mixed = new Set(rec.sites.map((s) => s.cmd)).size > 1;
    candidates.set(target, rec);
  }
}

// Enclosing function ranges (`function name(...) { ... }` and
// `const x = (...) => { ... }`). A name reused across functions says
// nothing across scopes: `r` in one handler is not `r` in the next, so
// attribution stays inside the enclosing range.
const fnRanges = [];
{
  const addRange = (bo) => {
    const bc = matchBrace(js, bo);
    if (bc > bo) fnRanges.push({ start: bo, end: bc });
  };
  {
    const re = /function\s+[A-Za-z_$][A-Za-z_0-9$]*\s*\(/g;
    let m;
    while ((m = re.exec(js)) !== null) {
      const o = js.indexOf('(', m.index);
      const c = matchParen(js, o);
      if (c < 0) continue;
      const bo = js.indexOf('{', c);
      if (bo >= 0) addRange(bo);
    }
  }
  {
    const re = /(?:const|let|var)\s+[A-Za-z_$][A-Za-z_0-9$]*\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{/g;
    let m;
    while ((m = re.exec(js)) !== null) addRange(m.index + m[0].length - 1);
  }
}
function rangeFor(idx) {
  let best = null;
  for (const r of fnRanges) {
    if (r.start <= idx && idx < r.end) {
      if (!best || r.end - r.start < best.end - best.start) best = r;
    }
  }
  return best || { start: 0, end: js.length };
}

const findings = [];
const eligible = [];
const unchecked = {
  multi_assignment_vars: [],
  property_assignment_responses: nonAttr.propertyAssignment.map((p) => `${p.cmd}@${jsFile}:${p.line}`),
  vec_returns: [],
  dynamic_returns: [],
  unknown_returns: [],
  primitive_returns: [],
  struct_not_parsed: [],
  method_reads_on_struct_returns: [],
  computed_reads_unchecked: [],
};
for (const [v, rec] of candidates) {
  if (rec.mixed) {
    unchecked.multi_assignment_vars.push(`${v} (mixed commands)`);
    continue;
  }
  const cmd = rec.sites[0].cmd;
  const cls = classifyReturn(cmd);
  for (const site of rec.sites) {
    const range = rangeFor(site.index);
    // Attribution: no other real value may be assigned to the name
    // between this response site and the end of its scope. A `null`/`[]`
    // initializer is fine; an assignment in a sibling function is a
    // different binding.
    let reassigned = false;
    {
      const re = new RegExp('(?<![\\w$.])' + v.replace(/\$/g, '\\$') + '\\s*=(?!=)', 'g');
      let am;
      while ((am = re.exec(js)) !== null) {
        if (am.index <= site.index || am.index >= range.end) continue;
        const rhs = js.slice(am.index + am[0].length, am.index + am[0].length + 24);
        if (/^\s*await\s+invoke/.test(rhs)) continue;
        if (/^\s*(?:null|undefined)\b/.test(rhs) || /^\s*\[\s*\]/.test(rhs) || /^\s*\{\s*\}/.test(rhs)) {
          continue;
        }
        reassigned = true;
        break;
      }
    }
    if (reassigned) {
      unchecked.multi_assignment_vars.push(`${v} @${jsFile}:${site.line} (${cmd}; reassigned in scope)`);
      continue;
    }
    if (cls.kind === 'struct') {
      const st = structs.get(cls.name);
      if (!st) {
        unchecked.struct_not_parsed.push(`${cmd} -> ${cls.name} @${jsFile}:${site.line}`);
        continue;
      }
      eligible.push({
        v,
        cmd,
        file: jsFile,
        line: site.line,
        from: site.index,
        to: range.end,
        st,
        structName: cls.name,
      });
    } else if (cls.kind === 'vec') {
      unchecked.vec_returns.push(`${cmd} -> Vec<${cls.elem}> @${jsFile}:${site.line}`);
    } else if (cls.kind === 'dynamic') {
      unchecked.dynamic_returns.push(`${cmd} @${jsFile}:${site.line}`);
    } else if (cls.kind === 'primitive') {
      unchecked.primitive_returns.push(`${cmd} -> ${cls.type} @${jsFile}:${site.line}`);
    } else {
      unchecked.unknown_returns.push(`${cmd} (${cls.reason || cls.type}) @${jsFile}:${site.line}`);
    }
  }
}

// Reads for an eligible variable inside its attribution window: dotted,
// optional-chained, destructured.
function collectReads(v, from, to) {
  const esc = v.replace(/\$/g, '\\$');
  const reads = new Map(); // key -> line
  const seg = js.slice(from, to);
  const add = (key, idx) => {
    if (!reads.has(key)) reads.set(key, lineAt(js, from + idx));
  };
  {
    const re = new RegExp('(?<![\\w$.])' + esc + '\\s*(?:\\?\\.|\\.)\\s*([A-Za-z_$][A-Za-z_0-9$]*)', 'g');
    let m;
    while ((m = re.exec(seg)) !== null) add(m[1], m.index);
  }
  {
    const re = new RegExp('const\\s*\\{([^}]*)\\}\\s*=\\s*(?<![\\w$.])' + esc + '\\b', 'g');
    let m;
    while ((m = re.exec(seg)) !== null) {
      for (const part of m[1].split(',')) {
        const key = part.split(':')[0].trim();
        if (/^[A-Za-z_$][A-Za-z_0-9$]*$/.test(key)) add(key, m.index);
      }
    }
  }
  return reads;
}

for (const el of eligible) {
  const reads = collectReads(el.v, el.from, el.to);
  const expected = new Set(el.st.fields.map((f) => wireKey(el.st, f)));
  const expectedList = [...expected].sort();
  const methodHits = [];
  if (verbose) {
    console.log(
      `  ${el.file}:${el.v} = await invoke('${el.cmd}') -> ${el.structName} ` +
        `rename_all=${el.st.renameAll}\n    keys:  [${expectedList.join(', ')}]\n` +
        `    reads: [${[...reads.keys()].join(', ')}]`
    );
  }
  for (const [key, line] of reads) {
    if (METHOD_NAMES.has(key)) {
      methodHits.push(`${key}@${line}`);
      continue;
    }
    if (!expected.has(key)) {
      findings.push(
        `t1: ${jsFile}:${line} reads ${el.v}.${key}, but '${el.cmd}' returns ${el.structName} ` +
          `(rename_all=${el.st.renameAll}) with keys [${expectedList.join(', ')}]`
      );
    }
  }
  if (methodHits.length) {
    unchecked.method_reads_on_struct_returns.push(
      `${jsFile}: ${el.cmd}: ${methodHits.join(', ')}`
    );
  }
}
  // Template-literal blind spot count (reads inside `` `...` `` are masked).
  const templateCount = (jsRaw.match(/`/g) || []).length;
  return { findings, eligible, unchecked, templateCount };
}

const findings = [];
if (unmodelledRenameAlls.size) {
  findings.push(
    'structs use rename_all values outside {camelCase, snake_case, none} — the wire-key ' +
      'model would be wrong for them: ' + [...unmodelledRenameAlls].join(', ')
  );
}
const eligible = [];
const unchecked = {
  multi_assignment_vars: [],
  property_assignment_responses: [],
  vec_returns: [],
  dynamic_returns: [],
  unknown_returns: [],
  primitive_returns: [],
  struct_not_parsed: [],
  method_reads_on_struct_returns: [],
  computed_reads_unchecked: [],
};
let templateCount = 0;
for (const { file, raw } of jsSources) {
  const r = analyzeJs(file, raw);
  findings.push(...r.findings);
  eligible.push(...r.eligible);
  templateCount += r.templateCount;
  for (const k of Object.keys(unchecked)) unchecked[k].push(...r.unchecked[k]);
}

const t1ok = findings.length === 0;
const summary = {
  structs_parsed: structs.size,
  fns_with_return_types: fnReturns.size,
  response_struct_checks: eligible.length,
  fields_checked: eligible.reduce((n, el) => n + el.st.fields.length, 0),
  unchecked_counts: Object.fromEntries(Object.entries(unchecked).map(([k, v]) => [k, v.length])),
  unchecked,
  template_literal_backticks: templateCount,
};
if (!summary.response_struct_checks && !findings.length) {
  findings.push('t1: no eligible single-assignment struct responses found — harness lost its target');
}
console.log(
  JSON.stringify({
    ui_modules: jsSources.map((s) => s.file),
    ui_dir_unscanned: unscannedUiJs,
    structs_parsed: summary.structs_parsed,
    fns_with_return_types: summary.fns_with_return_types,
    response_struct_checks: summary.response_struct_checks,
    unchecked_counts: summary.unchecked_counts,
    template_literal_backticks: summary.template_literal_backticks,
  })
);
if (verbose) {
  console.log(JSON.stringify({ unchecked: summary.unchecked }, null, 1));
}
console.log(JSON.stringify([['t1-response-field-reads-match-struct-keys', t1ok]]));
if (findings.length) {
  console.error('HARNESS-FAIL ipc response contract');
  for (const f of findings) console.error('  ' + f);
  process.exit(1);
}
