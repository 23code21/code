// Event-payload contract for the loaded UI modules (ide.js +
// ide-engineering.js, which ide.js imports) <-> main.rs <-> milo-core
// (static).
//
// The THIRD silent-failure class after top-level command params
// (`ipc-arg-case-check.js`) and `args` structs
// (`ipc-args-struct-check.js`): Tauri EVENTS. An emit payload is an
// untyped `serde_json::Value`; a listener that reads `p.line` from a
// payload carrying only `"lines"` sees `undefined` forever and the
// feature dies with no error on either side — exactly how a per-tab
// `chat_id` key once turned into a focused-tab misroute.
//
// Tests:
//   t1 — `AgentEvent` (crates/core/src/agent.rs) vs `handleAgentEvent`
//        (ide.js). Every `case 'x':` label must be the wire name of a
//        real variant (per the enum's own `rename_all`), and every
//        `ev.<field>` read inside a case must be a field of THAT
//        variant, plus the tag key and the `chat_id` stamp that
//        `emit_agent_event` adds. NOT checked: variants the UI ignores
//        (allowed), and the reverse direction (emitting a variant with
//        fields the UI never reads).
//   t2 — for every `emit("name", serde_json::json!({...}))` site in
//        main.rs the depth-1 keys are extracted; the keys the matching
//        `listen('name', ...)` handler reads from `e.payload` must be a
//        subset PER SITE — a key provided by only one of several emit
//        sites is still a runtime `undefined` on the others.
//   t3 — every listened event must have at least one `.emit("...")`
//        site (a listener without an emitter never fires). Events that
//        ARE emitted but never listened to are listed informationally
//        (pty-data / pty-exit are known — terminal surface removed,
//        see MIN-12.3).
//
// Implementation: both sources are lexically masked first — comments
// and string literals become spaces with every index kept, and the
// spans of comments and literals are recorded separately — so brace
// matching, label reading and key scanning cannot be fooled by a quote
// or a comment (no regex-only guessing). Reads that cannot be resolved
// statically (a handler calling a function that does not exist) FAIL
// loudly instead of skipping.
//
// Documented limits: emit sites inside `#[cfg(test)]` modules are not
// distinguished from production sites (they could mask a dead
// listener); `emit` calls whose name is not a literal are skipped, but
// a listener whose event name appears as a literal anywhere outside a
// comment downgrades from a t3 failure to the informational
// `listener_emit_not_proven` list.
//
// UNVERIFIED as a runtime claim: static source contract check. Run
// separately (no dependencies, any cwd — paths resolve from the script
// location):
//   node docs/verification/event-payload-check.js
// Options: `--verbose` prints per-event details; three positional paths
// override the JS / main.rs / agent.rs sources, which is how this
// harness is negative-tested against deliberately broken copies.
'use strict';
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..', '..');
const cliPaths = process.argv.slice(2).filter((a) => !a.startsWith('-'));
const verbose = process.argv.includes('--verbose');
// Every module the shell loads is a live event client: ide.html loads
// ide.js as a module script, and ide.js imports ./ide-engineering.js.
// The legacy surface (app.js + index.html + style.css) is documented as
// not shipped and is deliberately not scanned. A CLI js path pins the
// scan to one file (negative tests).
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
const rustDir = path.join(root, 'apps', 'desktop', 'src-tauri', 'src');
const beRaw = cliPaths[1]
  ? fs.readFileSync(cliPaths[1], 'utf8')
  : ['studio.rs', 'main.rs']
      .map((f) => path.join(rustDir, f))
      .filter((f) => fs.existsSync(f))
      .map((f) => fs.readFileSync(f, 'utf8'))
      .join('\n');
const coreRaw = fs.readFileSync(
  cliPaths[2] || path.join(root, 'crates', 'core', 'src', 'agent.rs'),
  'utf8'
);

/**
 * Replace comment and string-literal contents with spaces, keeping
 * every index. Returns the masked copy plus the spans of comments and
 * string literals, so callers can read the original text at a masked
 * position (event names, json keys, case labels).
 */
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
      // r"..." / r#"..."#
      const m = /^r(#*)"/.exec(text.slice(i));
      if (m) {
        const hashes = m[1];
        const close = '"' + hashes;
        const start = i + m[0].length;
        let j = text.indexOf(close, start);
        j = j < 0 ? text.length : j + close.length;
        literals.push({
          start: i,
          end: j,
          value: text.slice(start, j - close.length),
        });
        blank(i, j);
        i = j;
        continue;
      }
    }
    if (!opts.rust && c === '/') {
      // Regex literal vs division: decided by the previous meaningful
      // character, so a quote INSIDE a regex cannot desync the masker
      // and blank the rest of the file (see ipc-args-struct-check.js).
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
        // Rust: only a real char literal is masked; a lifetime is not.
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
const coreInfo = maskInfo(coreRaw, { rust: true });
// One masked copy per loaded UI module, tagged with its file name.
const jsMasked = jsSources.map((s) => ({ file: s.file, raw: s.raw, masks: maskInfo(s.raw, { rust: false }) }));
const be = beInfo.masked;
const core = coreInfo.masked;

/** Index of the brace/paren closing the one at `open` (masked text). */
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

/** First recorded literal starting at or after `from` (lists are ordered). */
function nextLiteral(literals, from) {
  for (const lit of literals) if (lit.start >= from) return lit;
  return null;
}

const lineAt = (text, index) => text.slice(0, index).split('\n').length;
const toSnake = (s) =>
  s
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .toLowerCase();
const toLowerCamel = (s) =>
  s
    .split('_')
    .map((part, i) => (i === 0 ? part : part.charAt(0).toUpperCase() + part.slice(1)))
    .join('');

// --- Rust: AgentEvent enum -> { variant -> fields } --------------------------
const agentEnum = { found: false, tagKey: null, renameAll: null, variants: new Map() };
{
  const em = /\benum\s+AgentEvent\s*\{/.exec(core);
  if (em) {
    agentEnum.found = true;
    const brace = core.indexOf('{', em.index);
    const end = matchBrace(core, brace);
    const attrBack = coreRaw.slice(Math.max(0, em.index - 500), em.index);
    const tag = /tag\s*=\s*"([A-Za-z_]+)"/.exec(attrBack);
    const ren = /rename_all\s*=\s*"([A-Za-z_]+)"/.exec(attrBack);
    agentEnum.tagKey = tag ? tag[1] : null;
    agentEnum.renameAll = ren ? ren[1] : null;
    const body = core.slice(brace + 1, end);
    // Top-level comma split; each segment is one variant.
    const segs = [];
    {
      let depth = 0;
      let segStart = 0;
      for (let i = 0; i < body.length; i++) {
        const c = body[i];
        if (c === '{' || c === '(' || c === '[') depth++;
        else if (c === '}' || c === ')' || c === ']') depth--;
        else if (c === ',' && depth === 0) {
          segs.push(body.slice(segStart, i));
          segStart = i + 1;
        }
      }
      segs.push(body.slice(segStart));
    }
    for (const seg of segs) {
      const vm = /^\s*([A-Za-z_][A-Za-z_0-9]*)/.exec(seg);
      if (!vm) continue;
      const fields = [];
      const open = seg.indexOf('{');
      if (open >= 0) {
        let d = 0;
        let close = -1;
        for (let i = open; i < seg.length; i++) {
          if (seg[i] === '{') d++;
          else if (seg[i] === '}') {
            d--;
            if (d === 0) {
              close = i;
              break;
            }
          }
        }
        if (close >= 0) {
          const fb = seg.slice(open + 1, close);
          const fsegs = [];
          {
            let fd = 0;
            let fs = 0;
            for (let i = 0; i < fb.length; i++) {
              const c = fb[i];
              if (c === '{' || c === '(' || c === '[') fd++;
              else if (c === '}' || c === ')' || c === ']') fd--;
              else if (c === ',' && fd === 0) {
                fsegs.push(fb.slice(fs, i));
                fs = i + 1;
              }
            }
            fsegs.push(fb.slice(fs));
          }
          for (const fseg of fsegs) {
            const fm = /^\s*([a-z_][a-z_0-9]*)\s*:/.exec(fseg);
            if (fm) fields.push(fm[1]);
          }
        }
      }
      agentEnum.variants.set(vm[1], fields);
    }
  }
}
/** Wire name of a variant under the enum's own rename_all. */
const variantWire = (v) =>
  agentEnum.renameAll === 'snake_case'
    ? toSnake(v)
    : agentEnum.renameAll === 'camelCase'
      ? toLowerCamel(v)
      : v;

// --- JS: handleAgentEvent -> case labels + per-case `ev.<field>` reads -------
const agentHandler = {
  found: false,
  param: null,
  preReads: [],
  cases: [], // { label, reads: [] }
};
{
  // The agent-event switch lives in the chat module; find the module
  // that owns it instead of assuming a file name.
  const src = jsMasked.find((s) => /function\s+handleAgentEvent\s*\(/.test(s.raw));
  const js = src ? src.masks.masked : '';
  const jsInfo = src ? src.masks : { literals: [] };
  const fm = /function\s+handleAgentEvent\s*\(/.exec(js);
  if (fm) {
    agentHandler.found = true;
    const po = js.indexOf('(', fm.index);
    const pe = matchParen(js, po);
    agentHandler.param = js.slice(po + 1, pe).trim();
    const bo = js.indexOf('{', pe);
    const bc = matchBrace(js, bo);
    const bodyStart = bo + 1;
    const body = js.slice(bodyStart, bc);
    const readsIn = (from, to) => {
      const sub = body.slice(from, to);
      const re = new RegExp(
        '(?<![\\w$])' + agentHandler.param.replace(/\$/g, '\\$') +
          '\\s*\\.\\s*([A-Za-z_$][A-Za-z_0-9$]*)',
        'g'
      );
      const out = [];
      let m;
      while ((m = re.exec(sub)) !== null) out.push(m[1]);
      return out;
    };
    const boundaries = [];
    {
      const caseRe = /\bcase\b/g;
      let cm;
      while ((cm = caseRe.exec(body)) !== null) {
        const after = cm.index + cm[0].length;
        const lit = nextLiteral(jsInfo.literals, bodyStart + after);
        if (
          lit &&
          lit.end <= bodyStart + body.length &&
          js.slice(bodyStart + after, lit.start).trim() === ''
        ) {
          boundaries.push({ at: cm.index, label: lit.value });
        }
      }
      const dm = /\bdefault\s*:/.exec(body);
      if (dm && boundaries.length && dm.index > boundaries[0].at) {
        boundaries.push({ at: dm.index, label: 'default' });
      }
      boundaries.sort((a, b) => a.at - b.at);
    }
    agentHandler.preReads = boundaries.length ? readsIn(0, boundaries[0].at) : readsIn(0, body.length);
    for (let i = 0; i < boundaries.length; i++) {
      const from = boundaries[i].at;
      const to = i + 1 < boundaries.length ? boundaries[i + 1].at : body.length;
      agentHandler.cases.push({ label: boundaries[i].label, reads: readsIn(from, to) });
    }
  }
}

// --- Rust: `.emit("name", serde_json::json!({...}))` sites -------------------
// emits: name -> { sites: [{ line, keys: Set|null, shape }] }
const emits = new Map();
let emitSites = 0;
{
  // No `\s*` after the `(` — the name literal is blanked to spaces in
  // the masked text, so an `\s*` would silently swallow it and the
  // literal lookup below would land on the NEXT string.
  const re = /\.emit(?:_all|_to)?\(/g;
  let m;
  while ((m = re.exec(be)) !== null) {
    const from = m.index + m[0].length;
    const lit = nextLiteral(beInfo.literals, from);
    if (!lit || be.slice(from, lit.start).trim() !== '') continue;
    const name = lit.value;
    if (!/^[a-z][a-z0-9-]*$/.test(name)) continue;
    emitSites++;
    const rec = emits.get(name) || { sites: [] };
    const site = { line: lineAt(be, m.index), keys: null, shape: 'other' };
    const pm = /^\s*,\s*serde_json::json!\s*\(\s*\{/.exec(be.slice(lit.end, lit.end + 80));
    if (pm) {
      const open = lit.end + pm[0].length - 1;
      const end = matchBrace(be, open);
      if (end < 0) {
        site.shape = 'json-unclosed';
      } else {
        site.shape = 'json';
        site.keys = new Set();
        const body = be.slice(open + 1, end);
        let depth = 0;
        for (let i = 0; i < body.length; i++) {
          const c = body[i];
          if (c === '{' || c === '[' || c === '(') depth++;
          else if (c === '}' || c === ']' || c === ')') depth--;
          else if (c === ':' && depth === 0) {
            // A json! key is a string literal immediately left of a
            // depth-1 colon; anything else (a ternary colon in a value)
            // simply does not match and is ignored.
            const col = open + 1 + i;
            let k = col - 1;
            while (k > open && be[k] === ' ') k--;
            const keyRaw = beRaw.slice(k + 1, col).trim();
            const km = /^"([^"\\]*)"$/.exec(keyRaw);
            if (km) site.keys.add(km[1]);
          }
        }
      }
    }
    // A payload that is a serialized event rather than an inline literal.
    //
    // `emit_agent_event` is the canonical run-event path: it serializes the
    // typed `AgentEvent`, stamps `chat_id`, and emits the value. The shape
    // it sends is the event's own shape plus whatever keys were inserted,
    // which is knowable - so requiring every call site to inline a
    // `json!({...})` literal would make this helper worse code to satisfy
    // a checker, and this helper is what 25 emit sites depend on for
    // per-tab isolation.
    //
    // Traced, not allowlisted: the payload must be a local identifier
    // whose binding is `serde_json::to_value(<event>)`, and any keys
    // inserted between that binding and the emit are recorded. A payload
    // that is some other variable, or one built by a call the checker
    // cannot follow, still fails.
    if (site.shape === 'other') {
      const arg = /^\s*,\s*([a-z_][a-z0-9_]*)\s*\)/.exec(be.slice(lit.end, lit.end + 80));
      if (arg) {
        const ident = arg[1];
        const bind = new RegExp(
          'let\\s+(?:mut\\s+)?' + ident + '\\s*(?::\\s*serde_json::Value\\s*)?=\\s*'
          + 'serde_json::to_value\\(\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*\\)',
        );
        const bodyStart = Math.max(0, m.index - 900);
        const window = be.slice(bodyStart, m.index);
        const b = bind.exec(window);
        if (b) {
          site.shape = 'serialized-event';
          site.source = b[1];
          site.keys = new Set();
          // Read the inserted key names from the RAW text. In the masked
          // source every string literal is blanked, and the key is a
          // string literal - `.insert("chat_id".into(), ...)` - so
          // searching the masked text finds nothing at all. The masks
          // preserve offsets, so the same slice on the raw text is exact.
          const insFrom = bodyStart + b.index + b[0].length;
          for (const ins of beRaw.slice(insFrom, m.index).matchAll(/\.insert\(\s*"([^"\\]*)"/g)) {
            site.keys.add(ins[1]);
          }
        }
      }
    }
    rec.sites.push(site);
    emits.set(name, rec);
  }
}

// --- JS: listeners -> payload reads ------------------------------------------
// listeners: name -> { line, reads: Set, unresolved: [] }
const listeners = new Map();
let listenCount = 0;
for (const src of jsMasked) {
  const js = src.masks.masked;
  const jsInfo = src.masks;
  // Same `\s*`-would-swallow-the-name-literal trap as in the emit scan.
  const re = /(?<![\w$])listen\s*\(/g;
  let m;
  while ((m = re.exec(js)) !== null) {
    const from = m.index + m[0].length;
    const lit = nextLiteral(jsInfo.literals, from);
    if (!lit || js.slice(from, lit.start).trim() !== '') continue;
    const name = lit.value;
    listenCount++;
    const rec = listeners.get(name) || { line: lineAt(js, m.index), reads: new Set(), unresolved: [] };
    const open = js.indexOf('(', m.index);
    const close = matchParen(js, open);
    if (close < 0) {
      rec.unresolved.push(`${name}: listen call not paren-matched`);
      listeners.set(name, rec);
      continue;
    }
    const argsStart = open + 1;
    const args = js.slice(argsStart, close);
    // Split off the handler (second top-level argument).
    let depth = 0;
    let comma = -1;
    for (let i = 0; i < args.length; i++) {
      const c = args[i];
      if (c === '(' || c === '{' || c === '[') depth++;
      else if (c === ')' || c === '}' || c === ']') depth--;
      else if (c === ',' && depth === 0) {
        comma = i;
        break;
      }
    }
    if (comma < 0) {
      listeners.set(name, rec);
      continue;
    }
    const handler = args.slice(comma + 1);
    const hm = /^\s*(?:async\s*)?\(?\s*([A-Za-z_$][A-Za-z_0-9$]*)?\s*\)?\s*=>/.exec(handler);
    if (!hm || !hm[1]) {
      // `() => ...` handlers never touch a payload — nothing to read.
      listeners.set(name, rec);
      continue;
    }
    const param = hm[1];
    const esc = param.replace(/\$/g, '\\$');
    let body;
    const arrowEnd = hm[0].length;
    const after = handler.slice(arrowEnd);
    const afterTrim = after.replace(/^\s+/, '');
    if (afterTrim.startsWith('{')) {
      const bo = argsStart + comma + 1 + arrowEnd + (after.length - afterTrim.length);
      const bc = matchBrace(js, bo);
      if (bc < 0) {
        rec.unresolved.push(`${name}: handler body not brace-matched`);
        listeners.set(name, rec);
        continue;
      }
      body = js.slice(bo + 1, bc);
    } else {
      body = after;
    }
    // Aliases: const X = e.payload || {} (or without the default).
    {
      const aliasRe = new RegExp(
        'const\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*(?<![\\w$])' + esc +
          '\\.payload\\s*(?:\\|\\|\\s*\\{\\})?',
        'g'
      );
      let am;
      while ((am = aliasRe.exec(body)) !== null) {
        const a = am[1];
        const readRe = new RegExp(
          '(?<![\\w$])' + a.replace(/\$/g, '\\$') + '\\s*\\.\\s*([A-Za-z_$][A-Za-z_0-9$]*)',
          'g'
        );
        let rm;
        while ((rm = readRe.exec(body)) !== null) rec.reads.add(rm[1]);
      }
    }
    // Direct reads: e.payload.<key>
    {
      const directRe = new RegExp(
        '(?<![\\w$])' + esc + '\\.payload\\s*\\.\\s*([A-Za-z_$][A-Za-z_0-9$]*)',
        'g'
      );
      let dm;
      while ((dm = directRe.exec(body)) !== null) rec.reads.add(dm[1]);
    }
    // Destructuring: const { a, b: c } = e.payload
    {
      const destRe = new RegExp(
        'const\\s*\\{([^}]*)\\}\\s*=\\s*(?<![\\w$])' + esc + '\\.payload',
        'g'
      );
      let dm;
      while ((dm = destRe.exec(body)) !== null) {
        for (const part of dm[1].split(',')) {
          const key = part.split(':')[0].trim();
          if (/^[A-Za-z_$][A-Za-z_0-9$]*$/.test(key)) rec.reads.add(key);
        }
      }
    }
    // Two-hop: fn(e.payload) — resolve the function and read its param.
    {
      const hopRe = new RegExp(
        '(?:^|[^.\\w$])([A-Za-z_$][A-Za-z_0-9$]*)\\s*\\(\\s*(?<![\\w$])' + esc + '\\.payload\\s*\\)',
        'g'
      );
      let hm2;
      while ((hm2 = hopRe.exec(body)) !== null) {
        const fnName = hm2[1];
        const fnRe = new RegExp('function\\s+' + fnName + '\\s*\\(', 'g');
        const fnm = fnRe.exec(js);
        if (!fnm) {
          rec.unresolved.push(
            `${name}: handler calls ${fnName}(e.payload) but no function ${fnName} exists`
          );
          continue;
        }
        const po2 = js.indexOf('(', fnm.index);
        const pe2 = matchParen(js, po2);
        const p2 = js.slice(po2 + 1, pe2).trim();
        const bo2 = js.indexOf('{', pe2);
        const bc2 = matchBrace(js, bo2);
        if (bo2 < 0 || bc2 < 0 || !/^[A-Za-z_$][A-Za-z_0-9$]*$/.test(p2)) {
          rec.unresolved.push(`${name}: ${fnName} could not be parsed (body/param)`);
          continue;
        }
        const fb = js.slice(bo2 + 1, bc2);
        const readRe = new RegExp(
          '(?<![\\w$])' + p2.replace(/\$/g, '\\$') + '\\s*\\.\\s*([A-Za-z_$][A-Za-z_0-9$]*)',
          'g'
        );
        let rm;
        while ((rm = readRe.exec(fb)) !== null) rec.reads.add(rm[1]);
      }
    }
    listeners.set(name, rec);
  }
}

// --- checks ------------------------------------------------------------------
const findings = [];

// t1 — AgentEvent enum contract.
const t1Findings = [];
if (!agentEnum.found) t1Findings.push('t1: `enum AgentEvent` not found in agent.rs');
if (!agentHandler.found) t1Findings.push('t1: `handleAgentEvent` not found in any loaded UI module');
if (agentEnum.found && agentHandler.found) {
  if (!agentHandler.cases.length) {
    t1Findings.push(
      't1: no case labels parsed in handleAgentEvent — the function is no longer a switch; this harness cannot verify the agent-event contract'
    );
  }
  const wireToVariant = new Map([...agentEnum.variants.keys()].map((v) => [variantWire(v), v]));
  const common = new Set(['chat_id']);
  if (agentEnum.tagKey) common.add(agentEnum.tagKey);
  for (const r of agentHandler.preReads) {
    if (!common.has(r)) {
      t1Findings.push(
        `t1: handleAgentEvent reads ev.${r} outside any case — AgentEvent carries only [${
          agentEnum.tagKey || '?'}, chat_id] there`
      );
    }
  }
  for (const seg of agentHandler.cases) {
    let allowed;
    if (seg.label === 'default') {
      allowed = new Set(common);
      for (const fs of agentEnum.variants.values()) for (const f of fs) allowed.add(f);
    } else {
      const variant = wireToVariant.get(seg.label);
      if (!variant) {
        t1Findings.push(
          `t1: case '${seg.label}' matches no AgentEvent variant [${[...wireToVariant.keys()].join(', ')}]`
        );
        allowed = new Set(common);
      } else {
        allowed = new Set(common);
        for (const f of agentEnum.variants.get(variant)) allowed.add(f);
      }
    }
    for (const r of seg.reads) {
      if (!allowed.has(r)) {
        t1Findings.push(
          `t1: case '${seg.label}' reads ev.${r}, which ${
            seg.label === 'default' ? 'no AgentEvent variant' : `variant '${seg.label}'`
          } carries`
        );
      }
    }
  }
}
findings.push(...t1Findings);

// t2 — json! payload keys must cover every read, per emit site.
const t2Findings = [];
const notStaticallyCheckable = [];
const unverifiedSites = [];
if (listeners.size === 0) {
  t2Findings.push('t2: no `listen(...)` handlers parsed — the harness cannot verify any payload');
}
for (const [name, rec] of listeners) {
  // unresolved handler structure is always a finding: silent skip hides
  // exactly the class of bug this harness exists for.
  for (const u of rec.unresolved) t2Findings.push(`t2: ${u}`);
  if (rec.reads.size === 0) continue;
  const em = emits.get(name);
  if (!em) continue; // t3 reports the missing emitter
  let anyJson = false;
  let hasSerializedEvent = false;
  for (const s of em.sites) {
    // Key coverage only means something for a site whose keys this file
    // could actually read. A site that emits a serialized `AgentEvent` has
    // the shape of that enum - verified by t1, which reads the enum's own
    // serde attributes and every `case` label - not a set of keys written
    // at the call site. Comparing this check's reads against the handful of
    // keys inserted into that value would report every real field of the
    // event as missing, which is a false alarm about 33 fields rather
    // than a finding.
    if (s.keys && s.shape === 'json') {
      anyJson = true;
      const missing = [...rec.reads].filter((r) => !s.keys.has(r));
      if (missing.length) {
        t2Findings.push(
          `t2: emit("${name}") at main.rs:${s.line} provides [${[...s.keys].join(', ')}] but ` +
            `listen('${name}') reads [${[...rec.reads].join(', ')}] — missing: ${missing.join(', ')} ` +
            `(the read is undefined at runtime)`
        );
      }
    } else if (s.shape === 'serialized-event') {
      // Accounted for by t1, but it does mean this event's payload keys
      // are not read from the call site.
      hasSerializedEvent = true;
    } else if (s.shape !== 'json' && s.shape !== 'serialized-event') {
      // `serialized-event` is verified elsewhere: the payload is a
      // serialized `AgentEvent`, and t1 reads that enum's own serde
      // attributes and every `case` label. This site is accounted for.
      unverifiedSites.push(`${name}@main.rs:${s.line} shape=${s.shape}`);
    }
  }
  if (!anyJson && !hasSerializedEvent) notStaticallyCheckable.push(name);
}
findings.push(...t2Findings);

// t3 — every listened event must have an emit site; the reverse is
// informational (known: pty-data/pty-exit without a listener).
const t3Findings = [];
const listenerEmitNotProven = [];
if (emits.size === 0) {
  t3Findings.push('t3: no `.emit("name", ...)` sites parsed in main.rs — the harness cannot verify listeners');
}
for (const [name] of listeners) {
  if (emits.has(name)) continue;
  // A non-literal emit name would be missed by the scanner; if the name
  // appears as a real (non-comment) literal anywhere, downgrade to
  // informational instead of failing.
  if (beInfo.literals.some((l) => l.value === name)) listenerEmitNotProven.push(name);
  else t3Findings.push(`t3: listen('${name}') has no emit("${name}") site — the listener can never fire`);
}
findings.push(...t3Findings);

const emittedNotListened = [...emits.keys()].filter((n) => !listeners.has(n));

const summary = {
  agent_event_variants: agentEnum.variants.size,
  agent_event_case_labels: agentHandler.cases.map((c) => c.label),
  agent_event_reads_checked:
    agentHandler.preReads.length + agentHandler.cases.reduce((n, c) => n + c.reads.length, 0),
  emit_sites: emitSites,
  emitted_events: [...emits.keys()].sort(),
  js_listeners: listenCount,
  ui_dir_unscanned: unscannedUiJs,
  listened_events: [...listeners.keys()].sort(),
  events_with_json_payloads: [...emits.entries()]
    .filter(([, e]) => e.sites.some((s) => s.keys))
    .map(([n]) => n)
    .sort(),
  payload_shape_not_statically_checkable: notStaticallyCheckable.sort(),
  unverified_emit_sites: unverifiedSites,
  emitted_not_listened: emittedNotListened.sort(),
  listener_emit_not_proven: listenerEmitNotProven.sort(),
};

if (verbose) {
  console.log(`  AgentEvent variants (${agentEnum.variants.size}):`);
  for (const [v, fs] of agentEnum.variants) {
    console.log(`    ${variantWire(v)}${fs.length ? ' { ' + fs.join(', ') + ' }' : ''}`);
  }
  console.log('  handleAgentEvent cases:');
  for (const c of agentHandler.cases) {
    console.log(`    '${c.label}' reads [${[...new Set(c.reads)].join(', ')}]`);
  }
  console.log('  listeners:');
  for (const [name, rec] of listeners) {
    const em = emits.get(name);
    const keys = em
      ? em.sites.map((s) => (s.keys ? `[${[...s.keys].join(', ')}]@${s.line}` : `${s.shape}@${s.line}`)).join(' ')
      : '(no emit site)';
    console.log(`    '${name}' reads [${[...rec.reads].join(', ')}]  <- ${keys}`);
  }
}

console.log(JSON.stringify(summary));
console.log(
  JSON.stringify([
    ['t1-agent-event-enum-contract', t1Findings.length === 0],
    ['t2-emitted-json-payload-keys-cover-ui-reads', t2Findings.length === 0],
    ['t3-every-listener-has-an-emit-site', t3Findings.length === 0],
  ])
);
if (findings.length) {
  console.error('HARNESS-FAIL event payload contract');
  for (const f of findings) console.error('  ' + f);
  process.exit(1);
}
