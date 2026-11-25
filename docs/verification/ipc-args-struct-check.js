// IPC `args`-struct contract (tauri 2.x) for the loaded UI modules
// (ide.js + ide-engineering.js, which ide.js imports) <-> main.rs.
//
// COMPANION to `ipc-arg-case-check.js`, which covers top-level command
// parameters only and deliberately skips `args` payloads. Those follow
// a DIFFERENT contract and are covered here:
//
//   invoke('cmd', { args: { ... } })
//     -> Rust `async fn cmd(state: State<..>, args: SomeType)`
//     -> keys are the fields of `SomeType` AFTER its own
//        `#[serde(rename_all = "...")]` transform (snake_case when the
//        struct has no attribute). Tauri does not touch struct fields.
//
// Why this matters: `SendMessageArgs`, `TreeArgs`, `FileReadArgs`,
// `PtySpawnArgs`, `ConsentArgs`, `ApprovalRespondArgs`,
// `ConfirmExecArgs`, `CheckoutArgs`, `ConfirmArgs` and the
// connector/rights structs all carry
// `#[serde(rename_all = "camelCase")]` today, so their args are
// camelCase (`chatId`, `reviewId`, ...); a struct WITHOUT the attribute
// is snake_case. One wrong casing reads plausibly in review, and —
// because serde IGNORES unknown fields (no `deny_unknown_fields`) — a
// wrong casing usually does NOT raise InvalidArgs: the field simply
// falls back to its `#[serde(default)]`. That is how a per-tab
// `chat_id` key silently became a focused-tab misroute instead of a
// loud error.
//
// Tests:
//   t1 — every depth-1 key of every `args` object, plus the keys of
//        nested OBJECT LITERALS (e.g. `resources: { ... }`) matched
//        against the nested struct's own contract;
//   t2 — `workspace_rights` OUT json keys must equal the
//        `workspace_rights_set` IN struct's keys: the one object the
//        UI round-trips verbatim. A mismatch here silently reset the
//        four resource limits to their defaults once already.
// Variable values cannot be checked statically — documented limit.
//
// Implementation note: both sources are lexically masked first
// (comments + string/char literals replaced by spaces, indices kept), so
// brace matching and key scanning cannot be fooled by a quote or a
// comment. No regex-only guessing.
//
// UNVERIFIED as a runtime claim: this is a static source contract
// check. Run separately:
//   node docs/verification/ipc-args-struct-check.js
// Options: `--verbose` prints every checked invocation (command,
// struct, rename_all, keys, expected); two positional paths override
// the JS / Rust sources, which is how the harness itself is
// negative-tested against a deliberately broken copy.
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

/** Replace comment and string/char-literal contents with spaces. */
function mask(text, opts) {
  const out = text.split('');
  const blank = (from, to) => {
    for (let i = from; i < to; i++) if (out[i] !== '\n') out[i] = ' ';
  };
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    const c2 = text[i + 1];
    if (c === '/' && c2 === '/') {
      let j = text.indexOf('\n', i);
      if (j < 0) j = text.length;
      blank(i, j);
      i = j;
      continue;
    }
    if (c === '/' && c2 === '*') {
      let j = text.indexOf('*/', i + 2);
      j = j < 0 ? text.length : j + 2;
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
        blank(i, j);
        i = j;
        continue;
      }
    }
    if (!opts.rust && c === '/') {
      // Regex literal vs division: the previous meaningful character
      // decides. Without this, a quote INSIDE a regex (e.g.
      // `/```[\s\S]*?```/`) desyncs the masker and blanks the rest of
      // the file, silently hiding every later call from the scan.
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
    if (c === '"' || c === '`' || (c === "'" && opts.rust === false) || c === "'") {
      if (opts.rust && c === "'") {
        // Rust: only a real char literal is masked; a lifetime (`'a`) is not.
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
      blank(i, j);
      i = j;
      continue;
    }
    i++;
  }
  return out.join('');
}

const be = mask(beRaw, { rust: true });

/** Index of the brace closing the one at `open` (masked text). */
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

const toLowerCamel = (s) =>
  s
    .split('_')
    .map((part, i) => (i === 0 ? part : part.charAt(0).toUpperCase() + part.slice(1)))
    .join('');

/** The wire key a field actually carries, per the struct's own contract. */
const emitKey = (st, field) => (st.renameAll === 'camelCase' ? toLowerCamel(field) : field);

// --- Rust: struct -> { renameAll, fields } ---------------------------------
const structs = new Map();
// rename_all values the key model below (camelCase -> lowerCamel,
// everything else -> as written) actually covers. Anything else means
// the model is wrong for that struct and must fail loudly, not skip.
const unmodelledRenameAlls = new Set();
{
  const re = /struct\s+([A-Za-z_][A-Za-z_0-9]*)\s*(?:<[^>{}]*>)?\s*\{/g;
  let m;
  while ((m = re.exec(be)) !== null) {
    const name = m[1];
    const brace = be.indexOf('{', m.index);
    const end = matchBrace(be, brace);
    if (end < 0) continue;
    // Attribute block: walk back over whitespace, `pub`, `pub(..)` and
    // `#[...]` groups. The walk runs on the MASKED text (doc comments
    // read as blanks), but the attribute text itself comes from `beRaw`:
    // masking blanks the string in `rename_all = "camelCase"`, which is
    // exactly the value we need.
    let attrStart = m.index;
    for (;;) {
      while (attrStart > 0 && /\s/.test(be[attrStart - 1])) attrStart--;
      if (be.slice(attrStart - 3, attrStart) === 'pub') {
        attrStart -= 3;
        continue;
      }
      if (be[attrStart - 1] === ')') {
        let d = 0;
        let k = attrStart - 1;
        for (; k >= 0; k--) {
          if (be[k] === ')') d++;
          else if (be[k] === '(') {
            d--;
            if (d === 0) break;
          }
        }
        if (k >= 3 && be.slice(k - 3, k) === 'pub') {
          attrStart = k - 3;
          continue;
        }
        break;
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
    const fields = [];
    const fieldTypes = [];
    let depth = 0;
    let segStart = 0;
    const pushSegment = (from, to) => {
      // Drop attribute prefixes (`#[serde(default)]`) before the name.
      const seg = body
        .slice(from, to)
        .trim()
        .replace(/^(?:#\[[^\]]*\]\s*)*/, '');
      const fm = /^(?:pub\s+)?([a-z_][a-z_0-9]*)\s*:/.exec(seg);
      if (fm) {
        fields.push(fm[1]);
        // First type token after the colon, unwrapping the common
        // single-parameter containers (`Option<..>`, `Vec<..>`, ...).
        // A wrapper that is not in this list (e.g. `HashMap<..>`)
        // yields a non-struct type name and the nested check skips —
        // safe by design, never a false positive.
        const tm = /^\s*(?:(?:Option|Vec|Box|Arc|HashMap|BTreeMap)\s*<\s*)*([A-Za-z_][A-Za-z_0-9]*)/.exec(
          seg.slice(fm[0].length)
        );
        fieldTypes.push(tm ? tm[1] : null);
      }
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
    structs.set(name, { renameAll, fields, fieldTypes });
  }
}

// --- Rust: command -> args struct name -------------------------------------
const commandArgsStruct = new Map();
{
  const re = /async fn ([a-z_0-9]+)\s*\(/g;
  let m;
  while ((m = re.exec(be)) !== null) {
    const open = be.indexOf('(', m.index);
    const end = matchParen(be, open);
    if (end < 0) continue;
    const am = /args\s*:\s*([A-Za-z_][A-Za-z_0-9]*)/.exec(be.slice(open + 1, end));
    if (am) commandArgsStruct.set(m[1], am[1]);
  }
}

// --- JS: invoke calls with an `args` object --------------------------------
/**
 * Depth-1 entries after `{`, `,` or start. Each entry is
 * `{ key, obj }`: `obj` is the same structure for a nested object
 * LITERAL value (`resources: { ... }`), `null` for any other value
 * (variable, call, array, primitive) and for shorthand properties.
 * Nested values of any other shape are skipped with their own
 * nesting, so ternary/string/`: ` content can never be mistaken for
 * a key (strings are masked to spaces upstream).
 */
function argsEntries(body) {
  const entries = [];
  let i = 0;
  let depth = 0;
  let expectKey = true;
  while (i < body.length) {
    const c = body[i];
    if (c === '{' || c === '[' || c === '(') {
      depth++;
      i++;
      continue;
    }
    if (c === '}' || c === ']' || c === ')') {
      depth--;
      i++;
      continue;
    }
    if (depth === 0 && c === ',') {
      expectKey = true;
      i++;
      continue;
    }
    if (depth !== 0 || !expectKey) {
      i++;
      continue;
    }
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    const km = /^([A-Za-z_$][A-Za-z_0-9$]*)\s*:(?!:)/.exec(body.slice(i));
    if (km) {
      const key = km[1];
      let j = i + km[0].length;
      // Nested object literal? Parse it recursively.
      let v = j;
      while (v < body.length && /\s/.test(body[v])) v++;
      let obj = null;
      if (body[v] === '{') {
        const ve = matchBrace(body, v);
        if (ve > v) obj = argsEntries(body.slice(v + 1, ve));
      }
      // Skip the value expression with its own nesting.
      let d = 0;
      for (; j < body.length; j++) {
        const vc = body[j];
        if (vc === '{' || vc === '[' || vc === '(') d++;
        else if (vc === '}' || vc === ']' || vc === ')') {
          if (d === 0) break;
          d--;
        } else if (vc === ',' && d === 0) break;
      }
      entries.push({ key, obj });
      i = j;
      expectKey = false;
      continue;
    }
    const sm = /^([A-Za-z_$][A-Za-z_0-9$]*)\s*(?=[,}]|$)/.exec(body.slice(i));
    if (sm) {
      entries.push({ key: sm[1], obj: null });
      i += sm[0].length;
      expectKey = false;
      continue;
    }
    i++;
  }
  return entries;
}

const argsInvocations = [];
let invokeObjectsSeen = 0;
let invokeObjectsLost = 0;
const maskLosses = [];
for (const src of jsSources) {
  // The command name lives inside a string literal, which `mask` blanks —
  // so the outer match runs on the raw source. Masking preserves indices
  // and length, so every slice/brace lookup below uses the masked copy.
  const jsRaw = src.raw;
  const js = mask(jsRaw, { rust: false });
  let seen = 0;
  let lost = 0;
  const re = /invoke\(\s*'([a-z_0-9]+)'\s*,\s*\{/g;
  let m;
  while ((m = re.exec(jsRaw)) !== null) {
    seen++;
    const cmd = m[1];
    const payloadOpen = js.indexOf('{', m.index + m[0].length - 1);
    const payloadEnd = payloadOpen < 0 ? -1 : matchBrace(js, payloadOpen);
    if (payloadOpen < 0 || payloadEnd < 0) {
      lost++;
      continue;
    }
    const payload = js.slice(payloadOpen + 1, payloadEnd);
    const am = /^\s*args\s*:/.exec(payload);
    if (!am) continue;
    const argsOpen = js.indexOf('{', payloadOpen + am.index + am[0].length - 1);
    const argsEnd = argsOpen >= 0 && argsOpen <= payloadEnd ? matchBrace(js, argsOpen) : -1;
    if (argsOpen < 0 || argsEnd < 0) {
      lost++;
      continue;
    }
    argsInvocations.push({
      cmd,
      file: src.file,
      line: js.slice(0, m.index).split('\n').length,
      entries: argsEntries(js.slice(argsOpen + 1, argsEnd)),
    });
  }
  invokeObjectsSeen += seen;
  invokeObjectsLost += lost;
  if (lost > 0) maskLosses.push(`${src.file}: ${lost} of ${seen}`);
}

// --- checks -----------------------------------------------------------------
const findings = [];
if (unmodelledRenameAlls.size) {
  findings.push(
    'structs use rename_all values outside {camelCase, snake_case, none} — the key model ' +
      'would be wrong for them: ' + [...unmodelledRenameAlls].join(', ')
  );
}
if (invokeObjectsLost > 0) {
  findings.push(
    `${invokeObjectsLost} of ${invokeObjectsSeen} invoke-with-object calls could not be ` +
      `brace-matched in the masked source (${maskLosses.join('; ')}) — the masker is out of ` +
      `sync, the scan below is incomplete`
  );
}

/** Recursive key check; `where` names the path for the finding text. */
function checkEntries(entries, structName, where) {
  const st = structs.get(structName);
  if (!st) return;
  const expected = st.fields.map((f) => emitKey(st, f));
  for (const e of entries) {
    const fi = st.fields.findIndex((f) => emitKey(st, f) === e.key);
    if (fi < 0) {
      findings.push(
        `${where} sends '${e.key}', but ${structName} (rename_all=${st.renameAll}) ` +
          `accepts [${expected.join(', ')}]`
      );
      continue;
    }
    if (e.obj) {
      const t = st.fieldTypes[fi];
      if (t && structs.has(t)) checkEntries(e.obj, t, `${where}.${e.key}`);
    }
  }
}

for (const inv of argsInvocations) {
  const structName = commandArgsStruct.get(inv.cmd);
  if (!structName) {
    findings.push(`${inv.file}:${inv.cmd}:${inv.line} sends { args } but the command has no args struct`);
    continue;
  }
  const st = structs.get(structName);
  if (!st) {
    findings.push(`${inv.file}:${inv.cmd}:${inv.line} args struct ${structName} was not parsed`);
    continue;
  }
  if (verbose) {
    const expected = st.fields.map((f) => emitKey(st, f));
    const shape = (es) => es.map((e) => (e.obj ? e.key + '{' + shape(e.obj) + '}' : e.key)).join(', ');
    console.log(
      `  ${inv.file}:${inv.cmd}:${inv.line}  ${structName} rename_all=${st.renameAll}\n` +
        `    sends:    [${shape(inv.entries)}]\n` +
        `    expected: [${expected.join(', ')}]`
    );
  }
  checkEntries(inv.entries, structName, `${inv.file}:${inv.cmd}:${inv.line}`);
}

// t2 — round-trip shape: `workspace_rights` OUT keys == the
// `workspace_rights_set` IN struct keys. The UI reads the OUT object and
// sends the same shape back; if the two drift, serde's unknown-field
// tolerance turns the difference into `#[serde(default)]` zeros with no
// error (exactly how the four resource limits were once reset).
let rightsOutKeys = [];
let rightsInKeys = null;
{
  const fnStart = beRaw.indexOf('async fn workspace_rights_json');
  if (fnStart >= 0) {
    const nextCmd = beRaw.indexOf('#[tauri::command]', fnStart + 100);
    const body = beRaw.slice(fnStart, nextCmd > 0 ? nextCmd : fnStart + 8000);
    rightsOutKeys = [...new Set([...body.matchAll(/"(max_[a-z_0-9]+)"\s*:/g)].map((m) => m[1]))].sort();
  }
  const setStruct = commandArgsStruct.get('workspace_rights_set');
  const setSt = setStruct ? structs.get(setStruct) : null;
  if (setSt) {
    const fi = setSt.fields.indexOf('resources');
    const t = fi >= 0 ? setSt.fieldTypes[fi] : null;
    const rst = t ? structs.get(t) : null;
    if (rst) rightsInKeys = rst.fields.map((f) => emitKey(rst, f)).sort();
  }
  const outOk = rightsOutKeys.length > 0;
  const inOk = Array.isArray(rightsInKeys) && rightsInKeys.length > 0;
  if (!outOk) findings.push('t2: workspace_rights OUT resource keys not found/parsed');
  else if (!inOk) findings.push('t2: workspace_rights_set IN resources struct not resolved');
  else if (rightsOutKeys.join(',') !== rightsInKeys.join(',')) {
    findings.push(
      `t2: workspace_rights OUT keys [${rightsOutKeys.join(', ')}] != ` +
        `workspace_rights_set IN keys [${rightsInKeys.join(', ')}] — the UI round-trips this ` +
        `object; a mismatch silently resets fields`
    );
  }
}

const t1ok = findings.filter((f) => !f.startsWith('t2:')).length === 0;
const t2ok = findings.filter((f) => f.startsWith('t2:')).length === 0;
const out = [
  ['t1-args-keys-match-struct-contract', t1ok],
  ['t2-rights-out-keys-match-in-struct', t2ok],
];
console.log(
  JSON.stringify({
    ui_modules: jsSources.map((s) => s.file),
    ui_dir_unscanned: unscannedUiJs,
    rust_structs_parsed: structs.size,
    commands_with_args_struct: commandArgsStruct.size,
    invoke_objects_seen: invokeObjectsSeen,
    invoke_objects_lost_to_mask: invokeObjectsLost,
    args_payload_invocations: argsInvocations.length,
    rights_out_keys: rightsOutKeys,
    rights_in_keys: rightsInKeys,
  })
);
console.log(JSON.stringify(out));
if (findings.length) {
  console.error('HARNESS-FAIL ipc args struct contract');
  for (const f of findings) console.error('  ' + f);
  process.exit(1);
}
