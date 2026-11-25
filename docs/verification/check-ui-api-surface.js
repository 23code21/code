// A UI add-on publishes a contract: `installX(ctx) -> { install, onView, ... }`.
// Nothing in this directory asked whether the host ever CALLS those names.
//
// The Rust side has `module-surface-check.js` for `pub mod`, and
// `unwired-commands.js` for IPC commands. Both are about reachability of a
// THING. This is about the members of a published object, and it is where a
// documented behaviour quietly stops happening: `routeCommandResult` carries a
// doc comment saying a `command-result` belongs to the Changes panel, and the
// listener in ide.js never asks.
//
// Three levels, and the difference matters - a gate that demanded a host call
// for every name would push the modules to shrink their api, which is the
// wrong direction:
//
//   finding  published, and called from NOWHERE          -> the behaviour never runs
//   note     published, called only inside its own file  -> harmless, but listed
//   ok       called by the host
//
// A second, independent check: a comment in the module that QUOTES the host
// call (`if (state.films) state.films.onView(name)`) while no such call exists
// in the host is a claim that rots. That is `claim-check.js`'s subject - a doc
// comment naming a consumer that does not exist - applied to the UI, where it
// was unowned.
const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps/desktop/ui');

// ---- comment removal that preserves line numbers ---------------------------
// A finding is cited as `file:line`. The 92-line drift between a raw split and
// a collapsed-block-comment strip is not repeated here; the length is asserted.
//
// Two arrays come out of one pass:
//   code - comments removed, string contents KEPT. For reading.
//   bare - comments removed AND string/regex contents blanked to spaces.
//          Every structural question is asked of THIS one: a brace inside
//          `'}'` must not close a block, and a call written inside a string
//          must not count as a call. Both were live bugs: the planted case
//          `notice("state.eng.ghostInString(e.payload)")` satisfied the host
//          lookup, because only comments were being removed.
function stripAligned(src) {
  const code = [];
  const bare = [];
  let mode = 'code', cls = false, tpl = 0;
  const rx = (p) => { const t = p.replace(/\s+$/, ''); return !t || !/[)\]\w$'"`]/.test(t[t.length - 1]); };
  const push = (lineCode, lineBare) => { code.push(lineCode); bare.push(lineBare); };
  for (const line of src.split(/\r?\n/)) {
    let s = '', b = '', i = 0;
    const add = (ch, isData) => { s += ch; b += isData ? ' ' : ch; };
    while (i < line.length) {
      const c = line[i];
      if (mode === 'block') { if (c === '*' && line[i + 1] === '/') { mode = 'code'; i += 2; continue; } i++; continue; }
      if (mode === 'regex') {
        if (c === '\\') { add(c + (line[i + 1] || ''), true); i += 2; continue; }
        if (c === '[') cls = true; else if (c === ']') cls = false;
        else if (c === '/' && !cls) { mode = 'code'; add(c, false); i++; continue; }
        add(c, true); i++; continue;
      }
      if (mode === 'sq' || mode === 'dq') {
        if (c === '\\') { add(c + (line[i + 1] || ''), true); i += 2; continue; }
        if ((mode === 'sq' && c === "'") || (mode === 'dq' && c === '"')) { mode = 'code'; add(c, false); i++; continue; }
        add(c, true); i++; continue;
      }
      if (mode === 'tpl') {
        if (c === '\\') { add(c + (line[i + 1] || ''), true); i += 2; continue; }
        if (c === '`' && tpl === 0) { mode = 'code'; add(c, false); i++; continue; }
        if (c === '$' && line[i + 1] === '{') { tpl++; add('${', false); i += 2; continue; }
        if (c === '}' && tpl > 0) { tpl--; add(c, false); i++; continue; }
        add(c, true); i++; continue;
      }
      if (c === '/' && line[i + 1] === '/') break;
      if (c === '/' && line[i + 1] === '*') { mode = 'block'; i += 2; continue; }
      if (c === '/') { if (rx(s)) { mode = 'regex'; cls = false; } add(c, false); i++; continue; }
      if (c === "'") { mode = 'sq'; add(c, false); i++; continue; }
      if (c === '"') { mode = 'dq'; add(c, false); i++; continue; }
      if (c === '`') { mode = 'tpl'; add(c, false); i++; continue; }
      add(c, false); i++;
    }
    push(s, b);
  }
  return { code, bare };
}

/** Line holding the `}` that closes the `{` at (line, col). */
function braceEnd(code, line, col) {
  let d = 0;
  for (let k = line; k < code.length; k++) {
    const from = k === line ? col : 0;
    for (let i = from; i < code[k].length; i++) {
      const c = code[k][i];
      if (c === '{') d++;
      else if (c === '}') { d--; if (d === 0) return k; }
    }
  }
  return code.length - 1;
}

/** Split on commas that are not inside (), [], {} or a string. */
function splitTopLevel(s) {
  const out = [];
  let depth = 0, start = 0, mode = 'code';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (mode !== 'code') {
      if (c === '\\') { i++; continue; }
      if ((mode === 'sq' && c === "'") || (mode === 'dq' && c === '"') || (mode === 'tpl' && c === '`')) mode = 'code';
      continue;
    }
    if (c === "'" || c === '"' || c === '`') { mode = c === '`' ? 'tpl' : c === "'" ? 'sq' : 'dq'; continue; }
    if ('([{'.indexOf(c) !== -1) depth++;
    else if (')]}'.indexOf(c) !== -1) depth--;
    else if (c === ',' && depth === 0) { out.push(s.slice(start, i)); start = i + 1; }
  }
  out.push(s.slice(start));
  return out.map((x) => x.trim()).filter(Boolean);
}

const files = fs.readdirSync(UI).filter((f) => f.endsWith('.js'));
const raw = {};
const code = {};
const bare = {};
for (const f of files) {
  raw[f] = fs.readFileSync(path.join(UI, f), 'utf8');
  const lex = stripAligned(raw[f]);
  code[f] = lex.code;
  bare[f] = lex.bare;
  if (lex.code.length !== raw[f].split(/\r?\n/).length) {
    console.error(f + ': comment removal moved a line - the findings below would be unsound');
    process.exit(2);
  }
}

// ---- the published contract -------------------------------------------------
const contracts = [];   // { file, form, line, names: [...] }

for (const f of files) {
  // Structural questions are asked of `bare`: a brace inside `'}'` must not
  // close the literal, and a member name inside a string must not be counted.
  const c = bare[f];
  // form 1: `const api = { ... }`
  for (let i = 0; i < c.length; i++) {
    if (!/^\s*(?:const|let|var)\s+api\s*=\s*\{/.test(c[i])) continue;
    const end = braceEnd(c, i, c[i].indexOf('{'));
    const body = c.slice(i, end + 1).join('\n');
    const inner = body.slice(body.indexOf('{') + 1, body.lastIndexOf('}'));
    contracts.push({
      file: f, form: 'api', line: i + 1, end: end + 1,
      names: splitTopLevel(inner).map(memberName).filter(Boolean),
    });
  }
  // form 2: `return { ... }` directly inside an exported installer
  for (let i = 0; i < c.length; i++) {
    const m = /^\s*export\s+function\s+(install\w*)\s*\(/.exec(c[i]);
    if (!m) continue;
    const fnEnd = braceEnd(c, i, c[i].indexOf('{'));
    let d = 0;
    for (let k = i; k <= fnEnd; k++) {
      const before = d;
      for (const ch of c[k]) { if (ch === '{') d++; else if (ch === '}') d--; }
      // `before === 1` means this line sits directly in the installer's body,
      // not inside a nested helper - which is what separates a contract from
      // `newTab()`'s `return { id, title, ... }` in ide.js.
      if (before !== 1 || !/^\s*return\s*\{/.test(c[k])) continue;
      const col = c[k].indexOf('{', c[k].indexOf('return'));
      const litEnd = braceEnd(c, k, col);
      const body = c.slice(k, litEnd + 1).join('\n');
      const inner = body.slice(body.indexOf('{') + 1, body.lastIndexOf('}'));
      contracts.push({
        file: f, form: 'return in ' + m[1], line: k + 1, end: litEnd + 1,
        names: splitTopLevel(inner).map(memberName).filter(Boolean),
      });
      break;
    }
  }
}

function memberName(part) {
  if (/^\s*\.\.\./.test(part)) return null;                       // spread
  const m = /^\s*(?:async\s+|get\s+|set\s+)?([A-Za-z_$][\w$]*)\s*(?:\(|:|,|$)/.exec(part);
  return m ? m[1] : null;
}

if (!contracts.length) {
  console.log('kein UI-Modul veroeffentlicht einen Vertrag - dieser Gate hat nichts zu pruefen');
  process.exit(2);
}

// ---- the handle the host stored this module under -------------------------
// A host call is `state.<slot>.<name>(`, where `<slot>` is the state key the
// host assigned the INSTALLER's return value to. Matching any `.install(`
// anywhere is how the first version of this file gave three different modules
// the same three call sites: `state.eng.onView` was read as a caller of the
// studios launcher's `onView`, which the host does not call. The claim has to
// be about the handle this module is actually reachable through - otherwise the
// gate reports green because SOMEONE calls something with that name.
const slotOf = new Map();
const installerOf = new Map();
// installer -> module, for EVERY module. Deriving it from the contract shape
// missed `const api = {...}` modules: their installer returns `build(ctx)`,
// not a literal, so two of the three modules got no handle at all and every
// one of their names was reported as an orphan - eight findings, six of them
// the check's own blindness.
for (const g of files) {
  for (const l of bare[g]) {
    const m = /^\s*export\s+function\s+(install\w*)\s*\(/.exec(l);
    if (m) installerOf.set(m[1], g);
  }
}
for (const g of files) {
  bare[g].forEach((l, i) => {
    const m = /^\s*(?:const\s+)?(?:state|ctx\.state|[\w.$]+)\.(\w+)\s*=\s*(install\w*)\s*\(/.exec(l);
    if (!m) return;
    const owner = installerOf.get(m[2]);
    if (owner) slotOf.set(owner, { slot: m[1], host: g, line: i + 1 });
  });
}

// ---- callers ---------------------------------------------------------------
const inContract = (file, line) => contracts.some((k) => k.file === file && line >= k.line && line <= k.end);

const published = [];
for (const k of contracts) {
  const where = slotOf.get(k.file);
  for (const name of k.names) {
    const host = [];
    const internal = [];
    const defLine = bare[k.file].findIndex((l) => new RegExp('^\\s*(?:async\\s+)?function\\s+' + name + '\\s*\\(').test(l));
    if (where) {
      const re = new RegExp('\\.\\s*' + where.slot + '\\s*\\.\\s*' + name + '\\s*\\(');
      for (const g of files) {
        if (g === k.file) continue;
        bare[g].forEach((l, i) => { if (re.test(l)) host.push(g + ':' + (i + 1)); });
      }
    }
    bare[k.file].forEach((l, i) => {
      const ln = i + 1;
      if (i === defLine) return;
      if (inContract(k.file, ln)) return;
      if (new RegExp('^\\s*(?:const|let|var)\\s+' + name + '\\s*=').test(l)) return;
      if (new RegExp('\\b' + name + '\\s*\\(').test(l)) internal.push(ln);
    });
    published.push({ file: k.file, form: k.form, line: k.line, name, host, internal, slot: where });
  }
}

const findings = published.filter((p) => !p.host.length && !p.internal.length);
const notes = published.filter((p) => !p.host.length && p.internal.length);

// ---- claims: a comment quoting the host call that does not exist -----------
// `if (state.films) state.films.onView(name)` written in a comment is a claim
// about the host. The check has to be for the PATH that was quoted, not for
// the bare name: the first version looked for `.onView(` anywhere and found
// `state.eng.onView`, which is a different module's method - so the one
// comment in this tree that quotes host code the host does not have went
// unreported.
//
// Backticks are required, which narrows this to code the comment chose to
// quote. A comment naming a method in prose is not checked, and that limit is
// stated rather than papered over.
const claimRe = /`([^`\n]+)`/g;
const pathRe = /\b((?:[A-Za-z_$][\w$]*\.){1,5}[A-Za-z_$][\w$]*)\s*\(/g;
const claims = [];
for (const k of contracts) {
  raw[k.file].split(/\r?\n/).forEach((t, i) => {
    if (!/^\s*(\/\/|\*|\/\*)/.test(t)) return;
    let m;
    claimRe.lastIndex = 0;
    while ((m = claimRe.exec(t)) !== null) {
      let p;
      pathRe.lastIndex = 0;
      while ((p = pathRe.exec(m[1])) !== null) {
        const dotted = p[1];
        // A bare `foo.bar(` inside the comment is a claim only about the
        // receiver it names; `state.films.onView` is checkable, `bar(` is not.
        const re = new RegExp('(?:^|[^\\w$.])' + dotted.replace(/\./g, '\\.') + '\\s*\\(');
        const exists = files.some((f) => f !== k.file && bare[f].some((l) => re.test(l)));
        if (!exists) {
          claims.push({ file: k.file, line: i + 1, snippet: m[1].trim(), path: dotted });
        }
      }
    }
  });
}

console.log('UI-Module mit Veroeffentlichung: ' + contracts.length
  + '  ·  veroeffentlichte Namen: ' + published.length);
console.log('');
for (const p of published) {
  const via = p.slot ? ('ueber ' + p.slot.slot + ' (' + p.slot.host + ':' + p.slot.line + ')') : 'Griff nicht gefunden';
  const how = p.host.length ? ('Host: ' + p.host.slice(0, 3).join(' '))
    : (p.internal.length ? ('nur intern: L' + p.internal.join(', L')) : 'KEIN AUFRUF');
  console.log('  ' + (p.file + ':' + p.line).padEnd(32) + p.name.padEnd(21)
    + how.padEnd(30) + via);
}
console.log('');
for (const n of notes) {
  console.log('HINWEIS  ' + n.file + ':' + n.line + '  ' + n.name
    + ' wird nur intern aufgerufen - der Host nutzt es nicht (harmlos, aber publiziert)');
}
for (const f of findings) {
  console.log('BEFUND   ' + f.file + ':' + f.line + '  ' + f.name
    + ' wird veroeffentlicht und nie aufgerufen - das dokumentierte Verhalten laeuft nie');
}
for (const c of claims) {
  console.log('ANSPRUCH ' + c.file + ':' + c.line + '  der Kommentar nennt `' + c.snippet
    + '` - im Host gibt es keinen Aufruf von ' + c.path + '(');
}

// ---- selftest --------------------------------------------------------------
if (process.argv.includes('--selftest')) {
  let bad = 0;
  const ok = (n, c, why) => {
    console.log((c ? 'PASS  ' : 'FAIL  ') + n + (c || !why ? '' : '  [' + why + ']'));
    if (!c) bad++;
  };
  ok('the scan found the published contracts', contracts.length > 0, 'contracts=' + contracts.length);
  ok('and found the known orphan', findings.some((f) => f.name === 'routeCommandResult'),
    'findings: ' + findings.map((f) => f.name).join(', '));
  ok('and it is not produced by a comment or a string',
    findings.every((f) => !/\/\/|\/\*/.test(raw[f.file].split(/\r?\n/)[f.line - 1] || '')),
    'a finding whose own line is a comment');
  console.log('\n' + (3 - bad) + '/3 passed');
  process.exit(bad === 0 ? 0 : 1);
}

if (findings.length || claims.length) {
  console.log('\nFAIL - ' + findings.length + ' veroeffentlichte Namen ohne Aufrufer, '
    + claims.length + ' Kommentar-Ansprueche ohne Deckung.');
  process.exit(1);
}
console.log('\nOK - jede veroeffentlichte Name wird auch benutzt.');
