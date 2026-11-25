// `ide.js` consumes a return value it did not consume before this morning:
//
//     if (state.eng && state.eng.routeCommandResult(r)) return;
//     addSystem(r.ok ? String(r.output || '') : 'error: ' + String(r.output || ''));
//
// and the add-on's own doc comment says the return value is load-bearing. If
// one exit path stops returning a boolean, the host's `if` is falsy, it writes
// the same diff into the transcript as well, and the answer appears twice. No
// gate in this directory watches a return contract - `check-ui-api-surface.js`
// watches that a name is CALLED, not what it RETURNS.
//
// Narrow on purpose. Reading every boolean context would report `Number.isFinite`,
// `.trim()` and `.has()` - 57 sites, none of them a contract. The subjects are
// the add-on handles the host stores, and only calls on THOSE whose result is
// read. Today that is exactly one, which is not a reason to leave it unchecked:
// it is the reason the claim is new and unowned.
//
// The rule: every exit path of a consumed function returns an explicit boolean,
// and the body does not fall off its end. A bare `return;` returns undefined,
// which is falsy, which is the exact shape of the failure.
const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps/desktop/ui');

function stripAligned(src) {
  const code = [];
  const bare = [];
  let mode = 'code', cls = false, tpl = 0;
  const rx = (p) => { const t = p.replace(/\s+$/, ''); return !t || !/[)\]\w$'"`]/.test(t[t.length - 1]); };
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
    code.push(s);
    bare.push(b);
  }
  return { code, bare };
}

const files = fs.readdirSync(UI).filter((f) => f.endsWith('.js'));
const raw = {}, code = {}, bare = {};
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

// ---- add-on handles --------------------------------------------------------
const installerOf = new Map();
for (const g of files) {
  for (const l of bare[g]) {
    const m = /^\s*export\s+function\s+(install\w*)\s*\(/.exec(l);
    if (m) installerOf.set(m[1], g);
  }
}
const handleOf = new Map();   // "state.eng" -> module file
for (const g of files) {
  bare[g].forEach((l, i) => {
    const m = /^\s*(?:const\s+)?(state|ctx\.state)\.(\w+)\s*=\s*(install\w*)\s*\(/.exec(l);
    if (!m) return;
    const owner = installerOf.get(m[3]);
    if (owner) handleOf.set(m[1] + '.' + m[2], { module: owner, host: g, line: i + 1 });
  });
}

// ---- where the host reads such a return value ------------------------------
const CONSUMED = /^\s*(?:if|while)\s*\(\s*(?:!?\s*(?:[\w.$]+\s*&&\s*)?|!\s*[\w.$]+\s*&&)\s*!?\s*([\w.]+)\.(\w+)\s*\(/;
const sites = [];
for (const g of files) {
  bare[g].forEach((l, i) => {
    const m = CONSUMED.exec(l);
    if (!m) return;
    const handle = m[1];
    if (!handleOf.has(handle)) return;
    sites.push({ host: g, line: i + 1, handle, name: m[2], module: handleOf.get(handle).module, text: l.trim().slice(0, 88) });
  });
}

// ---- the function behind it ------------------------------------------------
const findings = [];
const notes = [];

for (const s of sites) {
  const lines = bare[s.module];
  const at = lines.findIndex((l) => new RegExp('^\\s*(?:async\\s+)?function\\s+' + s.name + '\\s*\\(').test(l));
  if (at === -1) {
    findings.push({ ...s, why: 'keine Funktionsdefinition fuer ' + s.name + ' in ' + s.module });
    continue;
  }
  // The body, depth-tracked. Only a `return` that belongs to THIS function
  // counts - one that sits inside a nested arrow does not.
  //
  // Two shapes were missed by the first version, which only looked at lines
  // STARTING with `return`:
  //
  //   if (!b) return false;            <- the return does not start the line
  //   if (!r.ok) { b.append(...); return true; }
  //
  // so the function appeared to have a single exit path, and every planted
  // defect in `if (...) return ...;` form sailed through. A nested arrow on the
  // same line is cut off at its `=>`, so `return items.map(x => x.y)` is still
  // the outer return, while `items.map(x => { return x; })` contributes
  // nothing.
  let d = 0, end = at;
  const returns = [];
  let lastOwn = null;
  for (let k = at; k < lines.length; k++) {
    const before = d;
    for (const ch of lines[k]) { if (ch === '{') d++; else if (ch === '}') d--; }
    const t = lines[k].trim();
    const own = (before === 1 || (k === at && /\{\s*$/.test(lines[k])));
    if (own) {
      let scan = lines[k];
      const cut = scan.search(/=>|\bfunction\b/);
      const head = cut === -1 ? scan : scan.slice(0, cut);
      const rm = /\breturn\b([^;]*)/g;
      let mm;
      while ((mm = rm.exec(head)) !== null) {
        returns.push({
          line: k + 1,
          arg: String(mm[1] || '').replace(/\s*;?\s*$/, '').trim(),
          text: 'return' + (String(mm[1] || '').trim() ? ' ' + String(mm[1]).trim() : ''),
        });
      }
      const terminates = /\breturn\b|\bthrow\b/.test(t);
      if (t !== '' && t !== '}' && !/^\s*\}?\s*else\b/.test(t)) {
        lastOwn = { text: t, terminates };
      }
    }
    if (k > at && d <= 0) { end = k; break; }
  }

  if (!returns.length) {
    findings.push({ ...s, why: s.name + '() gibt nichts zurueck, der Host liest aber einen booleschen Wert' });
    continue;
  }
  for (const r of returns) {
    if (r.arg === 'true' || r.arg === 'false') continue;
    findings.push({
      ...s,
      why: r.text + ';  (L' + r.line + ') - undefined bzw. kein Boolean, der Host schreibt dann zusaetzlich ins Transkript',
    });
  }
  // Falling off the end returns undefined, which is falsy, which is exactly
  // the failure. It is a finding, not a note - a note here would have let the
  // tree go green with a live double-write behind it. `throw` is the other
  // legitimate way never to fall off.
  if (lastOwn && !lastOwn.terminates) {
    findings.push({
      ...s,
      why: s.name + '() laeuft ohne return heraus (letzte Anweisung: `'
        + lastOwn.text + '`) - der Host liest undefined und schreibt zusaetzlich ins Transkript',
    });
  }
}

console.log('Add-on-Griffe: ' + handleOf.size + '  ·  boolesch gelesene Aufrufe darauf: ' + sites.length);
for (const s of sites) {
  console.log('  ' + s.host + ':' + s.line + '  ' + s.handle + '.' + s.name + '()  ->  ' + s.module);
  console.log('      ' + s.text);
}
console.log('');
for (const n of notes) console.log('HINWEIS  ' + n.module + '  ' + n.name + ': ' + n.why);
for (const f of findings) console.log('BEFUND   ' + f.module + '  ' + f.name + '(): ' + f.why);

if (process.argv.includes('--selftest')) {
  let bad = 0;
  const ok = (n, c, why) => {
    console.log((c ? 'PASS  ' : 'FAIL  ') + n + (c || !why ? '' : '  [' + why + ']'));
    if (!c) bad++;
  };
  ok('the scan found the add-on handles', handleOf.size > 0, 'handles=' + handleOf.size);
  ok('and the consumed call on one of them', sites.length > 0, 'sites=' + sites.length);
  ok('and every consumed function returns an explicit boolean',
    findings.length === 0, findings.map((f) => f.name + ': ' + f.why).join(' | '));
  console.log('\n' + (3 - bad) + '/3 passed');
  process.exit(bad === 0 ? 0 : 1);
}

if (findings.length) {
  console.log('\nFAIL - ' + findings.length + ' Rueckgabewert-Versprechen ohne Deckung.');
  process.exit(1);
}
console.log('\nOK - jeder boolesch gelesene Add-on-Rueckgabewert ist auf jedem Pfad ein Boolean.');
// One spelling throughout, deliberately: the count line above and this line
// disagreed once ("boelesch" against "boolesch"), and `prove-return-contract.js`
// then asserted against a word the gate never writes - four of its seven cases
// reported NOT PROVEN while printing the very line they were matching. The proof
// now captures the NUMBER; this note is here so the typo does not come back.
