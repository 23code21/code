// The host hands each add-on its LIVE state object:
//
//     state.eng = installEngineeringViews({ VIEWS, state, els, invoke, ... });
//
// and the add-on reads through it (`ctx.state.view`, `ctx.state.chatId`).
// That only works while two rules hold, and neither has an owner:
//
//   SNAPSHOT  an add-on that destructures `const { view } = ctx.state` freezes
//             the value at install time - every later read is the state as it
//             was when the module loaded, which looks like nothing at all and
//             is a routing decision made from a ghost.
//   BACKDOOR  an add-on that writes `ctx.state.x = ...` (or mutates a Map the
//             host keeps in its state) undoes an invariant the host maintains
//             behind the host's back. The per-chat PTY handles exist as
//             `ptyFor`/`setPty`/`dropPty` precisely so this write is not
//             needed.
//
// And one rule that ties the two sides together: a module which reads
// `ctx.state` must be INSTALLED WITH `state`. If the property is dropped from
// the call, every read inside the add-on throws on `undefined.view` at event
// time - long after the install succeeded and long after any smoke test.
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
const code = {};
const bare = {};
for (const f of files) {
  const lex = stripAligned(fs.readFileSync(path.join(UI, f), 'utf8'));
  code[f] = lex.code;
  bare[f] = lex.bare;
  if (lex.code.length !== fs.readFileSync(path.join(UI, f), 'utf8').split(/\r?\n/).length) {
    console.error(f + ': comment removal moved a line - the findings below would be unsound');
    process.exit(2);
  }
}

const findings = [];
const notes = [];

// ---- 1. the add-on side ----------------------------------------------------
const addons = files.filter((f) => bare[f].some((l) => /^\s*export\s+function\s+install\w*\s*\(/.test(l)));

// Scope matters, and getting it wrong is a false positive. `const { view } =
// ctx.state` INSIDE an event handler is read at call time and is perfectly
// live. The defect is the same line in the FACTORY - `build(ctx)` runs once, so
// a capture there is frozen for the life of the add-on and every later read is
// the state as it was when the module loaded. The first version of this rule
// flagged both, which is the direction that teaches people to ignore a gate.
const FACTORY = new Map();   // module -> the span of its factory body
for (const f of addons) {
  const lines = bare[f];
  let at = -1;
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*(?:export\s+)?function\s+\w+\s*\(\s*ctx\s*\)/.test(lines[i])) { at = i; break; }
  }
  if (at === -1) continue;
  let d = 0, end = at;
  for (let k = at; k < lines.length; k++) {
    for (const ch of lines[k]) { if (ch === '{') d++; else if (ch === '}') d--; }
    if (k > at && d <= 0) { end = k; break; }
  }
  // The factory's own statements run to the first nested function definition,
  // which is where the per-event code begins.
  let nestedFrom = end + 1;
  for (let k = at + 1; k <= end; k++) {
    if (/^\s*(?:async\s+)?function\s+\w+|^\s*(?:const|let)\s+\w+\s*=\s*(?:async\s*)?\(/.test(lines[k])) { nestedFrom = k; break; }
  }
  FACTORY.set(f, { from: at, to: end, nestedFrom });
}

const inFactory = (f, lineIdx) => {
  const r = FACTORY.get(f);
  return !!r && lineIdx >= r.from && lineIdx < r.nestedFrom;
};

const readsState = new Map();

for (const f of addons) {
  const reads = bare[f].filter((l) => /ctx\.state\./.test(l)).length;
  readsState.set(f, reads);

  bare[f].forEach((l, i) => {
    const t = l.trim();
    // Inside the FACTORY every binding that reads ctx.state is a freeze. The
    // first version of this rule only caught `const {…} = ctx.state`, and a
    // plant written as an object literal - `const frozen = { view:
    // ctx.state.view }` - walked straight through: the same defect, a shape the
    // rule had not met. In the factory the scope makes the answer mechanical;
    // everywhere else a local read is a normal thing to do.
    if (inFactory(f, i) && /\bctx\.state\b/.test(t) && /\b(?:const|let|var)\b/.test(t)) {
      const isCopy = /(?:Object\.assign|structuredClone)\s*\(\s*\{[^)]*\}\s*,\s*ctx\.state/.test(t)
        || /JSON\.stringify\s*\(\s*ctx\.state/.test(t)
        || /\.\.\.ctx\.state\b/.test(t);
      findings.push({ file: f, line: i + 1, kind: isCopy ? 'KOPIE' : 'SCHNITTBILD', text: t.slice(0, 84),
        why: isCopy
          ? 'in der Fabrik eine Kopie angelegt - jede Aenderung danach erreicht das Add-on nicht mehr'
          : 'in der Fabrik an eine Variable gebunden - der Wert friert beim Laden ein' });
    }
    // Writes are forbidden in EVERY scope: that is the back-door rule, not a
    // freeze, and a factory-local write is exactly as wrong as one in a handler.
    if (/ctx\.state\.[\w$]+\s*(?:=[^=]|\+\+|--|\+=|-=|\*=|\/=|\|\|=|&&=|\?\?=)/.test(t)) {
      findings.push({ file: f, line: i + 1, kind: 'SCHREIBT', text: t.slice(0, 84),
        why: 'das Add-on schreibt in den Host-Zustand - die Invariante des Hosts gilt dann nicht mehr' });
    }
    if (/ctx\.state\.[\w$]+\s*\.\s*(?:set|delete|clear|push|splice|pop|shift|unshift)\s*\(/.test(t)) {
      findings.push({ file: f, line: i + 1, kind: 'SCHREIBT', text: t.slice(0, 84),
        why: 'das Add-on mutiert eine Sammlung im Host-Zustand' });
    }
  });
}

// ---- 2. the host side ------------------------------------------------------
// Every installer call, and what it passes.
const calls = [];
for (const f of files) {
  code[f].forEach((l, i) => {
    const m = /^\s*(?:const\s+)?(?:state|ctx\.state|[\w.$]+)\.(\w+)\s*=\s*(install\w*)\s*\(\s*\{/.exec(l);
    if (!m) return;
    // the property list spans until the matching close
    const args = [];
    let d = 0;
    let closed = false;
    for (let k = i; k < Math.min(i + 20, code[f].length) && !closed; k++) {
      const from = k === i ? code[f][k].indexOf('{') : 0;
      for (let j = from; j < code[f][k].length; j++) {
        const ch = code[f][k][j];
        if (ch === '{') d++;
        else if (ch === '}') {
          d--;
          if (d === 0) {
            args.push({ line: k + 1, text: code[f][k].slice(from, j).trim() });
            closed = true;
            break;
          }
        }
      }
      if (!closed) args.push({ line: k + 1, text: code[f][k].slice(from).trim() });
    }

    const body = args.map((a) => a.text).join(' ');
    // `installer` is the SECOND capture group. It was read as m[3] first, which
    // is `undefined` - `installerModule.get(undefined)` returns nothing, every
    // call took the `continue`, and the whole host side of this gate checked
    // NOTHING while printing three "Add-ons" and a green OK. A group index is
    // a number, not a fact: measure it.
    calls.push({ host: f, line: i + 1, slot: m[1], installer: m[2],
      // `state,` (shorthand), `state: state` and `state: <expr>` all count as
      // "something is passed"; whether it is the LIVE object is the separate
      // KOPIE question. Reading these as one test reported a copy as a missing
      // state, which is a different defect with a different fix.
      passesState: /(^|[\s,{])state\s*[:,}]/.test(body),
      copyOfState: /\bstate\s*:\s*(?:\{|Object\.assign|structuredClone|JSON\.parse|clone|copy|snap|snapshot|deepCopy)/i.test(body) });
  });
}

const installerModule = new Map();
for (const f of addons) {
  for (const l of bare[f]) {
    const m = /^\s*export\s+function\s+(install\w*)\s*\(/.exec(l);
    if (m) installerModule.set(m[1], f);
  }
}
for (const c of calls) {
  const mod = installerModule.get(c.installer);
  if (!mod) {
    // A call this gate cannot resolve is a call it cannot judge. Silence here
    // is how the `m[3]` bug hid: three installer calls, zero of them checked,
    // and the output said OK.
    findings.push({
      file: c.host, line: c.line, kind: 'UNBEKANNT',
      text: c.installer + '({...})',
      why: 'dieser Aufruf loest auf keinen bekannten Installer auf - der Gate prueft fuer ihn nichts',
    });
    continue;
  }
  if (readsState.get(mod) > 0 && !c.passesState) {
    findings.push({ file: c.host, line: c.line, kind: 'KEIN STATE',
      text: c.installer + '({...})', why: mod + ' liest ctx.state, bekommt es aber nicht - jeder Zugriff wirft spaeter undefined' });
  }
  if (c.copyOfState) {
    findings.push({ file: c.host, line: c.line, kind: 'KOPIE',
      text: c.installer + '({...})', why: 'der Host uebergibt eine Kopie statt des lebenden Zustands' });
  }
  if (readsState.get(mod) === 0) {
    notes.push({ file: c.host, line: c.line, text: c.installer + ' → ' + mod,
      why: 'liest kein ctx.state - braucht den Zustand nicht' });
  }
}

console.log('Add-ons: ' + addons.length + '  ·  Installer-Aufrufe: ' + calls.length);
for (const f of addons) console.log('  ' + f.padEnd(26) + 'liest ctx.state: ' + (readsState.get(f) || 0) + 'x');
console.log('');
for (const n of notes) console.log('HINWEIS  ' + n.file + ':' + n.line + '  ' + n.text + '  - ' + n.why);
// padEnd(11) produced `SCHNITTBILDide-engineering.js` - a kind name exactly as
// long as the column gets no separator at all, and a proof assertion written
// against `BEFUND  SCHNITTBILD  file` then reported NOT PROVEN while the gate
// had found exactly the right thing.
for (const f of findings) {
  console.log('BEFUND   ' + (f.kind + ' ').padEnd(12) + f.file + ':' + f.line + '  ' + f.text);
  console.log('          ' + f.why);
}

if (process.argv.includes('--selftest')) {
  let bad = 0;
  const ok = (n, c, why) => {
    console.log((c ? 'PASS  ' : 'FAIL  ') + n + (c || !why ? '' : '  [' + why + ']'));
    if (!c) bad++;
  };
  ok('the add-ons were found', addons.length > 0, 'addons=' + addons.length);
  ok('and at least one reads the host state', [...readsState.values()].some((n) => n > 0),
    [...readsState.entries()].map(([f, n]) => f + '=' + n).join(' '));
  ok('and the boundary holds', findings.length === 0,
    findings.map((f) => f.file + ':' + f.line + ' ' + f.kind).join(', '));
  console.log('\n' + (3 - bad) + '/3 passed');
  process.exit(bad === 0 ? 0 : 1);
}

if (findings.length) {
  console.log('\nFAIL - ' + findings.length + ' Verletzungen der Zustandsgrenze zwischen Host und Add-on.');
  process.exit(1);
}
console.log('\nOK - jedes Add-on liest den Host-Zustand live und schreibt nie hinein.');
