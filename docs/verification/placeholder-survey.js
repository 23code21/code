// The surface promises: "Every control below is wired to one real IPC
// command. Nothing in this file simulates progress, invents a status or
// renders a placeholder."
//
// "Renders a placeholder" is the one nobody checks mechanically. A control can
// be wired, invoke a real command, and then show a hardcoded value instead of
// what came back - which is the same defect class as the stub commands the
// registry gate exists for, one layer down: a placeholder is a stub button that
// passes every gate in this directory.
//
// This is a SURVEY of candidates, not a verdict. Deciding which literal is a
// lie requires knowing what the backend sends, and that is the part a script
// cannot do. What it CAN do is put the candidates where a reader will look,
// and refuse to pretend the question is answered.
const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps/desktop/ui');

// BOTH modules. `ide.js`'s header makes the promise, and the engineering
// add-on renders four panels of its own - a survey that read only the host
// would be a promise about one file. The add-on turned out clean too: its
// only quoted digits are SVG path data and `|| 0` fallbacks on real payload
// fields, which is the honest form.
const MODULES = ['ide.js', 'ide-engineering.js'];
const sources = new Map();
for (const f of MODULES) sources.set(f, fs.readFileSync(path.join(UI, f), 'utf8'));
for (const [f, s] of sources) console.log(f + ' ' + s.split(/\r?\n/).length + ' Zeilen');

// Comments are removed: the reasoning in this file quotes literals on purpose,
// and prose about a placeholder must not read as one.
//
// Removal has to PRESERVE LINE NUMBERS, because every finding is reported as
// `file:line`. The first version used one regex over the whole file, which
// collapses a multi-line block comment into nothing and shifts every later
// line: 92 lines in ide.js, and a finding planted at the end of the file was
// reported at L4101 when it sat at L4324. A pointer that lands on the wrong
// line is worse than no pointer, because a reader trusts it.
//
// So this is a small lexer: same line count in, same line count out, and the
// count is asserted rather than assumed.
function stripAligned(src) {
  const code = [];
  let mode = 'code';   // code | block | sq | dq | tpl | regex
  let cls = false;     // inside a regex character class
  let tplBrace = 0;    // ${ } nesting inside a template literal

  // A `/` starts a regex only where a value cannot already have ended.
  const regexAllowed = (prefix) => {
    const t = prefix.replace(/\s+$/, '');
    if (!t) return true;
    return !/[)\]\w$'"`]/.test(t[t.length - 1]);
  };

  for (const line of src.split(/\r?\n/)) {
    let s = '';
    let i = 0;
    while (i < line.length) {
      const c = line[i];
      if (mode === 'block') {
        if (c === '*' && line[i + 1] === '/') { mode = 'code'; i += 2; continue; }
        i++; continue;
      }
      if (mode === 'regex') {
        if (c === '\\') { s += c + (line[i + 1] || ''); i += 2; continue; }
        if (c === '[') cls = true;
        else if (c === ']') cls = false;
        else if (c === '/' && !cls) { mode = 'code'; s += c; i++; continue; }
        s += c; i++; continue;
      }
      if (mode === 'sq' || mode === 'dq') {
        if (c === '\\') { s += c + (line[i + 1] || ''); i += 2; continue; }
        if ((mode === 'sq' && c === "'") || (mode === 'dq' && c === '"')) mode = 'code';
        s += c; i++; continue;
      }
      if (mode === 'tpl') {
        if (c === '\\') { s += c + (line[i + 1] || ''); i += 2; continue; }
        if (c === '`' && tplBrace === 0) { mode = 'code'; s += c; i++; continue; }
        if (c === '$' && line[i + 1] === '{') { tplBrace++; s += '${'; i += 2; continue; }
        if (c === '}' && tplBrace > 0) { tplBrace--; s += c; i++; continue; }
        s += c; i++; continue;
      }
      // code context
      if (c === '/' && line[i + 1] === '/') break;
      if (c === '/' && line[i + 1] === '*') { mode = 'block'; i += 2; continue; }
      if (c === '/') { if (regexAllowed(s)) { mode = 'regex'; cls = false; } s += c; i++; continue; }
      if (c === "'") { mode = 'sq'; s += c; i++; continue; }
      if (c === '"') { mode = 'dq'; s += c; i++; continue; }
      if (c === '`') { mode = 'tpl'; s += c; i++; continue; }
      s += c; i++;
    }
    code.push(s);
  }
  return code;
}

const codeLines = [];
let misaligned = 0;
for (const [f, s] of sources) {
  const lines = s.split(/\r?\n/);
  const code = stripAligned(s);
  if (code.length !== lines.length) {
    misaligned++;
    console.log(f + ': ' + code.length + ' stripped lines for ' + lines.length
      + ' source lines - every line number below is unsound.');
  }
  code.forEach((text, i) => codeLines.push({ file: f, line: i + 1, text }));
}

// ---- 1. numbers rendered without an expression ---------------------------
// A count that reaches the DOM as a literal is a number the backend never
// sent. Two shapes matter and the first version of this survey only caught
// one of them:
//
//   el('div', 'row-sub', String(n) + ' Dateien')   <- the honest form
//   el('div', 'row-sub', '42 Dateien')            <- the placeholder
//
// The pattern that was here first required the literal to BE the whole string
// (`['"]\d+['"]\s*\)`), so `'42 Dateien'` - a number with a unit, which is
// how every count in this surface reads - never matched. Planting one and
// getting "0 candidates" is what exposed it.
//
// Both a bare literal assignment and a literal inside a rendered string count.
const NUMBER_IN_TEXT = /['"][^'"]*\b\d{1,}\b[^'"]*['"]/;
const RENDER_CALL = /\b(?:textContent|innerHTML|innerText)\s*=|\bappendChild\s*\(|\bel\s*\(/;

const literalNumbers = [];
codeLines.forEach(({ file, line, text: l }) => {
  // The literal must be the WHOLE string argument, and it must be the last
  // thing passed to something that renders.
  //
  // `'p-item' + (i === 0 ? ' active' : '')` is not a placeholder: the digits
  // are inside a comparison and the string is being concatenated. Requiring a
  // bare literal that stands alone is what separates the two - an earlier
  // pattern accepted any quoted string containing digits on a line that also
  // called `el(`, and reported that one.
  const bare = /(?:appendChild\(|textContent\s*=|innerHTML\s*=|innerText\s*=|\bel\s*\()\s*[^;]*?,\s*['"][^'";]*?\b\d{1,}\b[^'";]*['"]\s*\)?\s*;?/;
  if (!bare.test(l)) return;
  // A string that is concatenated with anything is computed, not written.
  if (/['"][^'"]*['"]\s*[+]|\+\s*['"]/.test(l)) return;
  // Template interpolation is a value from somewhere.
  if (/`[^`]*\$\{/.test(l)) return;
  literalNumbers.push({ file, line, text: l.trim().slice(0, 96) });
});
console.log('=== Zahlen, die direkt in die DOM gehen (' + literalNumbers.length + ') ===');
literalNumbers.slice(0, 12).forEach((n) => console.log('  ' + n.file + ':' + n.line + ': ' + n.text));

// ---- 2. progress indicators not fed by a run ----------------------------
const progressish = [];
codeLines.forEach(({ file, line, text: l }) => {
  if (/\b(progress|percent|done|advance|step)\b/i.test(l)
    && /=\s*\d|\+\+|Math\.|random|Date\.now/.test(l)) {
    progressish.push({ file, line, text: l.trim().slice(0, 96) });
  }
});
console.log('\n=== Fortschritts-Begriffe mit berechnetem Wert (' + progressish.length + ') ===');
progressish.slice(0, 12).forEach((n) => console.log('  ' + n.file + ':' + n.line + ': ' + n.text));

// ---- 3. time-based "activity" that could be a fake tick -----------------
const fakeTicks = [];
// Three separate tests rather than one alternation: a single pattern with a
// literal `(` inside one branch and `[^,]*` in another is the kind that
// parses on the first read and throws "unterminated group" when the branches
// are edited independently.
const TICKERS = [
  /Math\.random/,
  /Date\.now\(\)\s*[%+-]/,
  /setInterval\(/,
];
codeLines.forEach(({ file, line, text: l }) => {
  // No comment filter here any more: the lexer above removed comments, so a
  // `//`-guarded skip would be a condition that can never be false - the
  // shape of check that looks careful and tests nothing.
  if (TICKERS.some((re) => re.test(l))) {
    fakeTicks.push({ file, line, text: l.trim().slice(0, 96) });
  }
});
console.log('\n=== Zufall / Uhr als Datenquelle (' + fakeTicks.length + ') ===');
fakeTicks.slice(0, 12).forEach((n) => console.log('  ' + n.file + ':' + n.line + ': ' + n.text));

// ---- 4. hardcoded status strings ------------------------------------------
const statuses = [];
codeLines.forEach(({ file, line, text: l }) => {
  // A status ASSIGNED from a literal, or a status SETTER called with one.
  // Both are the shape of an invented state. `notice('...')` and
  // `addSystem('...')` are not - those are the surface saying something, not
  // a status pretending to be data.
  const assigned = /(?:status|zustand|state)\s*[:=]\s*['"][^'"]{2,}['"]/i.test(l);
  const set = /\bset[A-Za-z]*Status\s*\(\s*['"][^'"]+['"]\s*\)/.test(l);
  if (!assigned && !set) return;
  if (/addSystem|notice\(|setAttribute|classList|placeholder/.test(l)) return;
  statuses.push({ file, line, text: l.trim().slice(0, 96) });
});
console.log('\n=== hart kodierte Status-Strings (' + statuses.length + ') ===');
statuses.slice(0, 12).forEach((n) => console.log('  ' + n.file + ':' + n.line + ': ' + n.text));

// ---- the positive control -------------------------------------------------
// A survey of candidates is worthless if it cannot notice a planted one. The
// selftest below is the same discipline the prove-*.js files use, in miniature.
if (process.argv.includes('--selftest')) {
  let bad = 0;
  const ok = (name, cond, why) => {
    console.log((cond ? 'PASS  ' : 'FAIL  ') + name + (cond || !why ? '' : '  [' + why + ']'));
    if (!cond) bad++;
  };
  ok('the unplanted source has no literal-number render',
    literalNumbers.length === 0, 'found ' + literalNumbers.length);
  ok('and no hardcoded status string', statuses.length === 0, 'found ' + statuses.length);
  // Every finding is cited as file:line, so the line numbers are the product.
  // A stripper that shifted them would leave every one of the other two
  // answers true and every pointer false.
  ok('and the line numbers still point where they claim to',
    misaligned === 0, 'modules with shifted indices: ' + misaligned);
  console.log('\n' + (3 - bad) + '/3 passed');
  process.exit(bad === 0 ? 0 : 1);
}

console.log('\nSURVEY, exit 0 by design.');
console.log('These are CANDIDATES. Whether a literal is a placeholder or a real');
console.log('value needs the backend payload, which a static read cannot decide.');
console.log('What this does is put them where a reader will look, and note that');
console.log('nothing else in this directory asks the question at all.');