// "An empty result is shown as empty" is the third clause of ide.js's header,
// and like the other two it had no mechanical owner: "simulates progress" has
// the registry gate, "is wired" has ui-surface-check.js, and this one had
// nothing.
//
// A panel can fetch, paint nothing, and leave the user reading a stale list
// from the previous workspace - which reads as "still loading" forever. This
// survey asks, for every function that fetches AND paints a collection:
// does it have an empty branch?
//
// It is a SURVEY because the question needs a judgement a script cannot make.
// `loadRights` fetches `workspace_rights` and hands state to `renderSetup`,
// which owns the empty branch ("Erst einen Ordner binden." / "Rechte werden
// geladen ..."). A script cannot tell that from a fetcher that renders an
// empty list, so it prints candidates and says why they are not verdicts. A
// red here would be a guess, and this directory has learned what guesses cost.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

// --------------------------------------------------------------------------
// Comment removal that does not move a single line.
//
// The first version used `s.replace(/\/\*[\s\S]*?\*\//g, '')`. A block comment
// spanning three lines collapses into nothing, so every later index shifts:
// in ide.js the two arrays differed by 92 lines and first disagreed at L177.
// Spans were then computed on the raw lines and read from the stripped ones,
// which is a function body made of unrelated text - the survey still produced
// three plausible rows, and every one of them was a window pointing at the
// wrong place. A panel planted at the end of the file fell outside the
// stripped array entirely and was reported as absent from a file that did
// contain it.
//
// So: one lexer, one array, and `code.length === lines.length` is asserted
// below rather than assumed. The lexer also records a brace DELTA per line,
// counted only in code context, so a `'{'` inside a string cannot end a
// function span early.
function stripAligned(src) {
  const code = [];
  const depth = [];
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
    let d = 0;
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
        if (c === '$' && line[i + 1] === '{') { tplBrace++; d++; s += '${'; i += 2; continue; }
        if (c === '}' && tplBrace > 0) { tplBrace--; d--; s += c; i++; continue; }
        s += c; i++; continue;
      }
      // code context
      if (c === '/' && line[i + 1] === '/') break;
      if (c === '/' && line[i + 1] === '*') { mode = 'block'; i += 2; continue; }
      if (c === '/') { if (regexAllowed(s)) { mode = 'regex'; cls = false; } s += c; i++; continue; }
      if (c === "'") { mode = 'sq'; s += c; i++; continue; }
      if (c === '"') { mode = 'dq'; s += c; i++; continue; }
      if (c === '`') { mode = 'tpl'; s += c; i++; continue; }
      if (c === '{') d++;
      else if (c === '}') d--;
      s += c; i++;
    }
    code.push(s);
    depth.push(d);
  }
  return { code, depth };
}

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps/desktop/ui');
const MODULES = ['ide.js', 'ide-engineering.js'];

// "Paints" means it iterates something OR writes into the DOM. The first
// version only accepted `forEach` / `.map` / a `.length` comparison, which
// dropped `renderPlan` - the panel with the most list painting in the file,
// done with `for (const p of packList)` and `appendChild`. A narrow PAINTS is
// the dangerous direction: it makes a survey silent.
const PAINTS = /\bfor\s*\(|\bwhile\s*\(|\.forEach\s*\(|\.map\s*\(|\.length\b\s*(?:===|==|<|>|\?|&&)|\bappendChild\s*\(|\binsertAdjacentHTML\s*\(|\.replaceChildren\s*\(|\.(?:innerHTML|outerHTML|textContent|innerText)\s*=/;
const HAS_EMPTY = /\b(?:blank|empty)\s*\(/;
// Only functions whose NAME says they paint. A state loader with a render
// sibling is not a renderer, and without this the list is mostly loaders.
const PAINTERS = /\b(?:render|refresh|draw|show|load)[A-Z]\w*|\b(?:render|refresh)\w*$/;

let painted = 0;
const missing = [];
const orphans = [];
let misaligned = 0;

for (const f of MODULES) {
  const raw = fs.readFileSync(path.join(UI, f), 'utf8');
  const lines = raw.split(/\r?\n/);
  const lex = stripAligned(raw);
  // Loud, but not fatal: an early exit here would make the selftest below
  // unreachable, and a check that cannot run is not a check. The rows it
  // prints after this line are unsound, so it says so.
  if (lex.code.length !== lines.length) {
    misaligned++;
    console.log('  ACHTUNG: ' + lex.code.length + ' stripped lines for '
      + lines.length + ' source lines - every span below is unsound.');
  }
  const { code, depth } = lex;
  console.log('\n##### ' + f + ' (' + lines.length + ' Zeilen) #####');

  const seen = new Set();
  for (let i = 0; i < code.length; i++) {
    if (!/await (?:ctx\.)?invoke\(/.test(code[i])) continue;

    let fn = null;
    let fnLine = -1;
    for (let k = i; k >= 0; k--) {
      const m = /^\s*(?:async )?function (\w+)/.exec(code[k]);
      if (m) { fn = m[1]; fnLine = k; break; }
    }
    // Counted, not hidden: an invoke inside an arrow function or at top level
    // has no named hull, and this survey does not see it.
    if (!fn) { orphans.push({ file: f, line: i + 1 }); continue; }
    if (seen.has(fn)) continue;
    seen.add(fn);

    let d = 0;
    let end = fnLine;
    for (let k = fnLine; k < code.length; k++) {
      d += depth[k];
      if (d <= 0) { end = k; break; }
    }
    const body = code.slice(fnLine, end + 1).join('\n');
    if (!PAINTS.test(body)) continue;
    if (!PAINTERS.test(fn)) continue;

    painted++;
    const hasEmpty = HAS_EMPTY.test(body);
    console.log('  ' + fn.padEnd(22) + (hasEmpty ? 'leer-Zweig: ja' : 'leer-Zweig: NEIN')
      + '   L' + (fnLine + 1) + '-' + (end + 1));
    if (!hasEmpty) missing.push({ file: f, fn, line: fnLine + 1, end: end + 1 });
  }
}

console.log('\n' + painted + ' malende Funktionen geprueft, ' + missing.length
  + ' ohne leeren Zweig, ' + orphans.length + ' invoke-Aufrufe ohne benannte Huellte.');

// Read, not pattern-matched: a function that hands state to a caller instead
// of painting a list is correctly WITHOUT an empty branch. `loadRights` is one
// - it fetches `workspace_rights`, writes `state.rights` / `state.rightsDraft`
// and paints nothing. Its consumer `renderSetup` owns the empty branch.
//
// This list is a HUMAN's, and the selftest below is written to accept that.
// The first version asserted `missing.length === 0`, which would have been
// satisfied by adding a `blank()` call to a function that renders no list - and
// failed on a correct one. That is a gate pressing the code towards the shape
// of the check, which is the failure this directory keeps paying for.
// Reasons name FUNCTIONS, never line numbers. `ide.js` is under active edit by
// another session; a reason that cites L1210 is a claim that decays silently,
// and the stale-anchor check below watches function names, not digits.
const ACCOUNTED = {
  loadRights: 'hands state to renderSetup, which owns the empty branch',
  refreshWorkspace: "renders a scalar, not a list, and says 'No folder' when there is none",
};
const unexplained = missing.filter((c) => !ACCOUNTED[c.fn]);

if (missing.length) {
  console.log('\nKANDIDATEN - nicht automatisch Defekte:');
  for (const c of missing) {
    const why = ACCOUNTED[c.fn];
    console.log('  ' + c.file + ':' + c.line + '  ' + c.fn + '  (bis L' + c.end + ')');
    console.log('      ' + (why ? 'gelesen und geklaert: ' + why : 'UNGELESEN - hier ist die Frage offen'));
  }
  console.log('\n  ungeklaert: ' + unexplained.length
    + (unexplained.length ? '  -> ' + unexplained.map((c) => c.fn).join(', ') : ''));
}

// ---- selftest --------------------------------------------------------------
if (process.argv.includes('--selftest')) {
  let bad = 0;
  const ok = (n, c, why) => {
    console.log((c ? 'PASS  ' : 'FAIL  ') + n + (c || !why ? '' : '  [' + why + ']'));
    if (!c) bad++;
  };

  ok('every candidate has a recorded reason',
    unexplained.length === 0, 'unaccounted: ' + unexplained.map((c) => c.fn).join(', '));
  ok('the survey found painters at all', painted > 0, 'painted=' + painted);

  // A recorded reason that no longer applies is a stale anchor: it would keep
  // asserting something about code that has changed. Failing here is how the
  // list gets re-read instead of decaying.
  const stale = Object.keys(ACCOUNTED).filter((k) => !missing.some((c) => c.fn === k));
  ok('and no recorded reason has gone stale',
    stale.length === 0, 'stale: ' + stale.join(', '));
  ok('while at least one is still doing work, so the mechanism is exercised',
    missing.some((c) => ACCOUNTED[c.fn]));

  // The stripped source must still be JavaScript. If the lexer ever cuts
  // inside a string - `'https://x'` is the obvious way - this goes red
  // instead of quietly reporting a shortened function body.
  let unparsable = [];
  for (const f of MODULES) {
    const raw = fs.readFileSync(path.join(UI, f), 'utf8');
    const tmp = path.join(os.tmpdir(), 'milo-strip-' + f.replace(/\W+/g, '_') + '.js');
    fs.writeFileSync(tmp, stripAligned(raw).code.join('\n'), 'utf8');
    try { execFileSync(process.execPath, ['--check', tmp], { stdio: 'ignore' }); }
    catch (e) { unparsable.push(f); }
    finally { try { fs.unlinkSync(tmp); } catch (_) { /* nothing to clean */ } }
  }
  ok('the comment-stripped source still parses',
    unparsable.length === 0, 'unparsable: ' + unparsable.join(', '));

  // The indices are the whole argument of this file, so they are asserted,
  // not assumed. A length mismatch would have been the only symptom of the
  // bug this version was written to remove.
  ok('stripping moved no line',
    misaligned === 0, 'modules with shifted indices: ' + misaligned);

  console.log('\n' + (6 - bad) + '/6 passed');
  process.exit(bad === 0 ? 0 : 1);
}

console.log('\nSURVEY, exit 0 by design - see the candidates above and why they');
console.log('are not verdicts. Nothing else in this directory asks this question.');
