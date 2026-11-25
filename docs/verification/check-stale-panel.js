// A panel that shows an error WITHOUT clearing first keeps the previous
// workspace's list on screen underneath the message. The user reads stale
// numbers as current, and nothing in the surface says that is wrong.
//
// `empty-state-survey.js` asks what a panel shows when the answer is EMPTY.
// This asks what it shows when the answer FAILED - the other half of the same
// promise, and an unowned question: no gate here asked it before.
//
// The rule is a RELATION, not a count, and it is deliberately narrow: only an
// APPENDING write can leave stale content behind. `node.textContent = 'Fehler'`
// and `replaceChildren(x)` REPLACE whatever was there, so they cannot show a
// stale list - the first version of this gate flagged both and was wrong twice,
// on a button label (`go.textContent = 'Klonen'`) and on a quote label.
// `appendChild` / `append` / `insertAdjacentHTML` accumulate, and those are the
// ones that must find the container emptied first.
//
// Two idioms do that emptying in this surface, both checked by name:
//
//   ide.js              els.filesTree.textContent = '';  els.filesTree.appendChild(...)
//   ide-engineering.js  const body = resetBody(id);      body.appendChild(...)
//
// The helper is pinned BY NAME, deliberately. If it is renamed the gate says
// so rather than quietly reporting zero sites - a gate that stops matching its
// own code and stays green is the failure this directory keeps paying for.
const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps/desktop/ui');
const MODULES = ['ide.js', 'ide-engineering.js'];

// `resetBody` is the engineering module's clearing idiom. See its definition:
// it empties the panel and rebuilds a fresh `.sheet` body.
const HELPER = 'resetBody';

// ---------------------------------------------------------------------------
// Comment removal that preserves line numbers - a failure branch found at the
// wrong line is still a finding, but one that cannot be checked. The same
// 92-line drift that hit the surveys is not repeated here.
function stripAligned(src) {
  const code = [];
  let mode = 'code';
  let cls = false;
  let tplBrace = 0;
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

// A failure branch: `catch (...) {`, `.catch((e) => {`, or the inline channel
// where a command answers with `ok: false` and the UI has to say so.
const FAILURE = /catch\s*(?:\([^)]*\))?\s*\{|\bok\s*===\s*false\s*\)?\s*\{/;

function blockAt(code, i) {
  // The `{` that opens the branch may be on this line or a few lines down.
  // A `catch` almost always sits on a line that STARTS with the `}` that ends
  // the `try`, and counting that one put the depth at -1 before the branch
  // even opened - the body came back as the single line `} catch (e) {` and
  // five real sites were reported as one. A `}` is only a closer once
  // something has been opened.
  let depth = 0;
  let started = false;
  const body = [];
  let end = i;
  for (let k = i; k < Math.min(i + 60, code.length); k++) {
    for (const ch of code[k]) {
      if (ch === '{') { depth++; started = true; }
      else if (ch === '}' && started && depth > 0) depth--;
    }
    body.push(code[k]);
    if (started && depth <= 0) { end = k; break; }
  }
  // Trim back to the line carrying the branch's opening brace, so a `catch`
  // whose parameter list is on an earlier line still yields its whole body.
  const first = body.findIndex((l) => l.indexOf('{') !== -1);
  return { body: body.slice(Math.max(first, 0)).join('\n'), end };
}

const findings = [];
const notes = [];
const perModule = new Map();
let branches = 0;

for (const f of MODULES) {
  const raw = fs.readFileSync(path.join(UI, f), 'utf8');
  const code = stripAligned(raw);
  const lines = raw.split(/\r?\n/);
  if (code.length !== lines.length) {
    console.error(f + ': comment removal moved a line (' + code.length
      + ' for ' + lines.length + ') - the line numbers below are unsound');
    process.exit(2);
  }

  // The clearing helper must exist AND clear - asserted on its own body, so a
  // helper that stops emptying its panel is caught here rather than being
  // trusted by all eleven of its callers. It belongs to ONE module; the other
  // clears explicitly, and the idiom that module uses is checked below.
  const helperAt = code.findIndex((l) => new RegExp('function ' + HELPER + '\\s*\\(').test(l));
  const hasHelper = helperAt !== -1;
  if (hasHelper) {
    const helper = blockAt(code, helperAt);
    const clears = new RegExp("\\.textContent\\s*=\\s*(''|\"\"|``)|replaceChildren\\s*\\(\\s*\\)").test(helper.body);
    if (!clears) {
      findings.push({ file: f, line: helperAt + 1, what: HELPER + '() does not empty the panel it returns' });
    }
  }

  let explicitClears = 0;
  perModule.set(f, { branches: 0, explicitClears: 0 });
  for (let i = 0; i < code.length; i++) {
    if (!FAILURE.test(code[i])) continue;
    const b = blockAt(code, i);
    // Only an APPENDING write can leave the previous content on screen.
    const painted = [];
    const re = /\b((?:els\.)?[A-Za-z_$][\w$]*(?:\.\w+)*)\s*(?:\.\s*)?(?:appendChild|insertAdjacentHTML)\s*\(|\b((?:els\.)?[A-Za-z_$][\w$]*(?:\.\w+)*)\s*\.\s*append\s*\(/g;
    let m;
    while ((m = re.exec(b.body)) !== null) painted.push(m[1] || m[2]);
    if (!painted.length) continue;
    branches++;
    perModule.get(f).branches++;

    // Cleared by an explicit assignment on the same target ...
    const cleared = new Set();
    const re2 = /\b((?:els\.)?[A-Za-z_$][\w$]*(?:\.\w+)*)\s*\.\s*(?:textContent|innerHTML|innerText)\s*=\s*(''|""|``)\s*;?|\b((?:els\.)?[A-Za-z_$][\w$]*(?:\.\w+)*)\s*\.\s*replaceChildren\s*\(\s*\)/g;
    while ((m = re2.exec(b.body)) !== null) cleared.add(m[1] || m[2]);
    if (cleared.size) { explicitClears++; perModule.get(f).explicitClears++; }

    // ... or obtained from the clearing helper, which is asserted above.
    const fromHelper = new Set();
    const re3 = new RegExp('\\b(?:const|let|var)\\s+([A-Za-z_$][\\w$]*)\\s*=\\s*' + HELPER + '\\s*\\(').exec(b.body);
    if (re3) fromHelper.add(re3[1]);

    for (const t of new Set(painted)) {
      if (cleared.has(t) || fromHelper.has(t)) continue;
      findings.push({
        file: f, line: i + 1, what: 'appends into ' + t
          + ' without emptying it first - the previous list stays on screen',
      });
    }
  }

  // A module that paints in a failure branch and shows no clearing idiom at
  // all is not "clean", it is unreadable to this gate. Said out loud, because
  // the alternative is a green run that checked nothing.
  if (perModule.get(f).branches > 0 && !hasHelper && explicitClears === 0) {
    notes.push(f + ': paints in a failure branch but shows no clearing idiom this gate knows');
  }
}

console.log('fehlerzweige mit Ausgabe: ' + branches + '  ·  Findings: ' + findings.length);
notes.forEach((n) => console.log('HINWEIS  ' + n));
for (const x of findings) console.log('  ' + x.file + ':' + x.line + '  ' + x.what);

// ---- selftest --------------------------------------------------------------
if (process.argv.includes('--selftest')) {
  let bad = 0;
  const ok = (n, c, why) => {
    console.log((c ? 'PASS  ' : 'FAIL  ') + n + (c || !why ? '' : '  [' + why + ']'));
    if (!c) bad++;
  };
  ok('every failure branch clears before it paints', findings.length === 0,
    findings.map((x) => x.file + ':' + x.line).join(', '));
  ok('and it found failure branches to check at all', branches > 0, 'branches=' + branches);
  ok('and the clearing idiom is recognised in every module that paints one',
    notes.length === 0, notes.join('; '));
  console.log('\n' + (3 - bad) + '/3 passed');
  process.exit(bad === 0 ? 0 : 1);
}

if (findings.length) {
  console.log('\nFAIL - a failed load leaves the previous panel visible under the error.');
  process.exit(1);
}
console.log('\nOK - every error message replaces what it reports about.');
