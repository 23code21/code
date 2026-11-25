// Prove `check-return-contract.js` bites, and prove the narrowing holds.
//
// The narrowing is the part that could go wrong in the dangerous direction:
// a gate that stops checking everything is green and useless, so there are
// three negative controls here - a call whose result is NOT consumed, a
// boolean read on something that is not an add-on handle, and a function whose
// non-boolean returns live inside a NESTED callback (which belongs to the
// callback, not to the consumed function).
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-return-proof');
const GATE_REL = 'docs/verification/check-return-contract.js';
const GATE = path.join(TMP, GATE_REL);
const UI_REL = 'apps/desktop/ui';

const SRC = {};
for (const f of fs.readdirSync(path.join(ROOT, UI_REL))) {
  if (!f.endsWith('.js')) continue;
  SRC[UI_REL + '/' + f] = fs.readFileSync(path.join(ROOT, UI_REL, f), 'utf8');
}
SRC[GATE_REL] = fs.readFileSync(path.join(ROOT, GATE_REL), 'utf8');
const REL = Object.keys(SRC);

function run(mutate) {
  fs.rmSync(TMP, { recursive: true, force: true });
  const applied = [];
  for (const r of REL) {
    const p = path.join(TMP, r);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    let b = SRC[r];
    if (mutate) {
      const o = mutate(r, b);
      if (typeof o === 'string' && o !== b) { b = o; applied.push(r); }
    }
    fs.writeFileSync(p, b, 'utf8');
  }
  let r;
  try {
    r = { code: 0, out: String(execFileSync('node', [GATE],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: Object.assign({}, process.env, { MILO_REPO_ROOT: TMP }) })) };
  } catch (e) {
    r = { code: e.status === undefined ? -1 : e.status, out: String(e.stdout || '') + String(e.stderr || '') };
  }
  r.applied = applied;
  return r;
}

const editLines = (b, change) => {
  const lines = b.split(/\r?\n/);
  const out = change(lines);
  return out === null ? undefined : out.join('\n');
};
const ENG = /ide-engineering\.js$/;
const IDE = /ide\.js$/;

// inside routeCommandResult, by content - never by a line number
const inRoute = (lines, change) => {
  const start = lines.findIndex((l) => /\bfunction routeCommandResult\s*\(/.test(l));
  if (start === -1) return null;
  let d = 0, end = -1;
  for (let k = start; k < lines.length; k++) {
    for (const ch of lines[k]) { if (ch === '{') d++; else if (ch === '}') d--; }
    if (k > start && d <= 0) { end = k; break; }
  }
  if (end === -1) return null;
  change(lines, start, end);
  return lines;
};

const crashed = (r) => /Error:|at Object\.<anonymous>/.test(r.out);

// Match the NUMBER, never the phrase around it. This file's first version
// asserted `/boelesch gelesene Aufrufe darauf: 1/` against a gate that writes
// "boolesch" - one missing `o` - and four of seven cases reported NOT PROVEN
// while printing exactly the line they were looking for. An assertion that
// depends on how a sentence spells an adjective is an assertion about prose.
const consumedCount = (out) => {
  const m = /Aufrufe darauf:\s*(\d+)/.exec(out);
  return m ? Number(m[1]) : -1;
};

let bad = 0;
const verdict = (proved, label, r, mustTouch) => {
  const planted = !mustTouch || mustTouch.every((x) => r.applied.indexOf(x) !== -1);
  console.log((proved && planted ? 'PROVEN     ' : 'NOT PROVEN ') + label);
  if (proved && planted) return;
  if (mustTouch && !planted) {
    console.log('  HARNESS: Mutation ohne Wirkung - verändert: '
      + (r.applied.join(', ') || '(nichts)') + '  erwartet: ' + mustTouch.join(', '));
  }
  console.log('  exit=' + r.code + (crashed(r) ? '  ABSTURZ' : ''));
  console.log('  ' + r.out.split('\n').filter((l) => /BEFUND|HINWEIS|FAIL|OK -|Griffe:/.test(l)).slice(0, 6).map((l) => '  ' + l).join('\n'));
  bad++;
};

// ---- 0. the real tree ------------------------------------------------------
const real = run(null);
console.log('=== die echte Quelle ===');
real.out.split('\n').filter((l) => /Griffe:|BEFUND|HINWEIS|OK -/.test(l)).forEach((l) => console.log('  ' + l.trim()));
console.log('  exit=' + real.code + '\n');
verdict(!crashed(real) && real.code === 0
  && consumedCount(real.out) === 1
  && /state\.eng\.routeCommandResult\(\)/.test(real.out),
  'the one consumed add-on call is found and currently holds', real);

// ---- 1. a bare `return;` on one path --------------------------------------
const bareReturn = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => inRoute(lines, (ls, s, e) => {
    const at = ls.findIndex((l, k) => k > s && k < e && /if \(!b\) return false;/.test(l));
    if (at === -1) return;
    ls[at] = ls[at].replace('return false;', 'return;');
  }))
  : undefined));
verdict(!crashed(bareReturn) && bareReturn.code !== 0
  && /BEFUND\s+ide-engineering\.js\s+routeCommandResult\(\):\s+return;/.test(bareReturn.out),
  'a bare `return;` is reported - it hands the host undefined', bareReturn,
  [UI_REL + '/ide-engineering.js']);

// ---- 2. a non-boolean return value ----------------------------------------
const nonBoolean = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => inRoute(lines, (ls, s, e) => {
    const at = ls.findIndex((l, k) => k > s && k < e && /return true;\s*$/.test(l));
    if (at === -1) return;
    ls[at] = ls[at].replace(/return true;/, 'return text;');
  }))
  : undefined));
verdict(!crashed(nonBoolean) && nonBoolean.code !== 0
  && /BEFUND[\s\S]*routeCommandResult\(\):\s+return text;/.test(nonBoolean.out),
  'returning a non-boolean is reported', nonBoolean, [UI_REL + '/ide-engineering.js']);

// ---- 3. falling off the end ------------------------------------------------
const fallOff = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => inRoute(lines, (ls, s, e) => {
    let last = -1;
    for (let k = e - 1; k > s; k--) {
      const t = ls[k].trim();
      if (t === '' || t === '}' || t.startsWith('//')) continue;
      last = k; break;
    }
    if (last === -1) return;
    ls[last] = ls[last].replace(/return true;/, '');
  }))
  : undefined));
verdict(!crashed(fallOff) && fallOff.code !== 0
  && /BEFUND[\s\S]*routeCommandResult\(\):[\s\S]*laeuft ohne return heraus/.test(fallOff.out),
  'a function that can fall off its end is reported, not noted', fallOff,
  [UI_REL + '/ide-engineering.js']);

// ---- 4. a call whose result is NOT consumed stays unchecked ---------------
// The dangerous direction: a gate that checks everything stops being a
// statement about contracts and becomes a complaint about the language.
const notConsumed = run((rel, b) => (IDE.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /if \(state\.eng && state\.eng\.routeCommandResult\(r\)\) return;/.test(l));
    if (at === -1) return null;
    lines[at] = lines[at].replace('if (state.eng && state.eng.routeCommandResult(r)) return;',
      'state.eng.routeCommandResult(r);');
    return lines;
  })
  : undefined));
verdict(!crashed(notConsumed) && notConsumed.code === 0
  && consumedCount(notConsumed.out) === 0,
  'a call whose result is discarded is not checked', notConsumed, [UI_REL + '/ide.js']);

// ---- 5. a boolean read on something that is not an add-on handle ----------
const notAHandle = run((rel, b) => (IDE.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /if \(state\.eng && state\.eng\.routeCommandResult\(r\)\) return;/.test(l));
    if (at === -1) return null;
    lines.splice(at + 1, 0, '    if (Number.isFinite(r.ok) && Array.isArray(state.approvals)) return;');
    return lines;
  })
  : undefined));
verdict(!crashed(notAHandle) && notAHandle.code === 0
  && consumedCount(notAHandle.out) === 1,
  'a boolean read on a built-in is not a contract and is not checked',
  notAHandle, [UI_REL + '/ide.js']);

// ---- 6. a non-boolean return inside a NESTED callback is not the
//         consumed function's return --------------------------------------
const nested = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => inRoute(lines, (ls, s, e) => {
    const at = ls.findIndex((l, k) => k > s && k < e && /const files = text\.split/.test(l));
    if (at === -1) return;
    ls[at] = ls[at] + '\n    const loud = items.map((x) => { return String(x).toUpperCase(); });';
  }))
  : undefined));
verdict(!crashed(nested) && nested.code === 0,
  'a non-boolean return inside a nested callback is left alone', nested,
  [UI_REL + '/ide-engineering.js']);

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (7 - bad) + '/7 bewiesen');
process.exit(bad === 0 ? 0 : 1);
