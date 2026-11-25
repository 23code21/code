// Prove `check-stale-panel.js` bites - and prove it stays quiet where it must.
//
// Five cases, and the last two matter as much as the first three:
//
//   * removing the clearing line from a REAL site is caught (not only appended
//     code: the mutation edits the line the surface has been shipping),
//   * a helper that stops emptying its panel is caught on the helper's own
//     body, not on its eleven callers,
//   * renaming the helper is caught, because a gate that quietly stops
//     matching its own code is the worst kind of green,
//   * and a REPLACING write in a failure branch stays green - that is the
//     rule this gate had too tight at first, and without a negative control
//     for it the next editor would tighten it again.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-stale-panel-proof');
const GATE_REL = 'docs/verification/check-stale-panel.js';
const GATE = path.join(TMP, GATE_REL);   // executed FROM the mirror
const REL = ['apps/desktop/ui/ide.js', 'apps/desktop/ui/ide-engineering.js', GATE_REL];
const SRC = {};
for (const r of REL) SRC[r] = fs.readFileSync(path.join(ROOT, r), 'utf8');
const IDE = /ide\.js$/;
const ENG = /ide-engineering\.js$/;

function run(mutate) {
  fs.rmSync(TMP, { recursive: true, force: true });
  const applied = [];
  for (const r of REL) {
    const p = path.join(TMP, r);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    let b = SRC[r];
    if (mutate) {
      const o = mutate(r, b);
      // `String.replace` returns the SAME STRING when the pattern is not
      // found, so `typeof o === 'string'` is not proof that anything changed.
      // The first version of this harness believed it and reported
      // "HARNESS: Mutation ohne Wirkung" never - while one of its six cases
      // was quietly doing nothing, because the anchor hardcoded \r\n and the
      // engineering module is LF.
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

// Anchors are found by CONTENT, never by a hardcoded line ending: this surface
// is CRLF in one module and LF in the other, and an anchor that misses is a
// mutation that does nothing.
function editLines(b, change) {
  const lines = b.split(/\r?\n/);
  const out = change(lines);
  return out === null ? undefined : out.join('\n');
}

const crashed = (r) => /Error:|at Object\.<anonymous>/.test(r.out);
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
  console.log('  ' + r.out.split('\n').slice(-8).map((l) => '  ' + l).join('\n'));
  bad++;
};

// ---- 0. the real source ----------------------------------------------------
const real = run(null);
console.log('=== die echte Quelle ===');
console.log('  ' + real.out.split('\n').filter((l) => /Fehlerzweige|OK|FAIL/.test(l)).join('\n  '));
console.log('  exit=' + real.code + '\n');
verdict(real.code === 0 && !crashed(real) && /Findings: 0/.test(real.out),
  'the shipped sources clear every panel they append to', real);

// ---- 1. the clearing line removed from a real site ------------------------
// An edit of the line the surface actually ships, not an appended fixture: if
// the gate only noticed fresh code at the end of the file it would pass here.
const dropped = run((rel, b) => (IDE.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /els\.filesTree\.appendChild\(blank\(String\(e\)\)\)/.test(l));
    if (at === -1 || !/els\.filesTree\.textContent\s*=\s*'';/.test(lines[at - 1] || '')) return null;
    lines.splice(at - 1, 1);
    return lines;
  })
  : undefined));
verdict(!crashed(dropped) && dropped.code !== 0
  && /appends into els\.filesTree without emptying it first/.test(dropped.out),
  'removing the clear from a real catch block is caught', dropped, ['apps/desktop/ui/ide.js']);

// ---- 2. the clearing helper stops clearing ---------------------------------
const helperDead = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /function resetBody\s*\(/.test(l));
    if (at === -1) return null;
    const idx = lines.findIndex((l, k) => k > at && k < at + 12 && /\bn\.textContent\s*=\s*'';/.test(l));
    if (idx === -1) return null;
    lines.splice(idx, 1);
    return lines;
  })
  : undefined));
verdict(!crashed(helperDead) && helperDead.code !== 0
  && /resetBody\(\) does not empty the panel it returns/.test(helperDead.out),
  'a helper that no longer empties its panel is caught on its own body',
  helperDead, ['apps/desktop/ui/ide-engineering.js']);

// ---- 3. the helper is renamed ----------------------------------------------
const renamed = run((rel, b) => (ENG.test(rel)
  ? b.replace(/resetBody/g, 'freshBody')
  : undefined));
verdict(!crashed(renamed) && renamed.code !== 0
  && /clearing idiom this gate knows/.test(renamed.out),
  'renaming the helper is caught instead of silently matching nothing',
  renamed, ['apps/desktop/ui/ide-engineering.js']);

// ---- 4. a REPLACING write stays green --------------------------------------
// `x.textContent = 'Fehler'` cannot leave a stale list behind: it replaces the
// content. The first version of this gate flagged exactly this shape, on a
// button and on a label, and was wrong twice.
const assigning = run((rel, b) => (IDE.test(rel)
  ? b + "\nfunction __probe_assign__() {\n  try { els.__nothing(); }\n"
    + "  catch (e) { els.footerNote.textContent = String(e); }\n}\n"
  : undefined));
verdict(!crashed(assigning) && assigning.code === 0 && /Findings: 0/.test(assigning.out),
  'a failure branch that ASSIGNS the message stays green', assigning,
  ['apps/desktop/ui/ide.js']);

// ---- 5. so does replaceChildren --------------------------------------------
const replacing = run((rel, b) => (IDE.test(rel)
  ? b + "\nfunction __probe_replace__() {\n  try { els.__nothing(); }\n"
    + "  catch (e) { els.planBody.replaceChildren(el('div', null, String(e))); }\n}\n"
  : undefined));
verdict(!crashed(replacing) && replacing.code === 0 && /Findings: 0/.test(replacing.out),
  'and one that replaces the children outright stays green too', replacing,
  ['apps/desktop/ui/ide.js']);

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (6 - bad) + '/6 bewiesen');
process.exit(bad === 0 ? 0 : 1);
