// Prove `placeholder-survey.js` can find a planted placeholder.
//
// A survey that reports "0 candidates" is indistinguishable from a survey that
// cannot see. The surface's own header claims it "renders no placeholder", and
// this survey's value depends on that claim being CHECKABLE - so it has to be
// shown failing when a placeholder is there.
//
// Runs on a copy, with MILO_REPO_ROOT pointed at it.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-placeholder-proof');
// The gate runs FROM the mirror. Pointing MILO_REPO_ROOT at a copy while
// executing the real file makes every mutation of the gate itself a no-op -
// which is how the sibling proof `prove-empty-state-survey.js` first reported
// "a documented candidate does not turn the selftest red" for a tree where it
// did exactly that.
const GATE_REL = 'docs/verification/placeholder-survey.js';
const GATE = path.join(TMP, GATE_REL);
const REL = ['apps/desktop/ui/ide.js', 'apps/desktop/ui/ide-engineering.js', GATE_REL];
const SRC = {};
for (const r of REL) SRC[r] = fs.readFileSync(path.join(ROOT, r), 'utf8');
const EOL = SRC['apps/desktop/ui/ide.js'].indexOf('\r\n') !== -1 ? '\r\n' : '\n';
const nl = (s) => s.split('\n').join(EOL);

function run(mutate) {
  fs.rmSync(TMP, { recursive: true, force: true });
  for (const r of REL) {
    const p = path.join(TMP, r);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    let b = SRC[r];
    if (mutate) { const o = mutate(r, b); if (typeof o === 'string') b = o; }
    fs.writeFileSync(p, b, 'utf8');
  }
  try {
    return { code: 0, out: String(execFileSync('node', [GATE, '--selftest'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: Object.assign({}, process.env, { MILO_REPO_ROOT: TMP }) })) };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: String(e.stdout || '') + String(e.stderr || '') };
  }
}

// The survey's whole product is `file:line`. A finding that is detected but
// cited at the wrong line is half a finding, and it looks complete in a log.
// So every planted case is checked twice: detected AND the cited line, opened
// in the mirror, really contains what was planted. The second check also
// proves the plant landed at all.
//
// The line is looked up BY MARKER, not by "the first `ide.js:` in the output":
// the sections print in a fixed order and the time-based findings come before
// the status findings, so "first match" silently pointed at L251 for a plant
// that sits at L4331. That was a bug in this checker, and it looked exactly
// like a bug in the survey.
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const citedLine = (out, file, marker) => {
  const m = new RegExp('^\\s*' + esc(file) + ':(\\d+):.*' + esc(marker), 'm').exec(out);
  return m ? parseInt(m[1], 10) : -1;
};
const lineAt = (file, n) => {
  const p = path.join(TMP, 'apps/desktop/ui', file);
  if (n < 1) return null;
  const lines = fs.readFileSync(p, 'utf8').split(/\r?\n/);
  return lines[n - 1] === undefined ? null : lines[n - 1].trim();
};

console.log('=== Selbsttest gegen die echte Quelle ===');
const base = run(null);
base.out.split('\n').forEach((l) => console.log('  ' + l));
console.log('  exit=' + base.code);
console.log('');

// The survey has to be shown NOTICING a planted placeholder, which means
// appending one to the copy rather than looking for a line that already
// exists. The first version of this file searched for
// `main.appendChild(el('div', 'row-sub', '42 Dateien'));` and for
// `note('Status: OK');` - neither is in the source, so both mutations were
// no-ops and the harness reported "0 of 2 detected". That reads as a survey
// that cannot see. It is a proof that plants nothing.
const PLANT = [
  {
    name: 'a hardcoded count is rendered instead of the payload',
    into: /ide\.js$/,
    file: 'ide.js',
    marker: '42 Dateien',
    code: nl("\nfunction __planted_count__() {\n"
      + "  const main = el('div', 'row-item');\n"
      + "  main.appendChild(el('div', 'row-sub', '42 Dateien'));\n"
      + "}\n"),
  },
  {
    name: 'a status is invented rather than read',
    into: /ide\.js$/,
    file: 'ide.js',
    marker: 'Status: OK',
    code: nl("\nfunction __planted_status__() {\n"
      + "  setStatus('Status: OK');\n"
      + "}\n"),
  },
  {
    // The add-on renders four panels. A survey that only read ide.js would
    // have been a promise about one file, and planting here is what proves
    // the second module is actually searched.
    name: 'the same placeholder in the engineering add-on',
    into: /ide-engineering\.js$/,
    file: 'ide-engineering.js',
    marker: '7 Ergebnisse',
    code: nl("\nfunction __planted_eng__() {\n"
      + "  const box = el('div', 'row-item');\n"
      + "  box.appendChild(el('div', 'row-sub', '7 Ergebnisse'));\n"
      + "}\n"),
  },
];

let bad = 0;
for (const p of PLANT) {
  const r = run((rel, b) => (p.into.test(rel) ? b + p.code : undefined));
  const crashed = /Error:|at Object\.<anonymous>/.test(r.out);
  const n = citedLine(r.out, p.file, p.marker);
  const detected = !crashed && n > 0;
  console.log((detected ? 'DETECTED  ' : 'MISSED    ') + p.name);
  if (detected) {
    const line = r.out.split('\n').find((l) => l.indexOf(p.marker) !== -1);
    const at = lineAt(p.file, n);
    const pointerOk = at !== null && at.indexOf(p.marker) !== -1;
    console.log('            ' + (line || '').trim());
    console.log('            ' + p.file + ':' + n + ' -> ' + (at === null ? 'ZEIGER AUSSERHALB' : at));
    if (!pointerOk) {
      console.log('            ZEIGER FALSCH - gefunden, aber nicht dort zitiert wo es steht');
      bad++;
    }
  } else {
    console.log('            exit=' + r.code + (crashed ? '  ABSTURZ' : '')
      + '  - der Survey hat es nicht gesehen');
    bad++;
  }
}

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (PLANT.length - bad) + '/' + PLANT.length + ' gepflanzte Platzhalter erkannt');
process.exit(bad === 0 ? 0 : 1);
