// Prove `check-shortcut-reach.js` can fail.
//
// The defect it exists for: `VIEWS` held eight destinations, the key pattern
// was /^[1-9]$/, and Strg+9 indexed past the end. `setView(undefined)` returned
// on its first line, after `preventDefault()` had already eaten the key. A
// digit that does nothing and says nothing.
//
// Every mutation below removes exactly one half of that.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-shortcut-proof');
const GATE = path.join(ROOT, 'docs/verification/check-shortcut-reach.js');
const REL = [
  'apps/desktop/ui/ide.js',
  'apps/desktop/ui/ide-engineering.js',
  'apps/desktop/ui/ide.html',
  'docs/verification/check-shortcut-reach.js',
];
const SRC = {};
for (const rel of REL) SRC[rel] = fs.readFileSync(path.join(ROOT, rel), 'utf8');
const EOL = SRC['apps/desktop/ui/ide.js'].indexOf('\r\n') !== -1 ? '\r\n' : '\n';
const nl = (s) => s.split('\n').join(EOL);

function writeTree(mutate) {
  fs.rmSync(TMP, { recursive: true, force: true });
  for (const rel of REL) {
    const p = path.join(TMP, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    let body = SRC[rel];
    if (mutate) {
      const out = mutate(rel, body);
      if (typeof out === 'string') body = out;
    }
    fs.writeFileSync(p, body, 'utf8');
  }
}

function runGate() {
  const env = Object.assign({}, process.env, { MILO_REPO_ROOT: TMP });
  try {
    return { code: 0, out: String(execFileSync('node', [GATE], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env })) };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: String(e.stdout || '') + String(e.stderr || '') };
  }
}

const isJs = (rel) => /ide\.js$/.test(rel);
const isHtml = (rel) => /ide\.html$/.test(rel);

const GUARD = nl('    if (!target) return;');
const MUTATIONS = [
  {
    name: 'the range guard is removed (the original defect)',
    mustGoRed: 'and refuses a digit with no destination',
    mutate: (rel, b) => (isJs(rel) ? b.replace(GUARD, '') : undefined),
  },
  {
    name: 'preventDefault moves BEFORE the guard (an unbound digit eats the key)',
    mustGoRed: 'the refusal comes BEFORE preventDefault',
    mutate: (rel, b) => (isJs(rel)
      ? b.replace(nl('    if (!target) return;\n    e.preventDefault();'),
        nl('    e.preventDefault();\n    if (!target) return;')) : undefined),
  },
  {
    name: 'every digit opens the first view',
    mustGoRed: 'indexed by the key pressed, not by a constant',
    mutate: (rel, b) => (isJs(rel)
      ? b.replace(nl('    const target = VIEWS[Number(e.key) - 1];'),
        nl('    const target = VIEWS[0];')) : undefined),
  },
  {
    name: 'VIEW_KEY_MAX falls below the pattern (a digit outside the constant)',
    mustGoRed: 'the highest accepted digit is never past VIEW_KEY_MAX',
    mutate: (rel, b) => (isJs(rel) ? b.replace('const VIEW_KEY_MAX = 9;', 'const VIEW_KEY_MAX = 4;') : undefined),
  },
  {
    name: 'VIEW_KEY_MAX disappears entirely',
    mustGoRed: 'VIEW_KEY_MAX is declared',
    mutate: (rel, b) => (isJs(rel) ? b.replace('const VIEW_KEY_MAX = 9;', '') : undefined),
  },
  {
    name: 'the key pattern widens to accept a tenth digit',
    mustGoRed: 'the key pattern is known',
    mutate: (rel, b) => (isJs(rel) ? b.replace(/\/\^\[1-9\]\$\//, '/^[1-9a]$/') : undefined),
  },
  {
    name: 'a rail title advertises a digit that does not exist',
    mustGoRed: 'no rail title advertises a digit beyond the destinations',
    mutate: (rel, b) => (isHtml(rel)
      ? b.replace('Benchmarks (Ctrl+5)', 'Benchmarks (Ctrl+19)') : undefined),
  },
  {
    name: 'two destinations claim the same digit',
    mustGoRed: 'no two rail destinations claim the same digit',
    mutate: (rel, b) => (isHtml(rel)
      ? b.replace('Tools and Apps (Ctrl+6)', 'Tools and Apps (Ctrl+4)') : undefined),
  },
  {
    name: 'a digit is shifted so it no longer matches viewShortcut',
    mustGoRed: 'the digits agree with viewShortcut (index + 1)',
    mutate: (rel, b) => (isHtml(rel)
      ? b.replace('Plugins (Ctrl+7)', 'Plugins (Ctrl+2)') : undefined),
  },
  {
    // The GEV IERTSTRICH. An earlier version of this gate searched for an
    // ASCII hyphen and reported the hint as absent - it could not read its own
    // product. Deleting the hint must therefore be detected against the
    // typographic dash, or the check silently stops being about anything.
    name: 'the setup hint loses its range',
    mustGoRed: 'the setup hint states a range',
    mutate: (rel, b) => (isJs(rel)
      ? b.replace(/Ctrl\+1[\u2013-]9/, 'View') : undefined),
  },
  {
    name: 'the hint counts destinations that no longer exist',
    mustGoRed: 'and the range matches the base destination count',
    mutate: (rel, b) => (isJs(rel) ? b.replace(/Ctrl\+1[\u2013-]9/, 'Ctrl+1\u20137') : undefined),
  },
];

writeTree(null);
const base = runGate();
console.log('baseline (unmutated copy): exit=' + base.code
  + (base.code === 0 ? '   GREEN, as required' : '   PROBLEM: already red\n' + base.out));
console.log('');
if (base.code !== 0) process.exit(1);

let bad = 0;
for (const m of MUTATIONS) {
  let applied = false;
  writeTree((rel, b) => {
    const out = m.mutate(rel, b);
    if (typeof out === 'string' && out !== b) applied = true;
    return typeof out === 'string' ? out : undefined;
  });
  if (!applied) {
    console.log('NOT PROVEN ' + m.name);
    console.log('          the mutation changed nothing - stale anchor, not a green gate');
    bad++;
    continue;
  }
  const r = runGate();
  const crashed = /Error:|at Object\.<anonymous>/.test(r.out);
  const red = r.code !== 0 && !crashed && r.out.indexOf('FAIL  ' + m.mustGoRed) !== -1;
  console.log((red ? 'PROVEN     ' : 'NOT PROVEN ') + m.name);
  if (red) {
    const names = [];
    r.out.split('\n').forEach((l) => {
      if (l.indexOf('FAIL ') === 0) {
        const n = l.replace(/^FAIL\s+/, '').split(' - ')[0];
        if (names.indexOf(n) === -1) names.push(n);
      }
    });
    const extra = names.filter((n) => n.indexOf(m.mustGoRed) === -1);
    if (extra.length) console.log('            also caught: ' + extra.join(', '));
  } else {
    console.log('            exit=' + r.code + (crashed ? '  THE GATE CRASHED, which is not a report' : '')
      + ', expected red on: ' + m.mustGoRed);
    bad++;
  }
}

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (MUTATIONS.length - bad) + '/' + MUTATIONS.length
  + ' mutations proven capable of turning the gate red');
process.exit(bad === 0 ? 0 : 1);