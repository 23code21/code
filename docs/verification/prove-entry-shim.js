// Prove `check-entry-shim.js` can fail.
//
// The defect this gate exists for is not "the shim is broken today" - it is
// that deleting the meta refresh would leave twenty-seven gates green while the
// shipped path showed a page with one link. Nothing follows the shim, so
// nothing would notice. Every mutation below therefore removes exactly the
// thing that makes the shim a shim.
//
// Runs on a copy, with MILO_REPO_ROOT pointed at it.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-shim-proof');
const GATE = path.join(ROOT, 'docs/verification/check-entry-shim.js');

const REL = [
  'apps/desktop/ui/index.html',
  'apps/desktop/ui/ide.html',
  // Needed by the gate's reachability walk, which follows <script src> and
  // then the imports of each script. Copying only the HTML left it throwing
  // ENOENT on ide.js - the same "the proof environment is not the product"
  // trap as the hardcoded ROOT in prove-engineering-mount.js.
  //
  // Every module the entry can reach has to be here, or the "no <script src>
  // points at a file that is not there" assertion fires on the COPY rather
  // than on the product - which is how this file once reported
  // `video-studio.js, milo-studios-launch.js` as missing while both sat on
  // disk. The list is derived, not hand-kept, so a new surface is included by
  // being present rather than by being remembered.
  'apps/desktop/ui/ide.js',
  'apps/desktop/ui/ide-engineering.js',
  'apps/desktop/ui/video-studio.js',
  'apps/desktop/ui/milo-studios-launch.js',
  'apps/desktop/ui/milo-studios.js',
  'apps/desktop/src-tauri/tauri.conf.json',
  'docs/verification/check-entry-shim.js',
];
const SRC = {};
for (const rel of REL) SRC[rel] = fs.readFileSync(path.join(ROOT, rel), 'utf8');
const EOL = SRC['apps/desktop/ui/index.html'].indexOf('\r\n') !== -1 ? '\r\n' : '\n';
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

const isShim = (rel) => rel === 'apps/desktop/ui/index.html';
const isEntry = (rel) => rel === 'apps/desktop/ui/ide.html';
const isConf = (rel) => rel === 'apps/desktop/src-tauri/tauri.conf.json';

const REFRESH = '<meta http-equiv="refresh" content="0; url=ide.html" />';

const MUTATIONS = [
  {
    name: 'the meta refresh is deleted (the defect the gate exists for)',
    mustGoRed: 'index.html carries a meta refresh',
    mutate: (rel, b) => (isShim(rel) ? b.replace(nl(REFRESH), '') : undefined),
  },
  {
    name: 'the refresh points somewhere else',
    mustGoRed: 'and it points at ide.html',
    mutate: (rel, b) => (isShim(rel) ? b.replace('url=ide.html', 'url=app.html') : undefined),
  },
  {
    name: 'the refresh is delayed, so the user sees the shim first',
    mustGoRed: 'the refresh is immediate',
    mutate: (rel, b) => (isShim(rel) ? b.replace('content="0; url=ide.html"', 'content="5; url=ide.html"') : undefined),
  },
  {
    name: 'the shim starts loading the legacy surface',
    mustGoRed: 'and in particular no app.js',
    mutate: (rel, b) => (isShim(rel)
      ? b.replace('</body>', '  <script src="app.js"></script>\n</body>') : undefined),
  },
  {
    name: 'the shim loads any script at all',
    mustGoRed: 'the shim loads no script of its own',
    mutate: (rel, b) => (isShim(rel)
      ? b.replace('</body>', '  <script src="extra.js"></script>\n</body>') : undefined),
  },
  {
    name: 'the shim grows an inline handler',
    mustGoRed: 'it has no inline handler or inline script',
    mutate: (rel, b) => (isShim(rel)
      ? b.replace('<p>', '<p onclick="alert(1)">') : undefined),
  },
  {
    name: 'ide.html stops being the surface',
    mustGoRed: 'ide.html exists and is the surface',
    mutate: (rel, b) => (isEntry(rel) ? b.replace('id="view-chat"', 'id="view-somethingelse"') : undefined),
  },
  {
    // A second surface arrived as a decision, not an accident, so the gate
    // names documents instead of counting them. This proves the naming still
    // reacts: a fourth document that loads nothing is reported, and a shim
    // that starts loading one is caught by the boundary assertion.
    name: 'the shim starts forwarding by loading a surface instead of refreshing',
    mustGoRed: 'the shim is not one of the surfaces',
    mutate: (rel, b) => (isShim(rel)
      ? b.replace('</body>', '  <script src="milo-studios.js"></script>\n</body>') : undefined),
  },
  {
    name: 'frontendDist stops resolving to the UI directory',
    mustGoRed: 'frontendDist resolves to this directory',
    mutate: (rel, b) => (isConf(rel) ? b.replace('"../ui"', '"../somewhere-else"') : undefined),
  },
  {
    name: 'a devUrl appears that could serve a third document',
    mustGoRed: 'and there is no devUrl that could serve a third document',
    mutate: (rel, b) => (isConf(rel)
      ? b.replace('"frontendDist": "../ui"', '"frontendDist": "../ui",\n    "devUrl": "http://localhost:5173/"') : undefined),
  },
  {
    name: 'the entry document starts linking the legacy stylesheet',
    mustGoRed: 'style.css is genuinely unlinked from the entry',
    mutate: (rel, b) => (isEntry(rel)
      ? b.replace('<link rel="stylesheet" href="ide.css" />',
        '<link rel="stylesheet" href="ide.css" />\n    <link rel="stylesheet" href="style.css" />') : undefined),
  },
  {
    name: 'the entry document starts importing the legacy surface',
    mustGoRed: 'app.js is genuinely unreachable from the entry',
    mutate: (rel, b) => (isEntry(rel)
      ? b.replace('<script type="module" src="ide.js"></script>',
        '<script type="module" src="ide.js"></script>\n  <script src="app.js"></script>') : undefined),
  },
  {
    // The first version of the gate threw ENOENT here, so the harness saw
    // exit=1 and scored the mutation as caught while no assertion had run. A
    // gate that dies on the regression is not evidence - the proof harness
    // has to see the assertion name, and it can only see it if the gate
    // reports instead of crashing.
    name: 'a <script src> points at a file that does not exist',
    mustGoRed: 'no <script src> points at a file that is not there',
    mutate: (rel, b) => (isEntry(rel)
      ? b.replace('<script type="module" src="ide.js"></script>',
        '<script type="module" src="ide.js"></script>\n  <script src="typo-ide.js"></script>') : undefined),
  },
];

writeTree(null);
const base = runGate();
console.log('baseline (unmutated copy): exit=' + base.code
  + (base.code === 0 ? '   GREEN, as required' : '   PROBLEM: already red\n' + base.out));
console.log('line ending taken from index.html: ' + JSON.stringify(EOL));
console.log('');

// The assertion names below are matched as SUBSTRINGS, and every one of them
// was typed by hand. That cost this file two false "NOT PROVEN" reports: the
// gate went red on `and no <script src> points at a file that is not there`
// while the harness looked for `no <script src> points at a file that is not
// there` - the leading conjunction missing. A missing word reads exactly like a
// missing check, which is the failure this whole exercise is about.
const namesInGate = (() => {
  const src = fs.readFileSync(GATE, 'utf8');
  const out = [];
  for (const m of src.matchAll(/ok\(\s*\n?\s*'([^']+)'/g)) out.push(m[1]);
  return out;
})();
const canonical = (name) => {
  const hit = namesInGate.find((n) => n.indexOf(name) !== -1);
  return hit || name;
};
console.log('assertions in the gate: ' + namesInGate.length);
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
  const want = canonical(m.mustGoRed);
  const red = r.code !== 0 && r.out.indexOf('FAIL  ' + want) !== -1;
  console.log((red ? 'PROVEN     ' : 'NOT PROVEN ') + m.name);
  if (red) {
    const names = [];
    r.out.split('\n').forEach((l) => {
      if (l.indexOf('FAIL ') === 0) {
        const n = l.replace(/^FAIL\s+/, '').split(' - ')[0];
        if (names.indexOf(n) === -1) names.push(n);
      }
    });
    const extra = names.filter((n) => n.indexOf(want) === -1);
    if (extra.length) console.log('            also caught: ' + extra.join(', '));
  } else {
    // A crash is not a caught mutation: the gate never reached an assertion.
    const crashed = /Error:|at Object\.<anonymous>|at Module\./.test(r.out);
    console.log('            exit=' + r.code + (crashed ? '  THE GATE CRASHED, which is not a report'
      : '') + ', expected red on: ' + want);
    if (crashed) console.log('            first lines: ' + r.out.split('\n').slice(0, 3).join(' | '));
    bad++;
  }
}

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (MUTATIONS.length - bad) + '/' + MUTATIONS.length
  + ' mutations proven capable of turning the gate red');
process.exit(bad === 0 ? 0 : 1);