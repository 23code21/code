// Prove `check-engineering-mount.js` can fail.
//
// The defect this gate exists for was a DOCUMENT lying about the CODE: the
// contract said the add-on was unmounted and styled nothing, while the
// product shipped six views with a working stylesheet. A gate for that has to
// fail in both directions - source regressed, and document stale - so most
// mutations below are the inverse of the correction that landed.
//
// Runs on a COPY in tmp, with MILO_REPO_ROOT pointed at the copy. The
// environment variable is the whole reason this works: the first version of
// this harness copied the tree and the gate ignored the copy, so all
// fifteen mutations were no-ops and the run reported "0/15 proven" - which
// reads like a stable gate and meant the opposite. A proof harness that
// silently fails to mutate is worse than no harness.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(require('os').tmpdir(), 'milo-mount-proof');
const REL = [
  'docs/UI_SURFACE.md',
  'apps/desktop/ui/ide.js',
  'apps/desktop/ui/ide.html',
  'apps/desktop/ui/ide-engineering.js',
  'apps/desktop/ui/ide-engineering.css',
  'docs/verification/check-engineering-mount.js',
];
const SRC = {};
for (const rel of REL) SRC[rel] = fs.readFileSync(path.join(ROOT, rel), 'utf8');

function writeTree(mutate) {
  fs.rmSync(TMP, { recursive: true, force: true });
  for (const rel of REL) {
    const p = path.join(TMP, rel);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    let body = mutate(rel, SRC[rel]);
    if (typeof body !== 'string') {
      if (body === undefined) body = SRC[rel];
      else { console.log('mutation returned a non-string for ' + rel); process.exit(1); }
    }
    fs.writeFileSync(p, body, 'utf8');
  }
}

function runGate() {
  const env = Object.assign({}, process.env, { MILO_REPO_ROOT: TMP });
  try {
    return { code: 0, out: String(execFileSync('node', [path.join(TMP, 'docs/verification/check-engineering-mount.js')],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env })) };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: String(e.stdout || '') + String(e.stderr || '') };
  }
}

// By NAME, not by position. The positional version broke the moment REL grew
// a file - two mutations then silently became no-ops and the harness reported
// them as stale anchors, which is a green gate wearing a warning label.
// Same class as the hardcoded ROOT in the first version of this file.
const is = (rel) => {
  if (/UI_SURFACE\.md$/.test(rel)) return 'doc';
  if (/ide\.js$/.test(rel)) return 'js';
  if (/ide\.html$/.test(rel)) return 'entry';
  if (/ide-engineering\.js$/.test(rel)) return 'eng';
  if (/ide-engineering\.css$/.test(rel)) return 'css';
  return 'gate';
};

const MUTATIONS = [
  {
    name: 'the flag goes back to false (the state the doc used to describe)',
    mustGoRed: 'ground truth: the flag is true',
    mutate: (rel, b) => is(rel) === 'js'
      ? b.replace('const MOUNT_ENGINEERING_VIEWS = true;', 'const MOUNT_ENGINEERING_VIEWS = false;') : undefined,
  },
  {
    name: 'install() is no longer called',
    mustGoRed: 'ground truth: the call site is guarded and install() runs',
    mutate: (rel, b) => is(rel) === 'js'
      ? b.replace('if (state.eng) state.eng.install();', '/* not mounted */') : undefined,
  },
  {
    name: 'the add-on stylesheet is unlinked',
    mustGoRed: 'ground truth: the add-on stylesheet is linked AFTER',
    mutate: (rel, b) => is(rel) === 'entry'
      ? b.replace('<link rel="stylesheet" href="ide-engineering.css" />', '') : undefined,
  },
  {
    name: 'the add-on stylesheet is linked BEFORE the host one (cascade flips)',
    mustGoRed: 'ground truth: the add-on stylesheet is linked AFTER',
    mutate: (rel, b) => is(rel) === 'entry'
      ? b.replace(/<link rel="stylesheet" href="ide\.css" \/>\s*/, '')
        .replace(/(<link rel="stylesheet" href="ide-engineering\.css" \/>)/,
          '$1\n    <link rel="stylesheet" href="ide.css" />') : undefined,
  },
  {
    name: 'a fifth add-on view is declared',
    mustGoRed: 'ground truth: six add-on views are declared',
    mutate: (rel, b) => is(rel) === 'eng'
      ? b.replace('const EXTRA_VIEWS = [', "const EXTRA_VIEWS = [\n  { id: 'extra', label: 'Extra', icon: 'M0 0' },") : undefined,
  },
  {
    name: 'the doc drops the superseded-section heading',
    mustGoRed: 'the document carries a superseded-state section',
    mutate: (rel, b) => is(rel) === 'doc'
      ? b.replace(/### Resolved 18\.10\.: the engineering views are mounted/, '### Engineering views') : undefined,
  },
  {
    name: 'the doc asserts the flag is false, unmarked, in the present tense',
    mustGoRed: 'every mention of the flag being false is marked as past tense',
    mutate: (rel, b) => is(rel) === 'doc'
      ? b.replace('| `MOUNT_ENGINEERING_VIEWS = false` |',
        'The flag is `MOUNT_ENGINEERING_VIEWS = false` today.') : undefined,
  },
  {
    name: 'the doc claims the add-on is unmounted, unmarked',
    mustGoRed: '\u0022not mounted\u0022 survives only inside the refutation table',
    mutate: (rel, b) => is(rel) === 'doc'
      ? b.replace('| "imported but not mounted" |', 'The add-on is imported but not mounted.') : undefined,
  },
  {
    name: 'the doc loses all three [now has a view] markers',
    mustGoRed: 'it marks exactly the three capabilities that since gained a view',
    mutate: (rel, b) => is(rel) === 'doc' ? b.replace(/\[now has a view\]/g, '**') : undefined,
  },
  {
    // Deleting only the TABLE ROW is the honest mutation. Deleting every
    // mention of `security` trips the id assertion, but so would deleting one
    // stray word in a sentence - the row is the contract claim, so the row is
    // what gets removed.
    name: 'the doc drops the security view row (the original defect: 6 shipping, 0 rows)',
    mustGoRed: 'every add-on view label appears in the contract document',
    mutate: (rel, b) => is(rel) === 'doc'
      ? b.split('\n').filter((l) => !/^\| `security` \|/.test(l)).join('\n') : undefined,
  },
  {
    name: 'the doc keeps the row but blanks the rail label',
    mustGoRed: 'every add-on view label appears in the contract document',
    mutate: (rel, b) => is(rel) === 'doc' ? b.replace('| Tasks |', '|  |') : undefined,
  },
  {
    name: 'the doc reverts to claiming eight destinations',
    mustGoRed: 'and the document states the arithmetic rather than only one number',
    mutate: (rel, b) => is(rel) === 'doc' ? b.replace(/fourteen/g, 'eight') : undefined,
  },
  {
    // The count assertion became a relation, so removing a BASE destination
    // is what must now turn it red. A gate rewritten to be less brittle has
    // to be rewritten to still bite - otherwise "less brittle" quietly became
    // "does not check".
    name: 'the markup loses a base destination',
    mustGoRed: 'the markup carries at least the eight base destinations',
    // The first version of this passed a REGEX literal to String.replace, which
    // takes a string pattern - so the replace matched nothing and the mutation
    // was a no-op. The harness called it a stale anchor; it was a broken
    // mutation. Anchors are the harness's own failure surface.
    mutate: (rel, b) => (is(rel) === 'entry'
      ? b.replace('<button type="button" class="nav-btn" role="tab" data-view="bench"',
        '<button type="button" class="nav-btn" role="tab" data-view="renamed"') : undefined),
  },
  {
    name: 'VIEWS names a destination the rail does not carry',
    mustGoRed: 'every base destination VIEWS names has a rail target',
    mutate: (rel, b) => (is(rel) === 'js'
      ? b.replace("'bench', 'tools'", "'bench', 'tools', 'ghostview'") : undefined),
  },
  {
    // EVERY rule that names the class has to go, not just its main block. An
    // earlier mutation replaced `.cmdbar { … }` and left `.cmdbar,` in the
    // narrow-window media query - and the gate stayed green, correctly: the
    // class was still defined there, only without its base rule. A mutation
    // that does not remove the definition is a mutation of nothing.
    name: 'the add-on stylesheet loses every rule that names .cmdbar',
    mustGoRed: 'all twelve class names the document lists are defined in ide-engineering.css',
    mutate: (rel, b) => is(rel) === 'css'
      ? b.replace(/^\.cmdbar\s*\{[^}]*\}/m, '.cmdbar-gone { display: none; }')
        .replace(/^\s*\.cmdbar,\s*$/m, '  .cmdbar-gone,') : undefined,
  },
  {
    name: 'the add-on stylesheet redefines .row-item again',
    mustGoRed: 'and the add-on css does not redefine .row-item',
    mutate: (rel, b) => is(rel) === 'css' ? b + '\n.row-item { border-bottom: 1px solid #333; }\n' : undefined,
  },
  {
    name: 'the doc drops the note about the mount guard now asserting true',
    mustGoRed: 'the document records that the mount guard now asserts true, not off',
    mutate: (rel, b) => is(rel) === 'doc'
      ? b.replace(/One guard that changed meaning[\s\S]*?not at the flag\.\s*/, '') : undefined,
  },
];

writeTree(() => undefined);
const base = runGate();
console.log('baseline (unmutated copy): exit=' + base.code
  + (base.code === 0 ? '   GREEN, as required' : '   PROBLEM: already red\n' + base.out));
console.log('');
// The line that would have caught the ROOT bug: prove the gate reads the
// copy, not the original, by proving it can see a defect only the copy has.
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
    console.log('          the mutation changed nothing - the anchor is stale, and a');
    console.log('          no-op mutation would have been scored as a pass above');
    bad++;
    continue;
  }
  const r = runGate();
  const red = r.code !== 0 && r.out.includes('FAIL  ' + m.mustGoRed);
  console.log((red ? 'PROVEN     ' : 'NOT PROVEN ') + m.name);
  if (red) {
    const names = [];
    r.out.split('\n').forEach((l) => {
      if (l.startsWith('FAIL ')) {
        const n = l.replace(/^FAIL\s+/, '').split(' - ')[0];
        if (names.indexOf(n) === -1) names.push(n);
      }
    });
    const extra = names.filter((n) => n.indexOf(m.mustGoRed) === -1);
    if (extra.length) console.log('            also caught: ' + extra.join(', '));
  } else {
    console.log('            exit=' + r.code + ', expected red on: ' + m.mustGoRed);
    bad++;
  }
}

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (MUTATIONS.length - bad) + '/' + MUTATIONS.length
  + ' mutations proven capable of turning the gate red');
process.exit(bad === 0 ? 0 : 1);