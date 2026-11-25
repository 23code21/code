// Prove `empty-state-survey.js` bites, and prove the machinery it now depends
// on: a comment stripper that must not move a single line and must not cut
// inside a string literal.
//
// Both of those are new to this file and both are silent when wrong. The
// earlier version stripped block comments with one regex, which shifted every
// index after the first multi-line comment (92 lines in ide.js) - the survey
// kept printing plausible rows made of unrelated text, and a panel planted at
// the end of the file was reported absent from a file that contained it. So
// the plant below goes at the END, where a collapsing stripper cannot reach,
// and two more plants attack the lexer from both sides.
//
// The documented-candidate case is here too, because a survey of this kind is
// tempting to collapse into "no candidates" - which a `blank()` call in a
// function that paints no list would satisfy.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-empty-proof');
// The gate is EXECUTED from the mirror, not from the repo. The first version
// ran the real file with MILO_REPO_ROOT pointing at the mirror: every mutation
// of the survey itself was then a no-op, and the two cases that depend on it
// reported a green run where a planted entry should have been. Mutations of a
// file that is merely READ are not enough - the file being run has to be the
// one that was changed.
const GATE_REL = 'docs/verification/empty-state-survey.js';
const REL = ['apps/desktop/ui/ide.js', 'apps/desktop/ui/ide-engineering.js', GATE_REL];
const SRC = {};
for (const r of REL) SRC[r] = fs.readFileSync(path.join(ROOT, r), 'utf8');
const EOL = SRC['apps/desktop/ui/ide.js'].indexOf('\r\n') !== -1 ? '\r\n' : '\n';
const nl = (s) => s.split('\n').join(EOL);
const IDE = /ide\.js$/;
const GATE = path.join(TMP, GATE_REL);

function run(mutate, args) {
  fs.rmSync(TMP, { recursive: true, force: true });
  const applied = [];
  const skipped = [];
  for (const r of REL) {
    const p = path.join(TMP, r);
    fs.mkdirSync(path.dirname(p), { recursive: true });
    let b = SRC[r];
    if (mutate) {
      const o = mutate(r, b);
      // `String.replace` hands back the SAME STRING when nothing matched, so
      // `typeof o === 'string'` proves nothing. Without this comparison a case
      // whose anchor misses runs against an unplanted tree and reports a
      // verdict about the gate that was never put to the test.
      if (typeof o === 'string' && o !== b) { b = o; applied.push(r); } else skipped.push(r);
    }
    fs.writeFileSync(p, b, 'utf8');
  }
  let r;
  try {
    r = { code: 0, out: String(execFileSync('node', [GATE].concat(args || []),
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: Object.assign({}, process.env, { MILO_REPO_ROOT: TMP }) })) };
  } catch (e) {
    r = { code: e.status === undefined ? -1 : e.status, out: String(e.stdout || '') + String(e.stderr || '') };
  }
  // A mutation that changed nothing is a silent pass. Reporting WHICH files
  // were touched lets a verdict say "the harness never planted anything"
  // instead of blaming the gate for it.
  r.applied = applied;
  r.skipped = skipped;
  return r;
}

// A crash is not a report: a gate that dies on the regression says nothing,
// and exit=1 read as "caught" is how a broken harness passes itself.
// And a mutation that changed nothing is not a report either.
const crashed = (r) => /Error:|at Object\.<anonymous>/.test(r.out);
const touched = (r, rels) => rels.every((x) => r.applied.indexOf(x) !== -1);

let bad = 0;
const verdict = (proved, label, r, mustTouch) => {
  const planted = !mustTouch || touched(r, mustTouch);
  console.log((proved && planted ? 'PROVEN     ' : 'NOT PROVEN ') + label);
  if (!(proved && planted)) {
    console.log('  exit=' + r.code + (crashed(r) ? '  ABSTURZ' : ''));
    if (mustTouch && !planted) {
      console.log('  HARNESS: die Mutation hat nichts verändert - verändert: '
        + (r.applied.join(', ') || '(nichts)') + '  erwartet: ' + mustTouch.join(', '));
    }
    console.log('  ' + r.out.split('\n').slice(-10).map((l) => '  ' + l).join('\n'));
    bad++;
  }
};

// ---- 0. the real source ----------------------------------------------------
console.log('=== die echte Quelle ===');
const real = run(null, ['--selftest']);
for (const l of real.out.split('\n')) if (/PASS|FAIL|passed/.test(l)) console.log('  ' + l);
console.log('  exit=' + real.code + '\n');
verdict(real.code === 0 && !crashed(real), 'selftest green on the unplanted tree', real);

// ---- 1. a panel that fetches, paints, and has no empty branch --------------
// Appended at the END of ide.js. That is the position a collapsing stripper
// cannot reach: the earlier proof planted here and was told the function did
// not exist.
const PAINTER = (extra) => nl('\n'
  + 'async function refreshGhosts() {\n'
  + extra
  + "  const rows = await invoke('list_ghosts');\n"
  + '  const box = el("div", "row-item");\n'
  + '  rows.forEach((g) => box.appendChild(el("span", null, g.name)));\n'
  + '  els.setupBody.appendChild(box);\n'
  + '}\n');

const noEmpty = run((rel, b) => (IDE.test(rel) ? b + PAINTER('') : undefined));
verdict(!crashed(noEmpty)
  && /refreshGhosts\s+leer-Zweig: NEIN/.test(noEmpty.out)
  && /ungeklaert: 1/.test(noEmpty.out),
  'a planted panel at the end of the file is found and counted as unexplained',
  noEmpty, ['apps/desktop/ui/ide.js']);

const noEmptySelf = run((rel, b) => (IDE.test(rel) ? b + PAINTER('') : undefined), ['--selftest']);
verdict(!crashed(noEmptySelf) && noEmptySelf.code !== 0
  && /FAIL\s+every candidate has a recorded reason/.test(noEmptySelf.out),
  'and the selftest goes red on it, naming the reason clause',
  noEmptySelf, ['apps/desktop/ui/ide.js']);

// ---- 2. the empty branch hidden in a multi-line block comment --------------
// If comments are not removed, `HAS_EMPTY` matches and the survey reports a
// clean bill of health for a panel that would render nothing. This is the
// negative control for the stripper, and it is also the multi-line block
// comment that made the old stripper shift every index.
const inComment = run((rel, b) => (IDE.test(rel)
  ? b + PAINTER('  /* the caller handles this:\n'
    + '     blank(box); */\n')
  : undefined));
verdict(!crashed(inComment)
  && /refreshGhosts\s+leer-Zweig: NEIN/.test(inComment.out),
  'an empty branch that exists only inside a block comment does not count',
  inComment, ['apps/desktop/ui/ide.js']);

// ---- 3. a real empty branch behind a URL in a string -----------------------
// The opposite attack. `//` inside a string literal is not a comment; a
// stripper that believes otherwise truncates the line and loses the `blank()`
// that follows it, turning a correct panel into a reported candidate.
const urlInString = run((rel, b) => (IDE.test(rel)
  ? b + PAINTER('  const see = "open https://example.invalid/ghost"; blank(box);\n')
  : undefined));
verdict(!crashed(urlInString)
  && /refreshGhosts\s+leer-Zweig: ja/.test(urlInString.out),
  'a real empty branch after a URL inside a string is still seen',
  urlInString, ['apps/desktop/ui/ide.js']);

// ---- 4. a documented candidate stays acceptable ---------------------------
// The half that stops this becoming "no candidates". Adding the planted
// function to ACCOUNTED must keep the selftest green - a gate that demands an
// empty list would be satisfied by a `blank()` in a function that paints none.
const documented = run((rel, b) => {
  if (IDE.test(rel)) return b + PAINTER('');
  if (/empty-state-survey\.js$/.test(rel)) {
    return b.replace(/const ACCOUNTED = \{/, "const ACCOUNTED = {\n  refreshGhosts: 'test',");
  }
  return undefined;
}, ['--selftest']);
verdict(!crashed(documented) && documented.code === 0,
  'a candidate WITH a recorded reason does not turn the selftest red',
  documented, ['apps/desktop/ui/ide.js', GATE_REL]);

// ---- 5. a recorded reason that has gone stale ------------------------------
// The other direction of the same list. An ACCOUNTED entry that no longer
// matches anything is an anchor asserting something about code that changed;
// if that passes silently it rots into a lie.
const stale = run((rel, b) => (/empty-state-survey\.js$/.test(rel)
  ? b.replace(/const ACCOUNTED = \{/, "const ACCOUNTED = {\n  noSuchFunction: 'stale probe',")
  : undefined), ['--selftest']);
verdict(!crashed(stale) && stale.code !== 0
  && /FAIL\s+and no recorded reason has gone stale/.test(stale.out),
  'a recorded reason for a function that is no longer a candidate is caught',
  stale, [GATE_REL]);

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (6 - bad) + '/6 bewiesen');
process.exit(bad === 0 ? 0 : 1);
