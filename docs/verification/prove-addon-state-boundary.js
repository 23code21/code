// Prove `check-addon-state-boundary.js` bites on all four rules, and prove the
// self-check bites.
//
// Case 6 is the important one: it plants an installer call this gate cannot
// resolve - which is exactly what the gate was doing to itself before the
// capture-group fix, when `m[3]` read `undefined`, every call took the
// `continue`, and the host side checked nothing while reporting OK. A gate that
// silently judges nothing is worse than one that reports a false finding,
// because the output looks identical.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-state-boundary-proof');
const GATE_REL = 'docs/verification/check-addon-state-boundary.js';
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
  console.log('  ' + r.out.split('\n').filter((l) => /BEFUND|FAIL|OK -|Aufrufe:/.test(l)).slice(0, 6).map((l) => '  ' + l).join('\n'));
  bad++;
};

// ---- 0. the real tree ------------------------------------------------------
const real = run(null);
console.log('=== die echte Quelle ===');
real.out.split('\n').filter((l) => /Add-ons:|BEFUND|OK -/.test(l)).forEach((l) => console.log('  ' + l.trim()));
console.log('  exit=' + real.code + '\n');
verdict(!crashed(real) && real.code === 0
  && /Installer-Aufrufe: 3/.test(real.out)
  && /ide-engineering\.js\s+liest ctx\.state: 11x/.test(real.out),
  'the real tree: three installer calls, one add-on reads the host state, boundary holds',
  real);

// ---- 1. a snapshot taken in the FACTORY ----------------------------------
// The freeze only happens where it is made once. Inside an event handler the
// same line is read at call time and is perfectly live - so the plant goes into
// `build(ctx)`, which runs exactly once.
const snapshot = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /^\s*function build\s*\(\s*ctx\s*\)/.test(l));
    if (at === -1) return null;
    lines.splice(at + 1, 0, '  const frozenView = { view: ctx.state.view, chatId: ctx.state.chatId };');
    return lines;
  })
  : undefined));
verdict(!crashed(snapshot) && snapshot.code !== 0
  && /BEFUND\s+SCHNITTBILD\s+ide-engineering\.js/.test(snapshot.out),
  'capturing ctx.state in the factory is reported (the value would freeze)',
  snapshot, [UI_REL + '/ide-engineering.js']);

// ---- 2. a back-door write --------------------------------------------------
const write = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => inRoute(lines, (ls, s) => {
    ls.splice(s + 1, 0, "    ctx.state.view = 'changes';");
  }))
  : undefined));
verdict(!crashed(write) && write.code !== 0
  && /BEFUND\s+SCHREIBT\s+ide-engineering\.js/.test(write.out),
  'an add-on writing into the host state is reported', write,
  [UI_REL + '/ide-engineering.js']);

// ---- 3. a back-door write through a collection the host holds -------------
const coll = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => inRoute(lines, (ls, s) => {
    ls.splice(s + 1, 0, "    ctx.state.approvals.set('x', 1);");
  }))
  : undefined));
verdict(!crashed(coll) && coll.code !== 0
  && /BEFUND\s+SCHREIBT\s+ide-engineering\.js/.test(coll.out),
  'mutating a Map the host keeps in its state is reported too', coll,
  [UI_REL + '/ide-engineering.js']);

// ---- 4. the host stops passing `state` ------------------------------------
const noState = run((rel, b) => (IDE.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /^\s*VIEWS, state, els, invoke, listen, el, button, blank, svgIcon,$/.test(l));
    if (at === -1) return null;
    lines[at] = lines[at].replace('VIEWS, state, els,', 'VIEWS, els,');
    return lines;
  })
  : undefined));
verdict(!crashed(noState) && noState.code !== 0
  && /BEFUND\s+KEIN STATE\s+ide\.js/.test(noState.out),
  'dropping `state` from the installer call is reported - every read would throw later',
  noState, [UI_REL + '/ide.js']);

// ---- 5. the gate is asked about an installer it does not know ------------
// The blindness that was actually in this file, planted on purpose.
const unknown = run((rel, b) => (IDE.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /if \(state\.eng\) state\.eng\.install\(\);/.test(l));
    if (at === -1) return null;
    lines.splice(at + 1, 0, '      state.ghost = installGhostPanel({ state });');
    return lines;
  })
  : undefined));
verdict(!crashed(unknown) && unknown.code !== 0
  && /BEFUND\s+UNBEKANNT\s+ide\.js/.test(unknown.out),
  'an installer this gate cannot resolve is reported as unchecked, not ignored',
  unknown, [UI_REL + '/ide.js']);

// ---- 6. a copy instead of the live object ---------------------------------
const copy = run((rel, b) => (IDE.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /^\s*VIEWS, state, els, invoke, listen, el, button, blank, svgIcon,$/.test(l));
    if (at === -1) return null;
    lines[at] = lines[at].replace('VIEWS, state, els,', 'VIEWS, state: Object.assign({}, state), els,');
    return lines;
  })
  : undefined));
verdict(!crashed(copy) && copy.code !== 0
  && /BEFUND\s+KOPIE\s+ide\.js/.test(copy.out),
  'passing a copy of the state instead of the live object is reported', copy,
  [UI_REL + '/ide.js']);

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (7 - bad) + '/7 bewiesen');
process.exit(bad === 0 ? 0 : 1);
