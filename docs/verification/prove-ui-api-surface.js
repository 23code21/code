// Prove `check-ui-api-surface.js` bites - on the three claims it makes, and on
// the two shapes it must NOT report.
//
// The whole UI directory is mirrored, not just the files a plant touches: the
// gate reads every `*.js` under `apps/desktop/ui`, and an incomplete mirror
// (a lesson already paid for twice in this directory) would make the host
// lookup fail for reasons that have nothing to do with the planted defect.
//
// Case 4 is the one that matters most for the future: a name that appears only
// inside a COMMENT, as a call, must still be reported. A gate that counted
// comments would be satisfied by writing down the call instead of making it.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-api-surface-proof');
const GATE_REL = 'docs/verification/check-ui-api-surface.js';
const GATE = path.join(TMP, GATE_REL);
const UI_REL = 'apps/desktop/ui';

// The gate reads every .js in the UI directory, so the mirror mirrors every
// .js in it - plus the gate itself, which must be the mutated copy.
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
      // `String.replace` returns the same string when nothing matched, so
      // `typeof o === 'string'` proves nothing about whether a plant landed.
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

// Anchors are found by CONTENT. This tree is CRLF in ide.js and LF in
// ide-engineering.js, and an anchor with the wrong line ending is a mutation
// that silently does nothing.
const editLines = (b, change) => {
  const lines = b.split(/\r?\n/);
  const out = change(lines);
  return out === null ? undefined : out.join('\n');
};
const ENG = /ide-engineering\.js$/;
const IDE = /ide\.js$/;

// `const api = { install, onView, ... };` is ONE line in this module, so
// inserting a member "after the opening brace" puts it behind the closing
// `};` and the gate quite correctly does not see it. Insert into the line
// itself when the literal closes there.
const addApiMember = (lines, name) => {
  const at = lines.findIndex((l) => /^\s*const api = \{/.test(l));
  if (at === -1) return null;
  if (/\};?\s*$/.test(lines[at])) {
    lines[at] = lines[at].replace(/(\s*\};?\s*)$/, ', ' + name + ',$1');
  } else {
    lines.splice(at + 1, 0, '  ' + name + ',');
  }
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
  console.log('  ' + r.out.split('\n').filter((l) => /BEFUND|ANSPRUCH|FAIL|UI-Module/.test(l)).slice(0, 8).map((l) => '  ' + l).join('\n'));
  bad++;
};

// ---- 0. the real tree ------------------------------------------------------
const real = run(null);
console.log('=== die echte Quelle ===');
const realHits = real.out.split('\n').filter((l) => /BEFUND|ANSPRUCH|FAIL|OK -/.test(l));
if (realHits.length) realHits.forEach((l) => console.log('  ' + l.trim()));
else console.log('  (keine Befunde)');
console.log('  exit=' + real.code + '\n');

// Defects this gate found, and the session that closed them. They are NOT
// asserted to still exist: a proof that requires a fixed defect to stay broken
// is a gate holding the tree hostage. They are asserted NOT to come BACK, which
// is a claim that can fail - re-publishing `onView` in the launcher without a
// host call would trip it.
const FIXED = [
  {
    name: 'routeCommandResult',
    file: 'ide-engineering.js',
    closed: '19.10. the host call landed: ide.js asks state.eng.routeCommandResult(r) first',
  },
  {
    name: 'onView',
    file: 'milo-studios-launch.js',
    closed: '19.10. the member was removed together with the comment that claimed a host call',
  },
];

verdict(!crashed(real) && real.code === 0
  && !/BEFUND\s+ide-engineering\.js:\d+\s+routeCommandResult/.test(real.out),
  'a defect recorded as fixed did not come back: ' + FIXED[0].name
  + ' - ' + FIXED[0].closed, real);
verdict(!crashed(real) && real.code === 0
  && !/BEFUND\s+milo-studios-launch\.js:\d+\s+onView/.test(real.out)
  && !/ANSPRUCH\s+milo-studios-launch\.js/.test(real.out),
  'and: ' + FIXED[1].name + ' - ' + FIXED[1].closed, real);

// ---- 1. a new published name with no caller -------------------------------
const planted = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => addApiMember(lines, 'ghostSurfaceRefresh'))
  : undefined));
verdict(!crashed(planted) && planted.code !== 0
  && /BEFUND\s+ide-engineering\.js:\d+\s+ghostSurfaceRefresh/.test(planted.out),
  'a newly published name with no caller is reported', planted,
  [UI_REL + '/ide-engineering.js']);

// ---- 2. the missing host call is what makes it a finding ------------------
const routed = run((rel, b) => (IDE.test(rel)
  ? editLines(b, (lines) => {
    const at = lines.findIndex((l) => /^\s*listen\('command-result'/.test(l));
    if (at === -1) return null;
    lines.splice(at, 0, '    if (state.eng) state.eng.routeCommandResult(e.payload);');
    return lines;
  })
  : undefined));
verdict(!crashed(routed) && !/BEFUND\s+ide-engineering\.js:\d+\s+routeCommandResult/.test(routed.out),
  'adding the host call makes that finding disappear - the gate counts the call',
  routed, [UI_REL + '/ide.js']);

// ---- 3. a name written in a COMMENT does not count as a call --------------
// The gate must not be satisfiable by writing the call down.
const commented = run((rel, b) => {
  if (ENG.test(rel)) return editLines(b, (lines) => addApiMember(lines, 'ghostInComment'));
  if (IDE.test(rel)) {
    return editLines(b, (lines) => {
      const at = lines.findIndex((l) => /^\s*listen\('command-result'/.test(l));
      if (at === -1) return null;
      lines.splice(at, 0, '    // if (state.eng) state.eng.ghostInComment(e.payload);');
      return lines;
    });
  }
  return undefined;
});
verdict(!crashed(commented) && commented.code !== 0
  && /BEFUND\s+ide-engineering\.js:\d+\s+ghostInComment/.test(commented.out),
  'a call that exists only in a comment is still a finding',
  commented, [UI_REL + '/ide-engineering.js', UI_REL + '/ide.js']);

// ---- 4. a name in a STRING does not count either -------------------------
const inString = run((rel, b) => {
  if (ENG.test(rel)) return editLines(b, (lines) => addApiMember(lines, 'ghostInString'));
  if (IDE.test(rel)) {
    return editLines(b, (lines) => {
      const at = lines.findIndex((l) => /^\s*listen\('command-result'/.test(l));
      if (at === -1) return null;
      lines.splice(at, 0, '    notice("state.eng.ghostInString(e.payload)");');
      return lines;
    });
  }
  return undefined;
});
verdict(!crashed(inString) && inString.code !== 0
  && /BEFUND\s+ide-engineering\.js:\d+\s+ghostInString/.test(inString.out),
  'a call that exists only inside a string is still a finding',
  inString, [UI_REL + '/ide-engineering.js', UI_REL + '/ide.js']);

// ---- 5. an internally called name is a note, not a finding ---------------
// The rule is "never called", not "the host must call everything". Without this
// case the gate would push the modules to shrink their api, which is the wrong
// direction for a contract the host may grow into.
const internal = run((rel, b) => (ENG.test(rel)
  ? editLines(b, (lines) => {
    if (!addApiMember(lines, 'ghostInternal')) return null;
    // Exactly ONE caller, inside its own module. The gate excludes the
    // definition line, so without a real call this would be a finding and the
    // case would prove the wrong thing.
    const at = lines.findIndex((l) => /\brefreshSnapshotViews\s*\(\s*\)\s*\{/.test(l));
    if (at === -1) return null;
    lines.splice(at, 0, '  function ghostInternal() { return mountAll(); }');
    lines.splice(at + 2, 0, '    ghostInternal();');
    return lines;
  })
  : undefined));
verdict(!crashed(internal) && !/BEFUND\s+ide-engineering\.js:\d+\s+ghostInternal/.test(internal.out)
  && /HINWEIS\s+ide-engineering\.js:\d+\s+ghostInternal/.test(internal.out),
  'a name called only inside its own module is a note, never a finding',
  internal, [UI_REL + '/ide-engineering.js']);

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (7 - bad) + '/7 bewiesen');
process.exit(bad === 0 ? 0 : 1);
