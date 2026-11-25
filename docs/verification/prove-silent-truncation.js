// Prove `check-silent-truncation.js` can fail.
//
// Two directions, because the gate makes two kinds of claim:
//
//   * the palette discloses (the defect that was fixed), and
//   * EVERY capped list discloses (the rule that makes it not a one-off).
//
// The second is the one that can go quiet. A check that only pins the site
// that was just fixed is a check that goes stale the moment somebody adds a
// sixth cap - so planting a NEW silent cap has to turn it red, and that is
// the mutation worth proving.
//
// Runs on a copy. Repo read-only.
const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const TMP = path.join(os.tmpdir(), 'milo-truncation-proof');
// ROOT resolves from __dirname, so this file has to live in the repo. Run
// from TEMP it resolved to C:/Users/Toru/AppData and found nothing - which is
// the same class of bug as the hardcoded ROOT it was written to avoid.
const UI = path.join(TMP, 'apps/desktop/ui');
const GATE = path.join(ROOT, 'docs/verification/check-silent-truncation.js');
const pristine = fs.readFileSync(path.join(ROOT, 'apps/desktop/ui/ide.js'), 'utf8');

fs.rmSync(TMP, { recursive: true, force: true });
fs.mkdirSync(UI, { recursive: true });

function runGate() {
  try {
    return { code: 0, out: String(execFileSync('node', [GATE, UI], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] })) };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, out: String(e.stdout || '') + String(e.stderr || '') };
  }
}

// Every anchor goes through nl(). The file is CRLF, and a "\n" written into
// an anchor matches nothing - which the harness would report as a stale
// anchor, i.e. correct but misleading, because the real fault was in the
// proof rather than in the source. Doing it once here beats remembering it
// per mutation: three of these were missed for exactly that reason.
const EOL = pristine.indexOf('\r\n') !== -1 ? '\r\n' : '\n';
const nl = (s) => s.split('\n').join(EOL);

const MUTATIONS = [
  {
    name: 'the palette message is removed again',
    mustGoRed: 'the message names how many are shown and how many matched',
    // Kept in sync with the source by hand. It went stale once already, when
    // the row gained `role="option"` / `aria-disabled` for the listbox model,
    // and the harness reported the mutation as "anchor absent" rather than as
    // the mismatch it was. A stale anchor here is indistinguishable from a
    // green gate, so the "anchor absent" branch is a failure, never a skip.
    from: '  if (paletteTotal > state.paletteItems.length) {\n'
      + "    const more = el('div', 'p-empty',\n"
      + "      '… ' + state.paletteItems.length + ' of ' + paletteTotal\n"
      + "      + ' matches. Keep typing.');\n"
      + "    more.setAttribute('role', 'option');\n"
      + "    more.setAttribute('aria-disabled', 'true');\n"
      + '    els.paletteList.appendChild(more);\n  }\n',
    to: '',
  },
  {
    name: 'the message row is stripped of its listbox role',
    mustGoRed: 'the disclosure row is an option inside the listbox',
    from: nl("    more.setAttribute('role', 'option');"),
    to: '',
  },
  {
    name: 'the message row stops being unselectable',
    mustGoRed: 'and it is marked unselectable',
    from: nl("    more.setAttribute('aria-disabled', 'true');"),
    to: '',
  },
  {
    name: 'the message row starts claiming a selection state',
    mustGoRed: 'and it never claims a selection',
    from: nl("    more.setAttribute('role', 'option');"),
    to: nl("    more.setAttribute('role', 'option');\n    more.setAttribute('aria-selected', 'false');"),
  },
  {
    name: 'the message is moved BEFORE the rows (pushes the list out of view)',
    mustGoRed: 'and it is rendered after the rows, not before',
    from: '  state.paletteItems.forEach((item, i) => {',
    to: "  if (paletteTotal > state.paletteItems.length) els.paletteList.appendChild(el('div', 'p-empty', 'x'));\n"
      + '  state.paletteItems.forEach((item, i) => {',
  },
  {
    name: 'the uncapped count is no longer remembered',
    mustGoRed: 'the uncapped count is kept',
    from: '  paletteTotal = out.length;\n',
    to: '',
  },
  {
    name: 'the count is computed somewhere else (can drift from the slice)',
    mustGoRed: 'the count and the slice come from one call',
    from: '  paletteTotal = out.length;\n  return out.slice(0, paletteCap);',
    to: '  paletteTotal = state.commands.length;\n  return out.slice(0, paletteCap);',
  },
  {
    name: 'the cap constant is renamed out from under the message',
    // The full assertion name, word for word. An earlier version wrote
    // "the cap is a named constant..." without "palette", the gate went red
    // exactly as intended, and this harness reported NOT PROVEN - a missing
    // word read as a missing check. Read these from the gate when unsure.
    mustGoRed: 'the palette cap is a named constant, not a literal in the slice',
    from: 'const paletteCap = 60;',
    to: 'const paletteCapX = 60;',
  },
  // ---- the general rule ----------------------------------------------------
  {
    name: 'A NEW silent cap appears (the rule, not the site)',
    mustGoRed: 'every capped list is catalogued above',
    from: 'function buildPalette() {',
    to: 'function buildPalette() {\n  const recent = state.chats.slice(0, 5);\n  void recent;',
  },
  {
    name: 'the chat list loses its disclosure',
    mustGoRed: 'capped: chat list (60) discloses',
    // The empty state "Noch keine Sitzungen." stays - that is what the first
    // marker matched instead of the real disclosure.
    from: "      '… ' + sessions.length + ' of ' + state.chats.length + ' chats.'));",
    to: "      '');",
  },
  {
    name: 'the warnings list loses its disclosure',
    mustGoRed: 'capped: warnings (10) discloses',
    from: "if (warn.length > 10) w.appendChild(blank('… 10 of ' + warn.length + ' warnings.'));",
    to: "if (warn.length > 10) w.appendChild(blank(''));",
  },
  {
    name: 'the bench orphan list loses its disclosure',
    mustGoRed: 'capped: bench orphans (10) discloses',
    from: "oc.appendChild(blank('… 10 of ' + orphans.length + ' Reports.'));",
    to: "oc.appendChild(blank(''));",
  },
  {
    name: 'the file tree loses its capped flag',
    mustGoRed: 'capped: file tree (600) discloses',
    from: 'const capped = all.length > 600;',
    to: 'const capped = false;',
  },
  {
    name: 'the tool list loses its disclosure (the reference implementation)',
    mustGoRed: 'capped: tool list (TOOL_ROWS) discloses',
    from: 'if (data.tools.length > TOOL_ROWS) {',
    to: 'if (false) {',
  },
  {
    name: 'the tts cut stays but its documented reason is deleted',
    mustGoRed: 'the disclosed-by-exception cap has its reason written down',
    from: '  // The backend already caps speech at 2000 characters in `tts_speak`.',
    to: '  // Trim it.',
  },
];

console.log('line ending taken from the source: ' + JSON.stringify(EOL));
fs.writeFileSync(path.join(UI, 'ide.js'), pristine, 'utf8');
const base = runGate();
console.log('baseline (unmutated copy): exit=' + base.code
  + (base.code === 0 ? '   GREEN, as required' : '   PROBLEM: already red\n' + base.out));
console.log('');
if (base.code !== 0) process.exit(1);

let bad = 0;
for (const m of MUTATIONS) {
  const from = nl(m.from);
  if (pristine.indexOf(from) === -1) {
    console.log('NOT PROVEN ' + m.name);
    console.log('          anchor absent after normalising the line ending - the source moved');
    bad++;
    continue;
  }
  const mutated = pristine.replace(from, nl(m.to));
  if (mutated === pristine) {
    console.log('NOT PROVEN ' + m.name);
    console.log('          the mutation changed nothing');
    bad++;
    continue;
  }
  fs.writeFileSync(path.join(UI, 'ide.js'), mutated, 'utf8');
  const r = runGate();
  const red = r.code !== 0 && r.out.indexOf('FAIL  ' + m.mustGoRed) !== -1;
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
    console.log('            exit=' + r.code + ', expected red on: ' + m.mustGoRed);
    bad++;
  }
}

fs.rmSync(TMP, { recursive: true, force: true });
console.log('\n' + (MUTATIONS.length - bad) + '/' + MUTATIONS.length
  + ' mutations proven capable of turning the gate red');
process.exit(bad === 0 ? 0 : 1);