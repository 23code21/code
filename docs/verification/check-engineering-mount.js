// Does UI_SURFACE.md still describe the engineering add-on as unmounted?
//
// Every claim below was checked against the source. This file exists so the
// correction cannot rot back: it reads the document AND the code, and it
// fails on the specific sentences that were wrong, not on a keyword.
const fs = require('fs');
const path = require('path');
// ROOT must be overridable, or this gate cannot be proven at all: a proof
// harness copies the tree, mutates the copy, and runs the copied gate - but a
// hardcoded ROOT makes the copy read the REAL files, so every mutation
// silently does nothing and the proof reports "0 of 15 proven" for a gate
// that is in fact untested. `ui-surface-check.js` already honours
// MILO_REPO_ROOT for exactly this reason; this one did not, and the first
// proof run is what exposed it.
const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const js = fs.readFileSync(path.join(ROOT, 'apps/desktop/ui/ide.js'), 'utf8');
const html = fs.readFileSync(path.join(ROOT, 'apps/desktop/ui/ide.html'), 'utf8');
const eng = fs.readFileSync(path.join(ROOT, 'apps/desktop/ui/ide-engineering.js'), 'utf8');
const doc = fs.readFileSync(path.join(ROOT, 'docs/UI_SURFACE.md'), 'utf8');

let pass = 0;
const fails = [];
const ok = (name, cond, detail) => {
  if (cond) { pass++; console.log('PASS  ' + name); }
  else { fails.push(name); console.log('FAIL  ' + name + (detail ? ' - ' + detail : '')); }
};

// ---- the ground truth, read from the source, not from the document ---------
const flagTrue = /const MOUNT_ENGINEERING_VIEWS = true;/.test(js);
const flagFalse = /const MOUNT_ENGINEERING_VIEWS = false;/.test(js);
const guarded = /if \(MOUNT_ENGINEERING_VIEWS\) \{/.test(js);
const installs = /state\.eng\.install\(\);/.test(js);
const extraViews = [...eng.matchAll(/\{ id: '([a-z_]+)', label: '([^']+)'/g)]
  .map((m) => ({ id: m[1], label: m[2] }));
const engCssPath = path.join(ROOT, 'apps/desktop/ui/ide-engineering.css');
const engCss = fs.existsSync(engCssPath) ? fs.readFileSync(engCssPath, 'utf8') : '';

ok('ground truth: the flag is true (this gate asserts the mounted product)',
  flagTrue && !flagFalse, 'if the mount went away, update the document first, then this');
ok('ground truth: the call site is guarded and install() runs', guarded && installs);
ok('ground truth: six add-on views are declared', extraViews.length === 6,
  'found ' + extraViews.length + ': ' + extraViews.map((v) => v.id).join(', '));

// Link ORDER matters (a later sheet wins the cascade), and the first version
// of this assertion forgot `/g`: without the flag a /.../y pattern starts at
// index 0 only, so it reported a false FAIL on a document that was right.
const stylesheets = [...html.matchAll(/<link rel="stylesheet" href="([^"]+)"/g)].map((m) => m[1]);
const hostAt = stylesheets.indexOf('ide.css');
const addOnAt = stylesheets.indexOf('ide-engineering.css');
ok('ground truth: the add-on stylesheet is linked AFTER the host one',
  addOnAt > hostAt && hostAt >= 0,
  'order is ' + JSON.stringify(stylesheets));

// ---- the document must agree with it --------------------------------------
// These cannot be "the phrase is absent" tests. The correction deliberately
// CITES the wrong claims in order to refute them - `| MOUNT_ENGINEERING_VIEWS
// = false | MOUNT_ENGINEERING_VIEWS = true; |` - so a bare substring search
// flags the refutation as if it were the claim. What has to be checked is
// that every mention is marked as superseded, which is why the citations
// live inside a table whose header says so.
const docLines = doc.split(/\n/);
// The disclaimer is often on the NEXT line ("That is no longer the case."),
// so each mention is judged with its two following lines, not alone. Checking
// one line at a time flagged the sentence that refutes the claim.
const mentionsFalse = [];
docLines.forEach((l, i) => {
  if (/MOUNT_ENGINEERING_VIEWS = false/.test(l)) mentionsFalse.push(l + '\n' + (docLines[i + 1] || ''));
});
const unmarked = mentionsFalse.filter((w) => !/^\s*\|/.test(w) && !/no longer|used to be|back to/i.test(w));
ok('every mention of the flag being false is marked as past tense',
  mentionsFalse.length > 0 && unmarked.length === 0,
  'asserted in the present tense: ' + JSON.stringify(unmarked[0]));
ok('the document carries a superseded-state section',
  /### Resolved 18\.10\.: the engineering views are mounted/.test(doc)
  && /Superseded\./.test(doc));
const unmounted = docLines.filter((l) => /not mounted/.test(l));
ok('"not mounted" survives only inside the refutation table',
  unmounted.length > 0 && unmounted.every((l) => /^\s*\|/.test(l)),
  'prose occurrence: ' + JSON.stringify(unmounted.filter((l) => !/^\s*\|/.test(l))[0]));

// Counted in table rows only: the prose sentence that explains the marker
// ("Three rows are marked **[now has a view]**") is not a fourth row.
const markedRows = docLines.filter((l) => /^\s*\|.*\[now has a view\]/.test(l));
ok('it marks exactly the three capabilities that since gained a view',
  markedRows.length === 3, 'found ' + markedRows.length);

// Every add-on view must be named in the contract. This is the check that
// would have caught the original gap: six shipping destinations, zero rows.
// Matched as bare words, not quoted - the table writes `` `tasks` `` while
// the module writes `'tasks'`, and demanding one quoting style would fail on
// a document that is actually correct.
const missingViews = extraViews.filter((v) => !new RegExp('\\b' + v.id + '\\b').test(doc));
ok('every add-on view id appears in the contract document',
  missingViews.length === 0, 'missing: ' + missingViews.map((v) => v.id).join(', '));
// The label is the name the user actually sees, so the id alone is not enough
// - this one caught `tasks`/`changes`/`security` named only by id.
// The claim the document makes about an add-on view is a TABLE ROW -
// the id, the label the user reads, and the panel id. "Does this word
// appear somewhere in 96 KB of prose" was a weaker claim than the one
// the document makes, and a document that had lost the row while
// keeping the word in a sentence still passed it.
const docRows = doc.split('\n');
const missingLabels = extraViews.filter((v) => !docRows.some((line) =>
  /^\|\s*`?`?/.test(line) && line.includes('`' + v.id + '`') && line.includes(v.label)));
ok('every add-on view label appears in the contract document',
  missingLabels.length === 0, 'missing label: ' + missingLabels.map((v) => v.label).join(', '));

// The rail arithmetic, as a RELATION rather than a count.
//
// This used to assert exactly eight rail destinations, and a ninth arrived -
// `studio`, a deliberate new surface - which turned the gate red on a decision
// it was never asked about. Two other assertions in this file had already been
// rewritten for the same reason (naming the documents instead of counting
// them). The claim that matters is: the markup carries the base destinations,
// the add-on adds its six, and the document states the result.
//
// `check-rail-reachability.js` owns the separate question of whether every
// target is reachable; this one only owns the arithmetic.
const railTargets = [...html.matchAll(/data-view="([^"]+)"/g)].map((m) => m[1]);
const baseViews = [...js.matchAll(/const VIEWS = \[([^\]]*)\]/g)][0];
const baseNames = baseViews ? [...baseViews[1].matchAll(/'([a-z_]+)'/g)].map((m) => m[1]) : [];
ok('the markup carries at least the eight base destinations',
  ['chat', 'files', 'models', 'bench', 'tools', 'plugins', 'plan', 'setup']
    .every((v) => railTargets.includes(v)),
  'found: ' + railTargets.join(', '));
ok('every base destination VIEWS names has a rail target',
  baseNames.every((v) => railTargets.includes(v)),
  'VIEWS names ' + baseNames.length + ', rail carries ' + railTargets.length);
// The arithmetic is DERIVED, not written down here.
//
// This assertion used to look for the literal pair "eight ... fourteen".
// Then the surface grew twice — MYLO Studios became a base destination
// and the Video Studio added its own rail tab — and the document was
// corrected to nine and sixteen while the gate kept asking for the old
// pair. A gate that hardcodes a number it could read goes red for a
// decision it was never asked about, which is the same mistake it was
// written to fix.
//
// So: count the destinations in the code, and require the document to
// state THAT arithmetic. The word list is the English spelling of the
// numbers the code has; a number nobody can spell in the document is
// the failure this wants to catch.
const NUMBER_WORDS = [
  'zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight',
  'nine', 'ten', 'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen',
  'sixteen', 'seventeen', 'eighteen', 'nineteen', 'twenty',
];
const word = (n) => NUMBER_WORDS[n] || String(n);

// The markup's own destinations (`data-view` in ide.html).
const baseCount = railTargets.length;
// The engineering module adds one panel and one rail tab per entry.
const engBlock = fs.readFileSync(path.join(ROOT, 'apps/desktop/ui/ide-engineering.js'), 'utf8');
const engViews = (engBlock.match(/const EXTRA_VIEWS = \[([\s\S]*?)\];/) || [, ''])[1];
const engCount = (engViews.match(/id:\s*'/g) || []).length;
// The Video Studio mounts its own tab after `#tab-setup`.
const videoBlock = fs.readFileSync(path.join(ROOT, 'apps/desktop/ui/video-studio.js'), 'utf8');
const videoCount = /tab-' \+ VIEW_ID/.test(videoBlock) ? 1 : 0;
const totalCount = baseCount + engCount + videoCount;

ok('and the document states the arithmetic rather than only one number',
  new RegExp(word(baseCount) + '[\\s\\S]{0,400}' + word(totalCount) +
    '|' + word(totalCount) + '[\\s\\S]{0,400}' + word(baseCount), 'i').test(doc),
  baseCount + ' base + ' + (engCount + videoCount) + ' add-on = ' + totalCount +
    ' has to be stated somewhere (the code has ' + totalCount + ' destinations)');


// ---- the stylesheet precondition -------------------------------------------
// Each of these must carry its OWN rule block, not merely appear.
//
// Two earlier versions of this assertion were too weak, and both were found
// by planting the defect rather than by reading the code:
//
//   1. `/\.cmdbar(?![\w-])/` - "occurs anywhere". Stayed true after the rule
//      was renamed, because `.cmdbar` is a prefix of `.cmdbar-row`.
//   2. `/\.cmdbar\s*[,{]/` - "rule OR selector-list member". Still true,
//      because `.cmdbar,` appears as a selector in a media query (L339).
//
// So the question has to be asked at the top level of a stylesheet: does a
// line exist whose selector IS this class? That is what "has a rule" means
// and it is what survives neither rename nor deletion.
// Line-oriented rather than one big regex. A `(^|\})\s*\.<cls>` pattern
// looked right and failed on the media-query member at L331, because that
// `}` sits at the END of the previous line, not at a line start: the
// alternation required the brace to be a line-initial character. Asking the
// simpler question - "is there a line whose selector starts with this class" -
// is both easier to read and actually correct.
const cssLines = engCss.split(/\r?\n/);
// A class is defined if it appears anywhere in a rule's SELECTOR LIST - first
// member or not. `.ev-row,\n.task { … }` is one shared rule, and the stylesheet
// does that on purpose: "`.ev-row` and `.task` share the surface so the
// activity, evidence and task lists stay visually identical".
//
// Three earlier versions of this were wrong in three different ways, and each
// was found by planting the defect: "occurs anywhere" survived a renamed rule
// (`.cmdbar` is a prefix of `.cmdbar-row`); "rule or selector-list member"
// survived a deleted rule (`.cmdbar,` sits in a media query); "own line" then
// failed on the shared rule above. The rule list below is therefore collected
// explicitly: everything from a selector start up to the `{`.
const ruleFor = (cls) => {
  for (let i = 0; i < cssLines.length; i++) {
    if (!/^\s*[.#:a-zA-Z\[]/.test(cssLines[i])) continue;
    let sel = cssLines[i];
    let j = i;
    while (!/\{/.test(sel) && j + 1 < cssLines.length && j - i < 12) {
      j++;
      sel += ' ' + cssLines[j];
    }
    if (!/\{/.test(sel)) continue;
    if (new RegExp('\\.' + cls + '(?![\\w-])').test(sel.slice(0, sel.indexOf('{')))) return true;
    i = j;
  }
  return false;
};
const named = ['cmdbar', 'cmdbar-row', 'cmdbar-title', 'cmdbar-group', 'diff-head',
  'term-in', 'term-out', 'ev-row', 'task', 'kv', 'rows', 'note'];
const undefinedNames = named.filter((c) => !ruleFor(c));
ok('all twelve class names the document lists are defined in ide-engineering.css',
  undefinedNames.length === 0, 'no rule block for: ' + undefinedNames.join(', '));
// `.row-item` must not be re-declared at the top level of the add-on sheet,
// for the same reason: a selector-list mention is not a redefinition of the
// host class's own box, but a rule block is.
ok('and the add-on css does not redefine .row-item',
  !ruleFor('row-item'),
  'that is the rule that put double borders into every row before');

// ---- the guard that changed meaning ----------------------------------------
// fix-integrity-check.js used to assert "engineering mount still off" and
// caught the flip. It now asserts the flag is true, so nothing in the
// tooling would notice the stylesheet going away again. This says so.
ok('the document records that the mount guard now asserts true, not off',
  /now\s+asserts[\s\S]{0,80}MOUNT_ENGINEERING_VIEWS = true/.test(doc),
  'without that note, a future reader trusts the flag as proof of styling');

console.log('\n' + pass + ' passed, ' + fails.length + ' failed');
if (fails.length) process.exit(1);