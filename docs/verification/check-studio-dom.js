// Integrity check for the Milo Studios window.
//
// The trap `docs/verification/check-dom-ids.js` exists for, applied to the
// studio window. `getElementById` returns null for an absent id, and the
// null only throws on the line that USES it — so "the window opened" and
// "nothing was clicked yet" are both worthless as evidence. This compares
// the three lists that have to agree: ids in the markup, ids the script asks
// for, and classes the script applies against classes the stylesheet
// defines.
//
//   ids          a missing one throws on first use.
//   classes      an undefined one does NOT throw — the element renders
//                unstyled, which is the defect that survives review because
//                it looks deliberate.
//
// Run: node docs/verification/check-studio-dom.js [uiDir]
const fs = require('fs');
const path = require('path');

const ui = process.argv[2] || path.resolve(__dirname, '..', '..', 'apps', 'desktop', 'ui');
const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '');
const html = read(path.join(ui, 'milo-studios.html'));
const js = read(path.join(ui, 'milo-studios.js'));
const css = read(path.join(ui, 'milo-studios.css'));
// The workbench page, when the studio is mounted inside it.
//
// The module can run in its own window AND in the workbench panel, and
// the panel's host lives in `ide.html`. An id there is still an id: a
// token that names an element is not a class, whatever file the element
// is written in.
const surface = read(path.join(ui, 'ide.html'));

if (!html || !js || !css) {
  console.error('milo-studios.{html,js,css} missing — nothing to check');
  process.exit(2);
}

// A UTF-8 BOM is not whitespace to a module loader and not an empty string
// to an id scanner, so a file that starts with one fails here for a reason
// that has nothing to do with the thing being checked. Worth naming.
//
// The BOM is compared as the CHARACTER U+FEFF, not as the three bytes
// EF BB BF. The file was read as a utf8 string, and a utf8 decode turns
// those three bytes into ONE character - so the byte values could never
// equal the char codes, and the check could never fire. It sat there
// looking like a check for as long as it was here.
//
// Found by `check-studio-dom-selftest.js`, which plants a BOM and expects the
// gate to go red. It did not, and it was not supposed to.
const BOM_CHAR = 0xfeff;
for (const [name, buf] of [['milo-studios.html', html], ['milo-studios.js', js], ['milo-studios.css', css]]) {
  if (buf.charCodeAt(0) === BOM_CHAR) {
    console.log('FAIL  ' + name + ' starts with a UTF-8 BOM');
    process.exit(1);
  }
}

const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
const asked = new Map();
for (const m of js.matchAll(/\$\(\s*'([^']+)'\s*\)/g)) {
  if (!asked.has(m[1])) asked.set(m[1], js.slice(0, m.index).split('\n').length);
}
const missing = [...asked.keys()].filter((i) => !ids.has(i)).sort();

const defined = new Set([...css.matchAll(/\.(ms-[a-z0-9-]+)/g)].map((m) => m[1]));
const applied = new Set();
// A token that is the WHOLE argument of a `$('…')` lookup is an element id,
// not a class. Without this distinction the check reports every `$('ms-new-
// name')` as an undefined class, and a gate that cries wolf is a gate that
// gets switched off — which is how the real case here (a class with no rule)
// would have survived anyway.
const idLookups = new Set([...js.matchAll(/\$\(\s*'(ms-[a-z0-9-]+)'\s*\)/g)].map((m) => m[1]));
// Every id the app's markup defines, in either surface.
const knownIds = new Set([
  ...[...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]),
  ...[...surface.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]),
]);
for (const m of js.matchAll(/['"`]([^'"`]*\bms-[a-z0-9-]+[^'"`]*)['"`]/g)) {
  for (const c of m[1].match(/ms-[a-z0-9-]+/g) || []) {
    if (idLookups.has(c)) continue;
    // A token that is an id in the app's markup is an id, not a class.
    // `HOST_ID = 'ms-root-host'` is the case that motivated this: the
    // panel's host is styled by the workbench, which owns the panel.
    if (knownIds.has(c)) continue;
    applied.add(c);
  }
}
const undefinedClasses = [...applied].filter((c) => !defined.has(c)).sort();

console.log('ids in milo-studios.html        ' + ids.size);
console.log('ids asked for by literal       ' + asked.size);
console.log('asked for but not present      ' + missing.length);
for (const id of missing) console.log('   #' + id + '   at line ' + asked.get(id));
console.log('ms- classes applied            ' + applied.size);
console.log('applied but not defined in css ' + undefinedClasses.length +
  (undefinedClasses.length ? ' (' + undefinedClasses.join(', ') + ')' : ''));

let bad = 0;
if (missing.length) { console.log('FAIL  the window would throw on first use'); bad++; }
if (undefinedClasses.length) { console.log('FAIL  elements render unstyled'); bad++; }
if (!bad) {
  const rust = read(path.join(ui, '..', 'src-tauri', 'src', 'studio.rs'));
  // Every `milo_studio_*` the window NAMES, not just the ones inside a
  // literal `invoke('…')`.
  //
  // The window routes most of its actions through a generic helper
  // (`act(cmd, …)`), and a regex that only matches `invoke('…')` cannot see
  // those calls at all - so a helper call to a command that does not exist
  // was invisible here. Matching any quoted command name is a superset: it
  // can name a command in a comment, which is a false positive, but it
  // cannot MISS one, and a check that cannot miss is the useful direction.
  // `check-studio-ipc-args.js` is the stronger gate for this contract - it
  // resolves the args struct and the payload keys as well.
  const called = [...new Set([...js.matchAll(/['"`](milo_studio_[a-z_0-9]+)['"`]/g)].map((m) => m[1]))]
    .sort();
  const undefined_ = called.filter((n) => !rust.includes('fn ' + n));
  console.log('ipc commands the window names  ' + called.length);
  console.log('named but not implemented      ' + undefined_.length +
    (undefined_.length ? ' (' + undefined_.join(', ') + ')' : ''));
  if (undefined_.length) { console.log('FAIL  window and backend disagree'); bad++; }
}

console.log('');
console.log(bad ? bad + ' check(s) failed' : 'all checks green');
process.exit(bad ? 1 : 0);