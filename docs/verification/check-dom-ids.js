// Does every DOM id the script asks for actually exist in the markup?
//
// `pane-tree` and `tree-path` were ids that had been renamed out of one
// file and not the other. Both produced null, and both threw on first
// use - not at load, on a click. `node --check` cannot see it, and the
// identifier linter cannot either: `$('pane-tree')` is a call with a
// perfectly well-defined argument.
//
// The trap in both directions. `getElementById` returns null for an id
// that is absent, and a null that is then written to throws - but only
// when that line runs. So "the script never ran" is not evidence, and
// neither is "the app loaded". The only honest check is the one that
// compares the two lists.
const fs = require('fs');
const path = require('path');

const ui = process.argv[2] || path.resolve(__dirname, '..', '..', 'apps', 'desktop', 'ui');
const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '');
const html = read(path.join(ui, 'ide.html'));
const js = read(path.join(ui, 'ide.js'));
const eng = read(path.join(ui, 'ide-engineering.js'));

function stripComments(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
             .replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));
}

const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));

// Ids created at runtime, so asking for them is legitimate. Both files
// create ids, not just the add-on: the inline new-file row
// (`tree-path`, `tree-new-input`), the file diagnostics slot
// (`file-diag`) and one dialog field per backend-declared limit
// (`input.id = 'limit-' + lim.key`) are all built after load. Scanning
// only the module reported four phantom failures, which is the other way
// a check like this talks itself out of finding anything real.
const created = new Set();
const prefixes = new Set();
for (const src of [js, eng]) {
  const t = stripComments(src);
  // A concatenation means every id with this prefix will exist.
  for (const m of t.matchAll(/\.id\s*=\s*'([^']+)'\s*\+/g)) prefixes.add(m[1]);
  for (const m of t.matchAll(/\.id\s*=\s*'([^']+)'\s*;/g)) created.add(m[1]);
  // `'view-' + v.id` and `v.id + '-body'` style joins.
  for (const m of t.matchAll(/\.id\s*=\s*'([^']*)'\s*\+/g)) prefixes.add(m[1]);
  for (const m of t.matchAll(/\.id\s*=\s*[A-Za-z_$][\w$]*\s*\+\s*'([^']*)'/g)) prefixes.add('#suffix:' + m[1]);
}

const isDynamic = (id) =>
  created.has(id) ||
  [...prefixes].some((p) => (p.startsWith('#suffix:') ? id.endsWith(p.slice(8)) : id.startsWith(p)));

// Every id the script asks for by literal.
const asked = new Map(); // id -> where
for (const [name, src] of [['ide.js', js], ['ide-engineering.js', eng]]) {
  const t = stripComments(src);
  const lines = t.split('\n');
  for (const re of [/\$\(\s*'([^']+)'\s*\)/g, /getElementById\(\s*'([^']+)'\s*\)/g]) {
    let m;
    while ((m = re.exec(t))) {
      const line = t.slice(0, m.index).split('\n').length;
      if (!asked.has(m[1])) asked.set(m[1], name + ':' + line);
    }
  }
  void lines;
}

const missing = [...asked.keys()].filter((id) => !htmlIds.has(id) && !isDynamic(id)).sort();
const dynamicKept = [...asked.keys()].filter((id) => !htmlIds.has(id) && isDynamic(id)).sort();

console.log('ids in ide.html            ' + htmlIds.size);
console.log('ids asked for by literal   ' + asked.size);
console.log('created at runtime          ' + dynamicKept.length + (dynamicKept.length ? ' (' + dynamicKept.join(', ') + ')' : ''));
console.log('asked for but not present   ' + missing.length);
for (const id of missing) console.log('   #' + id + '   at ' + asked.get(id));

// The reverse, checked for a different reason: an id in the markup that
// nothing can reach is dead markup. Only reported, never enforced, since
// ids legitimately exist for CSS and aria targets.
const cssTargets = new Set([...read(path.join(ui, 'ide.css')).matchAll(/#([A-Za-z][\w-]*)/g)].map((m) => m[1]));
const referencedInHtml = new Set([...html.matchAll(/(?:aria-controls|aria-labelledby|for|aria-describedby)="([^"]+)"/g)].map((m) => m[1]));
const unreached = [...htmlIds].filter((id) => !asked.has(id) && !cssTargets.has(id) && !referencedInHtml.has(id));
console.log('unreachable ids             ' + unreached.length + (unreached.length ? ' (' + unreached.join(', ') + ')' : ''));

// The `els` map, one layer up the same question. It is a literal of 37
// keys resolved at load; anything read as `els.something` that the
// literal does not assign is `undefined` and throws on first use, which
// is a click away. Both directions are checked: a key assigned and never
// read is an element this build looks up on every load and never uses.
{
  const keys = new Set();
  const m = js.match(/const els = \{([\s\S]*?)\n\};/);
  if (m) {
    for (const k of m[1].matchAll(/^\s+(\w+):/gm)) keys.add(k[1]);
  }
  const used = new Set([...js.matchAll(/\bels\.(\w+)/g)].map((x) => x[1]));
  const elsMissing = [...used].filter((k) => !keys.has(k)).sort();
  const unused = [...keys].filter((k) => !used.has(k)).sort();
  console.log('els keys assigned         ' + keys.size);
  console.log('els keys read             ' + used.size);
  console.log('read but not assigned      ' + elsMissing.length + (elsMissing.length ? ' (' + elsMissing.join(', ') + ')' : ''));
  console.log('assigned but never read    ' + unused.length + (unused.length ? ' (' + unused.join(', ') + ')' : ''));
  if (elsMissing.length) {
    console.log('FAIL: els.' + elsMissing[0] + ' is read but never assigned - undefined on first use');
    process.exitCode = 1;
  }
  if (!m) {
    console.log('FAIL: the els literal was not found, so the check measured nothing');
    process.exitCode = 1;
  }
}

// One verdict for the whole run. Printing "all checks green" from the
// id branch while the els branch had already printed FAIL was accurate
// about the ids and actively misleading about the script - a green line
// at the bottom of a red run is the kind of thing that gets skimmed.
const failed = process.exitCode === 1;
console.log('');
if (missing.length) {
  console.log('FAIL: script asks for ids the markup does not have');
  process.exitCode = 1;
} else if (!failed) {
  console.log('all checks green');
} else {
  console.log('(id check passed; another check above failed)');
}