// How many modules in crates/core implement the same product surface?
//
// WHY THIS GATE EXISTS
// -------------------
// On 18.10.2026 five separate directories existed under `crates/core/src`
// that all implemented "MYLO Studios": `autofilm`, `film_studio`,
// `milo_studio`, `milo_studios` and `studio`. At one moment there were
// three whole IPC surfaces in the desktop shell, two with the SAME command
// names, and for a while `lib.rs` declared the same module twice — which is
// a compile error, and which nothing caught until a build that takes forty
// minutes on a machine with forty cargo processes on it.
//
// Every gate this repository had was about the FRONTEND or the module
// surface (does a `pub mod` have a caller). None of them asked the only
// question that actually mattered: how many of these directories are the
// same product, and which of them can a user reach.
//
// WHAT IT CHECKS
// -------------
//  1. Sibling module directories whose names claim the same surface. Named
//     by shared tokens rather than a hardcoded list, because a hardcoded
//     list is stale the moment the sixth name appears — and that is exactly
//     how a gate stops being run.
//  2. For each group: which are declared in `lib.rs`, and — the one that
//     matters — which are feature-gated, i.e. unreachable in a default build.
//  3. Which have a consumer OUTSIDE themselves. A tree with no external
//     consumer is not a product, it is a draft.
//  4. Near-duplicate files ACROSS trees, by basename and content size. This
//     is what catches "two agents wrote the same module" before either one
//     reaches the build, and it is the signal that was absent for four hours
//     today.
//
// It reports. It does not delete: with no VCS in this tree, deleting one of
// several half-written implementations is not a decision a gate gets to make.
//
// Run: node docs/verification/check-module-trees.js
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const SRC = path.join(ROOT, 'crates', 'core', 'src');
const LIB = fs.readFileSync(path.join(SRC, 'lib.rs'), 'utf8');

// Tokens that mean "the autonomous-film surface" in a module name.
//
// Deliberately substring matching with NO `\b`: in JavaScript `\b` is
// defined on `\w`, and `_` IS a word character, so `\bstudio\b` does not
// match inside `milo_studio` — which is the single most important name to
// catch. A gate that cannot see the module it was written for is worse than
// no gate, because it reports green.
//
// A directory counts as part of the group when its name contains one of
// these tokens, EXCEPT the video generator, which is a different surface
// with a different schema.
const SURFACE = /(studio|studios|film|autofilm|cinema|director)/i;

const dirs = fs.readdirSync(SRC, { withFileTypes: true })
  .filter((e) => e.isDirectory())
  .map((e) => e.name)
  .filter((n) => SURFACE.test(n));

// A tree is one of the studio surface, not the video generator.
const isFilmSurface = (n) => SURFACE.test(n) && !/^video_studio$/.test(n);

const group = dirs.filter(isFilmSurface);
console.log('directories under crates/core/src claiming the film surface: ' + group.length);
for (const d of group) console.log('   ' + d);
console.log('');

const walk = (dir, base = dir) => {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p, base));
    else if (e.name.endsWith('.rs')) out.push({ file: p, rel: path.relative(base, p).replace(/\\/g, '/') });
  }
  return out;
};

// ---- 1. reachability -------------------------------------------------------

function consumers(name) {
  // Anything OUTSIDE the tree that names it is a consumer. `crate::name`,
  // `milo_core::name`, or `mod name;` / `pub mod name;` in lib.rs.
  //
  // The registry file is EXCLUDED from the `mod` alternative, and that
  // exclusion is the whole point of this function. `crates/core/src/lib.rs`
  // says `pub mod milo_studio;` - that is the DECLARATION, not a use. It
  // matched the `mod` alternative, so every declared tree had at least one
  // consumer, so the "compiled but nothing outside it names it" check below
  // could never fire. It was a check that reported nothing, and it read like
  // a check.
  //
  // A `mod name;` in some OTHER crate's registry still counts: that crate
  // really does depend on this one.
  //
  // `attic/` is skipped, and that is not a detail. `crates/core/attic/`
  // holds the SUPERSEDED trees - `autofilm`, `milo_studio_superseded`,
  // `studio` - parked there on 18.10.2026 and never declared in lib.rs, so
  // nothing in it compiles. But those files still say `crate::milo_studio::`,
  // and they were counted as consumers: a tree whose only namesakes were
  // archived code would have been reported as REACHABLE. A reachability
  // check that is satisfied by code that is not in the build is a check that
  // cannot fail.
  const REGISTRY = path.join(ROOT, 'crates', 'core', 'src', 'lib.rs');
  const SKIP_DIRS = ['target', '.git', 'node_modules', 'attic'];
  const hits = [];
  const scan = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (path.basename(p) === name) continue; // its own files
        if (SKIP_DIRS.includes(e.name)) continue;
        scan(p);
        continue;
      }
      if (!/\.(rs|toml)$/.test(e.name)) continue;
      const s = fs.readFileSync(p, 'utf8');
      const uses = new RegExp('(?:crate|milo_core)::' + name + '::').test(s);
      const declares = new RegExp('\\bmod\\s+' + name + '\\s*;').test(s);
      const isRegistry = path.resolve(p) === path.resolve(REGISTRY);
      if (uses || (declares && !isRegistry)) hits.push(path.relative(ROOT, p).replace(/\\/g, '/'));
    }
  };
  scan(path.join(ROOT, 'crates'));
  scan(path.join(ROOT, 'apps'));
  return [...new Set(hits)];
}

const rows = [];
for (const d of group) {
  const declared = new RegExp('pub\\s+mod\\s+' + d + '\\s*;').test(LIB);
  const gated = new RegExp('cfg\\([^)]*\\)\\s*\\n?\\s*pub\\s+mod\\s+' + d + '\\s*;').test(LIB) ||
                new RegExp('cfg\\(feature\\s*=\\s*"mod-' + d + '"\\)').test(LIB);
  const files = walk(path.join(SRC, d));
  rows.push({
    dir: d,
    declared,
    gated,
    files: files.length,
    bytes: files.reduce((a, f) => a + fs.statSync(f.file).size, 0),
    consumers: consumers(d),
  });
}

console.log('tree           declared  default-build  files      bytes   external consumers');
console.log('-------------  --------  -------------  ------  --------  -------------------');
for (const r of rows.sort((a, b) => b.bytes - a.bytes)) {
  console.log(
    r.dir.padEnd(13) +
    (r.declared ? '  yes    ' : '  NO     ') +
    (r.gated ? '  gated     ' : (r.declared ? '  COMPILED  ' : '  n/a        ')) +
    String(r.files).padStart(6) +
    String(Math.round(r.bytes / 1024) + 'k').padStart(10) + '  ' +
    (r.consumers.length ? r.consumers.slice(0, 3).join(', ') : '— none —')
  );
}

console.log('');

// ---- 2. the same file, more than once --------------------------------------

// Basenames that appear in more than one tree, sized to catch a copy. A
// shared basename at a shared size is a shared module; two trees shipping it
// is one of them dead by definition.
const byName = new Map();
for (const d of group) {
  for (const f of walk(path.join(SRC, d))) {
    const base = path.basename(f.rel);
    const size = fs.statSync(f.file).size;
    const key = base;
    if (!byName.has(key)) byName.set(key, []);
    byName.get(key).push({ tree: d, rel: f.rel, size, file: f.file });
  }
}
const dupes = [...byName.entries()].filter(([, v]) => v.length > 1 && new Set(v.map((x) => x.size)).size <= v.length);
console.log('file basenames that exist in more than one tree: ' + dupes.length);
for (const [name, v] of dupes.sort((a, b) => b[1].length - a[1].length).slice(0, 12)) {
  const sizes = [...new Set(v.map((x) => x.size))];
  const identical = sizes.length === 1;
  console.log('   ' + name.padEnd(18) + v.length + ' copies' +
    (identical ? '  IDENTICAL SIZE (' + v[0].size + 'b)' : '  sizes ' + sizes.join('/')));
  for (const x of v) console.log('        ' + x.tree + '/' + x.rel);
}

console.log('');

// ---- verdict ---------------------------------------------------------------

const compiled = rows.filter((r) => r.declared && !r.gated);
const unreachable = rows.filter((r) => !r.declared || r.gated);
const uncalled = compiled.filter((r) => r.consumers.length === 0);

let bad = 0;
if (compiled.length > 1) {
  console.log('FAIL  ' + compiled.length + ' of these trees are in the default build at once: ' +
    compiled.map((r) => r.dir).join(', '));
  bad++;
}
for (const r of uncalled) {
  console.log('FAIL  ' + r.dir + ' is compiled but nothing outside it names it — a draft, not a surface');
  bad++;
}
for (const [name, v] of dupes) {
  const trees = [...new Set(v.map((x) => x.tree))];
  if (trees.length > 1 && v.every((x) => rows.find((r) => r.dir === x.tree && r.declared && !r.gated))) {
    console.log('WARN  ' + name + ' ships in ' + trees.length + ' trees that are ALL compiled: ' + trees.join(', '));
  }
}

console.log('');
console.log(bad ? bad + ' problem(s)' : 'one tree in the default build, and it is reachable');
process.exit(bad ? 1 : 0);