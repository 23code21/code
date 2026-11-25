// Feature matrix for the 11 independent `glob_match` implementations in
// crates/core/src.
//
// MIN-44 ranked these as security finding #1: `team_policy::glob_match`
// decides the permission allowlist, and ten other engines exist. If one of
// them is more permissive than the policy engine, a check written in one
// module and enforced in another can diverge. Nothing can RUN them here (no
// compiler in this pass), so this reads the bodies and reports which glob
// features each one actually implements.
//
// It reports; it never edits. A disagreement is not automatically a bug -
// "identical is not the same as redundant" - but an engine that supports
// `**` while another treats it as `*` IS a bypass waiting for a caller.
//
// Run: node docs/verification/glob-engine-matrix.js

const fs = require('fs');
const path = require('path');

// Reuse the project's own test-masking scanner rather than hand-rolling a
// second one. The first version of this file matched `fn glob_matches_double_star`
// — a TEST — as though it were a production helper, and reported capability.rs
// as a 12-line-larger engine than invariants.rs. That is the same class of
// defect as the one this scanner was written for: code behind `#[cfg(test)]`
// read as production. There is already a correct implementation of that
// boundary in this repository; using it is cheaper than re-deriving it and
// cannot rot away from the real one.
const { productionSection } = require(path.join(__dirname, 'lib', 'rustsrc.js'));

const repoRoot = path.join(__dirname, '..', '..');
const coreSrc = path.join(repoRoot, 'crates', 'core', 'src');

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walk(full, out);
    else if (e.name.endsWith('.rs')) out.push(full);
  }
  return out;
}

// Extract the body of a top-level-ish `fn NAME(` by brace matching,
// starting at the signature. Handles `fn f(...) -> T {` and `fn f(...) {`.
function bodyOf(src, startIdx) {
  let open = src.indexOf('{', startIdx);
  if (open < 0) return null;
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    const ch = src[i];
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return { open, end: i, text: src.slice(open, i + 1) };
    }
  }
  return null;
}

// Each feature is a list of PLAIN SUBSTRINGS, tested with `includes`.
// Regexes were the obvious choice here and were the wrong one: escaping a
// literal `[` inside a character class is exactly the ambiguity that made
// this file fail to parse on its first run. A substring list cannot be
// misread and cannot half-close.
const FEATURES = [
  // name          substrings                                        meaning
  ['star-star',  ['**', 'globstar', 'star_star'],                    'handles `**` explicitly'],
  ['star-only',  ["=== '*'", '== "*"', "c == '*'"],                   'treats `*` as a literal star'],
  ['question',   ["=== '?'", '== "?"', "c == '?'"],                   'handles `?`'],
  ['class',      ["=== '[", 'starts_with("[")', "c == '['"],         'handles `[...]` character classes'],
  ['escape',     ["\\\\", 'backslash'],                               'handles backslash escaping'],
  ['step-budget', ['steps', 'budget', 'depth_limit', 'max_steps'],   'bounds its own work'],
  ['byte-iter',  ['&[u8]', 'as_bytes()'],                             'iterates bytes, not chars'],
  ['char-iter',  ['&[char]', '.chars()'],                             'iterates chars'],
];

const rows = [];
for (const file of walk(coreSrc)) {
  const raw = fs.readFileSync(file, 'utf8');
  const src = productionSection(raw);
  // `glob_match\w*`, not `glob_match`. Listing `glob_match` first and then
  // requiring `(` meant a RENAME (`glob_match_any_sequence`, MIN-44.8)
  // matched neither branch and silently disappeared from the inventory —
  // the tool quietly under-reporting after the project's vocabulary grew.
  //
  // The recursive helpers are named after their role, not their feature:
  // `glob_rec` in five modules, `match_segments`/`match_chars` in
  // capability.rs and invariants.rs, `match_class` in team_policy.rs.
  // Omitting the latter two left capability.rs and invariants.rs reported
  // as two engines when they are byte-identical siblings of one.
  const re =
    /^\s*(?:pub(?:\([^)]*\))?\s+)?fn (glob_match\w*|glob_rec|match_segments?|match_chars|match_class)\s*\(/gm;
  let m;
  while ((m = re.exec(src)) !== null) {
    const line = src.slice(0, m.index).split('\n').length;
    const b = bodyOf(src, m.index);
    if (!b) continue;
    const sigEnd = src.indexOf('\n', m.index);
    const sig = src.slice(src.lastIndexOf('\n', m.index) + 1, b.open - 1).trim();
    const helper = b.text.slice(0, 40).includes('glob_rec') || m[1] !== 'glob_match';
    rows.push({
      file: path.relative(repoRoot, file).replace(/\\/g, '/'),
      name: m[1],
      line,
      lines: b.text.split('\n').length,
      sig,
      params: paramsOf(src, src.lastIndexOf('\n', m.index) + 1, b.open),
      body: b.text,
      helper,
    });
  }
}

// Entry points vs helpers is a STRUCTURAL distinction, not a name one: an
// entry point takes the pattern and the text as strings, a recursive helper
// takes slices plus indexes. Classifying by signature is what keeps this
// stable when names change — the first two attempts here used name
// patterns, and each one broke on the next name that appeared
// (`glob_match_any_sequence`, then `glob_match_segments`/`_prefix`).
//
// `&str` occurrences in the parameter list, before the body starts.
function paramsOf(src, sigStart, bodyOpen) {
  return src.slice(sigStart, bodyOpen);
}
const isEntry = (params) => (params.match(/&str/g) || []).length >= 2;

// Only the entry points are engines; the rest are their helpers.
const entries = rows.filter((r) => /^glob_match/.test(r.name) && isEntry(r.params));
const helpers = rows.filter((r) => !entries.includes(r));

// A 5-line `glob_match` that delegates to `glob_rec` and a 129-line
// self-contained one are not comparable row by row: the first matrix
// compared a wrapper against an engine and the columns meant nothing. What
// has to be compared is each module's WHOLE matcher - the entry point plus
// the helpers it delegates to - and modules whose whole matcher is
// byte-identical are one implementation, not several.
const families = new Map();
for (const r of entries) {
  const own = helpers.filter((x) => x.file === r.file);
  const body = r.body + '\n' + own.map((h) => h.body).join('\n');
  const key = body.replace(/\s+/g, ' ').trim();
  if (!families.has(key)) {
    families.set(key, { body, modules: [], entryLines: r.lines, totalLines: 0 });
  }
  const f = families.get(key);
  f.modules.push(r.file.replace('crates/core/src/', '').replace('.rs', ''));
  f.totalLines = Math.max(f.totalLines, r.lines + own.reduce((n, h) => n + h.lines, 0));
}

console.log('glob-engine-matrix');
console.log('  entry points found :', entries.length);
console.log('  distinct engines   :', families.size,
  '(modules whose whole matcher is byte-identical count once)');
console.log('');

const pad = (s, n) => String(s).padEnd(n);
const has = (body, subs) => subs.some((s) => body.includes(s)) ? 'yes' : '-';

console.log(
  '  ' + pad('engine (modules)', 34) + pad('lines', 7) + pad('**', 5) +
  pad('*', 5) + pad('?', 5) + pad('[]', 5) + pad('esc', 6) + pad('budget', 8) + 'iter'
);
console.log('  ' + '-'.repeat(98));

let idx = 0;
for (const f of families.values()) {
  idx++;
  const mods = f.modules.length > 3
    ? `${f.modules[0]} +${f.modules.length - 1} more`
    : f.modules.join(', ');
  console.log(
    '  ' + pad(`#${idx} ${mods}`, 34) +
    pad(f.totalLines, 7) +
    pad(has(f.body, FEATURES[0][1]), 5) + pad(has(f.body, FEATURES[1][1]), 5) +
    pad(has(f.body, FEATURES[2][1]), 5) + pad(has(f.body, FEATURES[3][1]), 5) +
    pad(has(f.body, FEATURES[4][1]), 6) + pad(has(f.body, FEATURES[5][1]), 8) +
    (has(f.body, FEATURES[6][1]) !== 'yes' ? 'bytes' : 'chars')
  );
  console.log('       all modules: ' + f.modules.join(', '));
}

console.log('');
console.log('  The allowlist engine is the one that decides permissions. It is the');
console.log('  one whose feature set has to match what the callers write. A "yes"');
console.log('  in one row and "-" in another is not automatically a defect — it is');
console.log('  why the deciding engine matters. It becomes a defect the moment a');
console.log('  check is written with one engine and enforced with another.');