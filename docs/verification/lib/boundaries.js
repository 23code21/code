'use strict';

// Which boundary helpers must have exactly ONE implementation, and where
// they live.
//
// ---------------------------------------------------------------------------
// WHY THIS IS A NAMED LIST AND NOT A PATTERN
//
// A short, fixed list of names is correct here precisely because it is not
// an allowlist of whatever currently fails. It is the set of rules the
// roadmap says must be single-sourced, written down. A pattern like
// /^(safe|validate|check)_/ would either miss `permits_url` or drown in
// false positives, and a detector that drowns is one nobody runs.
//
// The failure this prevents is specific and has already happened three
// times in this repository:
//
//   checkpoint.rs    a private `safe_join` that accepted `...`, `....`,
//                    `~/x` and `\\host\share` — on the path that DELETES files
//   capability.rs    a private `normalize_rel_path` (now a `pub use`)
//   task_graph.rs    a private `validate_rel_path` (now a forwarder)
//   invariants.rs    a private `validate_rel_path` (now a forwarder)
//   tools.rs         a private `write_atomic` whose `File::create` on a
//   edit.rs          predictable temp path FOLLOWED a pre-planted symlink,
//   worktree.rs      and whose `with_extension(...)` temp name collided
//                    between same-stem siblings
//
// Each looked like a tidiness issue. Each was a second security policy on
// a path that decides what may be read, written or deleted.

const { productionSection } = require('./rustsrc.js');

// Names that must have one implementation. Extend this list when a new
// boundary rule is introduced — that is the point of it.
const CANONICAL_BOUNDARIES = [
  'safe_join',
  'ensure_no_symlink_ancestor',
  'normalize_rel_path',
  'validate_rel_path',
  'write_atomic',
];

// A body that forwards is the FIX, not a violation. Detection is generic:
// a forwarder calls SOME module's copy of one of these names. Matching on
// specific module names (tools|checkpoint|plan|...) rots the moment a
// fourth forwarding home appears — and that is precisely what happened
// twice here.
function isForwarder(body) {
  const alt = CANONICAL_BOUNDARIES.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  return new RegExp('\\b\\w+::(?:' + alt + ')\\s*\\(').test(body);
}

// Where each canonical boundary has a substantial (non-forwarding) body.
//   files   — array of file paths to scan
//   read    — (path) => source text
//   relOf   — (path) => short label used in the report
//   returns Map<name, string[]> — one entry per substantial definition
function findBoundaryHomes(files, read, relOf) {
  const homes = new Map();

  for (const file of files) {
    const src = productionSection(read(file));
    for (const name of CANONICAL_BOUNDARIES) {
      const re = new RegExp(
        '(?:pub(?:\\([^)]*\\))?\\s+)?(?:async\\s+)?(?:unsafe\\s+)?fn ' + name + '\\s*(?:<[^>]*>)?\\s*\\([^)]*\\)[^{;]*\\{',
        'g'
      );
      for (const m of src.matchAll(re)) {
        const open = m.index + m[0].length - 1;
        let depth = 0;
        let end = -1;
        for (let i = open; i < src.length; i++) {
          if (src[i] === '{') depth++;
          else if (src[i] === '}') { depth--; if (depth === 0) { end = i; break; } }
        }
        if (end < 0) continue;
        if (isForwarder(src.slice(open, end + 1))) continue;
        if (!homes.has(name)) homes.set(name, []);
        homes.get(name).push(relOf(file));
      }
    }
  }
  return homes;
}

// Names with more than one substantial implementation. Empty means the
// rule "one boundary, one implementation" currently holds.
function findShadowedBoundaries(files, read, relOf) {
  const homes = findBoundaryHomes(files, read, relOf);
  const shadowed = [];
  for (const [name, filesIn] of homes) {
    const distinct = [...new Set(filesIn)];
    if (distinct.length > 1) shadowed.push({ name, definedIn: distinct });
  }
  return shadowed;
}

module.exports = { CANONICAL_BOUNDARIES, isForwarder, findBoundaryHomes, findShadowedBoundaries };