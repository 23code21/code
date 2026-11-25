// Duplicate-implementation scan (read-only).
//
// Roadmap §2.2 / P0: "Suche nach doppelt vorhandenen v1-/v2-/
// legacy-/new-Implementierungen." A codebase this size accumulates two
// copies of the same helper, and only one of them gets fixed. This finds
// them mechanically: every free function body is normalised and hashed,
// and bodies that occur in MORE THAN ONE FILE are reported.
//
// Filters, and why each exists:
//   * bodies under MIN_LINES non-trivial lines are ignored — `Ok(())`,
//     accessors and `Default::default()` repeats are not duplication
//   * test modules (`#[cfg(test)]` onward) are ignored — two suites
//     legitimately assert the same thing
//   * same-file repeats are ignored — a `match` arm and its helper can
//     legitimately mirror each other inside one module
//
// It reports; it never edits. Every hit needs a human decision, because
// "identical" is not the same as "redundant" (a shared helper in two
// policy modules can be deliberate).
//
// Run from anywhere: node docs/verification/duplicate-scan.js

const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

const MIN_LINES = 6;
const ROOTS = [
  'crates/core/src',
  'crates/cli/src',
  'apps/desktop/src-tauri/src',
];

function walk(dir, out = []) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch (_) { return out; }
  for (const e of entries) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

/** Everything from the first `#[cfg(test)]` onward is test code. */
// One implementation, shared: docs/verification/lib/rustsrc.js.
const { productionSection: productionOnly } = require('./lib/rustsrc.js');

/** Normalise a body so formatting, naming and comments cannot hide a
 *  duplicate. Identifiers are kept (two functions that call different
 *  helpers are not duplicates); only whitespace and comments go. */
function normalise(body) {
  return body
    .replace(/\/\/[^\n]*/g, '')          // line comments
    .replace(/\/\*[\s\S]*?\*\//g, '')   // block comments
    .replace(/\s+/g, ' ')
    .trim();
}

function nonTrivialLines(normalised) {
  return normalised.split(/[{;}]/).filter((s) => s.replace(/[{}\s]/g, '').length > 12).length;
}

// fn / async fn with a brace body. Parameters may span lines; the body is
// what matters, and we skip anything the pattern cannot capture rather
// than guessing.
const FN = /(^|\n)([ \t]*)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:const\s+)?fn\s+([A-Za-z0-9_]+)\s*(?:<[^>]*>)?\s*\([^)]*\)[^{;]*\{/g;

const files = ROOTS.flatMap((r) => walk(path.join(ROOT, r)));
const byHash = new Map();

for (const file of files) {
  const rel = path.relative(ROOT, file).replace(/\\/g, '/');
  const src = productionOnly(fs.readFileSync(file, 'utf8'));
  let m;
  FN.lastIndex = 0;
  while ((m = FN.exec(src)) !== null) {
    const name = m[3];
    const open = m.index + m[0].length - 1; // index of '{'
    let depth = 0;
    let end = -1;
    for (let i = open; i < src.length; i++) {
      const c = src[i];
      if (c === '{') depth++;
      else if (c === '}') {
        depth--;
        if (depth === 0) { end = i; break; }
      }
    }
    if (end < 0) continue; // unparseable: skip rather than fabricate
    const body = normalise(src.slice(open, end + 1));
    if (body.length < MIN_LINES * 20) continue;
    if (nonTrivialLines(body) < MIN_LINES) continue;
    const line = src.slice(0, open).split('\n').length;
    const hash = body;
    if (!byHash.has(hash)) byHash.set(hash, []);
    byHash.get(hash).push({ file: rel, name, line });
  }
}

const duplicates = [];
for (const [hash, sites] of byHash) {
  const distinctFiles = new Set(sites.map((s) => s.file));
  if (distinctFiles.size < 2) continue;
  duplicates.push({
    bytes: hash.length,
    names: [...new Set(sites.map((s) => s.name))],
    sites: sites.map((s) => `${s.file}:${s.line} ${s.name}`),
  });
}

duplicates.sort((a, b) => b.bytes - a.bytes);

for (const d of duplicates) {
  console.log(JSON.stringify({ duplicate: d.names.join(' ~ '), bytes: d.bytes, sites: d.sites }));
}

/* ------------------------------------------------------------ divergence */

// The dangerous direction, and the one a duplicate report hides: the
// SAME helper name with DIFFERENT bodies across modules.
//
// This scan was built because of it. Six modules define `escape_xml` that
// escapes quote characters, while `context_compiler` defines an
// identically named function that does NOT. Neither is wrong where it
// stands — but the name now means two things, so anyone who treats
// `escape_xml` as "the standard one" and uses it in an XML ATTRIBUTE
// position inherits the non-escaping variant and leaves a quote
// breakout. Identical-name/different-body is the signature of that
// hazard. Identical-body/different-name is only untidiness.

const byName = new Map();
for (const [hash, sites] of byHash) {
  for (const s of sites) {
    if (!byName.has(s.name)) byName.set(s.name, new Map());
    const variants = byName.get(s.name);
    if (!variants.has(hash)) variants.set(hash, []);
    variants.get(hash).push(`${s.file}:${s.line}`);
  }
}

const divergences = [];
for (const [name, variants] of byName) {
  if (variants.size < 2) continue;
  divergences.push({
    name,
    variants: [...variants.entries()]
      .map(([hash, sites]) => ({ bytes: hash.length, sites }))
      .sort((a, b) => b.bytes - a.bytes),
  });
}
divergences.sort((a, b) => b.variants.length - a.variants.length);

for (const d of divergences) {
  console.log(JSON.stringify({
    divergent: d.name,
    variants: d.variants.length,
    sites: d.variants.map((v) => v.sites.join(', ')),
  }));
}

console.log(JSON.stringify({
  summary: true,
  filesScanned: files.length,
  duplicateGroups: duplicates.length,
  divergentNames: divergences.length,
}));
// Reporting tool, not a gate: a duplicate is a decision, not a verdict.
// Exit 0 always so it can run in CI as information.
process.exit(0);