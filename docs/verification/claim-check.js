// Claim-vs-reality check for Rust doc comments.
//
// Two comments in `crates/core/src/cache.rs` asserted wiring that did not
// exist:
//
//   "Removed. Used by `milo doctor` and by the agent's idle path."
//   "This function is used by `milo doctor` to detect that ..."
//
// Neither had a call site. A comment asserting a consumer that does not
// exist is a placebo in prose, and nothing was checking for it.
//
// The check extracts claims of the form "used/called/wired/consumed by
// X", then classifies each into three buckets rather than two:
//
//   VERIFIED     - X exists as a symbol and is referenced outside its own
//                  definition
//   CONTRADICTED - X exists as a symbol but has NO call site, so the
//                  claim asserts wiring that is not there
//   UNVERIFIABLE - X is not a Rust identifier at all ("milo doctor", "the
//                  desktop", "Tauri"). No static check can settle these;
//                  they are reported for a human and never fail the gate.
//
// The three-way split is the point. A binary check would either fail on
// prose it cannot judge, or pass everything and find nothing.
//
// Run: node docs/verification/claim-check.js
// Exit 0 = no CONTRADICTED claims, 1 = at least one.

const fs = require('fs');
const path = require('path');

const { productionSection } = require('./lib/rustsrc.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

function rustFiles(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) rustFiles(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

const files = rustFiles(path.join(ROOT, 'crates'))
  .concat(rustFiles(path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src')));

const raw = new Map();
for (const f of files) raw.set(f, fs.readFileSync(f, 'utf8'));

// Claim phrasing. Kept tight on purpose: a loose matcher sweeps in every
// sentence that merely mentions another module, and a check that cries
// wolf on its own corpus gets switched off.
//
// The claimed thing must LOOK like an identifier — snake_case, camelCase,
// or a `::` path. Without that, "used by the tests", "used by any
// caller", "used by a layer" all match, and 19 of the 54 unresolvable
// entries in the first run were the word "the".
const CLAIM = /\b(used|called|consumed|invoked)\s+by\s+`?([A-Za-z_][A-Za-z0-9_:.]*)`?|\bwired\s+into\s+`?([A-Za-z_][A-Za-z0-9_:.]*)`?/gi;

function looksLikeIdentifier(s) {
  if (s.includes('_') || s.includes('::')) return true;
  // camelCase or PascalCase somewhere in the name
  return /[a-z][A-Z]/.test(s) || /^[A-Z]/.test(s);
}

// A claim that is accompanied by an admission is honest documentation,
// not a contradiction. "Used by X" followed by "X has no production
// caller" tells the reader the truth; "Used by X" on its own asserts
// wiring that may not exist.
const ADMISSION = /(no production caller|not reachable|unreachable|no caller|only test|not wired|never runs|unwired|has no caller|no live consumer)/i;

const ADMITTED = [];

// Every identifier that appears as a reference ANYWHERE, workspace-wide.
//
// The first version counted references only inside the DEFINING file, so
// a function called from another module read as unused. That produced
// five "contradictions", and all five were the checker's fault. Counting
// globally is the only correct scope for a claim about a consumer.
const referenceCounts = new Map();
const definedAt = new Map();
// A `#[tauri::command]` is invoked from the frontend, not from Rust, so
// "no Rust caller" is expected and must not be called a contradiction.
const invokedFromJs = new Set();

for (const f of files) {
  const code = productionSection(raw.get(f))
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ');

  for (const m of code.matchAll(/#\[tauri::command[^\]]*\]\s*(?:pub\s+)?(?:async\s+)?fn\s+([a-zA-Z_][A-Za-z0-9_]*)/g)) {
    invokedFromJs.add(m[1]);
  }
  for (const m of code.matchAll(/\bfn\s+([a-zA-Z_][A-Za-z0-9_]*)\s*[<(]/g)) {
    definedAt.set(m[1], (definedAt.get(m[1]) || []).concat(path.relative(ROOT, f).replace(/\\/g, '/')));
  }
}

// Second pass: count references across all files at once.
for (const f of files) {
  const code = productionSection(raw.get(f))
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, '');
  for (const m of code.matchAll(/\b([a-zA-Z_][A-Za-z0-9_]*)\b\s*(?:::|\.\s*[a-zA-Z_(])/g)) {
    referenceCounts.set(m[1], (referenceCounts.get(m[1]) || 0) + 1);
  }
  // `name(` — a call or a definition. Definitions are stripped by
  // removing one occurrence per definition site.
  for (const m of code.matchAll(/\b([a-zA-Z_][A-Za-z0-9_]*)\s*\(/g)) {
    referenceCounts.set(m[1], (referenceCounts.get(m[1]) || 0) + 1);
  }
}
// Subtract the definition sites themselves.
for (const [name, defs] of definedAt) {
  referenceCounts.set(name, (referenceCounts.get(name) || 0) - defs.length);
}

const findings = { verified: [], contradicted: [], unverifiable: [] };

for (const f of files) {
  const src = raw.get(f);
  const rel = path.relative(ROOT, f).replace(/\\/g, '/');
  // Doc comments and line comments both carry these claims.
  const lines = src.split('\n');
  lines.forEach((line, i) => {
    if (!/^\s*(\/\/|\/\/\/|\/\/!)/.test(line)) return;
    CLAIM.lastIndex = 0;
    for (const m of line.matchAll(CLAIM)) {
      const claimed = (m[2] || m[3] || '').replace(/[.:]+$/, '');
      if (!claimed) continue;
      const verb = (m[1] || 'wired into').toLowerCase();
      // Strip a module qualifier: `cache::foo` -> `foo`.
      const bare = claimed.includes('::') ? claimed.split('::').pop() : claimed;
      if (!looksLikeIdentifier(bare)) continue;
      const isFn = definedAt.has(bare);
      const uses = referenceCounts.get(bare) || 0;
      const entry = { file: rel, line: i + 1, claimed: bare, text: line.trim().slice(0, 110) };
      // Look for an admission in the surrounding comment block.
      const window = lines.slice(Math.max(0, i - 8), i + 8).join('\n');
      if (invokedFromJs.has(bare)) findings.verified.push({ ...entry, note: 'invoked from the frontend' });
      else if (isFn && uses <= 0 && ADMISSION.test(window)) ADMITTED.push(entry);
      else if (isFn && uses <= 0) findings.contradicted.push(entry);
      else if (isFn) findings.verified.push(entry);
      else findings.unverifiable.push(entry);
    }
  });
}

console.log(JSON.stringify({
  check: 'comments:no-consumer-claim-without-a-consumer',
  filesScanned: files.length,
  verified: findings.verified.length,
  contradicted: findings.contradicted.length,
  admitted: ADMITTED.length,
  unverifiable: findings.unverifiable.length,
}));

if (ADMITTED.length) {
  console.log('\nADMITTED — the claim names a dead consumer AND says so nearby (correct):');
  for (const c of ADMITTED) console.log(`  ${c.file}:${c.line}  "${c.claimed}" (documented as unwired)`);
}

if (findings.contradicted.length) {
  console.log('\nCONTRADICTED — the name exists but nothing calls it:');
  for (const c of findings.contradicted.slice(0, 25)) {
    console.log(`  ${c.file}:${c.line}  claims "${c.claimed}"`);
    console.log(`      ${c.text}`);
  }
  if (findings.contradicted.length > 25) console.log(`  ... and ${findings.contradicted.length - 25} more`);
}

if (findings.unverifiable.length) {
  console.log(`\nUNVERIFIABLE — not a Rust symbol, a human must check (${findings.unverifiable.length}):`);
  const kinds = {};
  for (const u of findings.unverifiable) kinds[u.claimed] = (kinds[u.claimed] || 0) + 1;
  for (const [k, n] of Object.entries(kinds).sort((a, b) => b[1] - a[1]).slice(0, 20)) {
    console.log(`  ${String(n).padStart(3)}x  ${k}`);
  }
}

process.exit(findings.contradicted.length === 0 ? 0 : 1);