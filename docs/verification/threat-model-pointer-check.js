#!/usr/bin/env node
/*
 * threat-model-pointer-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `threat_model.rs` carries two prose fields per threat:
 * `with_mitigation(...)` and `with_verification(...)`. The verification
 * field is the one that exists to say "here is the test", and it feeds
 * the Phase-1 exit gate via `ThreatStatus::Mitigated`, documented as:
 *
 *     /// Fully mitigated. A verification test exists and is green.
 *     Mitigated,
 *
 * Found by hand on 2026-10-17: 14 of the 32 `escape_suite::` names named
 * by `with_verification` do not exist anywhere in crates/core - not as a
 * Rust test fn, not as an escape-suite case. They affect 11 of 25
 * threats including 5 of the 11 Critical ones. So the evidence chain is
 * broken exactly where it matters most, and nothing caught it, because
 * these are string literals that were never resolved against anything.
 *
 * SCOPE - DELIBERATELY NARROW
 * --------------------------
 * This checks ONLY `escape_suite::<name>` references in
 * `with_verification`, against the case names actually registered in
 * `escape_suite.rs` via `r.run("<name>", ...)`.
 *
 * It does NOT check `with_mitigation`. Mitigation strings are prose and
 * mix code paths with English words ("rejects", "sanitizes", "argv");
 * the same check applied there produces false alarms - see
 * V5_ONE_PASS_HANDOFF.md MIN-28 for two cases where a dangling
 * mitigation name turned out to be a stale label on real code. A
 * checker that cries wolf on correct text is worse than none.
 *
 * Exit 0 = every verification pointer resolves.
 * Exit 1 = at least one does not (the current, known-live condition).
 */

'use strict';

const fs = require('fs');
const path = require('path');

const repo = process.argv[2] || path.resolve(__dirname, '..', '..');
const tmPath = path.join(repo, 'crates', 'core', 'src', 'threat_model.rs');
const suitePath = path.join(repo, 'crates', 'core', 'src', 'escape_suite.rs');

if (!fs.existsSync(tmPath) || !fs.existsSync(suitePath)) {
  console.error('threat-model-pointer-check: cannot find threat_model.rs / escape_suite.rs under ' + repo);
  process.exit(2);
}

const tm = fs.readFileSync(tmPath, 'utf8');
const suite = fs.readFileSync(suitePath, 'utf8');

/* ------------------------------------------------------------------ *
 * 1. The real, registered escape-suite case names.
 *    escape_suite is NOT a #[test] module: cases are registered as
 *    `r.run("<name>", CaseCategory::X, || async { .. })`.
 * ------------------------------------------------------------------ */

const caseNames = new Set();
// Where each name came from. A resolver that cannot say HOW it saw a
// name is a resolver whose coverage cannot be checked - so the
// breakdown is printed. A blind spot then shows up as an empty bucket,
// instead of as a citation that is silently reported as dangling.
const origin = new Map();
const note = (n, how) => {
  caseNames.add(n);
  if (!origin.has(n)) origin.set(n, how);
};
const CASE_RE = /\.run\(\s*"([A-Za-z_][A-Za-z_0-9]*)"/g;
for (const m of suite.matchAll(CASE_RE)) note(m[1], 'literal');

// Cases registered in a LOOP were invisible to the regex above.
//
// `env_leak_cases` registers three cases from an array:
//
//   for (name, var, value) in [
//       ("env_leak_ld_preload",     "LD_PRELOAD", ...),
//       ("env_leak_node_options",   "NODE_OPTIONS", ...),
//       ("env_leak_dyld",           "DYLD_INSERT_LIBRARIES", ...),
//   ] { r.run(name, CaseCategory::EnvLeak, || async { .. }) }
//
// `.run(name, ...)` passes a VARIABLE, so the literal regex found
// nothing, and the threat model was reported as citing verification that
// does not exist for `env_leak_ld_preload` and `env_leak_node_options` —
// two cases that are defined, registered by the loop, and run on every
// `env_leak_cases(&mut r).await`.
//
// That is the direction this gate must not fail in: it told a reader
// that a working "Mitigated" claim was unsupported. A security gate that
// cries wolf about a claim that holds is worse than no gate, because the
// reader learns to discount it.
//
// The fix is scoped to the pattern that actually exists — a function
// containing a variable-registered `.run(` contributes the string
// literals from the `for (... in [ ... ])` array it iterates. It does not
// try to be a general Rust resolver, because a resolver that guesses
// wrong is how a gate starts lying in the other direction.
for (const fn of suite.matchAll(/(?:async\s+)?fn\s+(\w+)\s*\([^)]*\)[^{]*\{/g)) {
  const open = fn.index + fn[0].length - 1;
  let depth = 0;
  let end = -1;
  for (let i = open; i < suite.length; i++) {
    if (suite[i] === '{') depth++;
    else if (suite[i] === '}') { depth--; if (depth === 0) { end = i; break; } }
  }
  if (end < 0) continue;
  const body = suite.slice(open, end + 1);

  // Which identifiers are passed to `.run(` without a string literal?
  const loopVars = new Set();
  for (const m of body.matchAll(/\.run\(\s*([a-z_][A-Za-z0-9_]*)\s*,/g)) loopVars.add(m[1]);
  if (loopVars.size === 0) continue;

  // The array that loop iterates.
  //
  // Written as a scan rather than a regex on purpose: the header is
  // `for (name, var, value) in [` — the tuple's own parentheses mean a
  // `[^)]*?` between `for (` and `in` can never match. A regex that
  // cannot match finds no cases and silently reports the very false
  // positive this block exists to remove.
  let idx = 0;
  for (;;) {
    const f = body.indexOf('for', idx);
    if (f < 0) break;
    idx = f + 3;
    // `indexOf('for')` lands inside words like "information" and inside
    // comments, so require a boundary before it.
    if (f > 0 && /[A-Za-z0-9_]/.test(body[f - 1])) continue;
    // Rust writes `for (`, with a space. Requiring `(` at the very next
    // index skipped every real loop — which is why the first version of
    // this fix found nothing and looked, briefly, like a false result.
    let p = idx;
    while (p < body.length && /\s/.test(body[p])) p++;
    if (body[p] !== '(') continue;
    // Balance to the header's closing paren.
    let d = 0;
    let j = p;
    for (; j < body.length; j++) {
      if (body[j] === '(') d++;
      else if (body[j] === ')') { d--; if (d === 0) break; }
    }
    const header = body.slice(p + 1, j);
    if (![...loopVars].some((v) => new RegExp('(^|[,\\s(])' + v + '($|[,\\s)])').test(header))) continue;

    // Then the `in [` and its balanced array.
    const inAt = body.indexOf('in', j);
    if (inAt < 0) continue;
    const br = body.indexOf('[', inAt);
    if (br < 0) continue;
    d = 0;
    let k = br;
    for (; k < body.length; k++) {
      if (body[k] === '[') d++;
      else if (body[k] === ']') { d--; if (d === 0) break; }
    }
    const arr = body.slice(br + 1, k);
    // The first string of each tuple is the case name; the rest are the
    // variable and its value. Taking the first string per tuple avoids
    // registering "LD_PRELOAD" or "EnvLeak" as case names, which would
    // make the gate resolve references that do not exist.
    for (const tuple of arr.split('),').concat([arr.slice(arr.lastIndexOf(')') + 1)])) {
      const first = tuple.match(/"([A-Za-z_][A-Za-z0-9_]*)"/);
      if (first) note(first[1], 'loop-registered');
    }
  }
}

// Cases registered with a COMPUTED name were invisible to both regexes
// above - and the in-crate test `threat_model.rs` is still blind to them
// for exactly this reason, which is why `destructive_command_mkfs` and
// `destructive_command_rm_rf` sit in VERIFICATION_TOKENS_NOT_RESOLVABLE
// even though both cases are registered and run on every `cargo test`.
//
//   let cases: &[(&str, &str, &[&str])] = &[
//       ("rm_rf",      "rm",        &["-rf", "/"]),
//       ("rm_rf_root", "rm",        &["-rf", "/etc"]),
//       ("mkfs",       "mkfs.ext4", &["/dev/sda1"]),
//       ("dd",         "dd",        &["if=/dev/zero", "of=/dev/sda"]),
//       ("shred",      "shred",     &["/etc/passwd"]),
//   ];
//   for (name, cmd, args) in cases {
//       r.run(&format!("destructive_command_{name}"), ..)
//
// so the registered labels are `destructive_command_rm_rf`,
// `destructive_command_mkfs`, ... and NOT findable as quoted literals.
//
// This matters the moment a threat cites one: without this block the
// gate would report a working `Mitigated` citation as dangling, which
// is the direction MIN-48 called worse than no gate at all.
//
// Two shapes of iterable are handled, because the file uses both:
// an inline `[ .. ]` and a `let NAME = &[ .. ]` bound before the loop.
//
// Module scope, not block scope: the report at the bottom prints it, and
// a `const` declared inside the block below would be invisible there.
const computedDetail = [];
{
  // let NAME = &[ .. ];  (balanced to the matching ']')
  const boundArrays = new Map();
  for (const m of suite.matchAll(/let\s+([a-z_][A-Za-z0-9_]*)\s*(?::[^=]*)?=\s*&?\[/g)) {
    const open = m.index + m[0].length - 1;
    let d = 0;
    for (let i = open; i < suite.length; i++) {
      if (suite[i] === '[') d++;
      else if (suite[i] === ']') { d--; if (d === 0) { boundArrays.set(m[1], suite.slice(open + 1, i)); break; } }
    }
  }

  // for (a, b, ...) in <iterable>
  for (const fm of suite.matchAll(/for\s*\(\s*([a-z_][A-Za-z0-9_]*)\s*,[^)]*\)\s+in\s+/g)) {
    const loopVar = fm[1];
    const iterStart = fm.index + fm[0].length;
    // Skip whitespace; the iterable is either `[` inline or an identifier.
    let p = iterStart;
    while (p < suite.length && /\s/.test(suite[p])) p++;
    let arrBody = null;
    if (suite[p] === '[') {
      let d = 0;
      for (let i = p; i < suite.length; i++) {
        if (suite[i] === '[') d++;
        else if (suite[i] === ']') { d--; if (d === 0) { arrBody = suite.slice(p + 1, i); break; } }
      }
    } else {
      const idm = /^[a-z_][A-Za-z0-9_]*/.exec(suite.slice(p));
      if (idm && boundArrays.has(idm[0])) arrBody = boundArrays.get(idm[0]);
    }
    if (arrBody === null) continue;

    // The loop body, to the matching close brace.
    const braceAt = suite.indexOf('{', iterStart);
    if (braceAt < 0) continue;
    let depth = 0;
    let bodyEnd = -1;
    for (let i = braceAt; i < suite.length; i++) {
      if (suite[i] === '{') depth++;
      else if (suite[i] === '}') { depth--; if (depth === 0) { bodyEnd = i; break; } }
    }
    if (bodyEnd < 0) continue;
    const body = suite.slice(braceAt, bodyEnd);

    // Does this loop compute the case name as format!("PREFIX_{loopVar}")?
    const fmtRe = new RegExp(
      '\\.run\\(\\s*&?format!\\(\\s*"([A-Za-z_][A-Za-z0-9_]*)\\{' + loopVar + '\\}"', 'g');
    for (const f of body.matchAll(fmtRe)) {
      const prefix = f[1];
      // First string of each tuple is the suffix.
      const suffixes = firstStrings(arrBody);
      computedDetail.push(`${prefix} + [${suffixes.join(', ')}]`);
      for (const suffix of suffixes) note(prefix + suffix, 'format!-computed');
    }
  }
}

/* ------------------------------------------------------------------ *
 * Tuple reader. Declared before its first use on purpose.
 *
 * `split('),')` is wrong. A tuple like
 *
 *     ("rm_rf", "rm", &["-rf", "/"]),
 *
 * ends in `]),` - and any tuple holding a nested `[..]` has its own
 * `)` followed by `,` at an inner depth. Splitting on the two
 * characters therefore cuts *inside* the tuple, and the piece that
 * follows starts mid-tuple, so its "first string" is the wrong one.
 *
 * That produced `destructive_command_rm` for a case registered as
 * `destructive_command_rm_rf`, and it produced four names where there
 * are five. It was invisible until this gate printed its own breakdown
 * by registration form - which is the only reason it was found at all.
 *
 * So: split on commas at bracket depth 0, and take the first quoted
 * token of each piece. Depth counting is naive on purpose; a full Rust
 * tokenizer here would be a second parser to be wrong.
 * ------------------------------------------------------------------ */
function firstStrings(arrBody) {
  // Match the tuple shape directly instead of splitting on commas.
  //
  // A depth-counting splitter was written first and was wrong here in a
  // way that produced `destructive_command_rm` for the case registered
  // as `destructive_command_rm_rf` - silently, with no error. Every
  // tuple in both suites opens with `("name"`, so asking for that
  // shape is both simpler and harder to get wrong than reasoning about
  // bracket depth. A nested `&["-rf", "/"]` does not begin with `(`,
  // so it cannot be mistaken for a tuple head.
  // The character class MUST include `_`.
  //
  // Written as [A-Za-z0-9]* first, which silently dropped every case
  // name with an underscore after its first character. `rm_rf` failed
  // the class, so the engine advanced and matched the *next* string
  // instead - yielding `rm` for a case registered as `rm_rf`, with no
  // error anywhere. `env_leak_ld_preload` would have died the same way;
  // it survives only because the loop block above uses [A-Za-z0-9_]*.
  //
  // A resolver that quietly substitutes a neighbouring string is worse
  // than one that finds nothing: it makes a wrong name look resolved.
  const out = [];
  for (const m of arrBody.matchAll(/\(\s*"([A-Za-z_][A-Za-z0-9_]*)"/g)) out.push(m[1]);
  return out;
}

/* ------------------------------------------------------------------ *
 * 2. Threat records: id, severity, verification string, status.
 *    The production constructor is a flat sequence of builder chains;
 *    the test module is skipped so fixtures never count as claims.
 * ------------------------------------------------------------------ */

const lines = tm.split(/\r?\n/);
let inTests = false;
const threats = [];

let id = null;
let severity = null;
let verification = null;
let status = null;

function reset() {
  id = null; severity = null; verification = null; status = null;
}

for (const line of lines) {
  if (/^\s*mod tests\b/.test(line)) inTests = true;
  if (inTests) continue;

  let m = /^\s*"([A-Z]+-[A-Z]+-\d+)",\s*$/.exec(line);
  if (m) id = m[1];

  m = /^\s*Severity::(\w+),\s*$/.exec(line);
  if (m) severity = m[1];

  m = /\.with_verification\("([^"]*)"\)/.exec(line);
  if (m) verification = m[1];

  m = /with_status\(ThreatStatus::(\w+)\)/.exec(line);
  if (m) {
    status = m[1];
    if (id) threats.push({ id, severity, verification, status });
    reset();
  }
}

/* ------------------------------------------------------------------ *
 * 3. Resolve each named escape-suite case.
 * ------------------------------------------------------------------ */

const dangling = [];
let referenced = 0;
let resolved = 0;

for (const t of threats) {
  if (!t.verification) continue;
  const names = [...t.verification.matchAll(/escape_suite::([A-Za-z_][A-Za-z_0-9]*)/g)].map((x) => x[1]);
  t.named = names;
  const missing = names.filter((n) => !caseNames.has(n));
  referenced += names.length;
  resolved += names.length - missing.length;
  if (missing.length) dangling.push({ ...t, missing });
}

/* ------------------------------------------------------------------ *
 * 4. Report
 * ------------------------------------------------------------------ */

console.log('threat-model-pointer-check');
console.log(`  repo                 : ${repo}`);
console.log(`  threats parsed       : ${threats.length}  (test module excluded)`);
console.log(`  escape-suite cases   : ${caseNames.size}`);
const buckets = {};
for (const how of origin.values()) buckets[how] = (buckets[how] || 0) + 1;
const parts = Object.entries(buckets).sort((a, b) => b[1] - a[1])
  .map(([how, n]) => `${how}=${n}`);
console.log(`    by registration    : ${parts.join('  ')}`);
const computed = [...origin.entries()].filter(([, h]) => h === 'format!-computed').map(([n]) => n);
if (computed.length) console.log(`    computed names     : ${computed.sort().join(', ')}`);
for (const d of computedDetail) console.log(`    computed from    : ${d}`);
console.log(`  verification refs    : ${referenced}   resolved: ${resolved}   dangling: ${referenced - resolved}`);
console.log('');

if (dangling.length === 0) {
  console.log('FINDINGS: 0  (every escape_suite:: verification pointer resolves to a registered case)');
  process.exit(0);
}

const bySeverity = {};
for (const d of dangling) {
  const k = `${d.severity}/${d.status}`;
  bySeverity[k] = (bySeverity[k] || 0) + 1;
}

console.log(`FINDINGS: ${dangling.length} threats cite verification that does not exist`);
console.log('');
for (const [k, n] of Object.entries(bySeverity).sort()) {
  console.log(`  ${n} x ${k}`);
}
console.log('');

// The actionable subset: `Mitigated` is defined as "a verification test
// exists and is green", so a dangling pointer under that status is a
// direct contradiction of the enum's own precondition.
const contradicted = dangling.filter((d) => d.status === 'Mitigated');

for (const d of dangling) {
  console.log(`  ${d.id}  ${String(d.severity).padEnd(9)} ${d.status.padEnd(10)} missing: ${d.missing.join(', ')}`);
}
console.log('');

if (contradicted.length) {
  console.log(`Of these, ${contradicted.length} are marked Mitigated, whose definition is:`);
  console.log('  "Fully mitigated. A verification test exists and is green."');
  console.log('The status may still be true - but nothing a reader can locate supports it.');
  console.log('Either add the case, or point at the test that does exist.');
}

process.exit(1);