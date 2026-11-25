#!/usr/bin/env node
/*
 * threat-suite-test-probe - SURVEY (never a verdict): a static
 * replication of the in-crate test
 * `suite_verification_tokens_resolve_or_are_declared_unresolvable`
 * in `crates/core/src/threat_model.rs`, printed as WOULD PASS /
 * WOULD FAIL against the current model.
 *
 * Why: that test does not run in a build-free pass, and the model was
 * repointed on 17.10.2026 (the twelve declared names were no longer
 * cited; the escape refs dropped from 32 to 22). The test itself was
 * then REWRITTEN on 17.10.2026 07:22 (bound lowered 32 -> 20 with the
 * measured value 22 in the comment, declared list emptied, helper
 * `is_unresolvable_verification` added) - this survey mirrors the test
 * AS IT NOW STANDS, parsed from the source: the bound and the declared
 * list are read out of `threat_model.rs`, not hard-coded.
 *
 * History: at 06:18 the full run `lib-postrecon.log` still failed the
 * OLD test (bound 32, twelve stale declared entries); at 07:21 the full
 * run `lib-final3.log` also failed it (that binary predates the
 * rewrite). No real run has yet executed the rewritten test; this probe
 * is the static prediction until one does.
 *
 * Scope, honestly: it replicates the test logic AS READ AT 17.10.2026
 * 07:23 (first-direction assert, `checked >= N` bound parsed from the
 * source, declared list parsed from the source, two staleness asserts
 * per declared entry). If the test's STRUCTURE changes again, re-read
 * the test; the exit code here stays 0 by convention (surveys always
 * exit 0 - read the output).
 *
 * Usage: node docs/verification/threat-suite-test-probe.js [model.rs]
 */

'use strict';

const fs = require('fs');
const path = require('path');

// The default path used to be the RELATIVE 'crates/core/src/threat_model.rs',
// which made this tool work only when invoked from the repository root —
// every other directory, including a harness that spawns it from a temp
// dir, died with ENOENT before printing anything. `limit-reach-check.js`
// already resolves from `__dirname`; this now does the same.
//
// The positional override is validated for the same reason
// `billing-label-check.js` is: a directory used to crash it with EISDIR as
// an uncaught stack trace, and an uncaught error inside a gate is
// indistinguishable from a broken product.
const root = path.resolve(__dirname, '..', '..');
const MODEL = process.argv[2] || path.join(root, 'crates', 'core', 'src', 'threat_model.rs');
let modelStat = null;
try {
  modelStat = fs.statSync(MODEL);
} catch {
  modelStat = null;
}
if (!modelStat || !modelStat.isFile()) {
  console.error(
    'MODEL NOT A FILE: ' + MODEL +
    ' — pass crates/core/src/threat_model.rs, or pass nothing. ' +
    '(An earlier version resolved that path relatively and only worked ' +
    'when run from the repository root.)'
  );
  process.exit(1);
}
const src = fs.readFileSync(MODEL, 'utf8');

function fail(msg) {
  console.log(msg);
  process.exit(0); // survey: still exit 0, but say it loudly
}

// ---- parse the test's parameters from the source ----------------------

let bound = null;
{
  const fnAt = src.indexOf('fn suite_verification_tokens_resolve_or_are_declared_unresolvable');
  const region = fnAt === -1 ? src : src.slice(fnAt, fnAt + 4000);
  const m = /checked >= (\d+)/.exec(region);
  if (m) bound = parseInt(m[1], 10);
}
// The array body is scanned for quoted entries, but comments are not
// runtime data: the rewritten constant carries its explanation INSIDE
// the (empty) array, and that comment contains `format!("destructive_
// command_{name}")` - a naive scan would read a phantom entry out of
// it. Strip line comments first; the in-crate test only ever sees
// entries that survive the compiler.
function stripLineComments(text) {
  return text.split('\n').map((line) => {
    let inQ = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (ch === '"' && line[i - 1] !== '\\') inQ = !inQ;
      else if (!inQ && ch === '/' && line[i + 1] === '/') return line.slice(0, i);
    }
    return line;
  }).join('\n');
}
let declared = [];
{
  const m = /VERIFICATION_TOKENS_NOT_RESOLVABLE[^=]*=\s*&\[([\s\S]*?)\];/.exec(src);
  if (m) declared = [...stripLineComments(m[1]).matchAll(/"([^"]+)"/g)].map((x) => x[1]);
}

// ---- extract the model's verification tokens ---------------------------

function extractBodies(text) {
  const bodies = [];
  let i = 0;
  const needle = '.with_verification(';
  while ((i = text.indexOf(needle, i)) !== -1) {
    let j = i + needle.length;
    while (j < text.length && /\s/.test(text[j])) j++;
    if (text[j] !== '"') { i = j; continue; }
    j++;
    let out = '';
    while (j < text.length && text[j] !== '"') {
      if (text[j] === '\\') {
        const nxt = text[j + 1];
        if (nxt === '\n' || nxt === '\r') {
          j += 2;
          if (text[j] === '\n') j++;
          while (j < text.length && /\s/.test(text[j])) j++;
          continue;
        }
        out += nxt;
        j += 2;
        continue;
      }
      out += text[j];
      j++;
    }
    bodies.push(out);
    i = j + 1;
  }
  return bodies;
}

const suiteSources = {
  // These two were hardcoded RELATIVE paths, which is what kept the tool
  // broken outside the repository root even after the model path above was
  // fixed — the first failure was simply the next file to be read.
  escape_suite: fs.readFileSync(path.join(root, 'crates', 'core', 'src', 'escape_suite.rs'), 'utf8'),
  injection_suite: fs.readFileSync(path.join(root, 'crates', 'core', 'src', 'injection_suite.rs'), 'utf8'),
};

// 17.10.2026, verification pass: a survey that reads an EMPTY source
// and prints `WOULD PASS` is the exact shape this directory keeps
// warning about - it looks like a green answer and proves nothing. The
// reads above throw on a missing path, but a file that exists and
// happens to be empty (mid-write, truncated) reads as 0 bytes and every
// assertion below becomes vacuous. Refuse that outright, on stdout and
// with a non-zero code, so a caller can tell "the model is clean" from
// "I could not look".
for (const [name, body] of [['threat_model.rs', src], ...Object.entries(suiteSources)]) {
  if (body.length < 1000) {
    console.log(`FATAL: ${name} read as ${body.length} bytes - refusing to report a verdict`);
    process.exit(2);
  }
}

let checked = 0;
const seenUnresolvable = [];
const assertFailures = [];

for (const body of extractBodies(src)) {
  if (body.trim() === 'v') continue; // test fixture, not in the canonical model
  for (const raw of body.split(';')) {
    const token = raw.trim();
    const idx = token.indexOf('::');
    if (idx === -1) continue;
    const module = token.slice(0, idx);
    const name = token.slice(idx + 2);
    const source = suiteSources[module];
    if (!source) continue; // the test's `_ => continue` arm
    checked += 1;
    if (source.includes('"' + name + '"')) continue;
    if (!declared.includes(name)) {
      assertFailures.push(
        'cited but neither a case label in ' + module + '.rs nor declared: ' + token
      );
      continue;
    }
    seenUnresolvable.push(name);
  }
}

// ---- report ------------------------------------------------------------

console.log('threat-suite-test-probe  (survey; the exit code is not a verdict)');
console.log('  model                    : ' + MODEL);
console.log('  test bound parsed        : checked >= ' + (bound === null ? '?? (not found)' : bound));
console.log('  declared entries parsed  : ' + declared.length);
console.log('  suite tokens counted     : ' + checked);
console.log('');
console.log('  assert 1  checked >= ' + bound + '            : ' +
  (bound !== null && checked >= bound ? 'WOULD PASS (' + checked + ')' : 'WOULD FAIL (' + checked + ')'));
let stale = 0;
let wrong = 0;
for (const name of declared) {
  const registered = suiteSources.escape_suite.includes('"' + name + '"');
  const cited = seenUnresolvable.includes(name);
  if (!registered && !cited) {
    stale += 1;
    console.log('    stale   ' + name + '  (listed, not cited by any threat)');
  }
  if (registered) {
    wrong += 1;
    console.log('    wrong   ' + name + '  (now a case label in escape_suite.rs - remove from list)');
  }
}
console.log('  assert 2  every declared name cited      : ' +
  (stale + wrong === 0 ? 'WOULD PASS' : 'WOULD FAIL (' + stale + ' not cited, ' + wrong + ' now registered)'));
for (const f of assertFailures) console.log('  assert 0  ' + f);
console.log('');
const wouldFail = (bound !== null && checked < bound) || stale > 0 || wrong > 0 || assertFailures.length > 0;
if (wouldFail) {
  console.log('  verdict: the in-crate test AS WRITTEN would FAIL on the model AS WRITTEN.');
  console.log('  (historical confirmations of the OLD test: lib-postrecon.log 06:18 and');
  console.log('   lib-final3.log 07:21, both `cargo test -p milo-core --lib` - FAILED there;');
  console.log('   the rewritten test has not yet run for real)');
} else {
  console.log('  verdict: WOULD PASS - no assertion failure found by the static replication.');
  console.log('  (the rewritten test has NOT yet run for real; the last full run,');
  console.log('   lib-final3.log 07:21, executed the OLD test and failed it)');
}
console.log('  note: if the test structure changed again, re-read it; this survey mirrors the');
console.log('  logic read at 17.10.2026 07:23 (bound and declared list parsed from source).');
