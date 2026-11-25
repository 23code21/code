#!/usr/bin/env node
/*
 * verification-kind-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * MIN-74 found one defect the existing tooling cannot classify. The
 * canonical threat model carries 56 distinct `verification` references:
 *
 *   22  escape_suite:: / injection_suite::  case labels, checked by the
 *       in-crate test `suite_verification_tokens_resolve_or_are_declared_unresolvable`
 *   34  module::name across 13 modules
 *
 * Of the 34, `threat-citation-check.js` resolves every one and reports
 * all of them `ok`. It has only two categories: resolved and
 * unresolved. So a citation naming a plain production function passes
 * exactly like a citation naming a test:
 *
 *   ok  [V]  network_boundary::set_no_new_privs  ->  ...network_boundary.rs
 *       (NOTE: no #[test]/#[tokio::test] within 400 bytes before the fn)
 *
 * That function is `fn set_no_new_privs() -> Result<()>`, the private
 * helper that performs the `prctl(PR_SET_NO_NEW_PRIVS, ...)` syscall.
 * It is the SUBJECT of the verification, not the EVIDENCE. A
 * verification that cannot fail is not a verification - and the model
 * already cites the real test for the sibling implementation
 * (`sandbox::linux::no_new_privs_succeeds`, sandbox/linux.rs:652).
 *
 * The NOTE is that gate's way of saying so, in parentheses, on a line
 * whose verdict is `ok`. That is the 400-byte `#[test]` look-back which
 * misclassified call sites in two other gates in this pass (MIN-64,
 * MIN-65). Here it is at least pointing at the right thing; it is the
 * RESPONSE that is wrong, not the detection.
 *
 * WHAT IT ASSERTS
 * ---------------
 * Every non-suite verification citation is classified as exactly one of
 *
 *   TEST        - `fn <name>` exists and carries #[test]/#[tokio::test]
 *   CITES-IMPL  - `fn <name>` exists, no test attribute: names the subject
 *   MODULE      - no `::name`; names the module, which the field permits
 *   UNRESOLVED  - neither the file nor the function exists
 *
 * and three things are findings:
 *
 *   1. a CITES-IMPL that is NOT on the declared list below
 *   2. a declared list entry that no longer appears (stale)
 *   3. a declared list entry that has become a TEST (stale the other way)
 *   4. any UNRESOLVED
 *
 * The declared list is why this gate can be green today and still mean
 * something: it turns "one known exception" into a tracked, checkable
 * fact instead of a footnote.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not decide whether the one known CITES-IMPL should be
 * replaced. That is a one-line edit in `threat_model.rs`, which this
 * pass does not own.
 *
 * Exit 0 = no finding. Exit 1 = at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const SRC = process.env.VERIF_KIND_SRC
  ? path.resolve(process.env.VERIF_KIND_SRC)
  : path.join(ROOT, 'crates', 'core', 'src');

/*
 * Citations known to name an implementation rather than a test.
 *
 * Four, not one. MIN-74 reported a single case because it read only
 * the first 40 lines of `threat-citation-check.js` output, where one
 * of the four was visible. The full output carries the NOTE on all
 * four.
 *
 * That is the finding, stated precisely: threat-citation-check DETECTS
 * all four correctly and reports every one of them as `ok`. Detection
 * is not classification. A verdict of `ok` on a citation that names the
 * subject instead of the evidence is the same shape as `is_destructive`
 * answering "6 of 6 covered" for a function that covers none of them.
 *
 * Checked in both directions: adding a new CITES-IMPL is a finding,
 * and forgetting to remove a fixed one is also a finding.
 */
const DECLARED_CITES_IMPL = [
  'continuous_engineering::banned_signal',
  'continuous_engineering::typosquat_signal',
  'dependency_audit::typosquat_references',
  'network_boundary::set_no_new_privs',
];

const findings = [];

function readFile(p) {
  try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; }
}

/* ------------------------------------------------------------------ */
/* 1. Pull every `verification` value out of the canonical model        */
/* ------------------------------------------------------------------ */

/*
 * `.with_verification("...")` literals SPAN LINES in this tree. Six of
 * the 34 non-suite citations were invisible to a single-line regex,
 * because the literal continues onto the next source line:
 *
 *     .with_verification(
 *         "llm::secret_gate_refuses_over_cap_requests; \
 *          tools::is_destructive_on_rm"
 *     )
 *
 * So the value is read from the opening quote to its matching close,
 * not to the end of the line.
 */
function verificationStrings(text) {
  const out = [];
  const re = /\.with_verification\s*\(/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    let i = m.index + m[0].length;
    while (i < text.length && text[i] !== '"') {
      if (text[i] === ')') break;
      i++;
    }
    if (i >= text.length || text[i] !== '"') continue;
    let j = i + 1, buf = '';
    while (j < text.length) {
      if (text[j] === '\\') { buf += text[j + 1] || ''; j += 2; continue; }
      if (text[j] === '"') break;
      buf += text[j]; j++;
    }
    if (j >= text.length) continue;
    out.push(buf);
    re.lastIndex = j;
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* 2. Is there a `fn <name>` under a test attribute?                    */
/* ------------------------------------------------------------------ */

/*
 * Walks back to the enclosing `fn` and reads ITS attributes. Not a
 * byte window: a window is what made 7 assertions look like
 * production call sites in network-ip-layer-check (MIN-64) and 54
 * look unresolved in executor-gate-paths (MIN-65).
 */
function isTestFn(text, fnName) {
  const fnRe = new RegExp('^[ \\t]*(?:pub(?:\\([^)]*\\))?[ \\t]+)?(?:async[ \\t]+)?fn[ \\t]+' +
    fnName + '\\s*[(<]', 'm');
  const fm = fnRe.exec(text);
  if (!fm) return { found: false };

  const before = text.slice(0, fm.index);
  const lines = before.split('\n');
  let attrWindow = 6;                 // attribute lines directly above
  for (let k = lines.length - 1; k >= 0 && attrWindow > 0; k--, attrWindow--) {
    const t = lines[k].trim();
    if (t.length === 0) continue;
    if (/^#\[(tokio::)?test\b/.test(t)) return { found: true, test: true, attrLine: k + 1 };
    if (t.startsWith('#[cfg(') || t.startsWith('#[') || t.startsWith('//') || t.startsWith('///')) continue;
    break;
  }
  // Not an attribute above. But it may still be inside a cfg(test) mod.
  if (/^\s*#\[cfg\(test\)\]/m.test(before.slice(-4000))) {
    const modAt = before.lastIndexOf('#[cfg(test)]');
    const modEnd = before.indexOf('}', modAt);
    if (modEnd < 0) return { found: true, test: true, attrLine: -1 };
    if (fm.index > modEnd) return { found: true, test: true, attrLine: -1 };
  }
  return { found: true, test: false };
}

/* ------------------------------------------------------------------ */
/* 3. Classify every citation                                          */
/* ------------------------------------------------------------------ */

const tmPath = path.join(SRC, 'threat_model.rs');
const tm = readFile(tmPath);
if (tm === null) {
  console.log('verification-kind-check');
  console.log('  UNANALYSABLE  threat_model.rs not found under ' + SRC);
  process.exit(1);
}

/* The canonical model ends where the test module begins. */
const testModIdx = tm.search(/^[ \t]*(?:pub\s+)?mod\s+tests\s*\{/m);
const model = testModIdx > 0 ? tm.slice(0, testModIdx) : tm;

const strings = verificationStrings(model);
const tokens = new Map();          // token -> kind
let suiteRefs = 0;

for (const s of strings) {
  for (const raw of s.split(';')) {
    const token = raw.trim();
    if (token.length === 0) continue;
    if (!token.includes('::')) continue;
    if (/^(escape_suite|injection_suite)::/.test(token)) { suiteRefs++; continue; }
    if (tokens.has(token)) continue;

    const parts = token.split('::');
    const fnName = parts[parts.length - 1];
    const modPath = parts.slice(0, parts.length - 1).join('/');

    const candidates = [
      path.join(SRC, modPath + '.rs'),
      path.join(SRC, modPath, 'mod.rs'),
    ];
    let file = null;
    for (const c of candidates) if (fs.existsSync(c)) { file = c; break; }

    if (!file) { tokens.set(token, { kind: 'UNRESOLVED', why: 'no file at ' + modPath }); continue; }

    const text = readFile(file);
    if (text === null) { tokens.set(token, { kind: 'UNRESOLVED', why: 'unreadable ' + file }); continue; }

    if (parts.length === 1) { tokens.set(token, { kind: 'MODULE', why: path.basename(file) }); continue; }

    const r = isTestFn(text, fnName);
    if (!r.found) { tokens.set(token, { kind: 'UNRESOLVED', why: 'no fn ' + fnName + ' in ' + path.basename(file) }); continue; }
    tokens.set(token, { kind: r.test ? 'TEST' : 'CITES-IMPL', why: path.basename(file) + (r.attrLine > 0 ? ':' + r.attrLine : '') });
  }
}

/* ------------------------------------------------------------------ */
/* 4. Findings                                                         */
/* ------------------------------------------------------------------ */

const citesImpl = [...tokens.entries()].filter(([, v]) => v.kind === 'CITES-IMPL').map(([k]) => k).sort();
const unresolved = [...tokens.entries()].filter(([, v]) => v.kind === 'UNRESOLVED');
const declared = new Set(DECLARED_CITES_IMPL);

for (const t of citesImpl) {
  if (!declared.has(t)) {
    findings.push('CITES IMPLEMENTATION  ' + t + ' names a production function, not a test, and is not on the declared list');
  }
}
for (const t of declared) {
  if (!citesImpl.includes(t)) {
    const now = tokens.get(t);
    findings.push('DECLARED LIST STALE  ' + t + ' is listed as CITES-IMPL but is now ' +
      (now ? now.kind : 'ABSENT from the model') + ' - update DECLARED_CITES_IMPL');
  }
}
for (const [t, v] of unresolved) {
  findings.push('UNRESOLVED  ' + t + '  (' + v.why + ')');
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

const byKind = { TEST: 0, 'CITES-IMPL': 0, MODULE: 0, UNRESOLVED: 0 };
for (const [, v] of tokens) byKind[v.kind]++;

console.log('verification-kind-check  (static, no Rust toolchain)');
console.log('');
console.log('  question: does a verification citation name a TEST, or name the');
console.log('            thing being verified?  threat-citation-check answers');
console.log('            resolved/unresolved and cannot see the difference.');
console.log('');
console.log('  verification strings parsed : ' + strings.length);
console.log('  suite references (delegated) : ' + suiteRefs);
console.log('  non-suite citations         : ' + tokens.size);
console.log('');
console.log('  by kind');
console.log('    TEST         ' + byKind.TEST);
console.log('    CITES-IMPL   ' + byKind['CITES-IMPL'] + (byKind['CITES-IMPL'] ? '   ' + citesImpl.join(', ') : ''));
console.log('    MODULE       ' + byKind.MODULE);
console.log('    UNRESOLVED   ' + byKind.UNRESOLVED);
console.log('');
console.log('  declared CITES-IMPL list');
if (DECLARED_CITES_IMPL.length === 0) console.log('    (empty)');
for (const t of DECLARED_CITES_IMPL) console.log('    ' + t + '   -> ' + (tokens.has(t) ? tokens.get(t).why : 'ABSENT'));
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);