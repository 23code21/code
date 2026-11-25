#!/usr/bin/env node
/*
 * contract-claims-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `authorized_executor.rs` states 16 numbered design contracts. MIN-65,
 * MIN-78, MIN-79 and MIN-80 audited them and left exactly two open:
 *
 *   1.  "No `unsafe`, no `panic!`, no `unwrap` outside tests."
 *       FALSE for the `unsafe` clause: 14 real constructs exist (12 `unsafe`
 *       blocks and 2 `unsafe impl` marker impls in sandbox/windows.rs),
 *       each with a
 *       SAFETY comment, an #[expect(unsafe_code, reason = "<id>")] and an
 *       entry in hardening::UNSAFE_SITE_IDS. The contract states a
 *       prohibition where the code implements an allowlist, and does not
 *       say so.
 *
 *   10. "The audit log records every authorization, refusal, and
 *       passthrough."
 *       FALSE for 2 of 8 paths: the kill-switch return and the
 *       resolve_action return both exit with `?` before any record_*.
 *       One is unreachable in production (the switch cannot engage);
 *       the other is reachable whenever current_git_branch returns None.
 *
 * Both are written down in the handoff. **A finding that is only written
 * down is a finding that rots** - the contract could be fixed tomorrow
 * and this gate would keep reporting a closed gap.
 *
 * THE SAME ARGUMENT RUNS BACKWARDS
 * --------------------------------
 * A contract that was verified ONCE, by hand, in an earlier session, is
 * also a finding waiting to rot - from the other side. MIN-65 checked
 * contracts 5 and 9 by reading the source; nothing re-checks them.
 *
 * So this gate also re-derives the six it has an independent method
 * for: 5, 9, 11, 14, 15 and 16. Each declares the METHOD it checks, not
 * the conclusion, so a reader can see what was measured and disagree
 * with it. That takes coverage from 2 of 16 contracts to 8 of 16.
 *
 * What remains un-derived is stated rather than implied: contracts 2,
 * 3 and 4 are prose properties whose practice was MEASURED by hand in
 * MIN-105 and MIN-107 (all three hold), and contracts 6, 7, 8, 12 are
 * policy decisions this gate has no method for. Contracts 13 is a
 * retraction; 2, 3, 4 are not decidable by text.
 *
 * WHAT IT ASSERTS
 * ---------------
 * It does NOT re-state the verdicts. It RE-DERIVES the two facts, by
 * measurement, so that fixing either contract makes this gate fail until
 * the declared list is updated. Four findings:
 *
 *   1. contract 1 measured closed, but still declared open
 *   2. contract 10 measured closed, but still declared open
 *   3. a declared entry that is no longer a numbered contract
 *   4. a numbered contract beyond 16 (the list grew and nobody re-read it)
 *
 * The measurements:
 *
 *   contract 1  - count `#[expect(unsafe_code ...)]` annotations whose
 *     following lines contain an `unsafe {` block. This counts real
 *     annotated sites and cannot be fooled by a string literal
 *     containing the words, which is how the hand count once found a
 *     false one (critic.rs:1301 `needle: "unsafe {"`).
 *
 *   contract 10 - brace-balance the body of
 *     `AuthorizedExecutor::execute` and compare the position of its first
 *     `?` against its first `record_*` call. If something can return
 *     before anything is recorded, the "records every refusal" claim
 *     cannot hold.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not check the 9 contracts that hold. Re-deriving a verdict I
 * verified by reading would be my summary wearing a disguise, and would
 * fail the moment the file changed. A gate that restates a document is
 * worth nothing; a gate that re-measures a fact is worth the fact.
 *
 * Exit 0 = no finding. Exit 1 = at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const SRC = process.env.CONTRACT_CLAIMS_SRC
  ? path.resolve(process.env.CONTRACT_CLAIMS_SRC)
  : path.join(ROOT, 'crates', 'core', 'src');

/* Contracts measured open, with where the measurement lives. */
const DECLARED_OPEN = [
  { n: 1, note: 'prohibition stated, allowlist implemented; UNSAFE_SITE_IDS not cited' },
  { n: 10, note: 'kill-switch and resolve_action return before any record_*' },
];

const findings = [];

function readFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; } }

function walk(dir, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

/* ------------------------------------------------------------------ */
/* 1. The contract list itself                                          */
/* ------------------------------------------------------------------ */

const aePath = path.join(SRC, 'authorized_executor.rs');
const ae = readFile(aePath);
if (ae === null) {
  console.log('contract-claims-check');
  console.log('  UNANALYSABLE  authorized_executor.rs not found under ' + SRC);
  process.exit(1);
}

const numbered = new Set();
for (const m of ae.matchAll(/^[ \t]*\/\/\s*(\d{1,2})\.\s+\S/gm)) {
  const n = parseInt(m[1], 10);
  if (n >= 1 && n <= 99) numbered.add(n);
}
const highest = numbered.size ? Math.max(...numbered) : 0;
if (highest > 16) {
  findings.push('CONTRACT LIST GREW  the highest numbered contract is ' + highest +
    ', but this gate was written against 16 - re-audit the list and update the declared set');
}

/* ------------------------------------------------------------------ */
/* 2. Contract 1: do annotated `unsafe` blocks exist?                   */
/* ------------------------------------------------------------------ */

/*
 * Counted from the ANNOTATION outward, not from the keyword inward.
 * A `#[expect(unsafe_code)]` line is code, so it cannot be a string;
 * the `unsafe {` must appear within the attribute block that follows.
 * A keyword-first count is what produced `critic.rs:1301
 * needle: "unsafe {"` as a production unsafe block.
 */
let annotatedUnsafe = 0;
const sites = [];
/*
 * Every `unsafe` FORM, not just `unsafe {`.
 *
 * The first version of this line was
 *
 *     if (/unsafe\s*\{/.test(lines[j]))
 *
 * which silently missed two real sites in crates/core/src/sandbox/windows.rs:
 *
 *     :190   unsafe impl Send for JobHandle {}
 *     :194   unsafe impl Sync for JobHandle {}
 *
 * `unsafe impl` is not a softer `unsafe` - it is a marker impl asserting
 * a thread-safety property, which is exactly the sort of claim an audit
 * has to see. Missing them made this gate report 12 while
 * unsafe-site-cardinality-check.js, reading the same tree, reported 14.
 *
 * The disagreement between two of my own instruments is what surfaced
 * it. It is the same shape as every other finding of this kind in this
 * pass: one number smaller than the truth, plausible, and silent.
 *
 * The outward scan from the annotation is unchanged, so a string
 * literal containing `unsafe {` still cannot be counted.
 */
const UNSAFE_FORM = /\bunsafe\s*(?:\{|impl\b|fn\b|trait\b|extern\b)/;
for (const f of walk(SRC, [])) {
  /* split(/\r?\n/), not split('\n'): a CRLF line would otherwise keep a
   * trailing \r, and a `$` without a closing `\s*` or `\r?` stops matching
   * at end of input - measured in MIN-121.2 on six patterns. Splitting this
   * way makes the property structural instead of a coincidence of which
   * patterns happen to be unanchored.
   */
  const lines = readFile(f).split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^\s*#\[expect\(unsafe_code\b/);
    if (!m) continue;
    for (let j = i + 1; j <= Math.min(lines.length - 1, i + 14); j++) {
      if (UNSAFE_FORM.test(lines[j])) {
        annotatedUnsafe++;
        sites.push(path.relative(ROOT, f).replace(/\\/g, '/') + ':' + (j + 1));
        break;
      }
    }
  }
}

const contract1Closed = annotatedUnsafe === 0;

/* ------------------------------------------------------------------ */
/* 3. Contract 10: does execute return before it records?               */
/* ------------------------------------------------------------------ */

function bodyOf(lines, startIdx) {
  let depth = 0, started = false;
  for (let i = startIdx; i < lines.length; i++) {
    for (const c of lines[i]) {
      if (c === '{') { depth++; started = true; }
      else if (c === '}') { depth--; if (started && depth === 0) return lines.slice(startIdx, i + 1); }
    }
  }
  return null;
}

const aeLines = ae.split(/\r?\n/);
const execIdx = aeLines.findIndex(l => /^[ \t]*pub async fn execute\s*\(/.test(l));
let contract10Closed = false;
let firstQuestion = -1, firstRecord = -1;

if (execIdx < 0) {
  findings.push('UNANALYSABLE  AuthorizedExecutor::execute not found');
} else {
  const body = bodyOf(aeLines, execIdx);
  if (body === null) {
    findings.push('UNANALYSABLE  could not brace-balance the body of execute');
  } else {
    /* Position within the body, in characters - exact, not a window. */
    const joined = body.join('\n');
    firstQuestion = joined.search(/\?[;,]|\?\s*$/m);
    const rec = joined.search(/record_(refusal|authorized|passthrough|error)\s*\(/);
    firstRecord = rec;
    if (rec < 0) firstRecord = -1;
    /*
     * The claim "records every refusal" holds only if NOTHING can
     * return before something is recorded. So it requires a record to
     * exist AND no `?` to precede it.
     *
     * The first version wrote `firstRecord > firstQuestion`, which is
     * the OPPOSITE: it is true exactly when a return happens before the
     * first record - the failing condition - and it reported the
     * declared-open claim 10 as "MEASURES CLOSED". The gate contradicted
     * the hand measurement in MIN-78, and the gate was wrong.
     *
     * This is the `armValue` mistake from MIN-63 for the fifth time: a
     * boolean assembled from a comparison whose direction was never
     * checked against the sentence it is supposed to encode.
     */
    contract10Closed = firstRecord >= 0 && (firstQuestion < 0 || firstRecord < firstQuestion);
  }
}

/* ------------------------------------------------------------------ */
/* 4. Compare measurement against the declared list                     */
/* ------------------------------------------------------------------ */

const measured = new Map([[1, contract1Closed], [10, contract10Closed]]);

for (const d of DECLARED_OPEN) {
  if (!numbered.has(d.n)) {
    findings.push('DECLARED CLAIM GONE  contract ' + d.n + ' is declared open but is no longer a ' +
      'numbered contract in the list - it was renumbered or removed; update this gate');
    continue;
  }
  if (measured.get(d.n) === true) {
    findings.push('DECLARED CLAIM STALE  contract ' + d.n + ' is declared open but MEASURES CLOSED ' +
      '(' + d.n + ': ' + d.note + ') - it has been fixed; remove it from DECLARED_OPEN');
  }
}

/* ------------------------------------------------------------------ */
/* 4. Six further contracts, re-derived from the source                 */
/* ------------------------------------------------------------------ */

/*
 * Until now this gate re-derived only the two contracts that FAIL.
 * That is the right default: re-deriving a verdict you have no
 * independent method for is worse than not re-deriving it (see the
 * header). But six more became derivable once the source was measured
 * properly - MIN-65 checked 5 and 9 by hand, MIN-104/105/107
 * established the practice behind 2, 3 and 4 - and a hand check does
 * not run again.
 *
 * Each entry states the METHOD, not the conclusion, so a reader can see
 * what was checked and disagree with it.
 */
const DECLARED_HOLDING = [
  { n: 5,  note: 'kill_switch::check() is the first executable statement of execute' },
  { n: 9,  note: 'resolve_action() precedes consumer.authorize() in execute' },
  { n: 11, note: 'lock_audit() recovers a poisoned guard via into_inner()' },
  { n: 14, note: 'the passthrough arm yields (None, None) and returns no Err' },
  { n: 15, note: 'execute takes `call: ToolCall` by value, not by reference' },
  { n: 16, note: 'AuthorizedToolResult.result is declared `pub result: ToolResult`' },
];

/* The body of a function, from its signature line to the first line
 * that closes at low indentation. Bounded deliberately: a body scan
 * that runs to end-of-file would let a later function satisfy an
 * earlier contract. That is the MIN-98.3 leak, avoided by
 * construction. */
function bodyAfter(text, signatureRe) {
  const lines = text.split(/\r?\n/);
  let start = -1;
  for (let i = 0; i < lines.length; i++) {
    /* Skip comment lines. authorized_executor.rs:128 QUOTES this exact
     * signature inside a doc comment:
     *
     *   //     `pub async fn execute(&self, call: ToolCall) -> ...`.
     *
     * and my first version matched that quote, so the "body" started at
     * line 129 and swallowed half the file. Three contracts then failed
     * with nonsense details.
     *
     * This is the MIN-72 / MIN-99 shape - a detector matching text
     * where code was meant - and it is the THIRD time in this pass
     * that a quoted signature has been the cause. The rule is now in
     * the gate rather than in a block: a signature is a line that is
     * not a comment.
     */
    if (/^\s*(?:\/\/|\/\/\/|\/\/!)/.test(lines[i])) continue;
    if (signatureRe.test(lines[i])) { start = i; break; }
  }
  if (start < 0) return null;
  for (let j = start + 1; j < lines.length; j++) {
    if (/^\s{0,4}\}\s*$/.test(lines[j])) return lines.slice(start + 1, j);
  }
  return lines.slice(start + 1);
}

const execBody = bodyAfter(ae, /pub async fn execute\(/);

/* First statement that is neither a comment nor blank. */
function firstStatement(body) {
  if (!body) return null;
  for (const line of body) {
    const t = line.trim();
    if (t === '' || t.startsWith('//')) continue;
    return t;
  }
  return null;
}

const holding = new Map();

/* 5 */
{
  const first = firstStatement(execBody);
  /* The optional `crate::` / `self::` prefix is not a different
   * mechanism - it is the same call written with a path - so the
   * matcher accepts it. authorized_executor.rs:675 happens to use the
   * bare form; a refactor to `crate::kill_switch::check()` must not
   * report contract 5 as broken. */
  holding.set(5, first !== null && /^(?:[\w:]+::)?kill_switch::check\(/.test(first));
  holding.set('5-detail', 'first statement: ' + (first === null ? 'NOT FOUND' : first.slice(0, 52)));
}
/* 9 */
{
  const body = (execBody || []).join('\n');
  const r = body.indexOf('self.resolve_action(');
  const a = body.indexOf('self.consumer.authorize(');
  holding.set(9, r >= 0 && a >= 0 && r < a);
  holding.set('9-detail', 'resolve_action@' + r + '  authorize@' + a + (r >= 0 && a >= 0 && r < a ? '  (correct order)' : ''));
}
/* 11 */
{
  const lb = bodyAfter(ae, /fn lock_audit\(/);
  const body = (lb || []).join('\n');
  holding.set(11, /into_inner\(\)/.test(body));
  holding.set('11-detail', /into_inner\(\)/.test(body) ? 'poisoned.into_inner()' : 'no into_inner()');
}
/* 14 */
{
  const body = execBody || [];
  let arm = null;
  for (let i = 0; i < body.length; i++) {
    if (/\(ExecutorPolicy::ReadOnly, None\)\s*\|\s*\(ExecutorPolicy::Strict, None\)/.test(body[i])) {
      arm = body.slice(i, i + 8).join('\n');
      break;
    }
  }
  const ok = arm !== null && /\(None, None\)/.test(arm) && !/return Err/.test(arm);
  holding.set(14, ok);
  holding.set('14-detail', arm === null ? 'passthrough arm NOT FOUND'
    : (/return Err/.test(arm) ? 'arm contains `return Err`' : 'yields (None, None), no Err'));
}
/* 15 */
{
  const sig = (ae.split(/\r?\n/).find(l =>
    !/^\s*(?:\/\/|\/\/\/|\/\/!)/.test(l) && /pub async fn execute\(/.test(l)) || '').trim();
  const ok = /call:\s*ToolCall\b/.test(sig) && !/call:\s*&/.test(sig);
  holding.set(15, ok);
  holding.set('15-detail', sig.slice(0, 58));
}
/* 16 */
{
  const m = ae.match(/pub struct AuthorizedToolResult\s*\{([\s\S]*?)\n\}/);
  const body = m ? m[1] : '';
  const ok = /pub result:\s*ToolResult\b/.test(body);
  holding.set(16, ok);
  holding.set('16-detail', ok ? 'pub result: ToolResult' : 'field `pub result: ToolResult` NOT FOUND');
}

for (const d of DECLARED_HOLDING) {
  if (!numbered.has(d.n)) {
    findings.push('DECLARED HOLDING GONE  contract ' + d.n + ' is declared holding but is no longer a ' +
      'numbered contract - it was renumbered or removed; update this gate');
    continue;
  }
  if (holding.get(d.n) !== true) {
    findings.push('CONTRACT NO LONGER HOLDS  contract ' + d.n + ' was declared holding (' + d.note +
      ') but does not measure that way now: ' + holding.get(d.n + '-detail') +
      ' - re-audit it and update DECLARED_HOLDING');
  }
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

console.log('contract-claims-check  (static, no Rust toolchain)');
console.log('');
console.log('  purpose: re-derive the 2 open contract claims AND the 6 holding');
console.log('           ones this gate has a method for, so that a change to');
console.log('           the module forces one of the two lists to change.');
console.log('');
console.log('contract list');
console.log('  numbered contracts found   : ' + numbered.size + '   (highest ' + highest + ')');
console.log('');
console.log('contract 1  "no unsafe outside tests"');
console.log('  annotated unsafe blocks    : ' + annotatedUnsafe);
console.log('  measured CLOSED            : ' + contract1Closed + '   (true would mean the claim holds)');
console.log('  method: counted from #[expect(unsafe_code)] outward, so a string');
console.log('          literal containing "unsafe {" cannot be counted. Every');
console.log('          unsafe FORM counts: `{`, `impl`, `fn`, `trait`, `extern`.');
console.log('');
console.log('contract 10 "records every authorization, refusal, passthrough"');
console.log('  first `?` in execute body  : char offset ' + firstQuestion);
console.log('  first record_* call        : char offset ' + firstRecord);
console.log('  measured CLOSED            : ' + contract10Closed +
  '   (true needs a record before any early return)');
console.log('');
console.log('re-derived HOLDING contracts (' + DECLARED_HOLDING.length + ' of the ' +
  numbered.size + ' numbered)');
for (const d of DECLARED_HOLDING) {
  console.log('  ' + String(d.n).padStart(3) + '  ' +
    (holding.get(d.n) === true ? 'holds ' : 'FAILS ') +
    '  ' + holding.get(d.n + '-detail'));
}
console.log('');
console.log('declared open claims');
for (const d of DECLARED_OPEN) {
  console.log('  ' + String(d.n).padEnd(4) + (measured.get(d.n) === true ? 'MEASURES CLOSED  <-- stale' : 'open') +
    '   ' + d.note);
}
console.log('');
console.log('sites measured for contract 1 (' + annotatedUnsafe + ')');
for (const s of sites) console.log('  ' + s);
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);