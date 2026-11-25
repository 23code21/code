#!/usr/bin/env node
/*
 * rule-control-coverage-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * MIN-112 measured a rule set with eight members. The implementation
 * emits all eight; the selftest exercises seven. R1 - "the ledger
 * exists, every row is well formed, every row is unique" - has THREE
 * `fail('R1', ...)` sites and no assertion naming it.
 *
 * R1 is the rule that guards the failure this codebase has already had
 * once. module_registry.rs carries it in its own header:
 *
 *   "It was truncated to zero bytes at one point, which broke the crate
 *    outright"
 *
 * So the rule exists, it is implemented three times over, and nothing
 * proves any of those three paths fires.
 *
 * A rule with no control cannot fail. That makes it one edit away from
 * silence, which is the same exposure module_registry.rs describes for
 * a rule that lives in one place:
 *
 *   "a rule that lives in one place is one revert away from gone"
 *
 * WHERE THE RULES ACTUALLY LIVE - the first version of this gate got
 * this wrong, twice, and both errors are the failure class of the whole
 * pass:
 *
 *   1. It read `module-surface-check.js`, which delegates its whole
 *      analysis to `analyze()` in `lib/modules.js`. The ids are only a
 *      COMMENT BLOCK in the gate file - so the gate "declared 0 rules"
 *      and reported seven phantom orphans.
 *   2. In the library it looked for `rule: "R5"`. The library constructs
 *      violations through a helper, `fail('R5', ...)`. A different form,
 *      same information, zero matches.
 *
 * WHAT IT CHECKS
 * --------------
 *   IMPLEMENTED BUT NOT CONTROLLED  a rule the library can emit and the
 *                                   selftest never asserts
 *   CONTROLLED BUT NOT IMPLEMENTED  a rule the selftest asserts and the
 *                                   library cannot emit - a control for
 *                                   a rule that stopped existing tests
 *                                   nothing
 *   DOCUMENTED BUT NOT IMPLEMENTED  a rule listed in the gate's header
 *                                   table that the library never emits
 *   NO POSITIVE CONTROL              negative controls alone cannot tell
 *                                   "the rule works" from "the gate
 *                                   rejects everything"
 *
 * WHAT IT DOES NOT CLAIM
 * ----------------------
 * It counts named assertions. It does not judge whether a control is a
 * GOOD one - MIN-111 found a case that passed for the wrong reason, and
 * counting cannot tell that apart from a real control.
 */
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');

const GATE = process.env.RULE_CONTROL_GATE
  ? path.resolve(process.env.RULE_CONTROL_GATE)
  : path.join(ROOT, 'docs', 'verification', 'module-surface-check.js');
const LIB = process.env.RULE_CONTROL_LIB
  ? path.resolve(process.env.RULE_CONTROL_LIB)
  : path.join(ROOT, 'docs', 'verification', 'lib', 'modules.js');
const SELFTEST = process.env.RULE_CONTROL_SELFTEST
  ? path.resolve(process.env.RULE_CONTROL_SELFTEST)
  : path.join(ROOT, 'docs', 'verification', 'module-surface-selftest.js');

const findings = [];
function readFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; } }

const gate = readFile(GATE);
const lib = readFile(LIB);
const selftest = readFile(SELFTEST);
for (const [p, t] of [[GATE, gate], [LIB, lib], [SELFTEST, selftest]]) {
  if (t === null) {
    console.log('rule-control-coverage-check');
    console.log('');
    console.log('  UNANALYSABLE  ' + path.basename(p) + ' not found - a coverage report');
    console.log('                that read nothing must not read as full coverage.');
    process.exit(1);
  }
}

/* Rule ids the gate's header table documents:   R5  every declared ... */
function documented(text) {
  const out = new Set();
  /* split(/\r?\n/), not split('\n'): a CRLF line would otherwise keep a
   * trailing \r, and a `$` without a closing `\s*` or `\r?` stops matching
   * at end of input - measured in MIN-121.2 on six patterns. Splitting this
   * way makes the property structural instead of a coincidence of which
   * patterns happen to be unanchored.
   */
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*\/\/\s*(R[0-9])\s{2,}\S/);
    if (m) out.add(m[1]);
  }
  return out;
}

/*
 * Rule ids the library can EMIT. Two construction forms, because the
 * codebase uses both:
 *     fail('R5', module, detail)
 *     { rule: 'R5', ... }
 * Comments are skipped - a rule named only in prose is documented, and
 * `documented()` accounts for it separately, so conflating the two
 * would hide exactly the gap this gate exists to find.
 */
function emitted(text) {
  const out = new Map();
  text.split(/\r?\n/).forEach((line, i) => {
    if (line.trim().startsWith('//')) return;
    let m = line.match(/\bfail\(\s*['"`](R[0-9])['"`]/);
    if (!m) m = line.match(/\brule\s*:\s*['"`](R[0-9])['"`]/);
    if (!m) return;
    if (!out.has(m[1])) out.set(m[1], []);
    out.get(m[1]).push(i + 1);
  });
  return out;
}

/*
 * Rule ids the selftest ASSERTS. A bare mention in a comment or a
 * helper name is not a control; the line must also assert something.
 */
function asserted(text) {
  const out = new Map();
  const lines = text.split(/\r?\n/);
  lines.forEach((line, i) => {
    if (line.trim().startsWith('//')) return;
    const ids = [...line.matchAll(/\b(R[0-9])\b/g)].map(m => m[1]);
    if (!ids.length) return;
    const near = [line].concat(lines.slice(i + 1, i + 3));
    if (!near.some(l => /assert\s*\(|\bexpect\s*\(|\bok\s*=|throw|exit\(|\bdeepEqual\b/.test(l))) return;
    for (const id of ids) {
      if (!out.has(id)) out.set(id, []);
      out.get(id).push(i + 1);
    }
  });
  return out;
}

const doc = documented(gate);
const emit = emitted(lib);
const asserts = asserted(selftest);

if (emit.size === 0) {
  findings.push('NO RULES EMITTED  lib/modules.js constructs no rule id at all, so coverage is ' +
    'undefined rather than complete - check the extraction before trusting this report');
}

for (const r of [...emit.keys()].sort()) {
  if (!asserts.has(r)) {
    findings.push('IMPLEMENTED BUT NOT CONTROLLED  ' + r + ' is emitted by lib/modules.js at ' +
      emit.get(r).map(n => ':' + n).join(', ') + ' but no selftest assertion names it. A rule ' +
      'with no control cannot fail, so a regression in ' + r + ' is invisible');
  }
}
for (const r of [...asserts.keys()].sort()) {
  if (!emit.has(r)) {
    findings.push('CONTROLLED BUT NOT IMPLEMENTED  ' + r + ' is asserted by the selftest at ' +
      asserts.get(r).map(n => ':' + n).join(', ') + ' but lib/modules.js never emits it - a ' +
      'control for a rule that stopped existing tests nothing');
  }
}
for (const r of [...doc].sort()) {
  if (!emit.has(r)) {
    findings.push('DOCUMENTED BUT NOT IMPLEMENTED  ' + r + ' is listed in the gate header but ' +
      'lib/modules.js never emits it');
  }
}

const hasPositive = /a clean workspace passes|clean tree passes|expects? (?:to )?pass/i.test(selftest);
if (!hasPositive) {
  findings.push('NO POSITIVE CONTROL  the selftest contains only negative controls. A suite ' +
    'that never expects a pass cannot distinguish "the rule works" from "the gate rejects ' +
    'everything"');
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

console.log('rule-control-coverage-check  (static, no Rust toolchain)');
console.log('');
console.log('  gate     : ' + path.relative(ROOT, GATE));
console.log('  library  : ' + path.relative(ROOT, LIB) + '   <- the rules are emitted HERE');
console.log('  selftest : ' + path.relative(ROOT, SELFTEST));
console.log('');
console.log('rule coverage');
console.log('  documented in the gate header : ' + doc.size + '   (' + [...doc].sort().join(' ') + ')');
console.log('  emitted by lib/modules.js     : ' + emit.size + '   (' + [...emit.keys()].sort().join(' ') + ')');
console.log('  asserted by the selftest      : ' + asserts.size + '   (' + [...asserts.keys()].sort().join(' ') + ')');
console.log('  positive control present      : ' + hasPositive);
console.log('');
for (const r of [...new Set([...doc, ...emit.keys(), ...asserts.keys()])].sort()) {
  const e = emit.get(r);
  const a = asserts.get(r);
  console.log('  ' + r.padEnd(4) +
    (e ? 'emitted  x' + String(e.length).padEnd(2) : 'NOT EMITTED'.padEnd(12)) +
    (a ? 'controlled  :' + a.slice(0, 3).join(',') : 'NO CONTROL'));
}
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);