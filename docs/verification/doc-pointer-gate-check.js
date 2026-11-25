#!/usr/bin/env node
/*
 * doc-pointer-gate-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * MIN-82 established a class that no source-reading gate can catch: a
 * citation can resolve in the source tree and name a module that a
 * default build does not contain. It found exactly one instance, among
 * the 34 threat-model `verification` references, and
 * citation-feature-gate-check.js now keeps that one visible.
 *
 * MIN-85 found the same class in a different corpus. The threat model
 * is not the only document that sends a reader to code. Comments do it
 * too, in the form
 *
 *     /// ... See `some_module` for the thing.
 *
 * SCOPE AND ITS DENOMINATOR - stated, because MIN-85.7 did not
 * -----------------------------------------------------------------
 * This gate scans crates/core/src ONLY. Measured:
 *
 *     crates/core/src              168 .rs files   20 pointers
 *     apps/desktop/src-tauri/src                    2 pointers
 *     crates/cli/src                                5 pointers
 *     repo-wide total                              27 pointers
 *
 * The 7 outside core are all same-crate FUNCTION names, not modules:
 *
 *     main.rs:7850   rights_default_denies_covers_every_unset_kind
 *     main.rs:8281   dispatch_is_exhaustive_by_construction
 *     cli/lib.rs:1363   cmd_exec_inner
 *     cli/main.rs:271   cmd_bench_real
 *     cli/main.rs:331   cmd_review
 *     cli/main.rs:368   cmd_regress
 *     cli/main.rs:779   uses_global_root
 *
 * None names a feature-gated module, so no instance of this class is
 * hidden by the narrower scope. If a future cross-crate pointer to a
 * gated module appears, that count changes and this header is the
 * thing that has to be revisited.
 *
 * KNOWN LIMITATION, stated rather than hidden: the pointer pattern is
 * `[a-z_][a-z_0-9]*`, which also matches identifiers that are not
 * modules. Such a name cannot appear in the module-to-feature map, so
 * it is silently classified as not-gated. That is why the 7 above
 * produce no finding, and why this gate cannot distinguish "points at
 * an ungated module" from "points at a local function". Only the
 * gated side is asserted; the ungated side is not claimed.
 *
 * WHY THE SELF-REFERENCE RULE EXISTS
 * ---------------------------------
 * One of the two is audit.rs:141, a real pointer. The other is
 * secret_broker.rs:13, where the boundary block QUOTES audit.rs's line
 * as evidence that audit.rs only mentions the broker in a comment.
 *
 * Those two need different verdicts and a text scan cannot tell them
 * apart, so this gate uses a structural discriminator instead:
 *
 *     a pointer whose target module IS the file containing it is a
 *     self-reference, not a pointer.
 *
 * That is sound rather than convenient. If module X is not compiled,
 * then X's own header comments do not exist in the build either, so a
 * self-reference cannot mislead anyone who is looking at a built
 * artifact - whereas a cross-file pointer genuinely does.
 *
 * WHAT IT ASSERTS
 * ---------------
 *   1. Every cross-file `See `mod`` pointer naming an off-by-default
 *      module is compared against a declared list. A new one is a
 *      finding.
 *   2. A declared pointer that disappears is stale, and is a finding -
 *      so the list cannot outlive its reason.
 *   3. Self-references are counted and listed separately, so the
 *      quotation class stays visible instead of being silently
 *      discarded.
 *
 * WHAT IT DOES NOT CLAIM
 * ----------------------
 * A pointer to a gated module is not automatically wrong. Some may be
 * correct in a --all-features build. The gate classifies and declares;
 * the judgement stays with a reader.
 *
 * Exit 0 = no finding. Exit 1 = at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const CORE = process.env.DOC_POINTER_CORE
  ? path.resolve(process.env.DOC_POINTER_CORE)
  : path.join(ROOT, 'crates', 'core');
const SRC = path.join(CORE, 'src');

const findings = [];
function readFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; } }

/* ------------------------------------------------------------------ */
/* 1. What a default build contains                                     */
/* ------------------------------------------------------------------ */

const cargo = readFile(path.join(CORE, 'Cargo.toml'));
if (cargo === null) {
  console.log('doc-pointer-gate-check');
  console.log('  UNANALYSABLE  crates/core/Cargo.toml not found');
  process.exit(1);
}

const featuresBlock = cargo.match(/^\s*\[features\]\s*([\s\S]*?)^[ \t]*\[[^\]]/m);
const block = featuresBlock ? featuresBlock[1] : '';
const defaultFeature = (block.match(/^[ \t]*default[ \t]*=[ \t]*\[([^\]]*)\]/m) || [, ''])[1]
  .split(',').map(s => s.trim().replace(/^"|"$/g, '')).filter(Boolean);

function enabledByDefault(feature) {
  if (defaultFeature.length === 0) return false;
  return defaultFeature.includes(feature);
}

const lib = readFile(path.join(SRC, 'lib.rs'));
if (lib === null) {
  console.log('doc-pointer-gate-check');
  console.log('  UNANALYSABLE  crates/core/src/lib.rs not found');
  process.exit(1);
}
/* split(/\r?\n/), not split('\n'): a CRLF line would otherwise keep a
 * trailing \r, and a `$`-anchored pattern stops matching at end of
 * input. This gate is CRLF-safe today because every pattern it uses is
 * unanchored - a property of the patterns, not of the gate. MIN-121.2.
 */
const libLines = lib.split(/\r?\n/);
const gateOf = new Map();
for (let i = 0; i < libLines.length; i++) {
  const m = libLines[i].match(/#\[cfg\(feature\s*=\s*"([^"]+)"\)\]/);
  if (!m) continue;
  for (let j = i + 1; j <= Math.min(libLines.length - 1, i + 3); j++) {
    const d = libLines[j].match(/pub mod ([a-z_0-9]+)\s*;/);
    if (d) { if (!gateOf.has(d[1])) gateOf.set(d[1], m[1]); break; }
  }
}

/* ------------------------------------------------------------------ */
/* 2. Comment pointers                                                  */
/* ------------------------------------------------------------------ */

function walk(dir, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

const files = walk(SRC, []);

/* Only comments. A `See `x`` inside real code is a different thing, and
 * MIN-72 established what happens when a detector cannot tell a
 * comment from a call: it reports the doc comment that quotes a call. */
const COMMENT = /^[ \t]*(\/\/|\/\/\/|\/\/!)/;
const POINTER = /(?:See|see|siehe)\s+`([a-z_][a-z_0-9]*)`/g;

const selfRefs = [];
const crossRefs = [];
for (const f of files) {
  /* Two identities, deliberately kept apart. The self-reference test
   * compares a MODULE name against a MODULE name; the finding key is
   * what a reader sees in a path, so it carries the extension.
   *
   * My first version used one identifier for both, which made every
   * cross-file pointer read `audit -> secret_broker` while the
   * declared list said `audit.rs -> secret_broker`. The gate then
   * reported its own declared entry as stale - a correct finding about
   * a wrong key, the same shape as the citation-feature-gate-check
   * fixture defect in MIN-84.2. Two identifiers, one job each. */
  const ownModule = path.basename(f, '.rs');
  const ownFile = path.basename(f);
  const lines = readFile(f).split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (!COMMENT.test(lines[i])) continue;
    POINTER.lastIndex = 0;
    let m;
    while ((m = POINTER.exec(lines[i])) !== null) {
      const target = m[1];
      const rec = { from: ownFile, module: ownModule, to: target, line: i + 1, text: lines[i].trim() };
      if (target === ownModule) selfRefs.push(rec);
      else crossRefs.push(rec);
    }
  }
}

/* ------------------------------------------------------------------ */
/* 3. Which cross-file pointers leave the default build                  */
/* ------------------------------------------------------------------ */

const gated = [];
for (const r of crossRefs) {
  const g = gateOf.get(r.to);
  if (g && !enabledByDefault(g)) gated.push(Object.assign({ feature: g }, r));
}

/* ------------------------------------------------------------------ */
/* 4. The declared list                                                 */
/* ------------------------------------------------------------------ */

/*
 * audit.rs:141, in a doc comment on AuditEntry::new:
 *
 *   /// ... See `secret_broker` for the redaction helper.
 *
 * Declared because it is REAL, not because it is harmless. `secret_broker`
 * exports no redaction helper at all - the helper the comment means is
 * hardening::redaction::redact (always compiled). MIN-85.4. It is listed
 * so that its disappearance, or a second one like it, is visible.
 */
const DECLARED = ['audit.rs -> secret_broker'];

for (const g of gated) {
  const key = g.from + ' -> ' + g.to;
  if (!DECLARED.includes(key)) {
    findings.push('NEW GATED POINTER  ' + key + ' (' + g.from + ':' + g.line +
      ') sends a reader to a module behind feature `' + g.feature + '`, absent from a default build');
  }
}
for (const d of DECLARED) {
  if (!gated.some(g => (g.from + ' -> ' + g.to) === d)) {
    findings.push('DECLARED LIST STALE  ' + d + ' is declared as a gated pointer but no longer ' +
      (crossRefs.some(c => (c.from + ' -> ' + c.to) === d)
        ? 'names an off-by-default module'
        : 'appears as a comment pointer') + ' - update DECLARED');
  }
}

/* ------------------------------------------------------------------ */

console.log('doc-pointer-gate-check  (static, no Rust toolchain)');
console.log('');
console.log('build configuration');
console.log('  default feature list       : ' +
  (defaultFeature.length === 0 ? 'ABSENT - nothing is enabled in a default build' : defaultFeature.join(', ')));
console.log('  modules behind cfg(feature): ' + gateOf.size);
console.log('');
console.log('`See `mod`` pointers in comments');
console.log('  .rs files scanned          : ' + files.length);
console.log('  self-references (quotation): ' + selfRefs.length);
console.log('  cross-file pointers        : ' + crossRefs.length);
console.log('');
console.log('cross-file pointers naming an OFF-BY-DEFAULT module');
if (gated.length === 0) console.log('  (none)');
for (const g of gated) {
  console.log('  ' + (g.from + ' -> ' + g.to).padEnd(38) + g.from + ':' + g.line +
    '  feature ' + g.feature);
}
console.log('');
console.log('self-references to a gated module (quotation class, listed not counted)');
const selfGated = selfRefs.filter(r => { const g = gateOf.get(r.module); return g && !enabledByDefault(g); });
if (selfGated.length === 0) console.log('  (none)');
for (const r of selfGated) {
  console.log('  ' + (r.from + ' -> ' + r.to).padEnd(38) + r.from + ':' + r.line + '  feature ' + gateOf.get(r.module));
}
console.log('');
console.log('declared: ' + DECLARED.length);
for (const d of DECLARED) {
  const g = gated.find(x => (x.from + ' -> ' + x.to) === d);
  console.log('  ' + d.padEnd(38) + (g ? 'still gated (' + g.feature + ') at ' + g.from + ':' + g.line : 'NOT PRESENT  <-- stale'));
}
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);