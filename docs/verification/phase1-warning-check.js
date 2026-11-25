#!/usr/bin/env node
/*
 * phase1-warning-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * MIN-89 found that `escape_suite.rs:7-8` claims three callers for the
 * escape suite, and that only one of them is real:
 *
 *   "It is called by `milo doctor`, by CI, and by the exit gate."
 *
 * The exit gate does NOT call it. `phase1_proof.rs:879-893` keeps the
 * canonical suite NAME (because the exit gate keys on that name) but
 * pushes a warning onto the artifact:
 *
 *   // What it must not do is let that name imply the full suite ran.
 *   // `run_escape_suite()` has no production caller: it executes under
 *   // `cargo test`, and this proof does not compose it. A reader of a
 *   // signed report would otherwise conclude the live boundary was
 *   // attacked and refused. The warning is recorded on the artifact so
 *   // the distinction travels with it.
 *
 * That is exactly the right handling, and MIN-89 then asked the
 * question a reader should ask: is it the ONE careful stage, or are
 * they all careful?
 *
 * ANSWER: they are all careful. Measured 5 of 5.
 *
 *   suite_escape           -> escape_suite        GATED   WARNS
 *   suite_injection        -> injection_suite     GATED   WARNS
 *   suite_mcp_isolation    -> mcp_isolation       GATED   WARNS
 *   suite_browser_isolation-> browser_isolation   GATED   WARNS
 *   suite_network_boundary -> network_boundary    GATED   WARNS
 *   suite_kill_switch_self_test -> kill_switch    always  no warn
 *   suite_threat_model          -> threat_model   always  no warn
 *   suite_sandbox_capabilities  -> sandbox        always  WARNS (conservative)
 *
 * That uniformity is an INVARIANT worth keeping. This gate exists so
 * that a tenth stage added next year without the warning is a finding
 * rather than a surprise in a signed report.
 *
 * WHAT IT ASSERTS
 * ---------------
 * Every stage in phase1_proof.rs whose module is absent from a default
 * build MUST push a warning inside its own body.
 *
 * Exit 0 = no finding. Exit 1 = at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const CORE = process.env.PHASE1_CORE
  ? path.resolve(process.env.PHASE1_CORE)
  : path.join(ROOT, 'crates', 'core');

const findings = [];
function readFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; } }

/* ------------------------------------------------------------------ */
/* 1. What a default build contains                                     */
/* ------------------------------------------------------------------ */

const cargo = readFile(path.join(CORE, 'Cargo.toml'));
if (cargo === null) {
  console.log('phase1-warning-check');
  console.log('  UNANALYSABLE  crates/core/Cargo.toml not found');
  process.exit(1);
}
const fb = cargo.match(/^[ \t]*\[features\][ \t]*([\s\S]*?)^[ \t]*\[[^\]]/m);
const block = fb ? fb[1] : '';
const defaults = (block.match(/^[ \t]*default[ \t]*=[ \t]*\[([^\]]*)\]/m) || [, ''])[1]
  .split(',').map(s => s.trim().replace(/^"|"$/g, '')).filter(Boolean);
const enabledByDefault = f => (defaults.length === 0 ? false : defaults.includes(f));

const lib = readFile(path.join(CORE, 'src', 'lib.rs'));
if (lib === null) {
  console.log('phase1-warning-check');
  console.log('  UNANALYSABLE  crates/core/src/lib.rs not found');
  process.exit(1);
}
const gateOf = new Map();
/* split(/\r?\n/), not split('\n'): a CRLF line would otherwise keep a
 * trailing \r, and a `$` without a closing `\s*` or `\r?` stops matching
 * at end of input - measured in MIN-121.2 on six patterns. Splitting this
 * way makes the property structural instead of a coincidence of which
 * patterns happen to be unanchored.
 */
const ll = lib.split(/\r?\n/);
for (let i = 0; i < ll.length; i++) {
  const g = ll[i].match(/#\[cfg\(feature\s*=\s*"([^"]+)"\)\]/);
  if (!g) continue;
  for (let j = i + 1; j <= Math.min(ll.length - 1, i + 3); j++) {
    const d = ll[j].match(/pub mod ([a-z_0-9]+)\s*;/);
    if (d) { if (!gateOf.has(d[1])) gateOf.set(d[1], g[1]); break; }
  }
}

/* ------------------------------------------------------------------ */
/* 2. The stages                                                        */
/* ------------------------------------------------------------------ */

const proof = readFile(path.join(CORE, 'src', 'phase1_proof.rs'));
if (proof === null) {
  console.log('phase1-warning-check');
  console.log('  UNANALYSABLE  phase1_proof.rs not found');
  process.exit(1);
}
const pl = proof.split(/\r?\n/);

/*
 * Only definitions BEFORE the test module count.
 *
 * MIN-72 established what happens when a detector cannot tell a
 * production definition from a test helper: it reports the doc comment
 * that quotes a call. `suite_report_pass_with_empty_detail_becomes_fail`
 * and `suite_escape_passes_on_hostile_inputs` are test helpers, not
 * stages.
 */
const testStart = pl.findIndex(l => /^[ \t]*(?:pub\s+)?mod\s+tests\s*\{/.test(l));
const prod = testStart > 0 ? pl.slice(0, testStart) : pl;
const endLine = testStart > 0 ? testStart : pl.length;

/*
 * stage -> module, DECLARED, not inferred.
 *
 * It is not derivable: `suite_escape` names the module `escape_suite`,
 * `suite_mcp_isolation` names `mcp_isolation`, and `suite_kill_switch_
 * self_test` names `kill_switch`. Three different rules. Guessing would
 * be exactly the kind of assumption this pass has been retracting, so
 * the map is written out and a stage missing from it is a finding of its
 * own rather than a silent pass.
 */
const STAGE_MODULE = {
  suite_kill_switch_self_test: 'kill_switch',
  suite_threat_model: 'threat_model',
  suite_escape: 'escape_suite',
  suite_injection: 'injection_suite',
  suite_mcp_isolation: 'mcp_isolation',
  suite_browser_isolation: 'browser_isolation',
  suite_network_boundary: 'network_boundary',
  suite_sandbox_capabilities: 'sandbox'
};

const stages = [];
for (let i = 0; i < prod.length; i++) {
  const m = prod[i].match(/^[ \t]*(?:pub\s+)?fn\s+(suite_\w+)\s*\(/);
  if (!m) continue;
  /* Body extends to the next top-level `fn`/`}` at column 0, bounded
   * so a stage cannot borrow the next stage's warning. 200 lines is far
   * more than any current stage. */
  let end = Math.min(prod.length, i + 200);
  for (let j = i + 1; j < Math.min(prod.length, i + 200); j++) {
    if (/^[ \t]*(?:pub\s+)?fn\s+/.test(prod[j]) || /^\}/.test(prod[j])) { end = j; break; }
  }
  const body = prod.slice(i, end).join('\n');
  stages.push({
    name: m[1],
    line: i + 1,
    module: STAGE_MODULE[m[1]] || null,
    warns: /push_warning\s*\(/.test(body),
    bodyEnd: end
  });
}

if (stages.length === 0) {
  console.log('phase1-warning-check');
  console.log('  UNANALYSABLE  no suite_* definitions found before mod tests');
  process.exit(1);
}

/* ------------------------------------------------------------------ */
/* 3. The assertion                                                     */
/* ------------------------------------------------------------------ */

const rows = [];
for (const s of stages) {
  if (s.module === null) {
    findings.push('UNDECLARED STAGE  ' + s.name + ' (line ' + s.line +
      ') is not in STAGE_MODULE, so its module is unknown - declare it');
    rows.push({ s, gated: null });
    continue;
  }
  const g = gateOf.get(s.module);
  const off = g ? !enabledByDefault(g) : false;
  rows.push({ s, gated: off, feature: g });
  if (off && !s.warns) {
    findings.push('STAGE WITHOUT WARNING  ' + s.name + ' stands for module ' + s.module +
      ', which is behind feature `' + g + '` and absent from a default build, but its body ' +
      'pushes no warning - a reader of the report would conclude the module ran');
  }
}

/* ------------------------------------------------------------------ */

console.log('phase1-warning-check  (static, no Rust toolchain)');
console.log('');
console.log('build configuration');
console.log('  default feature list       : ' +
  (defaults.length === 0 ? 'ABSENT - nothing is enabled in a default build' : defaults.join(', ')));
console.log('  modules behind cfg(feature): ' + gateOf.size);
console.log('');
console.log('phase1_proof stages (production only, before `mod tests` at line ' +
  (testStart > 0 ? testStart + 1 : 'n/a') + ')');
console.log('  stages found               : ' + stages.length);
console.log('  declared in STAGE_MODULE   : ' + stages.filter(s => s.module !== null).length);
console.log('');
console.log('  stage                            module               build            warning');
for (const r of rows) {
  const s = r.s;
  const build = r.gated === null ? 'UNKNOWN'
    : r.gated ? 'GATED (' + r.feature + ')' : 'always compiled';
  console.log('  ' + s.name.padEnd(32) + (s.module || '(undeclared)').padEnd(21) +
    build.padEnd(30) + (s.warns ? 'yes' : 'no'));
}
const gatedRows = rows.filter(r => r.gated === true);
console.log('');
console.log('  stages for a gated module    : ' + gatedRows.length);
console.log('  of those, warning present    : ' + gatedRows.filter(r => r.s.warns).length);
console.log('  stages warning conservatively: ' +
  rows.filter(r => r.gated === false && r.s.warns).length +
  '  (always-compiled module that warns anyway - harmless, not a finding)');
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);