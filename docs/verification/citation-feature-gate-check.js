#!/usr/bin/env node
/*
 * citation-feature-gate-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * MIN-82 found one threat-model citation - `network_boundary::set_no_new_privs`,
 * on T-PRIV-01 - that resolves in the SOURCE TREE but names a module
 * that is not in a default build:
 *
 *   lib.rs:256-258   #[cfg(feature = "mod-network_boundary")]
 *                   pub mod network_boundary;
 *   Cargo.toml:95    "mod-network_boundary",   (inside experimental = [...])
 *   Cargo.toml       [features] has NO `default` entry -> nothing is on
 *
 * That is a class no source-reading gate can catch. verification-kind-
 * check.js reads text: the file exists, the function exists, the
 * citation resolves. A feature flag is a BUILD STATE.
 *
 * This gate reads the build configuration instead, and answers the
 * general question rather than the one instance: of every module named
 * by a threat-model citation, which ones are compiled by default?
 *
 * WHAT IT ASSERTS
 * ---------------
 * Three things, all cheap and all mechanical:
 *
 *   1. Citations landing on an off-by-default module are enumerated and
 *      compared against a declared list. A NEW one is a finding.
 *   2. A declared entry that no longer resolves (module ungated, or
 *      citation removed) is stale, and is a finding - so the list cannot
 *      outlive its reason.
 *   3. The feature-gate map is printed in full: every module in the
 *      crate that is behind a cfg(feature = ...), with the feature
 *      name. No gate in this directory reports that today, and it is
 *      the fact every future citation question needs.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does not judge whether a gated citation is WRONG. Exactly one
 * exists, it is on a Critical privilege-escalation threat, and the
 * threat is independently covered by a real test on the sandbox layer
 * (MIN-82.5). The correct disposition is a judgement about the threat
 * model, not a mechanical verdict.
 *
 * Exit 0 = no finding. Exit 1 = at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const CORE = process.env.FEATURE_GATE_CORE
  ? path.resolve(process.env.FEATURE_GATE_CORE)
  : path.join(ROOT, 'crates', 'core');

const findings = [];
function readFile(p) { try { return fs.readFileSync(p, 'utf8'); } catch (_) { return null; } }

/* ------------------------------------------------------------------ */
/* 1. The build configuration: what is on by default?                  */
/* ------------------------------------------------------------------ */

const cargo = readFile(path.join(CORE, 'Cargo.toml'));
if (cargo === null) {
  console.log('citation-feature-gate-check');
  console.log('  UNANALYSABLE  crates/core/Cargo.toml not found');
  process.exit(1);
}

const featuresBlock = cargo.match(/^\s*\[features\]\s*([\s\S]*?)^\s*\[[^\]]/m);
const block = featuresBlock ? featuresBlock[1] : '';
const defaultFeature = (block.match(/^\s*default\s*=\s*\[([^\]]*)\]/m) || [, ''])[1]
  .split(',').map(s => s.trim().replace(/^"|"$/g, '')).filter(Boolean);

const experimental = (block.match(/^\s*experimental\s*=\s*\[([\s\S]*?)\]/m) || [, ''])[1]
  .split(',').map(s => s.trim().replace(/^"|"$/g, '')).filter(Boolean);

/* ------------------------------------------------------------------ */
/* 2. The gate map: module -> required feature                         */
/* ------------------------------------------------------------------ */

const lib = readFile(path.join(CORE, 'src', 'lib.rs'));
if (lib === null) {
  console.log('citation-feature-gate-check');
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

/* Which gate is satisfied in a DEFAULT build? Only an empty `default`
 * list means nothing is on, which is the case here. */
function enabledByDefault(feature) {
  if (defaultFeature.length === 0) return false;
  return defaultFeature.includes(feature);
}

/* ------------------------------------------------------------------ */
/* 3. Citations                                                        */
/* ------------------------------------------------------------------ */

const tm = readFile(path.join(CORE, 'src', 'threat_model.rs'));
if (tm === null) {
  console.log('citation-feature-gate-check');
  console.log('  UNANALYSABLE  threat_model.rs not found');
  process.exit(1);
}
const testMod = tm.search(/^[ \t]*(?:pub\s+)?mod\s+tests\s*\{/m);
const model = testMod > 0 ? tm.slice(0, testMod) : tm;

/*
 * `.with_verification(` ONLY.
 *
 * `threat_model.rs:324-326` defines the two fields differently:
 *
 *   /// The module or test that verifies the mitigation.
 *   pub verification: String,
 *
 *   /// The module that mitigates this threat. Must be non-empty.
 *   pub mitigation: String,
 *
 * `verification` is a `;`-separated list of references and the
 * in-crate test parses it as one. `mitigation` is prose: measured
 * values include `tools::MAX_OUTPUT_BYTES (ToolResult, ToolContext,
 * run_subprocess (bounded by` and `secret_scan::scan via
 * refuse_secret_request in every cloud send path: fabric adapters
 * (DeepSeek + compat, complete + stream) AND llm`. Splitting those on
 * ';' produces sentences, not tokens, and every one of them looks like
 * a citation to a gate that does not check the format.
 *
 * So this gate reads the field the crate itself declares to be
 * machine-checkable, and says so in its output rather than quietly
 * reporting prose as citations.
 */
function verificationValues(text) {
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

/*
 * Why suites are separated here rather than dropped
 * -------------------------------------------------
 * My first version of this gate did `if (/^(escape_suite|
 * injection_suite)::/.test(t)) continue;` and reported "1 gated citation
 * of 34". The exclusion was correct for the question it came from -
 * MIN-73's blocker was about whether suite TOKENS RESOLVE in the source
 * tree, which the in-crate test resolves differently - and it was then
 * carried into this gate, which asks a DIFFERENT question: is the cited
 * module part of a default build.
 *
 * That is the same defect class as MIN-72 and MIN-84: an assumption
 * applied outside the scope it was made for. Measured consequence:
 *
 *     verification tokens, all            56
 *     of which non-suite                  34   <- what I reported
 *     of which suite                      22   <- what I discarded
 *
 * All 22 suite tokens are `escape_suite::*`, and `escape_suite` is
 * behind `mod-escape_suite` (lib.rs:141-142), which no default build
 * enables. So the gate was reporting 1 when the honest number was 23 of
 * 56, and - worse - it was reporting it while the same file printed 46
 * gated modules.
 *
 * So suites are now classified, never dropped.
 */
const SUITE = /^(escape_suite|injection_suite)::/;

const tokens = new Set();
const suiteTokens = new Set();
for (const v of verificationValues(model)) {
  for (const raw of v.split(';')) {
    const t = raw.trim();
    if (!t.includes('::')) continue;
    if (SUITE.test(t)) suiteTokens.add(t);
    else tokens.add(t);
  }
}

/* `a::b::c` -> the module path is everything before the last segment. */
function moduleOf(token) {
  const parts = token.split('::');
  return parts.slice(0, parts.length - 1).join('::');
}

const gated = [];
const ungated = new Set();
for (const t of tokens) {
  const mod = moduleOf(t);
  const gate = gateOf.get(mod.split('::').pop());
  if (gate && !enabledByDefault(gate)) gated.push({ token: t, mod, feature: gate });
  else ungated.add(mod);
}

/* Suite tokens are evaluated on the same footing. */
const gatedSuites = [];
const suiteModules = new Set();
for (const t of suiteTokens) {
  const mod = moduleOf(t);
  const m = mod.split('::').pop();
  suiteModules.add(m);
  const gate = gateOf.get(m);
  if (gate && !enabledByDefault(gate)) gatedSuites.push({ token: t, mod: m, feature: gate });
}

/* ------------------------------------------------------------------ */
/* 4. The declared list                                                */
/* ------------------------------------------------------------------ */

/*
 * Two declaration kinds, because they are different kinds of thing.
 *
 * DECLARED_GATED_TOKENS - individual citations that name a module the
 * default build lacks, and where the citation is itself a claimed
 * ENFORCEMENT SITE rather than a test. One today:
 *
 *   network_boundary::set_no_new_privs  (MIN-82: T-PRIV-01)
 *
 * DECLARED_GATED_SUITE_MODULES - whole test-suite modules that the
 * default build lacks. Declaring the module rather than 22 individual
 * tokens is the honest form: the 22 are not 22 decisions, they are one
 * decision taken 22 times. Each is a test case in a staged suite, and
 * `scripts/run-full-verification.ps1:171-174` enables them with
 * --all-features for exactly this reason (MIN-83.1).
 */
const DECLARED_GATED_TOKENS = ['network_boundary::set_no_new_privs'];
const DECLARED_GATED_SUITE_MODULES = ['escape_suite'];

for (const g of gated) {
  if (!DECLARED_GATED_TOKENS.includes(g.token)) {
    findings.push('NEW GATED CITATION  ' + g.token + ' names module ' + g.mod +
      ', which is behind feature `' + g.feature + '` and is not in a default build');
  }
}
for (const d of DECLARED_GATED_TOKENS) {
  if (!gated.some(g => g.token === d)) {
    findings.push('DECLARED LIST STALE  ' + d + ' is declared gated but ' +
      (tokens.has(d) ? 'is no longer behind an off-by-default feature' : 'is no longer cited') +
      ' - update DECLARED_GATED_TOKENS');
  }
}

/* A suite citation is only declared if its whole module is declared. */
for (const g of gatedSuites) {
  if (!DECLARED_GATED_SUITE_MODULES.includes(g.mod)) {
    findings.push('NEW GATED SUITE  ' + g.token + ' belongs to module ' + g.mod +
      ', which is behind feature `' + g.feature + '` and is not declared as a staged suite');
  }
}
for (const m of suiteModules) {
  const off = gatedSuites.some(g => g.mod === m);
  if (DECLARED_GATED_SUITE_MODULES.includes(m) && !off) {
    findings.push('DECLARED LIST STALE  suite module ' + m +
      ' is declared staged but its tokens are no longer behind an off-by-default feature - update DECLARED_GATED_SUITE_MODULES');
  }
}
/*
 * A declared module that is no longer CITED at all is also stale - the
 * declaration outlived its reason - but it is a different fact from
 * "no longer gated", and mixing the two is what made my first version
 * of this display print "<-- stale" for a module with zero citations
 * while `findings` stayed at 0.
 */
for (const m of DECLARED_GATED_SUITE_MODULES) {
  if (!suiteModules.has(m)) {
    findings.push('DECLARED LIST UNCITED  suite module ' + m +
      ' is declared staged but no verification reference cites it any more - update DECLARED_GATED_SUITE_MODULES');
  }
}

/* ------------------------------------------------------------------ */
/* 4b. Which threats lose ALL their verification evidence                */
/* ------------------------------------------------------------------ */

/*
 * A token count is not the finding a reader needs. The question that
 * matters is per-threat: does ANY cited module survive a default build?
 */
const perThreat = [];
const ids = [];
/*
 * Delimit each threat body by ID, from one "T-XXX-NN" literal to the
 * next. My first version took `Severity::` from the 400 characters
 * AFTER the verification string - but in `Threat::new(...)` the
 * severity comes BEFORE `.with_verification(...)`, so that window
 * finds the NEXT threat's severity. The result was a plausible,
 * completely wrong severity column, caught only by disagreeing with
 * an independent measurement: T-CAP-02 read Critical here and High
 * there.
 *
 * Same class as the stale-record error in MIN-72 and the key-format
 * mismatch in MIN-86.3: an identity was assumed rather than derived.
 */
{
  const reId = /"((?:T-[A-Z]+)-\d+)"/g;
  let mi;
  while ((mi = reId.exec(model)) !== null) ids.push({ id: mi[1], at: mi.index });
  ids.push({ id: null, at: model.length });

  /*
   * The `\\[\s\S]` above is load-bearing. T-SEC-02 writes
   *
   *   .with_verification(
   *       "model_fabric::...known_secret; \
   *        ...")
   *
   * a Rust line-continuation escape: a backslash directly followed by a
   * newline. A pattern of the form /"(?:[^"\\]|\\.)*"/ CANNOT span it,
   * because `.` does not match a newline in JavaScript without the `s`
   * flag. The match simply failed, T-SEC-02's ENTIRE verification field
   * was never parsed, and the gate counted 24 threats instead of 25 -
   * no error, no warning, a smaller and entirely believable number.
   *
   * Found by a count disagreement (24 here vs 25 ids in the file), which
   * is the same disagreement that caught the other parser defects in
   * this pass. The character-wise reader in verificationValues() above
   * does not have this problem - it advances two characters on a
   * backslash, which consumes the newline as part of the escape.
   *
   * RULE FOR ANY RUST STRING PARSER HERE: the escape set is `\\`, `\"`,
   * `\n`, `\u{..}` and the line continuation `\`+newline. Anything that
   * matches an escape as exactly two characters using `.` will drop the
   * last one and fail QUIETLY.
   */

  for (let k = 0; k < ids.length - 1; k++) {
    const body = model.slice(ids[k].at, ids[k + 1].at);
    const v = body.match(/\.with_verification\s*\(\s*"((?:[^"\\]|\\[\s\S])*)"/);
    if (!v) continue;
    const toks = v[1].split(';').map(s => s.trim()).filter(s => s.includes('::'));
    if (toks.length === 0) continue;
    const kept = toks.filter(t => {
      const gate = gateOf.get(moduleOf(t).split('::').pop());
      return !(gate && !enabledByDefault(gate));
    }).length;
    perThreat.push({
      id: ids[k].id,
      sev: (body.match(/Severity::(\w+)/) || [, '?'])[1],
      status: (body.match(/ThreatStatus::(\w+)/) || [, '?'])[1],
      total: toks.length,
      kept: kept
    });
  }
}
const orphaned = perThreat.filter(t => t.kept === 0);

/*
 * MIN-90: the model HAS a gap-declaration mechanism (`.with_note`) and
 * uses it for every `Partial` threat. No note in the whole model mentions
 * build configuration. So the gap this gate reports is declared nowhere in
 * the threat model itself.
 *
 * Counting it here is cheap and keeps it from being a one-day observation:
 * if someone adds such a note to the 14, this number moves, and the gate
 * says so instead of staying silently alarming.
 */
const BUILD_WORDS = /feature|--all-features|staged|default build|not compiled|cfg\s*\(/i;
const noteStats = [];
for (let k = 0; k < ids.length - 1; k++) {
  const body = model.slice(ids[k].at, ids[k + 1].at);
  const nm = body.match(/\.with_note\s*\(\s*"((?:[^"\\]|\\[\s\S])*)"/);
  if (!nm) continue;
  noteStats.push({
    id: ids[k].id,
    status: (body.match(/ThreatStatus::(\w+)/) || [, '?'])[1],
    mentionsBuild: BUILD_WORDS.test(nm[1])
  });
}
const notesTotal = noteStats.length;
const notesOnBuild = noteStats.filter(n => n.mentionsBuild);
const orphanedNoted = orphaned.filter(t => noteStats.some(n => n.id === t.id));

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

console.log('citation-feature-gate-check  (static, no Rust toolchain)');
console.log('');
console.log('build configuration');
console.log('  features declared          : ' +
  ((block.match(/^\s*[a-z][a-z0-9_-]*\s*=\s*\[/gm) || []).length));
console.log('  default feature list       : ' +
  (defaultFeature.length === 0 ? 'ABSENT - nothing is enabled in a default build' : defaultFeature.join(', ')));
console.log('  modules behind cfg(feature): ' + gateOf.size);
console.log('');
console.log('threat-model `verification` references');
console.log('  distinct tokens, ALL       : ' + (tokens.size + suiteTokens.size));
console.log('    non-suite                : ' + tokens.size);
console.log('    suite                    : ' + suiteTokens.size + '  (' + [...suiteModules].join(', ') + ')');
console.log('  distinct modules, non-suite: ' + new Set([...tokens].map(moduleOf)).size);
console.log('');
console.log('citations on an off-by-default module');
if (gated.length === 0 && gatedSuites.length === 0) console.log('  (none)');
for (const g of gated) {
  console.log('  ' + g.token.padEnd(42) + 'module ' + g.mod + '  feature ' + g.feature);
}
if (gatedSuites.length) {
  console.log('  ' + gatedSuites.length + ' suite token(s) in module(s) ' +
    [...new Set(gatedSuites.map(g => g.mod))].join(', ') + '  feature ' +
    [...new Set(gatedSuites.map(g => g.feature))].join(', '));
  console.log('    (declared as a staged suite; listed here because a count that hides');
  console.log('     them is how this gate first under-reported 1 instead of 23)');
}
console.log('');
console.log('THREATS WHOSE VERIFICATION IS ENTIRELY OUTSIDE A DEFAULT BUILD');
console.log('  threats with verification refs : ' + perThreat.length);
console.log('  of which NONE survives           : ' + orphaned.length);
if (orphaned.length) {
  for (const t of orphaned) {
    console.log('    ' + t.id.padEnd(12) + t.sev.padEnd(10) + t.status.padEnd(11) + t.total + ' ref(s), 0 shipped');
  }
  const bySev = {};
  for (const t of orphaned) bySev[t.sev] = (bySev[t.sev] || 0) + 1;
  console.log('  by severity: ' + Object.keys(bySev).sort()
    .map(s => s + ' ' + bySev[s]).join(', '));
}
console.log('');
console.log('DOES THE MODEL DECLARE THIS GAP? (`.with_note`, MIN-90)');
console.log('  threats carrying a note     : ' + notesTotal + ' of ' + perThreat.length);
console.log('  notes mentioning the build  : ' + notesOnBuild.length +
  (notesOnBuild.length ? ' (' + notesOnBuild.map(n => n.id).join(', ') + ')' : ''));
console.log('  orphaned threats WITH a note: ' + orphanedNoted.length + ' of ' + orphaned.length);
if (orphanedNoted.length === 0 && orphaned.length > 0) {
  console.log('    -> the build gap is declared NOWHERE in the threat model. The');
  console.log('       mechanism exists (every Partial threat has a note); it is');
  console.log('       keyed to the status, and these are all `Mitigated`.');
}
console.log('');
console.log('modules named that ARE always compiled');
console.log('  ' + [...ungated].sort().join(', '));
console.log('');
console.log('every feature-gated module in the crate (' + gateOf.size + ')');
console.log('  ' + [...gateOf.entries()].sort().map(([m, f]) => m + '[' + f + ']').join(' '));
console.log('');
console.log('declared gated citation TOKENS: ' + DECLARED_GATED_TOKENS.length);
for (const d of DECLARED_GATED_TOKENS) {
  const g = gated.find(x => x.token === d);
  console.log('  ' + d.padEnd(42) + (g ? 'still gated (' + g.feature + ')' : 'NOT GATED ANY MORE  <-- stale'));
}
console.log('declared gated SUITE MODULES  : ' + DECLARED_GATED_SUITE_MODULES.length);
for (const m of DECLARED_GATED_SUITE_MODULES) {
  const n = gatedSuites.filter(g => g.mod === m).length;
  const cited = suiteModules.has(m);
  console.log('  ' + m.padEnd(42) +
    (!cited ? 'NOT CITED ANY MORE  <-- stale' :
      n > 0 ? n + ' token(s) still gated' : 'NO LONGER GATED  <-- stale'));
}
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);