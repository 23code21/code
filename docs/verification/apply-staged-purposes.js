'use strict';

// One-shot: replace the `REPLACE:` placeholder purposes in
// `crates/core/src/module_registry.rs` with the reviewed text.
//
// The generator emits `REPLACE: …` for any module it has not seen before. That
// is deliberate: a tool cannot supply the judgement, and a purpose written by
// the tool that measured the module would be a restatement of the measurement.
// The judgement lives here, written by a human, and this script only types it
// into the file.
//
// Run: node docs/verification/apply-staged-purposes.js

const fs = require('fs');
const path = require('path');
const { ROOT, CORE_SRC } = require('./lib/modules.js');

// Reviewed purposes. Every entry states two things: what the module IS, and
// what is missing before it can ship in the default build.
const PURPOSES = {
  assumption_ledger:
    'Records what a plan assumed and how each assumption was later confirmed or falsified. Its ' +
    'only consumer is the staged completion gate, so it ships with the gate or not at all.',
  browser_agent:
    'Policy-driven interface to a headless Chrome. Its only caller is the staged browser ' +
    'isolation audit layer, so the whole browser island ships only on request.',
  completion_gate:
    'Decides whether a run\'s evidence justifies declaring completion. The real pipeline ' +
    'carries a comment stating its own trusted evidence was used and this gate was NOT called.',
  escape_suite:
    'Adversarial escape and boundary suite over the tool layer. The Phase-1 proof runs a ' +
    'same-named suite of its own and documents in source that this module is NOT it.',
  injection_suite:
    'Prompt-injection suite over model and tool inputs. The Phase-1 proof runs a same-named ' +
    'suite of its own and documents in source that this module is NOT it.',
  model_council:
    'Multi-role council that collects opinions and asks the consensus core for a verdict. ' +
    'Staged together with it: nothing in a run constructs a council.',
  model_health:
    'Per-(provider, model) success scoring and health state. Its only caller is the staged ' +
    'fallback runner, so it ships with the retry layer or not at all.',
  browser_isolation:
    'argv/env/config audit layer over the headless browser agent; complete, but the browser ' +
    'agent itself is driven only by an offline suite.',
  issue_to_pr:
    'Turns a decided review item into a pull request; reachable only from the staged review ' +
    'executor, so the PR path ships with it or not at all.',
  model_profiles:
    'Per-model capability and pricing profiles; consulted only by the staged adapter and ' +
    'benchmark harness, which no run invokes.',
  model_router:
    'Capability, cost and latency filters over the canonical catalogue; the fabric resolves ' +
    'models itself and nothing in a run constructs this router.',
  model_registry:
    'Persistent, mission-bound catalogue of models with aliases and role bindings. Its only ' +
    'consumer is the staged adapter that turns entries into runnable providers.',
  module_registry:
    'The staged-module ledger itself: the list of modules that are real, tested and on no ' +
    'execution path, plus the gate that keeps the list and the crate honest with each other. ' +
    'Wired into `doctor`, so it has no row here — if this entry ever comes back, the wiring ' +
    'was reverted and the ledger stopped being consulted.',
  mutation:
    'Mutation-testing engine. CI runs cargo-mutants as a separate job; the in-crate engine is ' +
    'reached only from the staged test orchestrator.',
  network_boundary:
    'Egress firewall for the sandbox boundary. The threat model names it as a verification ' +
    'target, and nothing calls it.',
  preferences:
    'Persisted user preferences and defaults. The settings surface reads config.toml directly ' +
    'and never consults this store.',
  test_orchestrator:
    'Plans and runs a test suite from a generated plan. Its only caller is the staged test ' +
    'generator, which no run phase invokes.',
};

const target = path.join(ROOT, CORE_SRC, 'module_registry.rs');
let src = fs.readFileSync(target, 'utf8');

let filled = 0;
let missing = [];
for (const [name, purpose] of Object.entries(PURPOSES)) {
  // Match the row for this module regardless of whether the purpose sits on
  // the same line or the next one.
  const re = new RegExp(
    `(\\n\\s{12}${name}\\s+"[^"]+"\\s+"[^"]+"\\s+")REPLACE:[^"]*(")`,
    'g');
  let hit = false;
  src = src.replace(re, (whole, head, tail) => {
    hit = true;
    return `${head}${purpose}${tail}`;
  });
  if (hit) filled++;
  else missing.push(name);
}

fs.writeFileSync(target, src);
console.log(`filled ${filled} purpose(s)`);
// A name with no `REPLACE:` row left is ALREADY filled, which is the normal
// outcome on a second run. Only an unknown name — one this script has never
// seen and the file has never carried — is an error.
const stillMissing = missing.filter(
  (n) => !new RegExp(`\\n\\s{12}${n}\\s`).test(src) && n !== 'module_registry');
if (stillMissing.length) {
  console.error(`no row found for: ${stillMissing.join(', ')}`);
  process.exit(1);
}
const left = (src.match(/REPLACE: one sentence/g) || []).length;
if (left) {
  console.error(`${left} REPLACE placeholder(s) remain — add them to PURPOSES and re-run`);
  process.exit(1);
}
console.log('no placeholders remain');