'use strict';

// module-surface-check.js — GATE.
//
//     No `pub mod` in crates/core/src that production code cannot reach.
//
// WHY A GATE AND NOT ANOTHER SURVEY
//
// `unwired-modules.js` has measured this exact number since the audit. It
// exits 0, because "should this module exist" is a human judgement and a
// checker that failed on every unwired module would be failing on a fact. But
// a survey that is always green is a survey nobody has to answer: the number
// sat at 19-21% of the crate for weeks while thirty modules kept reading like
// features in the API docs.
//
// The judgement has now been made, and it has a shape: every module is either
// reachable from production code, or it is in the staged-module ledger with a
// Cargo feature and one sentence saying what it still needs. Both halves are
// machine-checkable, so this file exits non-zero when either stops being true.
//
// THE RULES (identical ids and meanings to `module_registry::verify` in Rust,
// so a CI failure reads the same whichever tool produced it)
//
//   R1  the ledger exists, every row is well formed, every row is unique
//   R2  a ledger row names a file that exists
//   R3  a ledger row states a purpose
//   R4  a ledger row names a declared Cargo feature, following mod-<name>
//   R5  every declared module is reachable, or feature-gated AND staged
//   R6  a staged module's declaration actually carries its gate
//   R7  a ledger row corresponds to a declaration
//   R8  a staged module is not reachable — if it is, the row is stale
//
// Run: node docs/verification/module-surface-check.js
//      node docs/verification/module-surface-check.js <repoRoot>

const path = require('path');
const { analyze, ROOT } = require('./lib/modules.js');

const root = process.argv[2] ? path.resolve(process.argv[2]) : ROOT;

let a;
try {
  a = analyze(root);
} catch (e) {
  // A tree this tool cannot read is NOT a tree that passed. Exiting 0 here
  // would make "the checker broke" indistinguishable from "the code is
  // clean", which is the single worst property a gate can have.
  console.error(`::error::module-surface-check could not analyse ${root}: ${e.message}`);
  process.exit(2);
}

const byRule = new Map();
for (const v of a.violations) {
  if (!byRule.has(v.rule)) byRule.set(v.rule, []);
  byRule.get(v.rule).push(v);
}

const summary = {
  check: 'module-surface:no-unwired-public-module',
  root: a.root,
  declared: a.counts.declared,
  reachable: a.counts.reachable,
  staged: a.counts.staged,
  cargoFeatures: a.counts.features,
  violations: a.violations.length,
  ok: a.violations.length === 0,
};
console.log(JSON.stringify(summary));

for (const rule of [...byRule.keys()].sort()) {
  const items = byRule.get(rule);
  console.error(`\n[${rule}] ${items.length} violation(s)`);
  for (const v of items) {
    console.error(`  ${v.module}\n    ${v.detail}`);
  }
}

if (a.violations.length) {
  console.error(
    `\n${a.violations.length} module(s) are unaccounted for. Each must either be reachable ` +
    'from production code or be listed in `staged_modules!` in ' +
    'crates/core/src/module_registry.rs with a Cargo feature and one sentence saying why.',
  );
  console.error(
    'Run `node docs/verification/settle-staged-ledger.js` to resynchronise the table, then ' +
    '`node docs/verification/apply-staged-ledger.js` to apply the gates.',
  );
  process.exit(1);
}

// Nothing to print on success: a red log nobody reads is how the last thirty
// modules stayed invisible for weeks.
process.exit(0);