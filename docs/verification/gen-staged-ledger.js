'use strict';

// One-shot generator for the staged-module ledger inside
// `crates/core/src/module_registry.rs`.
//
// NOT a gate. It prints the ledger rows the reachability analysis says are
// correct TODAY, so the Rust table and the analysis cannot drift silently
// while someone is mid-edit. Every row it prints still has to be justified
// by a human — that judgement is the point of the ledger, and a script
// cannot supply it. Summaries are carried over from the existing row for
// any module that already has one, so regeneration does not erase the
// reasons.
//
// Run: node docs/verification/gen-staged-ledger.js            (survey)
//      MILO_LEDGER_OUT=1 node ... gen-staged-ledger.js       (write file)

const fs = require('fs');
const path = require('path');
const { analyze, CORE_SRC, parseStaged } = require('./lib/modules.js');

const a = analyze();

// Carry over the purpose text already written for a module, so a
// regeneration does not blank the table's only prose.
const existing = new Map();
if (a.stagedFound) {
  const prior = parseStaged(fs.readFileSync(path.join(a.root, CORE_SRC, 'module_registry.rs'), 'utf8'));
  for (const e of prior.entries) existing.set(e.name, e.purpose);
}

const rows = a.records
  .filter((r) => r.references === 0 && !r.testOnly)
  .sort((x, y) => x.key.localeCompare(y.key));

// No column padding. An earlier revision padded `file` and `feature` for
// readability, and the Rust macro took the padding literally — so
// `cfg!(feature = "mod-auth     ")` never matched and every staged module
// reported as ungated. The table is read by a machine that validates it;
// a rejected build is not a formatting preference.
let out = '';
for (const r of rows) {
  // A nested module's feature is qualified by its parent, so
  // `mod-hardening-gate` stays unambiguous next to `mod-model_latency`.
  const feature = r.parent ? `mod-${r.parent}-${r.name}` : `mod-${r.name}`;
  const purpose = existing.get(r.key) || 'REPLACE: one sentence on what this module is for and what it still needs';
  out += `            ${r.key} "${r.path}" "${feature}" "${purpose}",\n`;
}

console.log(`// ${rows.length} staged module(s); ${a.counts.declared} declared; ${a.counts.reachable} reachable.`);

if (process.env.MILO_LEDGER_OUT === '1') {
  const target = path.join(a.root, CORE_SRC, 'module_registry.rs');
  let src = fs.readFileSync(target, 'utf8');
  const start = src.indexOf('staged_modules!');
  const open = src.indexOf('{', start);
  if (start < 0 || open < 0) throw new Error('staged_modules! { not found in module_registry.rs');
  let depth = 0;
  let close = -1;
  for (let i = open; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') { depth--; if (depth === 0) { close = i; break; } }
  }
  if (close < 0) throw new Error('unbalanced staged_modules! block');
  src = src.slice(0, open + 1) + '\n' + out + src.slice(close);
  fs.writeFileSync(target, src);
  console.error(`wrote ${rows.length} rows into module_registry.rs`);
} else {
  process.stdout.write(out);
}