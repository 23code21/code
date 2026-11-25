'use strict';

// Drive the staged-module ledger to its fixpoint.
//
// Staging is CASCADING: a module that becomes staged takes its own callers'
// only consumer with it, which can strand a further module. One pass of
// `gen-staged-ledger.js` therefore does not converge, and a half-converged
// ledger is worse than none — it leaves the gate red for reasons nobody can
// reconstruct.
//
// This loop runs generate -> fill purposes -> generate until the row count and
// the placeholder count both stop changing. It refuses to invent a purpose:
// a new placeholder is a MODULE a human has to read and answer for, and the
// script says so instead of guessing.
//
// Run: node docs/verification/settle-staged-ledger.js [--max-rounds N]

const { execFileSync } = require('child_process');
const path = require('path');
const fs = require('fs');
const { ROOT, CORE_SRC } = require('./lib/modules.js');

const HERE = __dirname;
const maxRounds = (() => {
  const i = process.argv.indexOf('--max-rounds');
  return i >= 0 ? Number(process.argv[i + 1]) : 8;
})();

const registry = path.join(ROOT, CORE_SRC, 'module_registry.rs');
const rowCount = () => {
  const src = fs.readFileSync(registry, 'utf8');
  const at = src.indexOf('staged_modules! {');
  const open = src.indexOf('{', at);
  let depth = 0;
  let close = -1;
  for (let i = open; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') { depth--; if (depth === 0) { close = i; break; } }
  }
  const body = src.slice(open + 1, close);
  return (body.match(/^\s+[a-z_][a-z0-9_]*(::[a-z_][a-z0-9_]*)*\s+"/gm) || []).length;
};
const placeholders = () => {
  const src = fs.readFileSync(registry, 'utf8');
  const names = [];
  for (const line of src.split('\n')) {
    if (line.includes('REPLACE: one sentence')) {
      names.push(line.trim().split(/\s+/)[0]);
    }
  }
  return names;
};

function run(script, env) {
  execFileSync(process.execPath, [path.join(HERE, script)], {
    cwd: ROOT,
    stdio: 'inherit',
    env: { ...process.env, ...env },
  });
}

let previous = -1;
for (let round = 1; round <= maxRounds; round++) {
  run('gen-staged-ledger.js', { MILO_LEDGER_OUT: '1' });
  const pending = placeholders();
  if (pending.length) {
    console.error(`\nround ${round}: ${pending.length} module(s) need a reviewed purpose:`);
    for (const n of pending) console.error(`    ${n}`);
    console.error('\nAdd each one to PURPOSES in apply-staged-purposes.js, then re-run.');
    process.exit(2);
  }
  const n = rowCount();
  console.log(`round ${round}: ${n} staged row(s)`);
  if (n === previous) {
    console.log('converged');
    process.exit(0);
  }
  previous = n;
}
console.error(`did not converge in ${maxRounds} rounds`);
process.exit(1);