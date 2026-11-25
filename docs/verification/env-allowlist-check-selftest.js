'use strict';

// env-allowlist-check-selftest.js — negative controls for the env gate.
//
// A gate that has only ever been observed passing is decoration. This
// drives the gate against a synthetic tree and asserts both verdicts:
//
//   t1  a complete tree passes
//   t2  dropping USERPROFILE from one allowlist fails, naming it
//   t3  a new, unregistered allowlist constant fails (R4)
//   t4  an env_clear() file with only a blocklist fails (R3)
//   t5  restoring the tree passes again (the failures were not sticky)
//
// It also refuses to run if the real tree is red first, so a negative
// control is never measured against a broken baseline.
//
// Run: node docs/verification/env-allowlist-check-selftest.js
// Exit: 0 all controls behaved, 1 otherwise.

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { BASE, REGISTRY } = require('./env-allowlist-check.js');

const GATE = path.join(__dirname, 'env-allowlist-check.js');
const REPO_ROOT = path.join(__dirname, '..', '..');

const failures = [];

function check(name, ok, detail) {
  if (!ok) failures.push(`${name}: ${detail}`);
  console.log(`  ${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : ` — ${detail}`}`);
}

function runGate(root) {
  const r = spawnSync(process.execPath, [GATE, root], { encoding: 'utf8' });
  return {
    code: r.status,
    out: (r.stdout || '') + (r.stderr || ''),
  };
}

function writeFixture(root) {
  for (const [rel, name] of REGISTRY) {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const list = ['PATH', ...BASE].map((v) => `    "${v}",`).join('\n');
    fs.writeFileSync(
      abs,
      `fn spawn() {\n    cmd.env_clear();\n}\n\n` +
        `const ${name}: &[&str] = &[\n${list}\n];\n`,
      'utf8',
    );
  }
}

function main() {
  // Baseline: the real tree must pass before a fixture means anything.
  const real = runGate(REPO_ROOT);
  check('real tree passes before the fixture is built', real.code === 0, real.out.trim());
  if (real.code !== 0) {
    console.log(`\nselftest: ${failures.length} failure(s) (baseline red)`);
    process.exit(1);
  }

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'envallow-'));
  try {
    writeFixture(root);
    const t1 = runGate(root);
    check('t1 complete fixture passes', t1.code === 0, t1.out.trim());

    // t2: remove USERPROFILE from tools.rs.
    const tools = path.join(root, 'crates/core/src/tools.rs');
    fs.writeFileSync(
      tools,
      fs.readFileSync(tools, 'utf8').replace('    "USERPROFILE",\n', ''),
      'utf8',
    );
    const t2 = runGate(root);
    check(
      't2 missing USERPROFILE is detected',
      t2.code === 1 && /USERPROFILE/.test(t2.out) && /tools\.rs/.test(t2.out),
      `code=${t2.code} out=${t2.out.trim()}`,
    );

    // restore
    writeFixture(root);
    const t2b = runGate(root);
    check('t2b restore passes', t2b.code === 0, t2b.out.trim());

    // t3: a new allowlist-shaped constant that nobody registered.
    const extra = path.join(root, 'crates/core/src/new_spawn.rs');
    fs.writeFileSync(
      extra,
      'fn spawn() { cmd.env_clear(); }\n' +
        'const NEW_KEPT_ENV: &[&str] = &["PATH", "USERPROFILE"];\n',
      'utf8',
    );
    const t3 = runGate(root);
    check(
      't3 unregistered allowlist is detected',
      t3.code === 1 && /R4/.test(t3.out) && /NEW_KEPT_ENV/.test(t3.out),
      `code=${t3.code} out=${t3.out.trim()}`,
    );
    fs.rmSync(extra, { force: true });

    // t4: env_clear() with only a blocklist has no allowlist at all.
    const blocked = path.join(root, 'crates/core/src/blocked_spawn.rs');
    fs.writeFileSync(
      blocked,
      'fn spawn() { cmd.env_clear(); }\n' +
        'const NEW_FORBIDDEN_ENV: &[&str] = &["LD_PRELOAD"];\n',
      'utf8',
    );
    const t4 = runGate(root);
    check(
      't4 env_clear with only a blocklist is detected',
      t4.code === 1 && /R3/.test(t4.out) && /blocked_spawn\.rs/.test(t4.out),
      `code=${t4.code} out=${t4.out.trim()}`,
    );
    fs.rmSync(blocked, { force: true });

    // t5: back to clean, so the failures came from the mutations.
    const t5 = runGate(root);
    check('t5 final fixture passes again', t5.code === 0, t5.out.trim());
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }

  console.log('');
  if (failures.length) {
    console.log(`env-allowlist-check-selftest: ${failures.length} failure(s)`);
    process.exit(1);
  }
  console.log('env-allowlist-check-selftest: all controls passed');
  process.exit(0);
}

main();
