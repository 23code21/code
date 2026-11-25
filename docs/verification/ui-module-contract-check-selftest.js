// Can the UI module-contract gate actually go red?
//
// A gate that cannot fail is worse than no gate: it is a green light
// that means nothing. This copies the real UI into a temp tree, breaks
// it in the two ways the gate is supposed to catch, and requires the
// gate to report both.
//
// Run: node docs/verification/ui-module-contract-check-selftest.js
// Exit: 0 = the gate can go red, 1 = it cannot.
'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const REAL_UI = path.join(ROOT, 'apps', 'desktop', 'ui');
const GATE = path.join(ROOT, 'docs', 'verification', 'ui-module-contract-check.js');

function copyUi(dir) {
  const dst = path.join(dir, 'apps', 'desktop', 'ui');
  fs.mkdirSync(dst, { recursive: true });
  for (const f of fs.readdirSync(REAL_UI)) {
    fs.copyFileSync(path.join(REAL_UI, f), path.join(dst, f));
  }
  return dst;
}

function runGate(root) {
  const r = spawnSync(process.execPath, [GATE], {
    env: Object.assign({}, process.env, { MILO_REPO_ROOT: root }),
    encoding: 'utf8',
  });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

const checks = [];
function check(name, ok) {
  checks.push({ name, ok });
  console.log((ok ? 'PASS  ' : 'FAIL  ') + name);
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-ui-contract-'));
try {
  // ---- 0. the real tree is green -----------------------------------------
  {
    const root = path.join(tmp, 'clean');
    copyUi(root);
    const r = runGate(root);
    check('the unmodified UI is green', r.code === 0);
  }

  // ---- 1. a call to a name that is not visible --------------------------
  {
    const root = path.join(tmp, 'undef');
    const ui = copyUi(root);
    fs.appendFileSync(
      path.join(ui, 'milo-studios.js'),
      '\nfunction uiContractProbeUndefined() { return thisNameDoesNotExistAnywhere(); }\n'
    );
    const r = runGate(root);
    check(
      'a call to an invisible name is reported',
      r.code === 1 && /thisNameDoesNotExistAnywhere/.test(r.out) && /not visible/.test(r.out)
    );
  }

  // ---- 2. a call into a sibling module without an import ----------------
  {
    const root = path.join(tmp, 'import');
    const ui = copyUi(root);
    // `milo-studios.js` and `ide.js` are separate modules: a name that
    // only `ide.js` defines is not visible in `milo-studios.js` unless
    // it is imported.
    fs.appendFileSync(
      path.join(ui, 'ide.js'),
      '\nfunction uiContractProbeSibling() { return 1; }\n'
    );
    fs.appendFileSync(
      path.join(ui, 'milo-studios.js'),
      '\nfunction uiContractProbeUser() { return uiContractProbeSibling(); }\n'
    );
    const r = runGate(root);
    check(
      'a call into a sibling module without an import is reported',
      r.code === 1 && /uiContractProbeSibling/.test(r.out) && /not visible/.test(r.out)
    );
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

const bad = checks.filter((c) => !c.ok).length;
console.log('');
console.log((checks.length - bad) + '/' + checks.length + ' selftest assertions passed');
process.exit(bad === 0 ? 0 : 1);
