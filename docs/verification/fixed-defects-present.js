// fixed-defects-present.js - the fixes of the hardening pass are still
// in the tree.
//
// WHAT THIS IS. A regression guard, not a proof. Every entry names a
// marker that only exists if a fixed defect has not been reverted:
// the code that closes it, or the workflow line that carries the fix.
//
// WHY IT EXISTS. This repository is worked on by several sessions at
// once, and they rewrite the same files. During the pass that produced
// these fixes, a fix in `billing.rs` was overwritten by another session
// within the same hour, and only a re-run of the test noticed it. A
// defect that is silently reverted is a defect that is back.
//
// WHAT IT IS NOT. It does not prove that the fix is correct - the
// crate tests do that. It does not prove that the fix is still
// *needed*; a legitimate refactor that renames the marker turns this
// gate red, and a human then decides whether the rename kept the
// behaviour. That is the intended trade: a rename of a security-relevant
// marker deserves a look, not a silent green.
//
// Exit code 0 means every marker is still in place.

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');

const MARKERS = [
  // EB-001 - the cached job object must compare the limits it
  // installed with the limits the caller asks for.
  { id: 'EB-001', file: 'crates/core/src/sandbox/windows.rs', re: /InstalledLimits/, what: 'the job slot remembers the limits it installed' },
  { id: 'EB-001', file: 'crates/core/src/isolation.rs', re: /fn os_sandbox_established\(/, what: 'the tier decision takes the installed limits' },
  { id: 'EB-001', file: 'crates/core/src/isolation.rs', re: /limits_installed/, what: 'the installed limits reach the decision' },

  // EB-003 - writable_extra must be canonicalised and refused.
  { id: 'EB-003', file: 'crates/core/src/sandbox/mod.rs', re: /fn validate\(&self\)/, what: 'the config is validated before any layer is applied' },
  { id: 'EB-003', file: 'crates/core/src/sandbox/mod.rs', re: /writable_extra/, what: 'writable_extra is validated' },

  // EB-005 - a timeout must end the whole tree.
  { id: 'EB-005', file: 'crates/core/src/sandbox/process_tree.rs', re: /JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE/, what: 'the kill-on-close job exists' },
  { id: 'EB-005', file: 'crates/core/src/sandbox/process_tree.rs', re: /libc::kill\(-self\.pgid/, what: 'the unix process group is signalled' },
  { id: 'EB-005', file: 'crates/core/src/sandbox/process_tree.rs', re: /fn kill_tree\(&mut self\)/, what: 'the tree can be killed as a whole' },
  { id: 'EB-005', file: 'crates/core/src/tools.rs', re: /TreeGuard::prepare/, what: 'the main tool path bounds the tree' },
  { id: 'EB-005', file: 'crates/core/src/deployment.rs', re: /TreeGuard::prepare/, what: 'the deployment path bounds the tree' },
  { id: 'EB-005', file: 'crates/core/src/real_pipeline.rs', re: /TreeGuard::prepare/, what: 'the pipeline path bounds the tree' },
  { id: 'EB-005', file: 'crates/core/src/phase1_e2e_proof.rs', re: /TreeGuard::prepare/, what: 'the phase-1 proof bounds the tree' },

  // EB-006 - the ticket signature must name the effect.
  { id: 'EB-006', file: 'crates/core/src/execution_ticket.rs', re: /git reset --soft HEAD~/, what: 'the reset signature names the depth' },
  { id: 'EB-006', file: 'crates/core/src/execution_ticket.rs', re: /git checkout -b/, what: 'the branch signature names the checkout' },
  { id: 'EB-006', file: 'crates/core/src/execution_ticket.rs', re: /git add /, what: 'the stage signature names the path' },

  // EB-008 - a limit the operator required and that was not enforced
  // must not establish the tier.
  { id: 'EB-008', file: 'crates/core/src/isolation.rs', re: /fn required_limits_missing/, what: 'the required-limits rule exists' },
  { id: 'EB-008', file: 'crates/core/src/isolation.rs', re: /required_limits_missing: bool/, what: 'the tier decision knows about it' },
  { id: 'EB-008', file: 'crates/core/src/isolation.rs', re: /&& !required_limits_missing/, what: 'the tier is refused when a required limit is missing' },

  // EB-002 - the CI gate must not fall back to a weaker clippy scope.
  { id: 'EB-002', file: '.github/workflows/phase1-exit-gate.yml', re: /clippy ran with --all-features/, what: 'the clippy step runs with --all-features, no fallback' },

  // The posture change that EB-008 forces on the PR-review CI.
  { id: 'EB-008', file: '.github/workflows/milo-ci.yml', re: /--sandbox auto/, what: 'the review CI uses a posture the runner can honour' },

  // Foreign fixes that this session had to make to keep the tree
  // buildable, plus the money display that truncated charges.
  { id: 'FREMD', file: 'crates/core/src/billing.rs', re: /let rounded = abs \+ 5_000;/, what: 'the credit display rounds instead of truncating' },
  { id: 'FREMD', file: 'crates/core/src/agent.rs', re: /MockProvider, MockTurn/, what: 'the test module imports MockProvider' },
  { id: 'FREMD', file: 'crates/cli/src/main.rs', re: /if \*force \{/, what: 'the CLI dereferences the borrowed flag' },
  { id: 'FREMD', file: 'apps/desktop/src-tauri/src/main.rs', re: /fn validate_attachment_path/, what: 'read_attachment validates the path it reads' },
];

let missing = 0;
for (const m of MARKERS) {
  const p = path.join(ROOT, m.file);
  if (!fs.existsSync(p)) {
    console.log(`  MISSING  ${m.id}  ${m.what}  (${m.file} does not exist)`);
    missing++;
    continue;
  }
  const text = fs.readFileSync(p, 'utf8');
  if (m.re.test(text)) {
    console.log(`  ok       ${m.id}  ${m.what}`);
  } else {
    console.log(`  MISSING  ${m.id}  ${m.what}  (${m.file})`);
    missing++;
  }
}

console.log('');
if (missing === 0) {
  console.log(`FINDINGS: 0 - all ${MARKERS.length} fixed-defect markers are still in the tree.`);
  process.exit(0);
}
console.log(`FINDINGS: ${missing} - a fixed defect appears to have been reverted.`);
process.exit(1);
