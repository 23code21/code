// Negative control for workflow-gate-failopen-check.js.
//
// A gate that cannot go red is not a gate. This file feeds the checker
// SYNTHETIC workflows - the ones it must flag, and near neighbours it must
// NOT flag - and fails if any verdict is wrong.
//
// Case 1 is the historical bug, reproduced verbatim from
// `.github/workflows/phase1-exit-gate.yml` before EB-002: a clippy step that
// feeds an aggregator and silently downgrades `--all-features` to the
// default feature set. That configuration shipped and reported PASS.
//
// exit code: 0 when every case behaves as specified, 1 otherwise.

const {
  parseSteps,
  parseCargoInvocations,
  isStrictSubset,
  ruleW1,
  ruleW2,
} = require("./workflow-gate-failopen-check.js");

let failures = 0;
let checks = 0;

function expect(cond, label, extra) {
  checks++;
  if (cond) {
    console.log(`  ok    ${label}`);
  } else {
    failures++;
    console.log(`  FAIL  ${label}${extra ? `\n        ${extra}` : ""}`);
  }
}

function gatedIdsFor(yml) {
  const ids = new Set();
  const re = /steps\.([A-Za-z0-9_-]+)\./g;
  let m;
  while ((m = re.exec(yml)) !== null) ids.add(m[1]);
  return ids;
}

function analyse(yml) {
  const steps = parseSteps(yml);
  const ids = gatedIdsFor(yml);
  const findings = [];
  for (const s of steps) {
    findings.push(...ruleW1(s, ids));
    findings.push(...ruleW2(s, ids));
  }
  return { steps, ids, findings };
}

console.log("workflow-gate-failopen-check selftest");

// ===========================================================================
console.log("\n[1] the historical EB-002 clippy fallback MUST be flagged (W2)");
{
  const yml = `name: exit-gate
on: [push]
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - name: Toolchain
        run: rustc --version
      - name: cargo check
        id: check
        continue-on-error: true
        run: cargo check --workspace --all-targets --all-features --locked
      - name: cargo clippy
        id: clippy
        continue-on-error: true
        shell: bash
        run: |
          if ! cargo clippy --version >/dev/null 2>&1; then
            echo "::error::cargo clippy is UNAVAILABLE on this runner"
            exit 1
          fi
          if cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; then
            echo "clippy ran with --all-features"
          else
            echo "::warning::clippy --all-features failed; falling back to default features"
            cargo clippy --workspace --all-targets --locked -- -D warnings
            echo "clippy ran with default features"
          fi
          echo "status=pass" >> "$GITHUB_OUTPUT"
      - name: aggregation
        if: always()
        run: echo "\${ steps.clippy.outcome }} \${ steps.check.outcome }}"
`;
  const r = analyse(yml);
  expect(r.steps.length === 4, `parses 4 steps (got ${r.steps.length})`);
  expect(
    r.steps.some((s) => s.id === "clippy"),
    "finds the clippy step's id",
  );
  expect(
    r.findings.some((f) => f.rule === "W2" && f.step === "clippy"),
    "flags W2 on the clippy step",
    `findings: ${JSON.stringify(r.findings.map((f) => f.rule + ":" + f.step))}`,
  );
}

// ===========================================================================
console.log("\n[2] the REPAIRED clippy step MUST NOT be flagged");
{
  const yml = `name: exit-gate
on: [push]
jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - name: cargo clippy
        id: clippy
        continue-on-error: true
        shell: bash
        run: |
          if ! cargo clippy --version >/dev/null 2>&1; then
            exit 1
          fi
          cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
          echo "clippy ran with --all-features"
          echo "status=pass" >> "$GITHUB_OUTPUT"
      - name: aggregation
        if: always()
        run: echo "\${ steps.clippy.outcome }}"
`;
  const r = analyse(yml);
  expect(r.findings.length === 0, "no finding on the repaired step", JSON.stringify(r.findings));
}

// ===========================================================================
console.log("\n[3] a step that swallows its own result MUST be flagged (W1)");
{
  const yml = `name: t
on: [push]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: cargo test
        id: test
        continue-on-error: true
        shell: bash
        run: |
          set +e
          cargo test --workspace --all-targets --locked
          CODE=$?
          echo "exit_code=$CODE" >> "$GITHUB_OUTPUT"
          exit 0
      - name: agg
        if: always()
        run: echo "\${ steps.test.outcome }}"
`;
  const r = analyse(yml);
  expect(
    r.findings.some((f) => f.rule === "W1" && f.step === "test"),
    "flags W1 on a step that ends in `exit 0` after `set +e`",
    JSON.stringify(r.findings),
  );
}

// ===========================================================================
console.log("\n[4] `set +e` WITHOUT a trailing `exit 0` MUST NOT be flagged (W1)");
{
  // Under `bash -e` a failing command after `set +e` ... actually the point
  // is that `set +e` alone does not swallow the step: the last command's
  // status is the step's status. Flagging every `set +e` would be crying
  // wolf, which is how a gate gets ignored.
  const yml = `name: t
on: [push]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: run doctor
        id: doctor
        continue-on-error: true
        shell: bash
        run: |
          set +e
          "$BIN" doctor --json
          CODE=$?
          echo "exit=$CODE"
      - name: agg
        if: always()
        run: echo "\${ steps.doctor.outcome }}"
`;
  const r = analyse(yml);
  expect(r.findings.length === 0, "no W1 without a swallowing `exit 0`", JSON.stringify(r.findings));
}

// ===========================================================================
console.log("\n[5] a step nothing references is out of scope (no finding)");
{
  const yml = `name: t
on: [push]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: side effect
        run: |
          set +e
          cargo build --release
          exit 0
`;
  const r = analyse(yml);
  expect(
    r.findings.length === 0,
    "a non-gating step may always succeed",
    JSON.stringify(r.findings),
  );
}

// ===========================================================================
console.log("\n[6] `cargo test` twice with the SAME scope is not a downgrade (W2)");
{
  const yml = `name: t
on: [push]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: t
        id: t
        continue-on-error: true
        run: |
          cargo test --workspace --all-features --locked
          cargo test --workspace --all-features --locked -- --ignored
      - name: agg
        if: always()
        run: echo "\${ steps.t.outcome }}"
`;
  const r = analyse(yml);
  expect(
    !r.findings.some((f) => f.rule === "W2"),
    "identical scope is not a weakening",
    JSON.stringify(r.findings),
  );
}

// ===========================================================================
console.log("\n[7] unit: strict-subset relation");
{
  expect(isStrictSubset(new Set(), new Set(["--all-features"])), "{} is a strict subset of {--all-features}");
  expect(isStrictSubset(new Set(["--workspace"]), new Set(["--workspace", "--all-features"])), "{--workspace} < {--workspace,--all-features}");
  expect(!isStrictSubset(new Set(["--workspace", "--all-features"]), new Set(["--workspace"])), "not the other way round");
  expect(!isStrictSubset(new Set(["--a"]), new Set(["--a"])), "equal sets are not a strict subset");
  expect(!isStrictSubset(new Set(["--x"]), new Set(["--a", "--b"])), "disjoint sets are not a subset");
}

// ===========================================================================
console.log("\n[8] unit: cargo invocation parsing");
{
  const inv = parseCargoInvocations(
    "if cargo clippy --workspace --all-targets --all-features --locked -- -D warnings; then\n  echo ok\nelse\n  cargo clippy --workspace --all-targets --locked -- -D warnings\nfi",
  );
  expect(inv.length === 2, `parses both invocations (got ${inv.length})`);
  expect(
    inv[0].sub === "clippy" && inv[1].sub === "clippy",
    "both are cargo clippy",
  );
  expect(
    isStrictSubset(inv[1].flags, inv[0].flags),
    "the default-feature call is a strict subset of the all-features call",
  );
}

// ===========================================================================
console.log("\n[9] a non-step list item (`- cron:`) must not swallow the steps");
{
  const yml = `name: t
on:
  schedule:
    - cron: '0 3 * * *'
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo build -p milo-cli --release --locked
      - uses: actions/upload-artifact@v4
      - name: bench
        id: bench
        run: cargo test --workspace --locked
`;
  const steps = parseSteps(yml);
  expect(steps.length === 4, `parses 4 steps despite \`- cron:\` (got ${steps.length})`);
  expect(steps.some((s) => s.id === "bench"), "still finds the step id");
}

// ===========================================================================
console.log("\n[10] a `--version` availability probe is not a lenient retry (W2)");
{
  // This is the FALSE POSITIVE that the first working version of the
  // checker produced on the real repository: both steps of
  // phase1-exit-gate.yml probe `cargo <tool> --version` before the real
  // check, and the probe was reported as a scope downgrade.
  const yml = `name: t
on: [push]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: cargo fmt --check
        id: fmt
        continue-on-error: true
        shell: bash
        run: |
          if ! cargo fmt --version >/dev/null 2>&1; then
            echo "::error::cargo fmt is UNAVAILABLE on this runner"
            echo "status=unavailable" >> "$GITHUB_OUTPUT"
            exit 1
          fi
          cargo fmt --all -- --check
          echo "status=pass" >> "$GITHUB_OUTPUT"
      - name: agg
        if: always()
        run: echo "\${ steps.fmt.outcome }"
`;
  const r = analyse(yml);
  expect(
    !r.findings.some((f) => f.rule === "W2"),
    "no W2 on a version probe",
    JSON.stringify(r.findings.map((f) => f.rule)),
  );
}

// ===========================================================================
console.log("\n[11] the SAME case with a real scope downgrade IS still flagged");
{
  // Guards case 10 against being 'fixed' by simply disabling W2. This is
  // a version probe PLUS a genuine lenient retry, which is what EB-002
  // looked like once the probe noise was taken out.
  const yml = `name: t
on: [push]
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - name: build
        id: build
        continue-on-error: true
        shell: bash
        run: |
          if ! cargo build --version >/dev/null 2>&1; then
            exit 1
          fi
          if cargo build --workspace --all-features --locked; then
            echo strict ok
          else
            cargo build --workspace --locked
          fi
          echo "status=pass" >> "$GITHUB_OUTPUT"
      - name: agg
        if: always()
        run: echo "\${ steps.build.outcome }"
`;
  const r = analyse(yml);
  expect(
    r.findings.some((f) => f.rule === "W2"),
    "a probe plus a real downgrade still flags",
    JSON.stringify(r.findings.map((f) => f.rule)),
  );
}

// ===========================================================================
console.log("");
if (failures === 0) {
  console.log(`RESULT: ${checks}/${checks} checks green.`);
  process.exit(0);
}
console.log(`RESULT: ${failures} of ${checks} checks WRONG.`);
process.exit(1);