// Fail-open detector for CI workflows.
//
// WHAT IT LOOKS FOR
//
//   W1 "a gating step cannot fail" - a step whose `id:` is consumed by a
//      later step (`steps.<id>.outcome`, i.e. it feeds an aggregator that
//      decides the workflow result) whose `run:` body can always succeed.
//      The canonical shape is `set +e` ... `exit 0`: the real exit code is
//      printed and then discarded. The step reports `success`, and the
//      aggregator - which is doing exactly what it was written to do -
//      counts it as a pass.
//
//   W2 "a gating command was retried with a weaker scope" - a step that
//      feeds an aggregator invokes the same cargo subcommand twice with
//      different flag sets, where one is a strict subset of the other.
//      That is a gate that says "strict failed, so I ran lenient and
//      reported the lenient result". With `--all-features` this silently
//      drops every staged module from the check.
//
// WHY A GATE AND NOT A COMMENT
//
// W2 is exactly the shape of the clippy `--all-features` fallback that
// this repository shipped: 46 modules compile ONLY under `--all-features`,
// so a clippy diagnostic living in a staged module was downgraded from a
// hard `-D warnings` failure to a `::warning::` annotation and the Phase-1
// exit gate reported PASS. The bug was invisible to every other gate here,
// because they all look at Rust source, not at the workflow that is
// supposed to enforce the build.
//
// DELIBERATE NON-GOALS
//
//   * This does not decide whether a workflow is a good gate. It decides
//     whether a step that CLAIMS to be one can actually fail.
//   * A step with no `id:` that nothing references is not analyzed at all.
//     `run-gates`-style side-effect steps are allowed to always succeed.
//   * Comments are stripped before anything is scanned, so prose about a
//     risk is never counted as the risk.
//
// exit code: 0 clean, 1 findings, 2 usage/IO error.

const fs = require("fs");
const path = require("path");

const REPO = process.argv[2] || process.cwd();

// ---------------------------------------------------------------------------
// YAML, without a YAML parser.
//
// The workflows here use a small, regular subset. A hand parser that is
// wrong about nesting would produce findings nobody can act on, so this one
// is deliberately narrow: it tracks step boundaries by indentation and
// treats everything inside a step as opaque text. It never claims to parse
// YAML; it claims to find step bodies.
// ---------------------------------------------------------------------------

function stripYamlComments(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").replace(/\s+$/, "");
    out.push(line);
  }
  return out.join("\n");
}

function indentOf(line) {
  const m = line.match(/^(\s*)/);
  return m ? m[1].length : 0;
}

// A step list item is a `- ` at the step indentation. Every attribute
// after the first one is a plain `key: value` line at a DEEPER indent -
// there is no leading `- ` on them. Matching only `^-\s+key:` finds the
// first attribute of each step and misses `id:`, `continue-on-error:` and
// the block `run:` of every step that spells them on their own lines,
// which is most of them.
const STEP_ITEM = /^(\s*)-\s+(.+)$/;

// Only these keys introduce a step. A list item such as `- cron:` (under
// `on:`) is NOT a step, and treating it as one silently swallows every
// real step after it: the fake step is created at a shallower indent, the
// real steps look "nested", and the file parses to a single bogus step.
// A gate that reports `steps=1` for a twelve-step workflow is a gate that
// reports nothing.
const STEP_KEY = /^(name|uses|run|id|continue-on-error):/;

function applyAttr(step, body) {
  const d = body.replace(/^-\s*/, "");
  let m;
  if ((m = d.match(/^name:\s*(.*)$/))) {
    step.name = m[1].replace(/^["']|["']$/g, "");
    return;
  }
  if ((m = d.match(/^id:\s*(.*)$/))) {
    step.id = m[1].replace(/^["']|["']$/g, "");
    return;
  }
  if ((m = d.match(/^uses:\s*(.*)$/))) {
    step.uses = m[1].replace(/^["']|["']$/g, "");
    return;
  }
  if ((m = d.match(/^continue-on-error:\s*(.*)$/))) {
    step.continueOnError = m[1].includes("true");
    return;
  }
  if ((m = d.match(/^run:\s*\|+\s*$/))) {
    step.run = "";
    step.__openRun = true;
    return;
  }
  if ((m = d.match(/^run:\s*(.*)$/))) {
    step.run = m[1].replace(/^["']|["']$/g, "");
    step.__openRun = false;
  }
}

function parseSteps(text) {
  const lines = stripYamlComments(text).split("\n");
  const steps = [];
  let cur = null;
  let stepIndent = 0;
  let inRun = false;
  let runIndent = 0;

  for (const line of lines) {
    const ind = indentOf(line);
    const trimmed = line.trim();
    if (trimmed === "" || trimmed.startsWith("#")) continue;

    const item = line.match(STEP_ITEM);
    if (item) {
      const body = item[2].replace(/^-\s*/, "");
      if (STEP_KEY.test(body)) {
        if (!cur || ind <= stepIndent) {
          if (cur) steps.push(cur);
          cur = { name: "", id: "", run: "", uses: "", continueOnError: false };
          stepIndent = ind;
          inRun = false;
          applyAttr(cur, body);
          if (cur.__openRun) {
            inRun = true;
            runIndent = ind + 2;
          }
        }
      } else if (cur && ind <= stepIndent) {
        // A list item that is not a step key, at or above the step
        // indentation: it belongs to a different YAML section, so the
        // current step ends here.
        steps.push(cur);
        cur = null;
        inRun = false;
      }
      continue;
    }
    if (!cur) continue;

    if (inRun) {
      if (ind <= stepIndent) {
        inRun = false;
      } else {
        cur.run += "\n" + line.slice(Math.min(runIndent, ind));
        continue;
      }
    }
    if (ind <= stepIndent) continue;
    applyAttr(cur, trimmed);
    if (cur.__openRun) {
      inRun = true;
      runIndent = ind + 2;
    }
  }
  if (cur) steps.push(cur);
  for (const s of steps) delete s.__openRun;
  return steps;
}

// ---------------------------------------------------------------------------
// Rule W1
// ---------------------------------------------------------------------------

// Commands whose exit status is the whole point of the step.
//
// The leading `|^|\n|...|` alternation matters: without the `\n` branch and
// without the `m` flag, `^` only matches the very first character of the
// body, so a command on the second line - which is where a `set +e`
// script puts it - is invisible and W1 silently never fires.
const GATING = /(^|\n|[;&|(]\s*)(cargo\s+(clippy|test|check|build|audit|deny|fmt|doc)|gh\s+workflow|govulncheck|syft|grype)/;

function ruleW1(step, findGatedIds) {
  const findings = [];
  if (!step.id) return findings;
  if (!findGatedIds.has(step.id)) return findings;
  if (step.uses) return findings;

  const body = step.run;
  if (!body.trim()) return findings;

  // The step discards its own status.
  const swallows = /set\s+\+e/.test(body) || /\|\|\s*true/.test(body);
  if (!swallows) return findings;

  const lines = body.split(/\r?\n/);
  // The LAST non-empty, non-comment line is the step's verdict. If it is a
  // bare `exit 0`, the step cannot fail no matter what the command did.
  let lastMeaningful = "";
  for (const l of lines) {
    const t = l.trim();
    if (!t || t.startsWith("#")) continue;
    lastMeaningful = t;
  }
  if (!/^exit\s+0\s*$/.test(lastMeaningful)) return findings;

  // ...and it is only defensible if the step never ran a gating command.
  if (GATING.test(body)) {
    findings.push({
      rule: "W1",
      step: step.id,
      name: step.name,
      detail:
        "this step feeds an aggregator (its `steps." + step.id + ".outcome` is read) but its " +
        "body ends in `exit 0` after disabling error propagation, so it reports `success` " +
        "regardless of the command's result",
    });
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Rule W2
// ---------------------------------------------------------------------------

function parseCargoInvocations(body) {
  const out = [];
  // The prefix must be a shell word boundary. Anchoring only on newlines
  // and separators made the regex match the `cargo fmt` INSIDE
  // `echo "::error::cargo fmt is UNAVAILABLE on this runner"`, i.e. a
  // diagnostic string was parsed as a second invocation.
  //
  // The argument run stops at a quote as well as at `;`, `&`, `|` and
  // end of line, so a quoted echo can no longer bleed the next line's
  // text into an invocation's flags.
  const re = /(?:^|[\s(&|;{])\s*(?:\$\{?CARGO\}?|cargo)\s+(clippy|test|check|build|audit|deny|fmt|doc)\b([^\n;&|"']*)/g;
  let m;
  while ((m = re.exec(body)) !== null) {
    const sub = m[1];
    let rawArgs = m[2].trim();
    // Shell plumbing is not an argument. `cargo clippy --version
    // >/dev/null 2>&1` is an availability probe, and reading its
    // redirection tail as the invocation's flags both corrupts the
    // comparison and produced a finding on text that is not a check.
    rawArgs = rawArgs
      .replace(/(?:\d?>>?|<)\s*\S+/g, " ")
      .replace(/\d?>&\d?/g, " ")
      .replace(/\s*&\s*$/, "")
      .trim();
    if (!rawArgs) continue;
    // Everything after a BARE `--` is passed to the subcommand as
    // arguments, not to cargo as flags.
    //
    // "bare" is load-bearing: `rawArgs.indexOf("--")` finds position 0 on
    // `--workspace ...` and empties the flag list, which is how this rule
    // ended up seeing two identical, flag-less calls and reporting no
    // finding on the very case it was written for.
    //
    // It also matters for scope: `cargo test --workspace --locked --
    // --ignored` is the SAME check with a test filter attached, and
    // counting `--ignored` as a scope flag made the second call look like
    // a widening of the first.
    const sep = /(?:^|\s)--(?=\s|$)/.exec(rawArgs);
    const args = sep ? rawArgs.slice(0, sep.index).trim() : rawArgs;
    const flags = new Set();
    const reFlag = /--[a-z0-9-]+/gi;
    let f;
    while ((f = reFlag.exec(args)) !== null) flags.add(f[0]);
    // `-D warnings` is the severity knob and it lives AFTER the separator
    // (`cargo clippy ... -- -D warnings`), so it is read from the full
    // argument string rather than from the pre-separator part.
    if (/(^|\s)-D\s+warnings/.test(rawArgs)) flags.add("-D");
    out.push({ sub, flags, raw: (sub + " " + rawArgs).trim() });
  }
  return out;
}

function isStrictSubset(a, b) {
  // a is a strict subset of b
  if (a.size === 0) return b.size > 0;
  if (a.size >= b.size) return false;
  for (const f of a) if (!b.has(f)) return false;
  return true;
}

// Flags that change WHAT is checked, as opposed to how it is reported or
// what it is filtered by. W2 is only about these.
//
// Without this, `cargo fmt --version >/dev/null 2>&1` next to a real
// `cargo fmt --all -- --check` is a "lenient retry": the version probe has
// no scope flags at all, it is an availability test, and reporting it as a
// downgrade means crying wolf on the exact workflow that needs reading.
const SCOPE_FLAGS = new Set([
  "--all-features",
  "--no-default-features",
  "--all-targets",
  "--workspace",
  "--features",
  "--target",
  "--release",
  "--locked",
  "--doc",
  "--benches",
  "--tests",
  "--examples",
  "--lib",
  "--bins",
]);

function scopeOnly(flags) {
  return [...flags].filter((f) => SCOPE_FLAGS.has(f));
}

function ruleW2(step, findGatedIds) {
  const findings = [];
  if (!step.id) return findings;
  if (!findGatedIds.has(step.id)) return findings;
  if (step.uses) return findings;
  if (!step.run.trim()) return findings;

  const invocations = parseCargoInvocations(step.run);
  if (invocations.length < 2) return findings;

  const bysub = new Map();
  for (const inv of invocations) {
    if (!bysub.has(inv.sub)) bysub.set(inv.sub, []);
    bysub.get(inv.sub).push(inv);
  }

  for (const [sub, list] of bysub) {
    if (list.length < 2) continue;
    for (let i = 0; i < list.length; i++) {
      for (let j = 0; j < list.length; j++) {
        if (i === j) continue;
        // Both calls must actually scope something, and what the lenient
        // call drops must include a SCOPE flag. Otherwise this is a
        // version probe or a filter change, not a weakened check.
        if (scopeOnly(list[i].flags).length === 0) continue;
        if (scopeOnly(list[j].flags).length === 0) continue;
        const dropped = [...list[j].flags].filter((f) => !list[i].flags.has(f));
        if (dropped.length === 0 || dropped.every((f) => !SCOPE_FLAGS.has(f))) continue;
        if (isStrictSubset(list[i].flags, list[j].flags)) {
          findings.push({
            rule: "W2",
            step: step.id,
            name: step.name,
            detail:
              `\`cargo ${sub}\` is invoked twice in one gating step and the lenient call ` +
              `\`${list[i].raw}\` is a strict flag-subset of \`${list[j].raw}\`. A failure of ` +
              "the strict call therefore downgrades the gate to the lenient one and still " +
              "reports success. Every module that only compiles under the dropped flag set " +
              "escapes the check entirely.",
          });
          return findings; // one finding per step is enough
        }
      }
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

function run(root) {
  const wfDir = path.join(root, ".github", "workflows");
  if (!fs.existsSync(wfDir)) {
    console.error(`workflow-gate-failopen-check: ${wfDir} not found`);
    process.exit(2);
  }
  const files = fs
    .readdirSync(wfDir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort();

  const allFindings = [];
  const report = [];

  for (const f of files) {
    const text = fs.readFileSync(path.join(wfDir, f), "utf8");

    // Which step ids does the workflow consume?
    const gatedIds = new Set();
    const refRe = /steps\.([A-Za-z0-9_-]+)\./g;
    let m;
    while ((m = refRe.exec(text)) !== null) gatedIds.add(m[1]);

    const steps = parseSteps(text);
    const findings = [];
    for (const s of steps) {
      findings.push(...ruleW1(s, gatedIds));
      findings.push(...ruleW2(s, gatedIds));
    }

    report.push({
      file: f,
      steps: steps.length,
      gatedSteps: steps.filter((s) => s.id && gatedIds.has(s.id)).length,
      findings: findings.length,
    });
    allFindings.push(...findings.map((x) => ({ ...x, file: f })));
  }

  console.log("workflow-gate-failopen-check");
  console.log(`  repo      : ${root}`);
  for (const r of report) {
    console.log(
      `  ${r.findings === 0 ? "ok  " : "FAIL"} ${r.file.padEnd(30)} steps=${String(r.steps).padStart(3)} ` +
        `gating=${String(r.gatedSteps).padStart(2)} findings=${r.findings}`,
    );
  }
  console.log("");
  if (!allFindings.length) {
    console.log("FINDINGS: 0 - every step that feeds an aggregator can actually fail,");
    console.log("          and no gating step retries a cargo command with a weaker scope.");
    process.exit(0);
  }
  for (const f of allFindings) {
    console.log(`FINDING [${f.rule}] ${f.file} :: step \`${f.step}\` (${f.name})`);
    console.log(`  ${f.detail}`);
    console.log("");
  }
  console.log(`FINDINGS: ${allFindings.length}`);
  process.exit(1);
}

if (require.main === module) run(REPO);

module.exports = { parseSteps, parseCargoInvocations, isStrictSubset, ruleW1, ruleW2, stripYamlComments };