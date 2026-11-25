#!/usr/bin/env node
/*
 * limit-reach-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * A limit that is stored, displayed and audited, but never consulted at
 * the point of enforcement, is the worst kind of control: it looks real.
 *
 * Both halves of that failure were found by hand on 2026-10-17 and are
 * recorded in docs/V5_ONE_PASS_HANDOFF.md:
 *
 *   A. WIRING - a `team_policy::ResourceLimits` field published through
 *      `workspace_rights_set` never reaches the `AutonomyBudget` literal
 *      that `send_message` builds. That literal was five hardcoded
 *      values; `effective_policy` was in scope 45 lines above and was
 *      read only for the snapshot. (MIN-16.)
 *
 *   B. FEEDING - a budget dimension whose `usage.*` counter stays at
 *      zero can never exhaust, whatever its limit says. (MIN-17.)
 *
 * Neither is a shape problem, so no payload/casing harness catches it.
 * Both are mechanically checkable, which is what this does.
 *
 * B HAS TWO HOPS, AND AN EARLIER VERSION OF THIS FILE GOT IT WRONG
 * ---------------------------------------------------------------
 * The agent owns the usage counters and emits a terminal
 *   `AgentEvent::Usage { tool_calls, cost_micros, tokens, iterations, complete }`
 * snapshot on every run (agent.rs, with tests asserting exactly one
 * terminal snapshot per run). The desktop destructures whichever
 * fields it wants from that event and pushes them into the
 * `TaskMachine` via a `record_*` method, which is what
 * `budget_dimension_exhausted()` compares against.
 *
 * So a dimension is live only if BOTH hops exist:
 *
 *   source: the field is destructured from `AgentEvent::Usage`
 *           (a field left to `..` is NOT consumed)
 *   sink:   a `record_*` call exists at the accounting site
 *
 * The first version checked only the sink, and assumed `tick_iteration`
 * was the iterations meter. Both wrong: it would report "no meter" for a
 * dimension whose data already flows, and it looked for a recorder that
 * the architecture does not use. A checker that reports a live path as
 * dead is a false-positive generator - see MIN-19.5 and MIN-27.7.
 *
 * Exit 0 = every declared mapping is wired AND every dimension is fed.
 * Exit 1 = at least one is not (the current, known-live condition).
 */

'use strict';

const fs = require('fs');
const path = require('path');

const repo = process.argv[2] || path.resolve(__dirname, '..', '..');

const desktopPath = path.join(repo, 'apps', 'desktop', 'src-tauri', 'src', 'main.rs');
const statePath = path.join(repo, 'crates', 'core', 'src', 'task_state.rs');
const policyPath = path.join(repo, 'crates', 'core', 'src', 'team_policy.rs');

for (const p of [desktopPath, statePath, policyPath]) {
  if (!fs.existsSync(p)) {
    console.error('limit-reach-check: missing ' + p);
    process.exit(2);
  }
}

const desktop = fs.readFileSync(desktopPath, 'utf8');
const state = fs.readFileSync(statePath, 'utf8');

/* ================================================================== *
 * Declared correspondence between the published policy and the budget.
 * This table is a CLAIM about intent; the tool checks the wiring, not
 * the claim.
 * ================================================================== */

const WIRING = [
  { policy: 'max_wall_secs_per_run', budget: 'max_wall_secs' },
  { policy: 'max_tool_calls_per_run', budget: 'max_tool_calls' },
  { policy: 'max_cost_micros_per_run', budget: 'max_cost_micros' },
  { policy: 'max_tokens_per_run', budget: 'max_tokens' },
];

/* sourceField = the field on AgentEvent::Usage; sink = the TaskMachine
 * recorder that must be called for the value to reach the comparison. */
const METERS = [
  { budget: 'max_tool_calls', sourceField: 'tool_calls', sink: 'record_tool_calls' },
  { budget: 'max_cost_micros', sourceField: 'cost_micros', sink: 'record_cost' },
  { budget: 'max_tokens', sourceField: 'tokens', sink: 'record_tokens' },
  { budget: 'max_iterations', sourceField: 'iterations', sink: 'tick_iteration' },
];

/* ------------------------------------------------------------------ *
 * Part A: is the AutonomyBudget literal filled from the policy?
 * ------------------------------------------------------------------ */

function budgetLiterals(src) {
  const out = [];
  const re = /AutonomyBudget\s*\{/g;
  for (const m of src.matchAll(re)) {
    const start = m.index + m[0].length;
    let depth = 1;
    let i = start;
    while (i < src.length && depth > 0) {
      const ch = src[i];
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
      i++;
    }
    const body = src.slice(start, i - 1);
    const fields = {};
    for (const f of body.matchAll(/([a-z_][a-z_0-9]*)\s*:\s*([^,\n]+)/g)) {
      fields[f[1]] = f[2].trim().replace(/,$/, '');
    }
    out.push({ fields, line: src.slice(0, m.index).split('\n').length });
  }
  return out;
}

function looksWired(expr) {
  return /resources/i.test(expr) || /policy/i.test(expr) || /\.max_/.test(expr);
}

const literals = budgetLiterals(desktop);
const wiringFindings = [];
const wiredCount = new Map();

for (const w of WIRING) {
  let wired = 0;
  let seen = 0;
  for (const lit of literals) {
    const expr = lit.fields[w.budget];
    if (expr === undefined) continue;
    seen++;
    if (looksWired(expr)) wired++;
  }
  wiredCount.set(w.budget, wired);
  if (wired === 0 && seen > 0) wiringFindings.push(w);
}

/* ------------------------------------------------------------------ *
 * Part B hop 1: is the field destructured from AgentEvent::Usage?
 * ------------------------------------------------------------------ */

function desktopConsumesUsageField(field) {
  const re = /AgentEvent::Usage\s*\{([^}]*)\}/g;
  for (const m of desktop.matchAll(re)) {
    const names = m[1]
      .split(',')
      .map((s) => s.trim().replace(/^\.\.$/, ''))
      .filter(Boolean);
    if (names.includes(field)) return true;
  }
  return false;
}

/* ------------------------------------------------------------------ *
 * Part B hop 2: is there a production call to the sink recorder?
 * ------------------------------------------------------------------ */

// one corpus read for both crates + the desktop
function corpus(dirs) {
  const parts = [];
  const walk = (d) => {
    let ents;
    try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) {
        if (e.name === 'target' || e.name.startsWith('.')) continue;
        walk(full);
      } else if (e.name.endsWith('.rs')) {
        parts.push(fs.readFileSync(full, 'utf8'));
      }
    }
  };
  dirs.forEach(walk);
  return parts;
}

const rsFiles = corpus([
  path.join(repo, 'crates', 'core', 'src'),
  path.join(repo, 'crates', 'cli', 'src'),
  path.join(repo, 'apps', 'desktop', 'src-tauri', 'src'),
]);

function productionCallSites(name) {
  const sites = [];
  const re = new RegExp('\\.' + name + '\\s*\\(');
  rsFiles.forEach((src) => {
    const lines = src.split(/\r?\n/);
    let inTests = false;
    let sawTestMod = false;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (/^\s*#\[cfg\(test\)\]/.test(l) || /^\s*mod tests\b/.test(l)) {
        inTests = true;
        sawTestMod = true;
      } else if (sawTestMod && /^\}/.test(l)) {
        inTests = false;
        sawTestMod = false;
      }
      if (inTests) continue;
      if (re.test(l)) sites.push(l.trim().slice(0, 80));
    }
  });
  return sites;
}

/* ------------------------------------------------------------------ *
 * Evaluate
 * ------------------------------------------------------------------ */

const feedFindings = [];
const deliberateNoFeed = [];
let liveCount = 0;

// Is the absence of this sink CALL a documented decision rather than an
// oversight?
//
// `tick_iteration` is never called, and main.rs says why:
//
//   // `tick_iteration` is deliberately NOT called: feeding it would
//   // activate the `max_iterations: 200` literal, and that cap is a
//   // product decision, not a bookkeeping fix.
//
// The MEASUREMENT is the same either way - the dimension does not
// exhaust. What differed was the VERDICT: reporting a documented
// product decision as a defect is the same failure as the escape-suite
// false positive fixed earlier in this pass. It teaches the reader to
// discount the tool, and it leaves CI red for a reason nobody is going
// to fix.
//
// Anchored on the sink's own name, not on a list of known-deliberate
// dimensions, so it cannot rot into "whatever currently fails". The
// measurement lines are untouched - only the exit code changes.
//
// The first version of this used a +-400 character window around any
// mention of the sink name. That is the window rule this project has
// already rejected twice: the number is arbitrary, and it silently
// widens the admission as unrelated comments drift into range. It was
// replaced by "same comment note" - consecutive line comments form one
// block, and a block admits the sink only when it names the sink AND a
// deliberate-intent marker. No distances, no offsets.
const DELIBERATE = /(deliberately|intentionally|by design|on purpose|not a bookkeeping fix)/i;

function sinkIsDeliberatelyUncalled(sink) {
  const names = new RegExp('\\b' + sink + '\\b');

  for (const src of rsFiles) {
    // Block comments first: a whole `/* ... */` is one note by definition.
    for (const m of src.matchAll(/\/\*[\s\S]*?\*\//g)) {
      if (names.test(m[0]) && DELIBERATE.test(m[0])) return true;
    }
    // Then line comments, grouped into consecutive runs. Working line by
    // line avoids the `//`-inside-a-string confusion a global regex has.
    let block = [];
    const flush = () => {
      if (block.length && names.test(block.join('\n')) && DELIBERATE.test(block.join('\n'))) {
        return true;
      }
      block = [];
      return false;
    };
    for (const line of src.split('\n')) {
      const at = line.indexOf('//');
      if (at < 0) {
        if (flush()) return true;
        continue;
      }
      block.push(line.slice(at));
    }
    if (flush()) return true;
  }
  return false;
}

for (const m of METERS) {
  // Hop 1: does the desktop read the agent's authoritative counter?
  const fromSource = desktopConsumesUsageField(m.sourceField);
  // Hop 2: does it reach the TaskMachine, which is what the budget
  // comparison actually reads? Mandatory for every dimension - a value
  // that stops in the desktop's own view bounds nothing.
  const sinkSites = productionCallSites(m.sink);
  const sinkExists = rsFiles.some((s) => s.includes(`fn ${m.sink}(`));
  const fromSink = sinkSites.length > 0;
  const live = fromSource && fromSink;
  if (live) liveCount++;
  else if (sinkIsDeliberatelyUncalled(m.sink)) {
    deliberateNoFeed.push({ ...m, fromSource, fromSink, sinkSites, sinkExists });
  } else {
    feedFindings.push({ ...m, fromSource, fromSink, sinkSites, sinkExists });
  }
}

const hasElapsed = /fn elapsed_secs\(&self\)\s*->\s*u64/.test(state);
const hasInstant = /Instant::now\(\)/.test(state);
const wallOk = hasElapsed && hasInstant;

/* ------------------------------------------------------------------ *
 * Report
 * ------------------------------------------------------------------ */

console.log('limit-reach-check');
console.log(`  repo                    : ${repo}`);
console.log(`  AutonomyBudget literals : ${literals.length} in the desktop`);
console.log(`  rust files scanned      : ${rsFiles.length}`);
console.log('');

console.log('A. WIRING  - does a published policy reach the budget?');
for (const w of WIRING) {
  const n = wiredCount.get(w.budget) || 0;
  console.log(`   ${n > 0 ? 'wired   ' : 'HARDCODE'}  ${w.budget.padEnd(18)} <- ${w.policy}`);
  if (n === 0) {
    for (const lit of literals) {
      const e = lit.fields[w.budget];
      if (e !== undefined) console.log(`            main.rs:${lit.line}  ${w.budget} = ${e}`);
    }
  }
}
console.log('');

console.log('B. FEEDING  - AgentEvent::Usage  ->  TaskMachine recorder');
for (const m of METERS) {
  const rec = feedFindings.find((r) => r.budget === m.budget);
  const del = deliberateNoFeed.find((r) => r.budget === m.budget);
  const src = desktopConsumesUsageField(m.sourceField);
  // For a DELIBERATE dimension `rec` is undefined, so the naive
// `!rec || rec.fromSink` reported `called` for a sink that is never
// called. A status line that contradicts the finding printed three lines
// below it is worse than no status line.
const sinkOk = m.sink
  ? (rec ? rec.fromSink : (del ? del.fromSink : true))
  : false;
  const label = rec ? 'NO FEED ' : del ? 'DELIBERATE' : 'live    ';
  console.log(`   ${label}  ${m.budget.padEnd(18)} source:${m.sourceField}=${src ? 'read' : 'LEFT TO ..'}   sink:${m.sink}()=${sinkOk ? 'called' : 'never called'}`);
  if (del) {
    console.log(`            ${m.sink}() is never called BY DECISION, and the code says so next to`);
    console.log(`            the omission. The dimension therefore never exhausts - that is the`);
    console.log(`            intended state, not a gap. Activating it is a product decision.`);
  }
  if (rec && !rec.fromSource) {
    console.log(`            the agent emits ${m.sourceField} on every terminal Usage snapshot;`);
    console.log(`            the desktop does not destructure it`);
  }
  if (rec && rec.fromSource && !rec.fromSink) {
    console.log(`            the field IS read into the desktop's own view, but ${m.sink}()`);
    console.log(`            is never called (recorder exists: ${rec.sinkExists}) - so the value`);
    console.log(`            stops there and bounds nothing`);
  }
}
console.log(`   ${wallOk ? 'clocked ' : 'NO CLOCK'}  max_wall_secs       elapsed_secs() ${hasElapsed ? 'exists' : 'MISSING'}, Instant::now() ${hasInstant ? 'used' : 'MISSING'}`);
console.log('');

const problems = wiringFindings.length + feedFindings.length + (wallOk ? 0 : 1);
const wiredN = WIRING.length - wiringFindings.length;

console.log(`wired ${wiredN}/${WIRING.length}   live ${liveCount}/${METERS.length} (+wall clock)`);

if (problems === 0) {
  console.log('');
  console.log('FINDINGS: 0  (every declared limit reaches the budget and is fed from the agent)');
  process.exit(0);
}

console.log('');
console.log(`FINDINGS: ${problems}`);
if (wiringFindings.length) {
  console.log('');
  console.log('  WIRING: these policy fields are published, versioned and displayed, but the');
  console.log('  budget the run enforces is filled from literals. A user who sets them gets');
  console.log('  a policy that does not govern anything.');
}
if (feedFindings.length) {
  console.log('');
  console.log('  FEEDING: these dimensions cannot exhaust from the desktop - either the');
  console.log('  agent\'s counter is not read, or the value never reaches the TaskMachine.');
  console.log('  At any real limit the comparison stays false.');
}
if (!wallOk) {
  console.log('');
  console.log('  max_wall_secs has no confirmed live clock in task_state.rs.');
}
process.exit(1);