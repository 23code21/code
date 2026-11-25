// Differential test of the two `glob_match` implementations in this repo.
//
// There are ELEVEN. They fall into two clusters:
//
//   A. a recursive matcher with depth/step budgets
//      (`policy.rs`, and the same shape in capability.rs,
//       execution_ticket.rs, invariants.rs, memory.rs,
//       model_router.rs, preferences.rs, enterprise.rs,
//       browser_agent.rs)
//   B. an iterative matcher with character classes `[a-z]` / `[!...]`
//      (`team_policy.rs`, 3868 bytes vs 102 for the smallest)
//
// A hypothesis worth killing before reporting: that the small matcher
// lets a single `*` cross `/` and therefore over-matches. It does not —
// it breaks at the first `/`. That was checked, not assumed.
//
// So the real question is empirical: do the two agree? Both algorithms
// are transcribed below from the Rust source, line for line, and run
// against the same corpus.
//
// Run: node docs/verification/glob-diff.js

const MAX_GLOB_DEPTH = 128;
const MAX_GLOB_STEPS = 1_000_000;

/* ---------------- cluster A: policy.rs ---------------- */

function globRecA(p, pi, t, ti, depth, steps) {
  if (depth > MAX_GLOB_DEPTH) return false;
  if (steps.n > MAX_GLOB_STEPS) return false;
  steps.n = steps.n + 1;

  if (pi === p.length) return ti === t.length;
  const c = p[pi];
  if (c === 0x2a /* * */) {
    let starLen = 1;
    let crossSlash = false;
    if (pi + 1 < p.length && p[pi + 1] === 0x2a) { starLen = 2; crossSlash = true; }
    for (let k = ti; k <= t.length; k++) {
      if (!crossSlash && k > ti && t[k - 1] === 0x2f /* / */) break;
      if (globRecA(p, pi + starLen, t, k, depth + 1, steps)) return true;
    }
    return false;
  }
  if (c === 0x3f /* ? */) {
    if (ti >= t.length || t[ti] === 0x2f) return false;
    return globRecA(p, pi + 1, t, ti + 1, depth + 1, steps);
  }
  if (ti >= t.length || t[ti] !== c) return false;
  return globRecA(p, pi + 1, t, ti + 1, depth + 1, steps);
}

function globA(pattern, text) {
  return globRecA([...Buffer.from(pattern, 'utf8')], 0, [...Buffer.from(text, 'utf8')], 0, 0, { n: 0 });
}

/* ---------------- cluster B: team_policy.rs ---------------- */

const Single = 0, Double = 1, DoubleSlash = 2;

function matchClass(p, c) {
  let i = 1;
  const negated = (p[i] === '!' || p[i] === '^');
  if (negated) i += 1;
  let matched = false;
  let sawAny = false;

  while (i < p.length && p[i] !== ']') {
    sawAny = true;
    if (i + 2 < p.length && p[i + 1] === '-' && p[i + 2] !== ']') {
      const lo = p[i], hi = p[i + 2];
      if (lo <= c && c <= hi) matched = true;
      i += 3;
    } else {
      if (p[i] === c) matched = true;
      i += 1;
    }
  }
  if (i >= p.length || !sawAny) return [c === '[', 1];
  const consumed = i + 1;
  return negated ? [!matched, consumed] : [matched, consumed];
}

function globB(pattern, text) {
  const p = [...pattern];
  const t = [...text];
  if (p.length === 0) return t.length === 0;

  let pi = 0, ti = 0;
  let star = null; // {pi, ti, kind}

  while (ti < t.length) {
    if (pi < p.length) {
      const pc = p[pi];
      let advanced = false;
      if (pc === '*') {
        const double = pi + 1 < p.length && p[pi + 1] === '*';
        const dslash = double && pi + 2 < p.length && p[pi + 2] === '/';
        if (dslash) { star = { pi, ti, kind: DoubleSlash }; pi += 3; }
        else if (double) { star = { pi, ti, kind: Double }; pi += 2; }
        else { star = { pi, ti, kind: Single }; pi += 1; }
        advanced = true;
      } else if (pc === '?') {
        if (t[ti] !== '/') { pi += 1; ti += 1; advanced = true; }
      } else if (pc === '[') {
        if (t[ti] !== '/') {
          const [matched, len] = matchClass(p.slice(pi), t[ti]);
          if (matched) { pi += len; ti += 1; advanced = true; }
        }
      } else {
        if (t[ti] === pc) { pi += 1; ti += 1; advanced = true; }
      }
      if (advanced) continue;
    }

    if (star) {
      const s = star;
      if (s.kind === Single) {
        if (s.ti < t.length && t[s.ti] !== '/') {
          s.ti += 1; star = s; ti = s.ti; pi = s.pi + 1; continue;
        }
      } else if (s.kind === Double) {
        if (s.ti < t.length) {
          s.ti += 1; star = s; ti = s.ti; pi = s.pi + 2; continue;
        }
      } else {
        let k = s.ti;
        while (k < t.length && t[k] !== '/') k += 1;
        if (k < t.length) {
          s.ti = k + 1; star = s; ti = s.ti; pi = s.pi + 3; continue;
        }
      }
    }
    return false;
  }

  while (pi < p.length) {
    const pc = p[pi];
    if (pc === '*') {
      const double = pi + 1 < p.length && p[pi + 1] === '*';
      const dslash = double && pi + 2 < p.length && p[pi + 2] === '/';
      if (dslash) pi += 3;
      else if (double) pi += 2;
      else pi += 1;
    } else {
      return false;
    }
  }
  return true;
}

/* ---------------- cluster C: capability.rs / invariants.rs ------------ */

// Segment-based: split on `/`, `**` consumes zero or more WHOLE segments.
// This is the standard (gitignore-style) reading, and it is the only one
// that makes `src/**/*.rs` match `src/a.rs`.
function matchSegments(p, pi, t, ti, budget) {
  if (budget.n <= 0) return false;
  budget.n -= 1;
  if (pi === p.length) return ti === t.length;
  if (p[pi] === '**') {
    for (let k = ti; k <= t.length; k++) {
      if (matchSegments(p, pi + 1, t, k, budget)) return true;
    }
    return false;
  }
  if (ti === t.length) return false;
  if (!matchSegmentC(p[pi], t[ti], budget)) return false;
  return matchSegments(p, pi + 1, t, ti + 1, budget);
}

function matchCharsC(p, pi, t, ti, budget) {
  if (budget.n <= 0) return false;
  budget.n -= 1;
  if (pi === p.length) return ti === t.length;
  const c = p[pi];
  if (c === '*') {
    const dbl = pi + 1 < p.length && p[pi + 1] === '*';
    for (let k = ti; k <= t.length; k++) {
      if (!dbl && k > ti && t[k - 1] === '/') break;
      if (matchCharsC(p, pi + (dbl ? 2 : 1), t, k, budget)) return true;
    }
    return false;
  }
  if (c === '?') {
    if (ti >= t.length || t[ti] === '/') return false;
    return matchCharsC(p, pi + 1, t, ti + 1, budget);
  }
  if (ti >= t.length || t[ti] !== c) return false;
  return matchCharsC(p, pi + 1, t, ti + 1, budget);
}

function matchSegmentC(pattern, text, budget) {
  return matchCharsC([...pattern], 0, [...text], 0, budget);
}

function globC(pattern, text) {
  const ps = pattern.split('/').filter(Boolean);
  const ts = text.split('/').filter(Boolean);
  return matchSegments(ps, 0, ts, 0, { n: 4096 * 4 });
}

/* ---------------- corpus ---------------- */

const patterns = [
  '*', '*.rs', 'src/*.rs', 'src/**', 'src/**/*.rs', '**/*.rs', '**',
  'a/*/b', 'a/**/b', '?.rs', 'a?c', 'abc', 'a/b/c.rs',
  '[abc].rs', '[a-z].rs', '[!a-z].rs', '[^a-z].rs', 'x[0-9]y',
  '[]', '[', 'a[', 'a]', '**/', 'a/**/', 'src/**/',
  '*/', 'a/*', '*/*', '**/b', 'a**b', 'a**', '**a',
  'foo/**/bar', 'foo/*/bar',
];

const texts = [
  '', 'a', 'ab', 'a.rs', 'x.rs', 'src/a.rs', 'src/a/b.rs', 'src/a/b/c.rs',
  'a/b', 'a/b/c', 'a/x/b', 'abc', 'a.c', 'x5y', 'xay', 'foo/bar',
  'foo/a/bar', 'foo/a/b/bar', 'src/', 'a/b/', '[', ']', 'b', 'a/',
];

let diff = 0;
const rows = [];
for (const pat of patterns) {
  for (const txt of texts) {
    const a = globA(pat, txt);
    const b = globB(pat, txt);
    const c = globC(pat, txt);
    if (!(a === b && b === c)) {
      diff++;
      rows.push({ pattern: pat, text: txt, A: a, B: b, C: c });
    }
  }
}

// SURVEY, exit 0 by design. This is not a pass/fail gate: the repository
// contains three DIFFERENT glob jobs, and only two of them are path globs.
// Failing the build would assert that they should be identical, which is
// the decision a human has to make, not a fact this script can establish.
//
// What it does establish, mechanically:
//
//   1. `policy.rs` (char-based) and `capability.rs` / `invariants.rs`
//      (segment-based) are BOTH path globs, and they disagree on `**/`.
//   2. The remaining five char-based implementations match KEYS, MODEL
//      IDS and HOSTNAMES — a different job. `team_policy`'s own assertions
//      are `glob_match("*.example.com", "api.example.com")`. Merging
//      those with a path glob would be a category error.
//
// Two hypotheses were killed by running this rather than asserting them:
// that the small matcher lets `*` cross `/` (it does not), and that
// `team_policy` is a fourth path-glob policy (it is not).

console.log(JSON.stringify({
  check: 'glob:three-implementations-survey',
  note: 'not a gate — two of the three are path globs, the third is a value matcher',
  cases: patterns.length * texts.length,
  disagreements: diff,
}));

const shape = (r) => ['A', 'B', 'C'].filter((k) => r[k]).join('') || 'none';
const buckets = {};
for (const r of rows) {
  const s = shape(r);
  buckets[s] = (buckets[s] || 0) + 1;
}
console.log('\n  which clusters match, and how often:');
for (const [s, n] of Object.entries(buckets).sort((x, y) => y[1] - x[1])) {
  const who = { A: 'char/path(policy)', B: 'char/host(team_policy)', C: 'segment/path(capability)' };
  console.log(`    ${s.padEnd(5)} x${String(n).padEnd(4)}  ${[...s].map((k) => who[k]).join(' + ')}`);
}

console.log('\n  the disagreements that matter (path globs A vs C only):');
const pathOnly = rows.filter((r) => r.A !== r.C);
for (const r of pathOnly.slice(0, 20)) {
  console.log(`    ${JSON.stringify(r.pattern).padEnd(14)} vs ${JSON.stringify(r.text).padEnd(16)} ` +
    `policy.rs=${r.A ? 'match ' : 'no    '}  capability.rs=${r.C ? 'match ' : 'no    '}`);
}
console.log(`    (${pathOnly.length} such cases)`);

process.exit(0);