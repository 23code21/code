// Compare one Rust function across files, rule by rule.
//
// Exists because the same "are these two implementations the same policy?"
// question kept being answered by hand, and by hand it was answered wrong
// at least once in this session.
//
// Reports, for a given function name:
//   - which files define it
//   - body sizes
//   - for each file that is NOT byte-identical to the first, the set of
//     normalised lines unique to it (added) and to the reference (missing)
//
// That is the question that matters for a boundary: not "are these two
// spellings equal" but "does one of them accept or refuse something the
// other does not". Divergent refusal is the finding.
//
// Run: node docs/verification/fn-diff.js <fnName> [moreFnNames...]
// Run: node docs/verification/fn-diff.js --report   (all duplicated fns)

const fs = require('fs');
const path = require('path');

const { productionSection, fnBody, normalizeForCompare } = require('./lib/rustsrc.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..');

function coreFiles() {
  const out = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.rs')) out.push(p);
    }
  };
  walk(path.join(ROOT, 'crates', 'core', 'src'));
  return out.sort();
}

function normLines(body) {
  return normalizeForCompare(body)
    .replace(/\{/g, '\n')
    .replace(/\}/g, '\n')
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean);
}

function diffFn(name) {
  const homes = [];
  for (const f of coreFiles()) {
    const rel = path.relative(ROOT, f).replace(/\\/g, '/');
    const src = productionSection(fs.readFileSync(f, 'utf8'));
    const body = fnBody(src, name);
    if (body) homes.push({ rel, body, line: src.slice(0, src.indexOf(body)).split('\n').length });
  }

  if (homes.length === 0) {
    console.log(`\n${name}: not defined in production code`);
    return 0;
  }

  console.log(`\n${name}: ${homes.length} definition(s)`);
  for (const h of homes) console.log(`    ${h.rel}:${h.line}  ${h.body.length} bytes`);

  const ref = homes[0];
  const refLines = normLines(ref.body);
  let divergent = 0;

  for (const h of homes.slice(1)) {
    if (h.body === ref.body) {
      console.log(`    ${h.rel}: byte-identical to ${ref.rel}`);
      continue;
    }
    divergent++;
    const lines = normLines(h.body);
    const only = lines.filter((l) => !refLines.includes(l));
    const miss = refLines.filter((l) => !lines.includes(l));
    console.log(`    ${h.rel}: DIVERGES from ${ref.rel}`);
    for (const l of only) console.log(`      + ${l}`);
    for (const l of miss) console.log(`      - ${l}`);
  }

  if (homes.length > 1 && divergent === 0) {
    console.log(`    => ${homes.length} copies, all byte-identical: same policy, ${homes.length - 1} unnecessary`);
  }
  return homes.length;
}

const args = process.argv.slice(2);
if (args.length === 0) {
  console.log('usage: node docs/verification/fn-diff.js <fnName> [...]');
  console.log('       node docs/verification/fn-diff.js --report');
  process.exit(0);
}

if (args[0] === '--report') {
  // SURVEY, not a gate: exit 0 by design, so it can never be mistaken for a
  // pass/fail signal. Its first version listed 678 names and exited 1 —
  // almost all of them inherent methods (`new`, `render`, `default`) on
  // different types, which is normal Rust and not a §2.2 duplicate. A
  // report that cries wolf on every `new` gets switched off, and then it
  // reports nothing at all.
  //
  // Only FREE functions are listed: an inherent method taking `&self` is
  // namespaced by its type, so two `render` methods are two methods, not
  // two policies.
  const byName = new Map();
  for (const f of coreFiles()) {
    const rel = path.relative(ROOT, f).replace(/\\/g, '/');
    const src = productionSection(fs.readFileSync(f, 'utf8'));
    for (const fn of require('./lib/rustsrc.js').listFns(src)) {
      // `self`/`&self` receiver => inherent method, not a shared policy.
      if (/^\s*&?(mut\s+)?self\b/.test(fn.params)) continue;
      if (!byName.has(fn.name)) byName.set(fn.name, []);
      byName.get(fn.name).push(rel);
    }
  }
  const dups = [...byName.entries()].filter(([, v]) => new Set(v).size > 1);
  dups.sort((a, b) => new Set(b[1]).size - new Set(a[1]).size);
  // Index only. Printing 100+ filenames per name made the output unusable
  // and got it piped through `Select-Object -First`, which killed the
  // process with EPIPE. `node fn-diff.js <name>` gives the detail.
  console.log(`SURVEY (not a gate) — ${dups.length} free function name(s) defined in >1 file:`);
  console.log('detail: node docs/verification/fn-diff.js <name>\n');
  for (const [n, v] of dups) {
    console.log(`  ${String(new Set(v).size).padStart(3)}  ${n}`);
  }
} else {
  for (const a of args) diffFn(a);
}