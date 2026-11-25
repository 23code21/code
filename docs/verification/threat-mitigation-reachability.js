// Do the threat model's mitigations live in modules production can reach?
//
// WHY THIS EXISTS
//
// `threat_model.rs` states, per threat, WHICH MECHANISM mitigates it —
// `with_mitigation("tools::safe_join; agent::TaskScope")` — and marks a
// threat "Mitigated" when a verification exists. Those two claims are
// checked separately today: `threat-model-pointer-check.js` verifies that
// the cited verification EXISTS, and `reachability-check.js` verifies that
// modules are reachable from production.
//
// Nobody has crossed them. The question that matters is the conjunction:
//
//     the threat model says mechanism M mitigates threat T
//     AND M lives in module X
//     — so is X reachable from production?
//
// If X is not, then the mitigation is documented but not enforced at
// runtime, and the severity column is describing an intention. That is not
// a nitpick: the whole value of a threat model is the link between the
// stated control and the running product.
//
// This is a cross-reference of two existing tools, not a new judgement. It
// reads `reachability-check.js`'s own unreachable list rather than keeping
// a second copy — a duplicate list would drift invisibly.
//
// LIMIT, stated up front so the output is not over-read: an unreachable
// module does not automatically mean a mitigation is absent. A mechanism can
// be implemented in an unreachable module AND reimplemented inline in a
// live one — which is exactly what `tools::safe_join` became (a 47-byte
// adapter in checkpoint.rs plus forwarders). So every hit here is a prompt
// to LOOK, not a verdict that the control is missing. The tool names what it
// found and stops.
//
// Read-only. Writes nothing.
// Run: node docs/verification/threat-mitigation-reachability.js

const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const repoRoot = path.join(__dirname, '..', '..');

// Overridable so `threat-mitigation-reachability-selftest.js` can point this
// at a fixture. A gate whose FINDING path has never executed is decoration:
// until a test drives the tool into a state where it must report, there is
// no evidence that the reporting works, only that the silence does.
const modelPath = process.env.MILO_THREAT_MODEL
  ? path.resolve(process.env.MILO_THREAT_MODEL)
  : path.join(repoRoot, 'crates', 'core', 'src', 'threat_model.rs');

const model = fs.readFileSync(modelPath, 'utf8');

// --- the unreachable set, read from the gate itself -----------------------
function readUnreachable() {
  let out = '';
  try {
    out = execFileSync(process.execPath, [path.join(__dirname, 'reachability-check.js')], {
      encoding: 'utf8',
      maxBuffer: 1 << 24,
    });
  } catch (e) {
    out = e.stdout || '';
  }
  const m = /unreachable at any depth \(\d+\):\s*\n\s*([^\n]+)/.exec(out);
  return new Set(m ? m[1].split(',').map((s) => s.trim()).filter(Boolean) : []);
}
const unreachable = readUnreachable();

// --- what the model claims, per threat -------------------------------------
// Each `with_mitigation("a::b; c::d")` names mechanisms. Keep the line number
// so a hit can be looked up directly rather than hunted for.
const claims = [];
const re = /with_mitigation\("([^"]*)"\)/g;
let m;
while ((m = re.exec(model)) !== null) {
  const line = model.slice(0, m.index).split('\n').length;
  const mods = new Set();
  for (const tok of m[1].split(/[;,]/)) {
    const mm = /^\s*([A-Za-z_][A-Za-z0-9_]*)::/.exec(tok);
    if (mm) mods.add(mm[1]);
  }
  claims.push({ line, text: m[1], mods: [...mods] });
}

// --- the cross-reference ---------------------------------------------------
// The first version flagged a claim when ANY named module was unreachable.
// That overstates the finding, and all four of its hits were overstatements:
//
//   L868   issue_to_pr::escape_untrusted_text  +  mission::escape_xml, plan::escape_xml
//   L930   tools::KEPT_ENV                     +  browser_agent::KEPT_ENV
//   L1021  secret_scan::scan via llm::…        +  content_trust::classify
//   L1147  issue_to_pr::subject_line           +  critic::review
//
// In every case a REACHABLE module carries the named mechanism alongside the
// unreachable one. So the question that means something is the conjunction
// in the other direction:
//
//     is there NO named module that production can reach?
//
// A mitigation that names two mechanisms, one of which is enforced at
// runtime, is not unbacked — it is redundantly documented. Those cases are
// worth showing, but they are not findings, and counting them as findings is
// exactly how a gate gets switched off.
const unbacked = [];
const partial = [];
const cited = new Set();

for (const c of claims) {
  const reach = c.mods.filter((m) => !unreachable.has(m));
  const unreach = c.mods.filter((m) => unreachable.has(m));
  c.mods.forEach((m) => cited.add(m));
  if (!unreach.length) continue;
  if (reach.length) partial.push({ line: c.line, reach, unreach, text: c.text });
  else unbacked.push({ line: c.line, mods: unreach, text: c.text });
}

const pad = (s, n) => String(s).padEnd(n);
console.log('threat-mitigation-reachability');
console.log('  model             : crates/core/src/threat_model.rs');
console.log('  with_mitigation   :', claims.length, 'claims naming', cited.size, 'distinct modules');
console.log('  unreachable set   :', unreachable.size, 'modules (from reachability-check.js)');
console.log('');

if (partial.length) {
  console.log('  INFORMATIONAL — a mitigation names an unreachable module AND a reachable');
  console.log('  one. Not a finding: the control may well be enforced at runtime.');
  console.log('');
  console.log('  ' + pad('threat_model.rs', 18) + pad('reachable', 30) + 'also named, unreachable');
  console.log('  ' + '-'.repeat(96));
  for (const p of partial) {
    console.log('  ' + pad('L' + p.line, 18) + pad(p.reach.join(', '), 30) + p.unreach.join(', '));
  }
  console.log('');
}

if (!unbacked.length) {
  console.log('  FINDINGS: 0  — every mitigation names at least one module that');
  console.log('  production can reach.');
  console.log('');
  console.log('  NECESSARY, not sufficient. An unreachable module does not prove a');
  console.log('  control is absent: a mechanism can be reimplemented inline in a live');
  console.log('  path, which `tools::safe_join` demonstrably is (a 47-byte adapter');
  console.log('  in checkpoint.rs plus forwarders). A claim whose ONLY named');
  console.log('  mechanism is unreachable would appear here — none does today.');
  process.exit(0);
}

console.log('  FINDINGS — no named module is reachable:');
console.log('');
console.log('  ' + pad('threat_model.rs', 18) + 'modules');
console.log('  ' + '-'.repeat(96));
for (const u of unbacked) {
  console.log('  ' + pad('L' + u.line, 18) + u.mods.join(', '));
}
console.log('');
console.log(`  FINDINGS: ${unbacked.length}`);
console.log('');
console.log('  Even these are a prompt to LOOK, not a verdict that a control is');
console.log('  missing — reimplementation inline is possible. But here nothing');
console.log('  named is reachable at any depth.');
process.exit(0);