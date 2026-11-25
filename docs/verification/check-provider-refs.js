// Cross-module symbol check for the video provider.
//
// `provider.rs` reaches into `capabilities.rs` for six constants. When one
// of them is renamed or deleted in `capabilities.rs` and the reference is
// not updated, the crate fails to compile — which is a GOOD failure, but it
// is a failure discovered by a build that takes forty minutes on a machine
// with twenty cargo processes on it. This answers the same question in a
// second, which is the difference between finding it while writing the code
// and finding it in CI.
//
// It exists because of what actually happened here: `provider.rs` was
// rewritten three times in ninety minutes against a `capabilities.rs` that
// was rewritten at the same rate, and the two drifted to the point where
// `API_PREFIX` was referenced three times and defined nowhere. Nothing in
// the repo's gate list caught that, because the gate list is all about the
// frontend and the module surface.
//
// Run: node docs/verification/check-provider-refs.js
const fs = require('fs');
const path = require('path');

const core = path.resolve(__dirname, '..', '..', 'crates', 'core', 'src', 'video_studio');
const read = (f) => fs.readFileSync(path.join(core, f), 'utf8');
const cap = read('capabilities.rs');

// Every `pub const X`, `pub fn X`, `pub struct X`, `pub enum X` the
// capability table exports.
const exported = new Set();
for (const m of cap.matchAll(/^pub (?:const|fn|struct|enum|trait|type) ([A-Za-z_][A-Za-z0-9_]*)/gm)) {
  exported.add(m[1]);
}
// `pub use` re-exports count as exported too.
//
// BOTH forms. The braced form (`pub use a::{B, C as D};`) was the only one
// collected at first, and the single form is not rare: the crate has eight
// `pub use path::Name;` lines without braces, among them
// `video_studio/mod.rs:71  pub use capabilities::configured_model_id;`.
//
// A name reachable only through a non-braced re-export would have been
// reported MISSING - a false positive, which is the expensive kind: a gate
// that cries wolf is a gate that gets switched off, and then it protects
// nothing.
for (const m of cap.matchAll(/^pub use [^;]+;/gm)) {
  const stmt = m[0].replace(/^pub use /, '').replace(/;$/, '').trim();
  if (stmt.indexOf('{') !== -1) {
    // Braced: `{A, B as C}` - already handled above, but do it here too so
    // there is ONE place that reads a re-export.
    const inner = /\{([^}]*)\}/.exec(stmt);
    if (!inner) continue;
    for (const n of inner[1].split(',')) {
      const id = n.trim().split(/\s+as\s+/).pop();
      if (id) exported.add(id);
    }
    continue;
  }
  // Unbraced: `path::Name` or `path::Name as Alias`. The exported name is
  // the alias if there is one, otherwise the last path segment.
  const aliased = /\s+as\s+([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(stmt);
  if (aliased) { exported.add(aliased[1]); continue; }
  const last = stmt.split('::').pop().trim();
  if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(last)) exported.add(last);
}

let bad = 0;
for (const file of ['provider.rs', 'mod.rs', 'jobs.rs', 'store.rs', 'pricing.rs', 'media.rs', 'chat.rs']) {
  let src;
  try { src = read(file); } catch (_) { continue; }
  // Strip comments before looking for references.
  //
  // A capability named in a doc comment is prose, and prose that does not
  // resolve is not a compile error. The sibling gate
  // (`check-use-resolves.js`) strips the same way and the same reason: a
  // comment that makes the gate red is a comment that gets the gate
  // switched off, and then it protects nothing.
  //
  // The same strip as the sibling, so the two gates agree on what counts as
  // code: block comments, line comments, and whole-line attributes.
  const code = src
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/^#!?\[.*\]$/gm, ' ');

  const refs = new Set();
  for (const m of code.matchAll(/capabilities::([A-Za-z_][A-Za-z0-9_]*)/g)) refs.add(m[1]);
  const missing = [...refs].filter((n) => !exported.has(n)).sort();
  console.log(file.padEnd(14) + ' references ' + String(refs.size).padStart(3) +
    '  missing ' + missing.length + (missing.length ? '  ' + missing.join(', ') : ''));
  if (missing.length) bad++;
}

// The reverse direction: an identity constructor that nothing calls is a
// second definition waiting to disagree with the one that IS called.
const idFns = [...cap.matchAll(/pub fn (reapi_identity|\w*_identity)\(/g)].map((m) => m[1]);
const tree = [];
const walk = (d) => {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    if (e.name === 'target' || e.name.startsWith('.')) continue;
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p);
    else if (e.name.endsWith('.rs')) tree.push(p);
  }
};
walk(path.resolve(__dirname, '..', '..', 'crates', 'core', 'src'));
for (const f of idFns) {
  let uses = 0;
  for (const p of tree) {
    const s = fs.readFileSync(p, 'utf8');
    uses += (s.match(new RegExp('\\b' + f + '\\b', 'g')) || []).length;
  }
  // One occurrence = the definition itself. Two or more means somebody calls
  // it; one means it is a constructor nothing uses, which is a second
  // definition of a fact that already has one.
  console.log('\n' + f.padEnd(14) + ' occurrences in crates/core: ' + uses +
    (uses <= 1 ? '   <- DEAD: a second definition nothing can reach' : ''));
  if (uses <= 1) bad++;
}

// The SSRF guard has to see every redirect hop.
//
// `download_guard` checks the URL the provider handed us. reqwest's
// default redirect policy follows up to ten more without asking, and the
// target of each hop is chosen by whoever answered the previous request.
// So a CDN that replies "302 Location: https://169.254.169.254/..." had
// the desktop fetch an internal address - the guard never saw it, because
// it only ever looked at the first URL.
//
// The rules are on the HOST (suffix match, https only, no userinfo), so
// "https only" was never enough: an https redirect can point at another
// https host.
const prov = read('provider.rs');
const pcode = prov
  .replace(/\/\*[\s\S]*?\*\//g, ' ')
  .replace(/\/\/[^\n]*/g, ' ');
const hasPolicy = /\.redirect\(\s*reqwest::redirect::Policy::custom/.test(pcode);
// The policy must apply the host rule to the hop it is deciding about.
// The hop's URL may be bound to a name first, so the check is on the
// closure, not on one literal spelling of the call.
const policyBlock = (pcode.match(/\.redirect\(\s*reqwest::redirect::Policy::custom[\s\S]{0,900}?\}\)\)/) || [''])[0];
const policyChecksHost = /cdn_url_ok\(/.test(policyBlock);
const hostHelperExists = /fn cdn_url_ok\(/.test(pcode);
const guardChecksHost = /cdn_url_ok\(\s*&parsed/.test(pcode);
console.log('\nssrf redirect guard:');
console.log('  the client has a redirect policy   : ' + (hasPolicy ? 'yes' : 'NO'));
console.log('  the policy applies the host rule   : ' + (policyChecksHost ? 'yes' : 'NO'));
console.log('  the host rule is one shared helper : ' + (hostHelperExists ? 'yes' : 'NO'));
console.log('  the first URL uses the same helper : ' + (guardChecksHost ? 'yes' : 'NO'));
if (!hasPolicy || !policyChecksHost || !hostHelperExists || !guardChecksHost) {
  console.log('  <- a redirect hop is not checked against the CDN rule');
  bad++;
}

console.log('');
console.log(bad ? bad + ' check(s) failed' : 'all checks green');
process.exit(bad ? 1 : 0);