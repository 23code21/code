#!/usr/bin/env node
/*
 * network-ip-layer-check-selftest.js
 *
 * WHY THIS EXISTS
 * ---------------
 * The first version of `network-ip-layer-check.js` printed
 *
 *     crates/core/src/browser_agent.rs   permits_url 10
 *
 * where there are 3. Seven `assert!` lines inside the test module were
 * counted as production call sites. The cause was a stub:
 *
 *     const inTest = enclosing.some(n => { void n; return false; })
 *                   || testAttrBefore(lines, line);
 *
 * The enclosing-module chain was computed and then thrown away, leaving
 * an 8-line look-back for `#[test]` - which finds a test function's
 * signature but not an assertion fifty lines down its body.
 *
 * A wrong denominator is worse than no measurement, because the number
 * looks like a finding. Eleven is a different security claim than
 * three. These cases pin the denominator, the two test signals, and the
 * two findings the gate is allowed to raise.
 *
 * WHAT IT ASSERTS
 * ---------------
 * Four cases: the denominator is right on a fixture where the answer is
 * known by hand; a caller that DOES wire the address layer reads as
 * WIRED; a caller that CLAIMS the address layer in a comment without
 * calling it is reported; a `permits_url` doc with the obligation
 * removed is reported; and the real tree is green with 4 / 0 / 0.
 *
 * Exit 0 = every case behaved as declared. Exit 1 = at least one did not.
 */

'use strict';

const fs = require('fs');
const path = require('path');
const os = require('os');
const { execFileSync } = require('child_process');

const GATE = path.resolve(__dirname, 'network-ip-layer-check.js');
const TMP = path.join(os.tmpdir(), 'milo-net-ip-fixture');

/* A caller file with a KNOWN answer: 2 production calls, 2 in tests. */
const CALLER = [
  'use crate::network_policy::NetworkPolicy;',
  '',
  'pub async fn drive(policy: &NetworkPolicy) {',
  '    let a = policy.permits_url("https://a.example/");',
  '    let b = policy.permits_url("https://b.example/");',
  '    let _ = (a, b);',
  '}',
  '',
  '#[cfg(test)]',
  'mod tests {',
  '    use crate::network_policy::NetworkPolicy;',
  '    #[tokio::test]',
  '    async fn probe() {',
  '        let p = NetworkPolicy::permissive();',
  '        // An assertion deep inside the body, far from the attribute.',
  '        let one = p.permits_url("https://one.example/");',
  '        let two = p.permits_url("https://two.example/");',
  '        let three = p.permits_url("https://three.example/");',
  '        let four = p.permits_url("https://four.example/");',
  '        let five = p.permits_url("https://five.example/");',
  '        let six = p.permits_url("https://six.example/");',
  '        let seven = p.permits_url("https://seven.example/");',
  '        assert!(one.is_ok() && two.is_ok() && three.is_ok());',
  '        assert!(four.is_ok() && five.is_ok() && six.is_ok());',
  '        let _ = seven;',
  '    }',
  '}',
  '',
].join('\n');

function networkPolicyRs(opts) {
  opts = opts || {};
  const header = opts.headerStripped ? [
    '// The policy separates hostname authorization (`permits_host`) from IP',
    '// authorization (`permits_ip`).',
    '//',
    '// Redirect chains must be checked hop by hop. The caller is',
    '// responsible for calling `permits_url` on each hop before',
    '// following it. A helper `permits_chain` enforces this.',
  ] : [
    '// The policy separates hostname authorization (`permits_host`) from IP',
    '// authorization (`permits_ip`). The caller resolves the',
    '// hostname, then calls `permits_ip` on *every* resolved',
    '// address before making the request.',
    '//',
    '// Redirect chains must be checked hop by hop. The caller is',
    '// responsible for calling `permits_url` on each hop before',
    '// following it. A helper `permits_chain` enforces this.',
  ];
  return header.concat([
    '',
    'pub struct NetworkPolicy;',
    '',
    'impl NetworkPolicy {',
    opts.docStripped ? DOC_STRIPPED : DOC_OK,
    '    pub fn permits_url(&self, url: &str) -> Result<(), String> { let _ = url; Ok(()) }',
    '    pub fn permits_ip(&self, ip: &str) -> Result<(), String> { let _ = ip; Ok(()) }',
    '    pub fn permits_chain(&self, urls: &[&str]) -> Result<(), String> { let _ = urls; Ok(()) }',
    '}',
    '',
  ]).join('\n');
}

const DOC_OK = [
  '    /// This performs *only* the syntactic and host-level checks.',
  '    /// After a successful `permits_url`, the caller must resolve the',
  '    /// hostname and call `permits_ip` for every resolved address.',
].join('\n');

const DOC_STRIPPED = [
  '    /// This performs *only* the syntactic and host-level checks.',
].join('\n');

function build(opts) {
  opts = opts || {};
  if (fs.existsSync(TMP)) fs.rmSync(TMP, { recursive: true, force: true });
  const src = path.join(TMP, 'src');
  fs.mkdirSync(src, { recursive: true });
  fs.writeFileSync(path.join(src, 'network_policy.rs'),
    networkPolicyRs({ docStripped: opts.docStripped, headerStripped: opts.headerStripped }));
  fs.writeFileSync(path.join(src, 'caller.rs'), opts.caller || CALLER);
  return src;
}

function run(src) {
  try {
    const out = execFileSync(process.execPath, [GATE], {
      env: Object.assign({}, process.env, { NET_IP_GATE_SRC: src }),
      encoding: 'utf8',
    });
    return { code: 0, out };
  } catch (e) {
    return { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
}

const results = [];
const check = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

// 1. Denominator: 2 production, 7 assertions in tests.
{
  const r = run(build());
  const m = r.out.match(/caller\.rs\s+(\d+)\s+(\d+)\s+(\d+)/);
  const ok = m && m[1] === '2' && m[2] === '0' && m[3] === '0';
  check('test-module assertions are not counted as production', ok,
    m ? 'got permits_url=' + m[1] + ' permits_ip=' + m[2] + ' permits_chain=' + m[3] : 'no row parsed');
  check('unmet address layer is a classification, not a finding', r.code === 0 && /ADDRESS LAYER\s+NOT WIRED/.test(r.out),
    'exit=' + r.code);
}

// 2. A caller that DOES wire the address layer reads as WIRED.
{
  const caller = CALLER.replace(
    'pub async fn drive(policy: &NetworkPolicy) {',
    'pub async fn drive(policy: &NetworkPolicy) {\n    policy.permits_ip("10.0.0.1").ok();'
  );
  const r = run(build({ caller }));
  check('a wired address layer reads as WIRED', /ADDRESS LAYER\s+WIRED/.test(r.out),
    r.out.match(/ADDRESS LAYER.*/)[0] || 'no line');
}

// 3. A claim without a call.
{
  const caller = CALLER.replace(
    'pub async fn drive(policy: &NetworkPolicy) {',
    '// We resolve the hostname and check every resolved address.\npub async fn drive(policy: &NetworkPolicy) {'
  );
  const r = run(build({ caller }));
  check('comment claim without a call is reported',
    r.code === 1 && /CLAIM WITHOUT CALL/.test(r.out), 'exit=' + r.code);
}

// 4a. Losing ONE copy of the obligation is visible but not a finding -
//     the contract is stated twice and one copy still states it.
{
  const r = run(build({ docStripped: true }));
  check('losing the doc copy is reported as header-only, not a failure',
    r.code === 0 && /OBLIGATION\s+stated in: header\s*$/m.test(r.out),
    'exit=' + r.code + '  ' + (r.out.match(/OBLIGATION.*/) || ['no line'])[0]);
}

// 4b. Losing BOTH copies deletes the requirement, and that is a finding.
{
  const r = run(build({ docStripped: true, headerStripped: true }));
  check('losing both copies is reported',
    r.code === 1 && /OBLIGATION DELETED/.test(r.out), 'exit=' + r.code);
}

// 5. The real tree.
{
  let r;
  try {
    r = { code: 0, out: execFileSync(process.execPath, [GATE], { encoding: 'utf8' }) };
  } catch (e) {
    r = { code: e.status, out: (e.stdout || '') + (e.stderr || '') };
  }
  check('real tree is green', r.code === 0, 'exit=' + r.code);
  const m = r.out.match(/TOTAL\s+(\d+)\s+(\d+)\s+(\d+)/);
  check('real tree counts are 4 / 0 / 0', m && m[1] === '4' && m[2] === '0' && m[3] === '0',
    m ? m[1] + ' / ' + m[2] + ' / ' + m[3] : 'no TOTAL row');
}

fs.rmSync(TMP, { recursive: true, force: true });

const bad = results.filter(r => !r.ok);
console.log('network-ip-layer-check-selftest');
console.log('  cases: ' + results.length + '   failed: ' + bad.length);
console.log('');
for (const r of results) {
  console.log('  ' + (r.ok ? 'ok  ' : 'FAIL') + '  ' + r.name + (r.ok ? '' : '   [' + r.detail + ']'));
}
console.log('');
process.exit(bad.length > 0 ? 1 : 0);