#!/usr/bin/env node
/*
 * network-ip-layer-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `network_policy.rs` names DNS rebinding as threat 2 and states the
 * countermeasure four times, in its own words:
 *
 *     :16-21  "**DNS rebinding**. An attacker who controls a DNS record
 *              points a *legitimate* hostname at an internal IP. The
 *              policy separates hostname authorization (`permits_host`)
 *              from IP authorization (`permits_ip`). The caller resolves
 *              the hostname, then calls `permits_ip` on *every* resolved
 *              address before making the request."
 *
 *     :62-64  "Redirect chains must be checked hop by hop. The caller is
 *              responsible for calling `permits_url` on each hop before
 *              following it. A helper `permits_chain` enforces this."
 *
 *     :902-905  "This performs *only* the syntactic and host-level
 *              checks. It does not resolve the hostname. After a
 *              successful `permits_url`, the caller must resolve the
 *              hostname and call `permits_ip` for every resolved
 *              address."
 *
 * Measured on this tree: `permits_url` has 4 production call sites
 * (`browser_agent.rs` x3, `llm.rs` x1). `permits_ip` has 0. `permits_chain`
 * has 0. Neither caller file contains the string `permits_ip`,
 * `classify_ip`, `resolve`, `lookup_host`, `to_socket_addrs` or `IpAddr`
 * at all - not once, not anywhere.
 *
 * So the module's defence against its own named threat has no caller.
 * The host layer works; the address layer is absent.
 *
 * WHAT IT ASSERTS
 * ---------------
 * 1. The obligation is still WRITTEN DOWN. If `permits_url`'s doc ever
 *    stops saying the caller must call `permits_ip`, that is reported -
 *    the requirement would have been deleted silently, which is worse
 *    than never having been written.
 *
 * 2. No file may CLAIM the address layer without CALLING it. A caller
 *    whose comments assert that it resolves and checks addresses, while
 *    containing no such call, is a false claim and is reported.
 *
 * 3. The per-hop redirect contract is accounted for the same way.
 *
 * WHAT IT DELIBERATELY DOES NOT DO
 * --------------------------------
 * It does NOT report the unmet contract as a finding, and therefore is
 * not red today. Two reasons, both deliberate:
 *
 *   - Reachability is not established. Whether an attacker can influence
 *     a permitted hostname is a separate question this gate does not
 *     answer. `llm.rs` passes a configured provider endpoint, which is
 *     not model-controlled; `browser_agent.rs` passes a navigation URL
 *     whose provenance depends on the driver. Calling the gap
 *     "exploitable" would be a claim without evidence.
 *   - Closing it changes security semantics in files this pass does not
 *     own.
 *
 * A gate that is red for a true, unfixed, unowned condition trains the
 * reader to ignore red, which is how the t8 finding in MIN-62 got as
 * far as "the rail grew". So the unmet state is a printed, named
 * CLASSIFICATION with its cost stated, and only a false CLAIM is an
 * exit-1 finding.
 *
 * Exit 0 = no false claim and the obligation is still written. Exit 1 =
 * at least one finding.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..', '..');
const SRC = process.env.NET_IP_GATE_SRC
  ? path.resolve(process.env.NET_IP_GATE_SRC)
  : path.join(ROOT, 'crates', 'core', 'src');

const findings = [];
const notes = [];
let statedIn = 'not read';

function walk(dir, out) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

/*
 * Same enclosing-mod scan as executor-gate-paths.js: one entry per `{`,
 * one pop per `}`, `mod` entries decided by the text before their own
 * brace. Duplicated rather than imported because every gate here is run
 * standalone with no argument.
 */
function moduleContext(text, lines) {
  const stack = [];
  const at = [];
  let i = 0, line = 0, inComment = false;
  while (i < text.length) {
    const ch = text[i];
    if (inComment) {
      if (ch === '\n') { at[line] = stack.map(f => f.name); line++; inComment = false; }
      i++; continue;
    }
    if (ch === '/' && text[i + 1] === '/') { inComment = true; i += 2; continue; }
    if (ch === '\n') { at[line] = stack.map(f => f.name); line++; i++; continue; }
    if (ch === '{') {
      const before = text.slice(Math.max(0, i - 200), i);
      const mm = before.match(/(?:^|[^a-zA-Z0-9_])(?:pub\s*(?:\([^)]*\)\s*)?)?mod\s+([a-z_0-9]+)\s*$/);
      let cfgTest = false;
      if (mm) {
        for (let j = line - 1; j >= 0 && j >= line - 3; j--) {
          const t = (lines[j] || '').trim();
          if (t.length === 0) continue;
          cfgTest = t.startsWith('#[cfg(test)]');
          break;
        }
      }
      stack.push({ name: mm ? mm[1] : '', cfgTest: mm ? cfgTest : false });
    } else if (ch === '}') {
      stack.pop();
    }
    i++;
  }
  return at;
}

/*
 * A site is test code when EITHER signal says so, and both must work.
 * An earlier version of this file computed the enclosing-module chain
 * and then discarded it (`.some(n => false)`), leaving only an 8-line
 * look-back for `#[test]`. That look-back is fine for a function
 * signature and useless for an `assert!` deep inside a test body, so it
 * reported 10 production call sites in `browser_agent.rs` where there
 * are 3: every assertion in the test module counted as production. The
 * two signals are independent and both are required.
 */
function isTestSite(lines, ctx, line) {
  const enclosing = ctx[line - 1] || [];
  if (enclosing.some(e => e.cfgTest)) return true;

  // Attribute on the enclosing function itself.
  for (let j = line - 1; j >= 0 && j > line - 400; j--) {
    const t = lines[j];
    if (/^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s/.test(t)) {
      for (let k = j - 1; k >= 0 && k >= j - 4; k--) {
        if (/^\s*#\[(tokio::)?test\]/.test(lines[k])) return true;
      }
      return false;                       // hit a non-test fn first
    }
  }
  return false;
}

function productionCalls(text, lines, ctx, name) {
  const hits = [];
  const rx = new RegExp('\\.' + name + '\\s*\\(', 'g');
  let m;
  while ((m = rx.exec(text)) !== null) {
    const line = text.slice(0, m.index).split('\n').length;
    if (isTestSite(lines, ctx, line)) continue;
    hits.push(line);
  }
  return hits;
}

/* ------------------------------------------------------------------ */
/* 1. The obligation is still written down                             */
/* ------------------------------------------------------------------ */

const npPath = path.join(SRC, 'network_policy.rs');
if (!fs.existsSync(npPath)) {
  findings.push('UNANALYSABLE  network_policy.rs not found under ' + SRC);
} else {
  const npText = fs.readFileSync(npPath, 'utf8');
  const npLines = npText.split('\n');

  const docIdx = npLines.findIndex(l => /pub fn permits_url\s*\(/.test(l));
  let doc = '';
  if (docIdx >= 0) {
    for (let j = docIdx - 1; j >= 0; j--) {
      const t = npLines[j].trim();
      if (t.startsWith('///')) doc = t.replace(/^\/\/\/\s?/, '') + '\n' + doc;
      else break;
    }
  } else {
    findings.push('UNANALYSABLE  network_policy.rs: permits_url definition not found');
  }

  const headerText = npLines.slice(0, 80).join('\n');
  const obligationInHeader = /calls `permits_ip` on \*every\* resolved/.test(headerText) ||
    /then calls `permits_ip`/.test(headerText);
  const obligationInDoc = /must resolve the hostname and call `permits_ip`/.test(doc);

  // Reported, not enforced: the real file states the obligation twice,
  // and the gate says which copies it found so that losing one is
  // visible before losing the second.
  statedIn = [obligationInHeader ? 'header' : null, obligationInDoc ? 'permits_url doc' : null]
    .filter(Boolean).join(' + ') || 'NOWHERE';

  if (!obligationInHeader && !obligationInDoc) {
    findings.push('OBLIGATION DELETED  network_policy.rs no longer states anywhere that the caller ' +
      'must call `permits_ip` for every resolved address - the requirement was removed without a decision');
  }

  const chainContract = /caller is\s*$/m.test(npText) || /Redirect chains must be checked hop by hop/.test(headerText);
  if (!chainContract) {
    findings.push('OBLIGATION DELETED  network_policy.rs no longer states the per-hop redirect contract');
  }
}

/* ------------------------------------------------------------------ */
/* 2. Callers of permits_url, and what each one actually does          */
/* ------------------------------------------------------------------ */

const rows = [];
const files = walk(SRC, []);

for (const file of files) {
  const base = path.basename(file);
  if (base === 'network_policy.rs') continue;
  const text = fs.readFileSync(file, 'utf8');
  const lines = text.split('\n');
  const ctx = moduleContext(text, lines);

  const urlSites = productionCalls(text, lines, ctx, 'permits_url');
  if (urlSites.length === 0) continue;

  const ipSites = productionCalls(text, lines, ctx, 'permits_ip');
  const chainSites = productionCalls(text, lines, ctx, 'permits_chain');
  const classSites = productionCalls(text, lines, ctx, 'classify_ip');

  const rel = process.env.NET_IP_GATE_SRC
    ? path.relative(SRC, file).replace(/\\/g, '/')
    : path.relative(ROOT, file).replace(/\\/g, '/');

  rows.push({ rel, urlSites, ipSites, chainSites, classSites, text });

  // Assertion 2: a claim without a call.
  const commentLines = [];
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!t.startsWith('//')) continue;
    if (ipSites.length > 0) break;
    if (/permits_ip|permits_chain|resolved address|classify_ip/.test(t)) commentLines.push(i + 1);
  }
  if (ipSites.length === 0 && commentLines.length > 0) {
    findings.push('CLAIM WITHOUT CALL  ' + rel + ' mentions the address layer in a comment at line(s) ' +
      commentLines.slice(0, 4).join(', ') + ' but contains no production call to `permits_ip`');
  }
}

/* ------------------------------------------------------------------ */
/* Output                                                              */
/* ------------------------------------------------------------------ */

const totalUrl = rows.reduce((a, r) => a + r.urlSites.length, 0);
const totalIp = rows.reduce((a, r) => a + r.ipSites.length, 0);
const totalChain = rows.reduce((a, r) => a + r.chainSites.length, 0);
const totalClass = rows.reduce((a, r) => a + r.classSites.length, 0);

console.log('network-ip-layer-check  (static, no Rust toolchain)');
console.log('');
console.log('production call sites, callers of `permits_url` only');
console.log('  file                                   permits_url  permits_ip  permits_chain  classify_ip');
for (const r of rows) {
  console.log('  ' + r.rel.padEnd(38) +
    String(r.urlSites.length).padStart(11) +
    String(r.ipSites.length).padStart(12) +
    String(r.chainSites.length).padStart(15) +
    String(r.classSites.length).padStart(12));
}
console.log('  ' + 'TOTAL'.padEnd(38) +
  String(totalUrl).padStart(11) + String(totalIp).padStart(12) +
  String(totalChain).padStart(15) + String(totalClass).padStart(12));
console.log('');
console.log('classification');
console.log('  HOST LAYER      IMPLEMENTED and WIRED (' + totalUrl + ' production call sites)');
console.log('  ADDRESS LAYER   ' + (totalIp > 0 ? 'WIRED (' + totalIp + ')' : 'NOT WIRED (0 production call sites)'));
console.log('  PER-HOP REDIRECT ' + (totalChain > 0 ? 'WIRED (' + totalChain + ')' : 'NOT WIRED (0 production call sites)'));
console.log('  OBLIGATION      stated in: ' + statedIn);
console.log('');
console.log('  network_policy.rs:16-21 names DNS rebinding as threat 2 and');
console.log('  assigns the countermeasure to the caller. The caller does not do it.');
console.log('  `permits_url` authorises by hostname; nothing authorises by address.');
console.log('');
console.log('  NOT a finding, and that is deliberate:');
console.log('   - reachability is NOT established. `llm.rs` passes a configured');
console.log('     provider endpoint, which is not model-controlled. Whether a');
console.log('     permitted hostname can be attacker-influenced at');
console.log('     `browser_agent.rs:1681` depends on the driver, and is not');
console.log('     determined here.');
console.log('   - closing the gap changes security semantics in files this pass');
console.log('     does not own. It is recorded, not patched.');
console.log('');
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  FINDING  ' + f);

process.exit(findings.length > 0 ? 1 : 0);