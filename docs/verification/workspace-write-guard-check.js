#!/usr/bin/env node
/*
 * workspace-write-guard-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `guard_workspace_write` (main.rs) refuses a workspace mutation while a
 * run is active or the chat is sealed. Without it the four file IPCs and
 * `pty_spawn` wrote the workspace freely: a run's tools write the same
 * files down a different path and neither side sees the other's writes,
 * and a sealed chat stopped messages while its workspace stayed writable.
 * That was MIN-12.1.
 *
 * The guard is one line per command, so the failure mode is not a wrong
 * guard - it is a NEW mutating command that forgets one. This checker
 * exists for that case only.
 *
 * WHAT IT ASSERTS
 * ---------------
 *   A. Every command in WORKSPACE_MUTATING calls the guard.
 *   B. No command outside that set calls it (a guard on a read-only
 *      command would refuse legitimate reads during a run).
 *   C. Every command whose body shows a mutating primitive is either in
 *      WORKSPACE_MUTATING or in the declared NOT_WORKSPACE_WRITES list.
 *      A new command that writes and is in neither list is reported -
 *      this is the regression gate.
 *
 * Why C cannot be a pure grep: `workspace_clone` and
 * `workspace_rights_set` both mutate, and both deliberately write outside
 * the workspace (the app data dir and the policy store). Only a human
 * knows which is which, so the judgement is declared here explicitly with
 * its reason, instead of being re-derived on every run - or, worse,
 * being absent and the mutating verbs being taken at face value.
 *
 * Exit 0 = all three hold. Exit 1 = at least one does not.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const repo = process.argv[2] || path.resolve(__dirname, '..', '..');
const mainPath = path.join(repo, 'apps', 'desktop', 'src-tauri', 'src', 'main.rs');

if (!fs.existsSync(mainPath)) {
  console.error('workspace-write-guard-check: missing ' + mainPath);
  process.exit(2);
}
const src = fs.readFileSync(mainPath, 'utf8');
const lines = src.split(/\r?\n/);

/* ------------------------------------------------------------------ *
 * Declared classification. Keep the reason next to the name: this is
 * the judgement a grep cannot make, so it has to be reviewable.
 * ------------------------------------------------------------------ */

/* Changes the bound workspace. Must be guarded. */
const WORKSPACE_MUTATING = new Set([
  'write_file_ipc',
  'create_file_ipc',
  'create_dir_ipc',
  'delete_path_ipc',
  'rename_path_ipc',
  'pty_spawn', // a shell can rewrite the workspace at any moment
  // The chat entry point carries the `/rollback` arm, which restores the
  // previous content of the files the agent changed — a workspace write.
  // It goes through `guard_workspace_write` like the file view, which
  // also refuses while the agent is working in that chat. Declared here
  // because a function that calls the guard and is not in one of the two
  // sets is exactly the case this gate exists to catch.
  'send_message',
]);

/* Mutates, but not the workspace. Must NOT be guarded. */
const NOT_WORKSPACE_WRITES = new Set([
  // clones into the app data dir, never into a chat's bound workspace
  'workspace_clone',
  // publishes into the policy store (app data), not the workspace
  'workspace_rights_set',
  // Video Studio: writes the rendered file to a path the USER picked in
  // the OS save dialog. It never touches a chat's bound workspace, and
  // guarding it would refuse exactly the action the user asked for.
  // Classified here rather than left unclassified because an
  // unclassified writer is indistinguishable from a forgotten guard.
  'video_asset_export',
  // Writes the DEVICE KEY into the app data dir, next to the vault it
  // opens. It never touches a chat's bound workspace - there is no
  // workspace in the command at all - and guarding it would be
  // meaningless. Classified here rather than left unclassified because
  // an unclassified writer is indistinguishable from a forgotten guard.
  'vault_open_local',
]);

/* Mutating primitives - filesystem, workspace, or stored policy.
 * A command whose body contains one of these and is in neither list
 * above is unclassified and gets reported.
 *
 * `kill(` was in the first version of this list and matched `pty_kill`,
 * which was my category error, not a finding: terminating a process is
 * not a workspace mutation - it is the opposite direction. The checker's
 * scope is the workspace-write boundary; process control belongs to the
 * run-state boundary, and pulling it in here would have inflated both
 * declared sets with entries about a different concern. */
const MUTATION_PRIMITIVES = [
  'fs::write',
  'fs::remove_file',
  'fs::remove_dir',
  'remove_dir_all',
  'fs::create_dir',
  'fs::rename',
  'create_dir_all',
  'OpenOptions',
  '.publish(',
  'pty_spawn',
];

/* ------------------------------------------------------------------ *
 * Enumerate commands and slice each body.
 *
 * The body slice is brace-balanced, not a fixed window.
 *
 * The first version used `Math.min(lines.length, i + 140)` with a
 * first `^\}` terminator. Measured on this tree: 3 of 66 commands were
 * silently cut - `pty_spawn` (182 lines), `workspace_rights_set` (166)
 * and `send_message` (2518, i.e. 2378 lines invisible). `send_message`
 * is the egress boundary, so it is the last place where a blind spot
 * is acceptable.
 *
 * The replacement trusts brace counting, and that trust was checked
 * before being relied on: against the `^\}` terminator, naive counting
 * agrees on 66 of 66 commands with 0 disagreements (see MIN-49). The
 * counting is naive on purpose - it does not understand string
 * literals, so a `format!("{x}")` counts one brace in and one out and
 * nets to zero. A counter that tried to be clever about strings would
 * be a new source of false confidence.
 *
 * If balancing does not close inside MAX_BODY_LINES the command is
 * reported as UNANALYSABLE. A body this gate cannot read must never
 * read as a clean bill of health.
 * ------------------------------------------------------------------ */

const MAX_BODY_LINES = 4000; // send_message is 2518; headroom without unbounded reads

const commands = [];
let capHits = 0;
for (let i = 0; i < lines.length; i++) {
  if (!/^\s*#\[tauri::command\b/.test(lines[i])) continue;
  let name = null;
  for (let j = i + 1; j < Math.min(lines.length, i + 6); j++) {
    const m = /^\s*(?:pub\s+)?(?:async\s+)?fn\s+([a-z_0-9]+)\s*\(/.exec(lines[j]);
    if (m) { name = m[1]; break; }
  }
  if (!name) continue;

  let depth = 0;
  let opened = false;
  let body = '';
  let analysed = true;
  let len = 0;
  for (let k = i; k < Math.min(lines.length, i + MAX_BODY_LINES); k++) {
    body += lines[k] + '\n';
    len++;
    for (const ch of lines[k]) {
      if (ch === '{') { depth++; opened = true; }
      else if (ch === '}') { depth--; }
    }
    if (opened && depth <= 0) break;
    if (k === Math.min(lines.length, i + MAX_BODY_LINES) - 1) { analysed = false; capHits++; }
  }
  commands.push({ name, line: i + 1, body, analysed, len });
}

/* ------------------------------------------------------------------ *
 * Evaluate
 * ------------------------------------------------------------------ */

const findings = [];
const guarded = new Set();

for (const c of commands) {
  // E: a body this gate could not read is a finding, never a pass.
  //    Everything below reasons about `c.body`; if `body` is a prefix
  //    then every check below it is a check on a prefix, and reporting
  //    "0 findings" from a partial read is the false all-clear that
  //    this gate exists to prevent.
  if (!c.analysed) {
    findings.push({
      kind: 'UNANALYSABLE',
      cmd: c.name,
      line: c.line,
      msg: `body did not close within MAX_BODY_LINES (${MAX_BODY_LINES}); ` +
           `this gate saw a prefix only, so no conclusion below is valid`,
    });
    continue;
  }

  const hasGuard = /guard_workspace_write\(/.test(c.body);
  if (hasGuard) guarded.add(c.name);

  const primitive = MUTATION_PRIMITIVES.find((p) => c.body.includes(p));

  // A: a declared mutating command must be guarded
  if (WORKSPACE_MUTATING.has(c.name) && !hasGuard) {
    findings.push({
      kind: 'MISSING GUARD',
      cmd: c.name,
      line: c.line,
      msg: 'declared workspace-mutating, does not call guard_workspace_write',
    });
  }
  // B: nothing else may be guarded
  if (!WORKSPACE_MUTATING.has(c.name) && hasGuard) {
    findings.push({
      kind: 'GUARD ON NON-MUTATING',
      cmd: c.name,
      line: c.line,
      msg: 'calls guard_workspace_write but is not in WORKSPACE_MUTATING',
    });
  }
  // C: any mutating primitive must be classified
  if (primitive && !WORKSPACE_MUTATING.has(c.name) && !NOT_WORKSPACE_WRITES.has(c.name)) {
    findings.push({
      kind: 'UNCLASSIFIED',
      cmd: c.name,
      line: c.line,
      msg: `body contains \`${primitive}\` but is in neither WORKSPACE_MUTATING nor NOT_WORKSPACE_WRITES`,
    });
  }
  // D: the declared sets must describe commands that actually exist
  for (const [set, label] of [[WORKSPACE_MUTATING, 'WORKSPACE_MUTATING'], [NOT_WORKSPACE_WRITES, 'NOT_WORKSPACE_WRITES']]) {
    if (set.has(c.name)) continue;
  }
}

for (const [set, label] of [[WORKSPACE_MUTATING, 'WORKSPACE_MUTATING'], [NOT_WORKSPACE_WRITES, 'NOT_WORKSPACE_WRITES']]) {
  for (const n of set) {
    if (!commands.some((c) => c.name === n)) {
      findings.push({
        kind: 'STALE ENTRY',
        cmd: n,
        line: 0,
        msg: `${label} names "${n}", which is no longer a registered command - rename or remove it`,
      });
    }
  }
}

/* ------------------------------------------------------------------ *
 * Report
 * ------------------------------------------------------------------ */

console.log('workspace-write-guard-check');
console.log(`  repo                : ${repo}`);
console.log(`  commands            : ${commands.length}`);
const lens = commands.map((c) => c.len);
console.log(`  bodies read in full : ${commands.filter((c) => c.analysed).length} of ${commands.length}` +
            `   (longest ${Math.max(...lens)} lines, cap ${MAX_BODY_LINES})`);
console.log(`  declared mutating   : ${WORKSPACE_MUTATING.size}   (all calling the guard: ${[...WORKSPACE_MUTATING].filter((n) => guarded.has(n)).length})`);
console.log(`  guarded in code     : ${guarded.size}  -> ${[...guarded].sort().join(', ')}`);
console.log(`  mutate elsewhere    : ${[...NOT_WORKSPACE_WRITES].sort().join(', ')}`);
console.log('');

if (findings.length === 0) {
  console.log('FINDINGS: 0');
  console.log('  every declared workspace-mutating command is guarded, nothing else is,');
  console.log('  and every command with a mutating primitive is classified.');
  process.exit(0);
}

console.log(`FINDINGS: ${findings.length}`);
for (const f of findings) {
  console.log(`  [${f.kind}] ${f.cmd}${f.line ? ' (main.rs:' + f.line + ')' : ''}`);
  console.log(`      ${f.msg}`);
}
console.log('');
console.log('A new command that writes is only safe if someone put it in one of the');
console.log('two declared sets. That is the point: the classification is the gate.');
process.exit(1);