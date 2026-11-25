'use strict';

// env-allowlist-check.js — GATE.
//
//     Every subprocess environment allowlist keeps the Windows base set,
//     and every `env_clear()` site lives in a file with a registered
//     allowlist.
//
// WHY THIS EXISTS
//
// The project clears the environment for every child it spawns, then
// re-adds a closed allowlist. That is the right shape: an allowlist
// cannot be fooled by a new loader-hijack variable the way a blocklist
// can.
//
// The allowlists were written on POSIX and then copied. On Windows the
// same lists are wrong, because `env_clear()` also removes the variables
// Windows programs cannot start without:
//
//   * `SYSTEMROOT` / `WINDIR` / `SYSTEMDRIVE` — the CRT and most
//     Windows programs resolve the system directory through these.
//   * `COMSPEC` — where `cmd.exe` is; `.cmd`/`.bat` wrappers need it.
//   * `PATHEXT` — how `cmd` resolves an extensionless command name.
//   * `USERPROFILE` — the default home when `HOME` is unset, which is
//     the normal case on stock Windows. Git reads `.gitconfig` through
//     it; cargo finds its home through it; Chrome finds its profile.
//
// Measured consequence of the omission: a tool call through
// `tools::run_subprocess` cleared `USERPROFILE`, so `git` could not find
// the user's global config on Windows, and `cmd`/`powershell` calls ran
// without the system environment. `lsp.rs` and `mcp.rs` already kept the
// set — the lists had drifted because nothing checked them together.
//
// RULES
//   R1  every registered allowlist constant exists and parses
//   R2  it contains the Windows base set (case-insensitive)
//   R3  a file containing `env_clear()` contains at least one
//       registered allowlist constant
//   R4  a new allowlist-shaped constant (KEPT_ENV / ALLOWLIST /
//       PUSH_ENV / CLIENT_ENV) is registered in this file
//
// R4 is the anti-drift rule: adding a sixteenth spawn site with a fresh
// copy of the list fails until someone registers it, which is the moment
// they are told what the base set is.
//
// WHAT THIS DOES NOT PROVE (stated, not hidden)
//   R3 is file-level: it proves the file has a registered allowlist next to
//   its `env_clear()`, not that the specific spawn iterates that constant.
//   A file that grew a second `env_clear()` with a hand-written list would
//   still pass. Tightening that would need a rule per spawn site, and the
//   legitimate refactor where the loop moves into a helper
//   (`cloud_agents::apply_container_client_env`) would false-positive. The
//   false-positive is the worse error here, so the rule stops at the file.
//   R2 is the rule that actually protects the Windows behaviour, and it is
//   exact.
//
// Run: node docs/verification/env-allowlist-check.js [root]
// Exit: 0 clean, 1 violations, 2 the tree could not be read.

const fs = require('fs');
const path = require('path');
const { literalEnd } = require('./lib/rustsrc.js');

/// Blank out comments and string literals, preserving byte offsets.
///
/// Without this, R3 fires on prose: `threat_model.rs` discusses
/// `env_clear()` inside a `with_mitigation(...)` string and is not a
/// spawn site at all. A gate that reports prose as a spawn site is a gate
/// people learn to ignore, which is the failure mode this whole directory
/// exists to prevent.
function codeOnly(src) {
  const out = src.split('');
  const blank = (from, to) => {
    for (let k = from; k < to && k < out.length; k++) {
      if (out[k] !== '\n') out[k] = ' ';
    }
  };
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') {
      let j = i;
      while (j < src.length && src[j] !== '\n') j++;
      blank(i, j);
      i = j;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      // Rust block comments nest.
      let depth = 1;
      let j = i + 2;
      while (j < src.length && depth > 0) {
        if (src[j] === '/' && src[j + 1] === '*') { depth++; j += 2; }
        else if (src[j] === '*' && src[j + 1] === '/') { depth--; j += 2; }
        else j++;
      }
      blank(i, j);
      i = j;
      continue;
    }
    if (c === '"' || c === "'" || c === 'b' || c === 'r') {
      const end = literalEnd(src, i);
      if (end > i) {
        blank(i, end);
        i = end;
        continue;
      }
    }
    i++;
  }
  return out.join('');
}

const BASE = [
  'SYSTEMROOT',
  'WINDIR',
  'SYSTEMDRIVE',
  'COMSPEC',
  'PATHEXT',
  'USERPROFILE',
];

// The registry is the list of allowlists this gate knows about. Paths are
// relative to the repository root.
const REGISTRY = [
  ['crates/core/src/tools.rs', 'KEPT_ENV'],
  ['crates/core/src/worktree.rs', 'KEPT_ENV'],
  ['crates/core/src/real_pipeline.rs', 'CARGO_ENV_ALLOWLIST'],
  ['crates/core/src/browser_agent.rs', 'KEPT_ENV'],
  ['crates/core/src/fuzzing.rs', 'KEPT_ENV'],
  ['crates/core/src/hooks.rs', 'KEPT_ENV'],
  ['crates/core/src/issue_to_pr.rs', 'PUSH_ENV'],
  ['crates/core/src/deployment.rs', 'DEPLOY_ENV_ALLOWLIST'],
  ['crates/core/src/mcp_isolation.rs', 'MCP_KEPT_ENV'],
  ['crates/core/src/phase1_e2e_proof.rs', 'CARGO_ENV_ALLOWLIST'],
  ['crates/core/src/lsp.rs', 'LSP_KEPT_ENV'],
  ['crates/core/src/mcp.rs', 'MCP_SERVER_ENV_ALLOWLIST'],
  ['crates/core/src/microvm_orchestrator.rs', 'ALWAYS_KEPT_ENV'],
  ['crates/core/src/cloud_agents.rs', 'CONTAINER_CLIENT_ENV'],
  ['crates/core/src/env_engine.rs', 'PROBE_KEPT_ENV'],
  ['crates/core/src/voice.rs', 'VOICE_KEPT_ENV'],
];

// Allowlist-shaped names. Blocklists (`FORBIDDEN_ENV`, `DANGEROUS_ENV`,
// `STRIPPED_ENV`, `EXEC_BLOCKED_ENV`, …) deliberately do not match: they
// describe what is removed, so they must not be required to keep the base
// set.
const ALLOWLIST_NAME = /(KEPT_ENV|ENV_ALLOWLIST|PUSH_ENV|CLIENT_ENV)$/;

const SKIP_DIRS = new Set(['attic', 'target', 'node_modules', '.git']);

function walk(dir, out) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (e) {
    throw new Error(`cannot read ${dir}: ${e.message}`);
  }
  for (const e of entries) {
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) walk(path.join(dir, e.name), out);
    } else if (e.isFile() && e.name.endsWith('.rs')) {
      out.push(path.join(dir, e.name));
    }
  }
  return out;
}

function extractConst(src, name) {
  const re = new RegExp(
    `(?:pub\\s+)?const\\s+${name}\\s*:\\s*&\\[&str\\]\\s*=\\s*&\\[([\\s\\S]*?)\\]\\s*;`,
  );
  const m = re.exec(src);
  if (!m) return null;
  return [...m[1].matchAll(/"([^"]*)"/g)].map((x) => x[1]);
}

function discoverAllowlists(src) {
  const re = /(?:pub\s+)?const\s+([A-Z0-9_]+)\s*:\s*&\[&str\]\s*=\s*&\[/g;
  const names = [];
  let m;
  while ((m = re.exec(src)) !== null) {
    if (ALLOWLIST_NAME.test(m[1])) names.push(m[1]);
  }
  return names;
}

function main() {
  const argRoot = process.argv.slice(2).find((a) => !a.startsWith('-'));
  const root = argRoot ? path.resolve(argRoot) : path.join(__dirname, '..', '..');
  const coreSrc = path.join(root, 'crates', 'core', 'src');

  if (!fs.existsSync(coreSrc)) {
    console.error(`::error::env-allowlist-check: no sources at ${coreSrc}`);
    process.exit(2);
  }

  const violations = [];
  const registered = new Map(); // relative path -> Set(const names)
  for (const [rel, name] of REGISTRY) {
    if (!registered.has(rel)) registered.set(rel, new Set());
    registered.get(rel).add(name);
  }

  // R1/R2: every registered constant exists and keeps the base set.
  for (const [rel, name] of REGISTRY) {
    const abs = path.join(root, rel);
    let src;
    try {
      src = fs.readFileSync(abs, 'utf8');
    } catch (e) {
      violations.push({
        rule: 'R1',
        where: `${rel}::${name}`,
        detail: `registered allowlist cannot be read: ${e.message}`,
      });
      continue;
    }
    const entries = extractConst(src, name);
    if (entries === null) {
      violations.push({
        rule: 'R1',
        where: `${rel}::${name}`,
        detail: 'registered allowlist constant was not found or did not parse',
      });
      continue;
    }
    const upper = new Set(entries.map((e) => e.toUpperCase()));
    const missing = BASE.filter((b) => !upper.has(b));
    if (missing.length) {
      violations.push({
        rule: 'R2',
        where: `${rel}::${name}`,
        detail: `missing Windows base variable(s): ${missing.join(', ')}`,
      });
    }
  }

  // R3/R4: every env_clear() site has a registered allowlist, and every
  // allowlist-shaped constant is registered.
  for (const abs of walk(coreSrc, [])) {
    const rel = path.relative(root, abs).replace(/\\/g, '/');
    const src = fs.readFileSync(abs, 'utf8');
    const code = codeOnly(src);
    const registeredHere = registered.get(rel) || new Set();

    for (const name of discoverAllowlists(code)) {
      if (!registeredHere.has(name)) {
        violations.push({
          rule: 'R4',
          where: `${rel}::${name}`,
          detail:
            'allowlist-shaped environment constant is not registered in ' +
            'docs/verification/env-allowlist-check.js',
        });
      }
    }

    if (code.includes('env_clear()') && registeredHere.size === 0) {
      violations.push({
        rule: 'R3',
        where: rel,
        detail:
          'file calls env_clear() but has no registered allowlist; the child ' +
          'environment must be rebuilt from a checked allowlist',
      });
    }
  }

  violations.sort((a, b) => (a.where < b.where ? -1 : a.where > b.where ? 1 : 0));
  console.log(
    JSON.stringify({
      check: 'env:allowlist-covers-windows-base',
      sites: REGISTRY.length,
      base: BASE,
      violations: violations.length,
      ok: violations.length === 0,
    }),
  );

  for (const v of violations) {
    console.error(`[${v.rule}] ${v.where}\n  ${v.detail}`);
  }
  process.exit(violations.length ? 1 : 0);
}

if (require.main === module) main();

module.exports = { BASE, REGISTRY };
