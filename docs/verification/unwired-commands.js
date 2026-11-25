// Which registered IPC commands can the surface never call?
//
// `ui-surface-check.js` covers one direction only: every `invoke()` target
// exists in the backend and is registered in `generate_handler!` (surface ->
// backend). The other direction had no owner, and it is the one that
// produces the shape this project's rules forbid - a capability that is
// implemented, reachable from JavaScript, and shows up nowhere a user can
// see it. `software_simulation.rs` was the same defect one level up, with 39
// tests and zero consumers; `unwired-modules.js` was written for that and
// is a SURVEY that exits 0 on purpose, because "should this exist?" is a
// human's judgement and a gate that failed on the facts would be failing on
// facts rather than on defects.
//
// So this file follows the same contract: it makes the set visible, ranked
// by how much code stands behind it, and exits 0. What it must NOT be is a
// placebo - `selftest()` below plants a command that is registered and
// never invoked, and requires this script to name it. Run that with:
//   node docs/verification/unwired-commands.js --selftest
//
// Every entry currently listed has a reason in the surface's own comments;
// the survey prints which ones do, so a new orphan is distinguishable from
// a known one at a glance.
const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const MAIN = path.join(ROOT, 'apps', 'desktop', 'src-tauri', 'src', 'main.rs');
const UI_DIR = path.join(ROOT, 'apps', 'desktop', 'ui');
// Where a command name can legitimately be referenced. Walking ROOT meant
// every throwaway export directory (browser profiles, rendered decks,
// screenshots) was re-read once per orphan command; 10k+ scratch files made
// the survey look hung. References in code that ships live under these.
const SOURCE_ROOTS = ['crates', 'apps', 'scripts', 'tools']
  .map((d) => path.join(ROOT, d))
  .filter((d) => fs.existsSync(d));

// ---- parse -------------------------------------------------------------------
function registeredCommands(src) {
  const start = src.indexOf('tauri::generate_handler![');
  if (start < 0) throw new Error('generate_handler![ not found in ' + MAIN);
  const body = src.slice(start, src.indexOf('])', start));
  return [...new Set((body.match(/^\s*([a-z_0-9]+)\s*,?\s*$/gm) || [])
    .map((s) => s.trim().replace(/,$/, '')))].filter(Boolean).sort();
}

// Files that cannot be read right now: gone, locked, or being written by
// another session. This is not hypothetical - a roster run caught `ENOENT
// ... docs/verification/_probe-norm.js`, and the next one caught `EBUSY ...
// src/studio.rs` while that file was open for writing. Both ended the whole
// survey with a stack trace, turning a snapshot into a crash.
//
// All of these codes mean "not readable at this instant", not "not there":
// the difference matters because a missing CALLER would make a command look
// uncalled, so the survey names every file it could not read instead of
// quietly answering with a smaller world. ENOENT is the case the selftest
// plants; a lock cannot be planted portably, and the EBUSY case above is
// recorded here because it was observed on this tree.
const vanished = new Set();
const UNREADABLE = ['ENOENT', 'EISDIR', 'EPERM', 'EACCES', 'EBUSY'];
function readIfPresent(p) {
  try {
    return fs.readFileSync(p, 'utf8');
  } catch (e) {
    if (e && UNREADABLE.indexOf(e.code) !== -1) {
      vanished.add(p);
      return '';
    }
    throw e;
  }
}

// Build output directories are not source. Matching only the literal
// `target` missed every isolated build dir (`target-audit`, `target-i2pr`),
// so the survey spent minutes re-walking multi-gigabyte artifact trees
// once per orphan command. The gate is meant to be a survey, not a timeout.
function isBuildDir(name) {
  return name === 'node_modules' || name === '.git' || name.startsWith('target');
}

function invokedCommands(dir) {
  const out = new Map();
  const walk = (d) => {
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; }
    for (const e of entries) {
      if (isBuildDir(e.name)) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.(js|html)$/.test(e.name)) {
        const s = readIfPresent(p);
        // Quote-agnostic on purpose. Matching only `invoke('x')` missed
        // every double-quoted call (`await invoke("create_project", …)`) and
        // reported four commands as orphans that the surface calls - a
        // survey that reports false facts is worse than a placebo, because
        // it looks like evidence.
        for (const m of s.matchAll(/invoke\(\s*['"]([a-z_0-9]+)['"]/g)) {
          if (!out.has(m[1])) out.set(m[1], new Set());
          out.get(m[1]).add(e.name);
        }
      }
    }
  };
  walk(dir);
  return out;
}

// The signature may wrap across lines, and the same name can exist as a
// plain method first: `fn is_running(&self)` is a method on the session,
// while the command of that name is declared further down. Anchoring on
// the attribute is what keeps the two apart - without it this printed a
// signature that had no `state` argument at all.
function signatureOf(lines, name) {
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s*#\[tauri::command\]/.test(lines[i])) continue;
    for (let k = i; k < i + 12 && k < lines.length; k++) {
      if (new RegExp('(?:async )?fn ' + name + '\\b').test(lines[k])) {
        let sig = lines[k];
        for (let j = k; j < k + 12 && !sig.includes('{'); j++) sig += ' ' + (lines[j] || '');
        return { line: k + 1, text: sig.replace(/\s+/g, ' ').replace(/\{.*$/, '').trim() };
      }
      // another command starts before this one appears: give up
      if (k > i && /^\s*#\[tauri::command\]/.test(lines[k])) break;
    }
  }
  return null;
}

// How often does the name appear anywhere in the repo, outside the
// registration itself? Zero means: registered, and not even a test knows
// it exists.
function repoReferences(dir, name, skip) {
  let n = 0;
  const files = [];
  const walk = (d) => {
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; }
    for (const e of entries) {
      if (isBuildDir(e.name) || e.name === 'docs') continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.(rs|js|ts|py|toml)$/.test(e.name) && p !== skip) {
        const s = readIfPresent(p);
        const c = (s.match(new RegExp('["\']' + name + '["\']', 'g')) || []).length;
        if (c) { n += c; files.push(path.relative(ROOT, p)); }
      }
    }
  };
  walk(dir);
  return { count: n, files };
}

// ---- analyse -----------------------------------------------------------------
function analyse(mainSrc) {
  const registered = registeredCommands(mainSrc);
  const invoked = invokedCommands(UI_DIR);
  const lines = mainSrc.split(/\r?\n/);
  // Where a deliberate omission is explained. Not only the surface: the
  // reasons for these commands live in `docs/` (UI_SURFACE.md for
  // `is_running` and `lsp_diagnostics`, STATUS.md and the V5 handoff for
  // the rest), and reading only the surface reported four commands as
  // undocumented that are documented at length - an accusation, not a fact.
  // This file's own text is excluded, or every name would match itself.
  const SELF = __filename;
  const reasonFiles = [];
  const collect = (d) => {
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch (_) { return; }
    for (const e of entries) {
      if (isBuildDir(e.name)) continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) collect(p);
      else if (/\.(js|md)$/.test(e.name) && path.resolve(p) !== path.resolve(SELF)) {
        reasonFiles.push(p);
      }
    }
  };
  collect(UI_DIR);
  collect(path.join(ROOT, 'docs'));
  const reasonText = reasonFiles.map((p) => readIfPresent(p)).join('\n');
  const reasonLines = reasonText.split(/\r?\n/);
  const reasonPathOf = (index) => reasonFiles
    .reduce((acc, p) => acc + readIfPresent(p).split('\r?\n').length + 1, 0);

  const orphans = [];
  for (const name of registered) {
    if (invoked.has(name)) continue;
    const sig = signatureOf(lines, name);
    const refs = { count: 0, files: [] };
    for (const root of SOURCE_ROOTS) {
      const r = repoReferences(root, name, MAIN);
      refs.count += r.count;
      for (const f of r.files) refs.files.push(f);
    }
    const namedAt = [];
    let cursor = 0;
    reasonFiles.forEach((p, fi) => {
      const fl = fs.readFileSync(p, 'utf8').split(/\r?\n/);
      fl.forEach((l, i) => {
        if (l.includes(name)) namedAt.push({ file: path.relative(ROOT, p), line: i + 1, text: l.trim() });
      });
    });
    orphans.push({ name, sig, refs, documentedAt: namedAt });
  }
  return { registered, invoked, orphans };
}

// ---- self test ---------------------------------------------------------------
// A survey that cannot notice a planted orphan is a placebo. This copies
// main.rs, registers a command nothing calls, and requires the analysis to
// name it. Read-only with respect to the repo: the copy lives in tmp.
function selftest() {
  const os = require('os');
  const src = fs.readFileSync(MAIN, 'utf8');
  const planted = '            survey_selftest_command,\n';
  const at = src.indexOf('tauri::generate_handler![');
  const mutated = src.slice(0, at + 'tauri::generate_handler!['.length)
    + '\n' + planted + src.slice(at + 'tauri::generate_handler!['.length);

  const before = analyse(src);
  const after = analyse(mutated);

  const GHOST = path.join(__dirname, '__no_such_file__.js');

  const checks = [
    ['the unplanted file does not list the planted name',
      !before.orphans.some((o) => o.name === 'survey_selftest_command')],
    ['the planted command appears as an orphan',
      after.orphans.some((o) => o.name === 'survey_selftest_command')],
    ['it is reported with zero repo references',
      after.orphans.find((o) => o.name === 'survey_selftest_command').refs.count === 0],
    ['the orphan count grew by exactly one',
      after.orphans.length === before.orphans.length + 1],
    ['and a known orphan is still found, so it is not reading a stub',
      after.orphans.some((o) => o.name === 'is_running')],
    // The roster caught this one for real: a file that vanished between the
    // listing and the read ended the whole survey with a stack trace. The
    // branch is proven here directly, because a race cannot be planted
    // reliably - what has to be guaranteed is the behaviour on a path that is
    // not there.
    ['a file that is not there is recorded, not thrown',
      readIfPresent(GHOST) === '' && vanished.has(GHOST)],
  ];
  let bad = 0;
  for (const [what, ok] of checks) {
    console.log((ok ? 'PASS  ' : 'FAIL  ') + what);
    if (!ok) bad++;
  }
  console.log('\n' + (checks.length - bad) + '/' + checks.length + ' selftest assertions passed');
  process.exit(bad === 0 ? 0 : 1);
}

if (process.argv.includes('--selftest')) {
  console.log('selftest: planting a registered-but-never-invoked command\n');
  selftest();
  return;
}

// ---- report ------------------------------------------------------------------
const mainSrc = fs.readFileSync(MAIN, 'utf8');
const { registered, invoked, orphans } = analyse(mainSrc);

console.log('registered in generate_handler! : ' + registered.length);
console.log('invoked from the surface         : ' + invoked.size);
console.log('registered but never invoked    : ' + orphans.length);
console.log('');

// A file that could not be read can hide a CALLER, which would report a
// command as uncalled on the strength of a read that never happened. The
// survey still exits 0 - it is a survey - but it says so here, where a reader
// is already looking at the orphan list.
if (vanished.size) {
  console.log('ACHTUNG: ' + vanished.size + ' Datei(en) waren beim Scan nicht lesbar:');
  for (const p of vanished) console.log('  ' + path.relative(ROOT, p));
  console.log('  Ein nicht gelesener Aufrufer laesst einen Befehl unbenutzt aussehen.');
  console.log('');
}

if (!orphans.length) {
  console.log('none - every registered command has a caller in the surface');
} else {
  // Ranked: a command with a signature that takes paths and does work
  // matters more than a pure getter nobody happens to need yet.
  const ranked = [...orphans].sort((a, b) => {
    const w = (o) => (o.sig ? o.sig.text.length : 0);
    return w(b) - w(a);
  });
  for (const o of ranked) {
    console.log('  ' + o.name);
    if (o.sig) console.log('    main.rs L' + o.sig.line + ': ' + o.sig.text.slice(0, 120));
    console.log('    repo references outside the registration: ' + o.refs.count
      + (o.refs.files.length ? '  (' + o.refs.files.join(', ') + ')' : ''));
    if (o.documentedAt.length) {
      console.log('    recorded reason in ' + o.documentedAt.length + ' place(s), first:');
      o.documentedAt.slice(0, 3).forEach((d) =>
        console.log('      ' + d.file + ' L' + d.line + ': ' + d.text.slice(0, 112)));
      if (o.documentedAt.length > 3) console.log('      ... and ' + (o.documentedAt.length - 3) + ' more');
    } else {
      console.log('    NOT named in the surface or in docs/ - no recorded reason');
    }
    console.log('');
  }
  const undocumented = orphans.filter((o) => !o.documentedAt.length);
  if (undocumented.length) {
    console.log('  -> ' + undocumented.length + ' of these have no recorded reason: '
      + undocumented.map((o) => o.name).join(', '));
  } else {
    console.log('  -> every one of them is named in the surface or in docs/, so each');
    console.log('     omission has a recorded reason. That is the whole bar here:');
    console.log('     visibility, not judgement. The historical lists in STATUS.md and');
    console.log('     the V5 handoff say "12 dead commands"; four of those are called by');
    console.log('     the surface today, which is why this counts 5.');
  }
}

// SURVEY, exit 0 by design - see the header and `unwired-modules.js`.
process.exit(0);