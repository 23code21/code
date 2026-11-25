// Self-test for the dead-IPC gate.
//
// Two failure directions, because an allowlist with only one direction is
// just a list:
//
//   1. a NEW dead IPC with no recorded decision must fail
//   2. a STALE allowlist entry (a command that now has a caller) must fail,
//      or the entry would silently keep reading as a reviewed decision
//
// Each case mutates a throwaway copy of the tree and asserts the gate's
// exit code. Nothing in the repository is written.
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = 'C:/SYSTEME/MYLO';
const SCRIPT = path.join(ROOT, 'docs', 'verification', 'ui-command-reachability.js');
const BASE_FILES = [
  'apps/desktop/src-tauri/src/main.rs',
  'apps/desktop/ui/ide.html',
  'crates/core/src/command_registry.rs',
];

// Resolve the UI module graph the same way the gate does, instead of
// hardcoding the list.
//
// This list was `ide.js` and `ide-engineering.js` for months, and the
// "baseline is clean" case was quietly reporting `ok: false` in the
// meantime: `ide.html` gained `milo-studios.js`, `milo-studios-launch.js`
// and `video-studio.js`, so in the throwaway tree their `video_*` calls
// were missing and those IPCs looked dead. The gate was right; the fixture
// was lying about the baseline.
//
// Hardcoding the list again would buy exactly one more quiet break, on the
// next file someone adds. So this walks the same edges the gate walks.
function resolveUiModules(htmlRel) {
  const out = new Set();
  const htmlAbs = path.join(ROOT, htmlRel);
  const html = fs.existsSync(htmlAbs) ? fs.readFileSync(htmlAbs, 'utf8') : '';
  const uiDir = path.dirname(htmlRel);

  // The HTML is not a module. Reading it for `from './x.js'` finds nothing,
  // which copies zero UI files and makes every IPC look dead — a fixture
  // error that reports itself as 80-odd gate failures.
  const queue = [...html.matchAll(/<script[^>]*src="([^"]+)"/g)]
    .map((m) => path.join(uiDir, m[1]).replace(/\\/g, '/'));

  while (queue.length) {
    const rel = queue.pop();
    if (out.has(rel)) continue;
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    out.add(rel);
    const src = fs.readFileSync(abs, 'utf8');
    for (const m of src.matchAll(/\bfrom\s+['"](\.\/[^'"]+\.js)['"]/g)) {
      queue.push(path.join(path.dirname(rel), m[1]).replace(/\\/g, '/'));
    }
  }
  return out;
}

const FILES = [...BASE_FILES, ...resolveUiModules('apps/desktop/ui/ide.html')];

// Named, not indexed. `FILES` is now built at runtime, so FILES[2] silently
// became a different file the moment the module graph grew — which is how
// this file ended up mutating `ide-engineering.js` instead of `ide.js` and
// still passing. A mutation aimed at the wrong file tests nothing.
const MAIN_RS = 'apps/desktop/src-tauri/src/main.rs';
const IDE_JS = 'apps/desktop/ui/ide.js';
const REGISTRY = 'crates/core/src/command_registry.rs';

const CASES = [
  {
    name: 'a new dead IPC appears with no recorded decision',
    expectFail: true,
    mutate: (files) => {
      files[MAIN_RS] +=
        '\n#[tauri::command]\nasync fn fresh_unreachable_probe() -> bool { true }\n';
      return files;
    },
  },
  {
    name: 'an allowlist entry goes stale because the command gained a caller',
    expectFail: true,
    mutate: (files) => {
      // `pty_list` has no UI caller today, which is why it is on the list.
      // Wire it and the entry must start failing: otherwise the list keeps
      // exempting a command it no longer describes.
      files[IDE_JS] += "\n// probe: void invoke('pty_list');\n";
      return files;
    },
  },
  {
    name: 'the tree as it stands passes',
    expectFail: false,
    mutate: (files) => files,
  },
  {
    // The one that matters most, because it is the failure nobody sees.
    //
    // If the slash-token scrape stops matching, the token set is EMPTY, and
    // an empty set is indistinguishable from "nothing is reachable through
    // the registry". The gate would keep printing a confident summary and a
    // dead-API list, just with the wrong reasons attached. That is exactly
    // what happened for a while after STUB_COMMANDS was deleted: nothing
    // crashed, the exit code stayed 0, and the conclusion was wrong.
    //
    // Strip the leading slash from the sentinel token so the scrape finds
    // nothing, and the gate must fail on its own evidence.
    name: 'a silently broken slash-table scrape is caught',
    expectFail: true,
    mutate: (files) => {
      if (!files[REGISTRY].includes('=> "/help"')) {
        throw new Error('fixture moved: the sentinel token is no longer here');
      }
      files[REGISTRY] = files[REGISTRY].replace('=> "/help"', '=> "help"');
      return files;
    },
  },
];

function buildTree(tmp, files) {
  const tree = fs.mkdtempSync(path.join(tmp, 't-'));
  for (const [rel, content] of Object.entries(files)) {
    const dst = path.join(tree, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.writeFileSync(dst, content);
  }
  const dstScript = path.join(tree, 'docs', 'verification', 'ui-command-reachability.js');
  fs.mkdirSync(path.dirname(dstScript), { recursive: true });
  fs.copyFileSync(SCRIPT, dstScript);
  return tree;
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'milo-reach-selftest-'));
let failures = 0;
try {
  const base = {};
  for (const rel of FILES) base[rel] = fs.readFileSync(path.join(ROOT, rel), 'utf8');

  for (const c of CASES) {
    const tree = buildTree(tmp, c.mutate({ ...base }));
    let code = 0;
    let out = '';
    try {
      out = execFileSync(process.execPath, [path.join(tree, 'docs', 'verification', 'ui-command-reachability.js')],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) {
      code = e.status === undefined ? -1 : e.status;
      out = (e.stdout || '') + (e.stderr || '');
    }
    const failed = code !== 0;
    const ok = failed === c.expectFail;
    if (!ok) failures++;
    const problemLines = out.split('\n').filter((l) => l.includes('"check":"ui:dead-api-decision"'));
    console.log(JSON.stringify({
      selftest: c.name,
      expectFail: c.expectFail,
      exitCode: code,
      ok,
      reportedProblems: problemLines.length,
    }));
    if (!ok) {
      // Print enough to tell "the gate did not fire" from "the tree was
      // not built correctly". A self-test that fails for setup reasons
      // teaches nobody anything.
      console.log('  --- gate output ---');
      for (const l of out.split('\n').slice(-12)) console.log('  ' + l);
    }
  }
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(JSON.stringify({ selftestSummary: true, cases: CASES.length, failures }));
process.exit(failures === 0 ? 0 : 1);