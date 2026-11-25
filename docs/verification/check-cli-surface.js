// ============================================================================
// CLI command-surface gate — the terminal's view of the canonical registry.
//
// WHY THIS FILE EXISTS
// --------------------
// Two surfaces answer the same two questions in this product: the
// desktop's command palette and the terminal (`milo commands`, and the
// help `milo --help` appends). `crates/core/src/command_registry.rs` is
// the single source of truth for both. The desktop's side is covered by
// `command-registry-check.js` and `command-surface-contract-check.js`.
// This file covers the TERMINAL's side, and it is the only gate that
// EXECUTES the CLI's renderer instead of reading it.
//
// TWO HALVES, ONE TABLE
// ---------------------
//   * A static half reads the sources. The CLI renderer
//     (`crates/cli/src/registry.rs`) must hold no command name, no
//     section order and no refusal sentence of its own; `main.rs` must
//     attach `milo_cli::help_listing()` to the clap command and route
//     `Sub::Commands` through `milo_cli::cmd_commands`.
//
//   * A behavioural half COMPILES the real `crates/cli/src/registry.rs`
//     against the real `crates/core/src/command_registry.rs` — both via
//     `#[path]`, verbatim, no copies — with `rustc`, RUNS the result,
//     and compares the bytes with the rows this file reconstructed from
//     the Rust SOURCE. Same table, two directions: the JavaScript reads
//     the source, the harness executes the code. A renderer that grew a
//     command of its own, dropped one, reordered the sections or
//     shortened a reason cannot satisfy both.
//
// WHY NOT CARGO
// -------------
// The build lock belongs to other sessions and this machine is memory
// limited (see `docs/verification/build-registry-wire-harness.js` for the
// same reasoning). `rustc --edition 2021` against the rlibs already in a
// dependency lane compiles the two modules that matter in about two
// seconds and needs no lock. The rlib hashes change whenever the
// workspace is rebuilt, so the command is assembled here, not copied.
//
// WHAT IS PROVEN, AND WHAT IS NOT
// -------------------------------
// Proven here:
//   * the listing `milo commands` prints IS the registry: same commands,
//     same order, same sections, same availability words, same reasons,
//     same wire JSON (`--json`).
//   * the CLI keeps no second list of command names (static scan of every
//     `.rs` under `crates/cli/src`).
//   * `milo --help` is handed the registry listing through
//     `after_help`/`after_long_help` (static wiring check).
//
// NOT proven here:
//   * clap's own rendering of `--help`. The registry owns the
//     `after_help` PAYLOAD; how clap lays out the frame around it is
//     clap's business and needs the binary.
//   * `main.rs` compiled. The gate never builds it; `cargo` does, and
//     the wiring it checks is textual. A change that compiles but does
//     something else at runtime is outside this gate's reach.
//   * the unknown-subcommand behaviour. `milo voicee` is clap's
//     `InvalidSubcommand` path; `crates/cli/tests/cli_smoke.rs` pins its
//     exit code, and this gate does not duplicate that.
//
// Run from anywhere:  node docs/verification/check-cli-surface.js
// Another tree:       node docs/verification/check-cli-surface.js --tree <dir>
// Self-test:          node docs/verification/check-cli-surface-selftest.js
//
// Exit codes of THIS script:
//   0  every check passed
//   1  at least one check failed (or the inputs/harness were missing)
//   2  called with an argument it does not know
// ============================================================================

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

const {
  matchArms, balancedBlock, stripComments, bodyAfter,
} = require('./command-registry-check.js');

const ROOT = path.join(__dirname, '..', '..');

const PATHS = {
  registry: path.join('crates', 'core', 'src', 'command_registry.rs'),
  renderer: path.join('crates', 'cli', 'src', 'registry.rs'),
  cliMain: path.join('crates', 'cli', 'src', 'main.rs'),
};

// The harness this gate compiles. It names the two Rust modules with
// `#[path]` attributes relative to itself; when a throwaway tree is
// evaluated those two attributes are rewritten to point into that tree,
// so the files compiled are the tree's own files.
const HARNESS = path.join('docs', 'verification', 'cli-surface-harness-main.rs');

// The crates the harness links against (`registry.rs` needs `anyhow`,
// both modules need `serde`, the harness serialises with `serde_json`).
const CRATES = ['anyhow', 'serde', 'serde_json'];

// Where prebuilt rlibs live. The first lane that has every crate wins.
const DEP_DIRS = [
  path.join('target-verify', 'debug', 'deps'),
  path.join('target-i2pr', 'debug', 'deps'),
  path.join('target', 'debug', 'deps'),
];

// How many generations of rlibs to try within one lane.
const RANKS = 4;

// ---------------------------------------------------------------------------
// The registry, read out of the source
// ---------------------------------------------------------------------------

/**
 * The rows `command_registry::entries()` returns, reconstructed from the
 * Rust source — plus the section order the listing must follow.
 *
 * Mirrors the backend's own structures: `SPECS` (order!), `bare()`,
 * `section()`, `status()`, `Section::label()` and `Section::rank()`.
 * A second table in this file would be a second truth; there is none.
 */
function parseRows(rawSrc) {
  const src = stripComments(rawSrc);

  // `bare()` — the command's name without the slash.
  const bare = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn bare')) || []) {
    if (a.kind !== 'variant') continue;
    const hit = /"([^"]+)"/.exec(a.value || '');
    if (hit) bare.set(a.name, hit[1]);
  }
  if (bare.size === 0) return { error: 'bare() could not be parsed' };

  // `SPECS` — the prose table, in the order `entries()` yields rows.
  const specsAt = src.indexOf('pub const SPECS');
  if (specsAt === -1) return { error: 'SPECS table not found' };
  const arrAnchor = src.indexOf('= &[', specsAt);
  if (arrAnchor === -1) return { error: 'SPECS assignment not found' };
  const arrStart = src.indexOf('[', arrAnchor);
  const specsBlock = balancedBlock(src, arrStart, '[', ']');
  if (!specsBlock) return { error: 'SPECS block unbalanced' };
  const specs = [];
  const entryRe = /CommandSpec\s*\{([\s\S]*?)\}/g;
  let m;
  while ((m = entryRe.exec(specsBlock)) !== null) {
    const body = m[1];
    const id = /id:\s*CommandId::([A-Za-z0-9]+)/.exec(body);
    if (!id) continue;
    const str = (re) => {
      const hit = re.exec(body);
      return hit ? hit[1] : '';
    };
    specs.push({
      id: id[1],
      args: str(/args:\s*"((?:[^"\\]|\\.)*)"/),
      help: str(/help:\s*"((?:[^"\\]|\\.)*)"/),
      label: str(/label:\s*"((?:[^"\\]|\\.)*)"/),
    });
  }
  if (specs.length === 0) return { error: 'SPECS yielded no entries' };

  // `section()` — which section each command is bucketed into.
  const sectionOf = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn section')) || []) {
    if (a.kind !== 'variant') continue;
    const hit = /Section::([A-Za-z]+)/.exec(a.value || '');
    if (hit) sectionOf.set(a.name, hit[1]);
  }

  // `Section::label()` and `Section::rank()` — the heading text and the
  // position the wire form ships as `sectionOrder`.
  const labelOf = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn label')) || []) {
    if (a.kind !== 'variant') continue;
    const hit = /"([^"]+)"/.exec(a.value || '');
    if (hit) labelOf.set(a.name, hit[1]);
  }
  const rankOf = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn rank')) || []) {
    if (a.kind !== 'variant') continue;
    const hit = /^(\d+)$/.exec((a.value || '').trim());
    if (hit) rankOf.set(a.name, Number(hit[1]));
  }

  // `Section::ORDER` — the canonical section sequence.
  //
  // The `= &[` anchor matters: `indexOf('[')` finds the `[` of the type
  // `&[Self]`, and the resulting "order" is a one-element list that
  // makes every section look unknown.
  const orderVariants = [];
  const orderAnchor = src.indexOf('= &[', src.indexOf('pub const ORDER'));
  if (orderAnchor !== -1) {
    const orderBlock = balancedBlock(src, src.indexOf('[', orderAnchor), '[', ']');
    if (orderBlock) {
      for (const hit of orderBlock.matchAll(/Self::([A-Za-z]+)/g)) orderVariants.push(hit[1]);
    }
  }
  const order = orderVariants.map((v) => labelOf.get(v) || v);

  // `status()` — availability and the refusal sentence. String literals
  // may continue over lines with a trailing backslash; the continuation
  // is joined before unescaping, exactly as the desktop contract check
  // does it, so both gates reconstruct the same sentence.
  const live = new Set();
  const reasonOf = new Map();
  for (const a of matchArms(bodyAfter(src, 'pub const fn status')) || []) {
    if (a.kind !== 'variant') continue;
    if (/CommandStatus::Available/.test(a.value || '')) {
      live.add(a.name);
    } else if (/CommandStatus::Unavailable/.test(a.value || '')) {
      const hit = /reason:\s*"((?:[^"\\]|\\.)*)"/.exec(a.value || '');
      if (hit) {
        const text = hit[1].replace(/\\\s*/g, '').replace(/\\"/g, '"').replace(/\\\\/g, '\\');
        reasonOf.set(a.name, text);
      }
    }
  }

  // The rows, in `SPECS` order — the order `entries()` yields.
  const rows = [];
  for (const spec of specs) {
    const name = bare.get(spec.id);
    if (name === undefined) continue;
    const sectionVariant = sectionOf.get(spec.id) || '';
    const ok = live.has(spec.id);
    const row = {
      id: spec.id,
      bare: name,
      name: '/' + name,
      args: spec.args,
      help: spec.help,
      label: spec.label,
      section: labelOf.get(sectionVariant) || '',
      // `needs_arg` is `requires_argument()` in the registry: true when
      // the template contains a `<` anywhere (an optional `[n]` does
      // NOT set it — a button must run on the default instead of
      // opening a composer for an argument nobody has to supply).
      needsArg: spec.args.indexOf('<') !== -1,
      ok,
    };
    row.sectionOrder = order.indexOf(row.section);
    if (!ok) row.reason = reasonOf.get(spec.id) || '';
    rows.push(row);
  }
  if (rows.length !== specs.length) {
    return { error: (specs.length - rows.length) + ' SPECS entries have no bare name' };
  }
  return { rows, order, src };
}

// ---------------------------------------------------------------------------
// The listing the renderer prints, parsed back
// ---------------------------------------------------------------------------

/**
 * Split the human listing into its header, its command blocks (each with
 * the reason line that follows it, when there is one) and its headings.
 *
 * A command line is `  /name args…  <available|unavailable>  help`; the
 * separator between the fields is two or more spaces, which is what the
 * renderer's own padding produces. A reason line is indented six spaces
 * and starts with `reason: ` — that shape is pinned by `reason_line()`
 * in the renderer, which is a `format!` string literal: a formatter
 * cannot reindent it, because the spaces are data.
 */
function parseListing(text) {
  const lines = text.split(/\r?\n/);
  const header = lines.length > 0 ? lines[0] : '';
  const blocks = [];
  const groups = [];
  const notes = [];
  const unparsed = [];
  let current = null;
  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === '') continue;
    const hit = /^ {2}(\/[^\s]+)(?: (.*?))?\s{2,}(available|unavailable)\s{2,}(.*)$/.exec(line);
    if (hit) {
      const block = {
        name: hit[1],
        args: hit[2] === undefined ? '' : hit[2],
        status: hit[3],
        help: hit[4],
      };
      const next = lines[i + 1];
      const why = next === undefined ? null : /^ {6}reason: (.*)$/.exec(next);
      if (why) {
        block.reason = why[1];
        i++;
      }
      blocks.push(block);
      if (current) current.names.push(block.name);
      continue;
    }
    if (/^ {2}\(.*\)$/.test(line)) {
      // The flat fallback's own note, or any future parenthesised one.
      notes.push(line.trim());
      continue;
    }
    if (!line.startsWith(' ') && line.endsWith(':')) {
      current = { label: line.slice(0, -1), names: [] };
      groups.push(current);
      continue;
    }
    unparsed.push(line);
  }
  return { header, blocks, groups, notes, unparsed };
}

// ---------------------------------------------------------------------------
// Building and running the harness
// ---------------------------------------------------------------------------

function esc(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

let laneCache = null;

/// The first dependency lane that holds every crate the harness links.
function resolveLane() {
  if (laneCache) return laneCache;
  for (const depDir of DEP_DIRS) {
    const externs = {};
    let complete = true;
    for (const crateName of CRATES) {
      const list = rlibCandidates(depDir, crateName);
      if (list.length === 0) { complete = false; break; }
      externs[crateName] = list[0];
    }
    if (complete) { laneCache = { depDir, externs }; return laneCache; }
  }
  return null;
}

function rlibCandidates(depDir, crateName) {
  const dir = path.join(ROOT, depDir);
  if (!fs.existsSync(dir)) return [];
  const prefix = 'lib' + crateName + '-';
  return fs
    .readdirSync(dir)
    .filter((f) => f.startsWith(prefix) && f.endsWith('.rlib'))
    .map((f) => {
      const full = path.join(dir, f);
      return { full, mtime: fs.statSync(full).mtimeMs };
    })
    .sort((a, b) => b.mtime - a.mtime)
    .map((c) => c.full);
}

// Built binaries, keyed by the hash of everything that went into them.
// Two evaluations with the same Rust sources share one `rustc` run —
// the selftest mutates `main.rs` in several cases, and `main.rs` is not
// an input to this harness at all.
const buildCache = new Map();

/**
 * Compile the harness against the tree's own two Rust modules.
 *
 * The harness in the repository points at its modules with `#[path]`
 * attributes relative to itself. To compile ANOTHER tree's files those
 * two attributes are rewritten to absolute paths into that tree; the
 * rest of the harness is byte-identical to the one in the repository,
 * because a gate that edited its own harness could edit away the very
 * property it claims to check.
 */
function buildHarness(tree, lane, quiet) {
  const harnessPath = path.join(ROOT, HARNESS);
  let src = fs.readFileSync(harnessPath, 'utf8');
  for (const rel of [PATHS.registry, PATHS.renderer]) {
    const pattern = rel.split(path.sep).map(esc).join('[\\\\/]');
    const re = new RegExp('#\\[path = "[^"]*' + pattern + '"\\]');
    const abs = path.join(tree, rel).split(path.sep).join('/');
    const next = src.replace(re, '#[path = "' + abs + '"]');
    if (next === src) {
      return { ok: false, error: 'the harness no longer names ' + rel + ' with a #[path] attribute' };
    }
    src = next;
  }

  const hash = crypto.createHash('sha1')
    .update(src).update('\0')
    .update(fs.readFileSync(path.join(tree, PATHS.registry))).update('\0')
    .update(fs.readFileSync(path.join(tree, PATHS.renderer))).update('\0')
    .update(lane.depDir)
    .digest('hex').slice(0, 20);
  const outDir = path.join(os.tmpdir(), 'opencode');
  fs.mkdirSync(outDir, { recursive: true });
  const exe = path.join(outDir, 'cli-surface-harness-' + hash + '.exe');
  if (buildCache.has(exe) || fs.existsSync(exe)) {
    buildCache.set(exe, true);
    return { ok: true, exe, cached: true };
  }

  const srcPath = path.join(outDir, 'cli-surface-harness-' + hash + '.rs');
  fs.writeFileSync(srcPath, src);
  const args = ['--edition', '2021', srcPath];
  for (const name of CRATES) {
    args.push('--extern', name + '=' + path.relative(ROOT, lane.externs[name]));
  }
  args.push('-L', 'dependency=' + lane.depDir);
  args.push('-o', exe);
  if (!quiet) console.log('rustc ' + args.join(' '));
  const result = spawnSync('rustc', args, { cwd: ROOT, encoding: 'utf8' });
  if (result.status !== 0) {
    const tail = String(result.stderr || '').split(/\r?\n/).slice(0, 15).join('\n');
    return { ok: false, error: 'rustc exit ' + result.status + '\n' + tail };
  }
  buildCache.set(exe, true);
  return { ok: true, exe, cached: false };
}

// ---------------------------------------------------------------------------
// Static helpers over the CLI's sources
// ---------------------------------------------------------------------------

function rsFilesUnder(dir) {
  if (!fs.existsSync(dir)) return [];
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...rsFilesUnder(full));
    else if (entry.name.endsWith('.rs')) out.push(full);
  }
  return out;
}

function lineOf(text, index) {
  return text.slice(0, index).split('\n').length;
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

// Every check that needs the harness binary. Declared up front so a
// build failure cannot make them VANISH from the report: the count stays
// stable, and a check that could not run is recorded as failed rather
// than silently missing. A shorter report with no new failure is the
// most dangerous output a gate can produce.
const BEHAVIOUR_CHECKS = [
  'behaviour:harness-ran',
  'behaviour:header-counts-the-registry',
  'behaviour:every-listing-line-parses',
  'behaviour:one-line-per-command',
  'behaviour:no-invented-command',
  'behaviour:the-line-matches-its-row',
  'behaviour:sections-in-the-registry-order',
  'behaviour:stub-reason-is-verbatim',
  'behaviour:live-command-has-no-reason',
  'behaviour:json-is-the-registry-wire-form',
];

function evaluate(tree, opts) {
  const quiet = !!(opts && opts.quiet);
  const read = (rel) => fs.readFileSync(path.join(tree, rel), 'utf8');
  const raw = {
    registry: read(PATHS.registry),
    renderer: read(PATHS.renderer),
    cliMain: read(PATHS.cliMain),
  };

  const results = [];
  const check = (name, ok, detail) => {
    results.push({ check: name, ok: !!ok, detail: detail === undefined ? null : detail });
    return !!ok;
  };

  const parsed = parseRows(raw.registry);
  if (parsed.error) {
    check('registry:parses', false, parsed.error);
    return results;
  }
  const rows = parsed.rows;

  // -- static half: the CLI keeps no facts of its own --------------------
  const rendererCode = stripComments(raw.renderer);
  const named = rows
    .filter((r) => rendererCode.includes('/' + r.bare))
    .map((r) => r.name);
  check('cli:renderer-holds-no-command-name', named.length === 0, named);

  // Every `.rs` under `crates/cli/src`, comments included: a `"/voice"`
  // literal anywhere in the CLI crate is a second list, free to drift
  // and invisible until somebody edits the registry and forgets it.
  const bares = rows.map((r) => r.bare).filter((b) => b.length > 0);
  const literalRe = new RegExp('"/(' + bares.map(esc).join('|') + ')"', 'g');
  const literals = [];
  for (const file of rsFilesUnder(path.join(tree, 'crates', 'cli', 'src'))) {
    const text = fs.readFileSync(file, 'utf8');
    for (const hit of text.matchAll(literalRe)) {
      literals.push(path.relative(tree, file).split(path.sep).join('/')
        + ':' + lineOf(text, hit.index) + ': ' + hit[0]);
    }
  }
  check('cli:no-slash-name-literal-in-the-cli', literals.length === 0, literals);

  const mainCode = stripComments(raw.cliMain);

  // `milo --help` must carry the registry listing, attached to the very
  // command clap renders.
  const cliBody = bodyAfter(mainCode, 'fn cli_command') || '';
  check('cli:help-attaches-the-registry-listing',
    cliBody.includes('milo_cli::help_listing()')
      && cliBody.includes('.after_help(')
      && cliBody.includes('.after_long_help('),
    cliBody.includes('milo_cli::help_listing()') ? null
      : 'cli_command() no longer calls milo_cli::help_listing()');

  // `milo commands` must render through the library, not reprint a list.
  const dispatchAt = mainCode.indexOf('if let Sub::Commands = &cli.command {');
  const dispatchBody = dispatchAt === -1 ? null
    : balancedBlock(mainCode, mainCode.indexOf('{', dispatchAt), '{', '}');
  check('cli:commands-dispatches-through-the-registry',
    dispatchBody !== null && dispatchBody.includes('milo_cli::cmd_commands('),
    dispatchBody === null ? 'the Sub::Commands dispatch was not found' : null);

  // The availability word and the reason line come out of the row.
  const statusBody = bodyAfter(rendererCode, 'fn status_word') || '';
  check('cli:status-word-reads-the-row',
    statusBody.includes('entry.ok')
      && statusBody.includes('"available"')
      && statusBody.includes('"unavailable"'), null);
  const reasonBody = bodyAfter(rendererCode, 'fn reason_line') || '';
  check('cli:reason-line-prints-its-argument',
    reasonBody.includes('reason: {reason}'), null);

  // -- behavioural half: the renderer, executed --------------------------
  const lane = resolveLane();
  if (!lane) {
    check('behaviour:harness-built', false, 'no dependency lane holds ' + CRATES.join(', '));
    for (const name of BEHAVIOUR_CHECKS) {
      check(name, false, 'the harness could not be built');
    }
    return results;
  }
  const build = buildHarness(tree, lane, quiet);
  check('behaviour:harness-built', build.ok, build.ok ? null : build.error);
  if (!build.ok) {
    for (const name of BEHAVIOUR_CHECKS) {
      check(name, false, 'the harness could not be built');
    }
    return results;
  }

  const listingRun = spawnSync(build.exe, [], { cwd: ROOT, encoding: 'utf8' });
  const jsonRun = spawnSync(build.exe, ['--json'], { cwd: ROOT, encoding: 'utf8' });
  const ran = listingRun.status === 0 && jsonRun.status === 0;
  check('behaviour:harness-ran', ran, ran ? null : {
    listingExit: listingRun.status,
    jsonExit: jsonRun.status,
    stderr: String(listingRun.stderr || '').slice(0, 500)
      + String(jsonRun.stderr || '').slice(0, 500),
  });
  if (!ran) {
    for (const name of BEHAVIOUR_CHECKS.slice(1)) {
      check(name, false, 'the harness did not run');
    }
    return results;
  }

  const listed = parseListing(listingRun.stdout);

  // The count in the header is read from the rows by the renderer; the
  // registry says how many rows there are. They must be the same number.
  const header = /^Milo slash commands \(canonical registry, (\d+) commands?\):$/
    .exec(listed.header);
  check('behaviour:header-counts-the-registry',
    header !== null && Number(header[1]) === rows.length,
    header === null
      ? 'unrecognised header: ' + JSON.stringify(listed.header)
      : { header: Number(header[1]), registry: rows.length });

  check('behaviour:every-listing-line-parses', listed.unparsed.length === 0, listed.unparsed);

  check('behaviour:one-line-per-command',
    listed.blocks.length === rows.length,
    { lines: listed.blocks.length, registry: rows.length });

  const names = rows.map((r) => r.name);
  const invented = listed.blocks.map((b) => b.name).filter((n) => names.indexOf(n) === -1);
  check('behaviour:no-invented-command', invented.length === 0, invented);

  // Every row's line: the argument template, the availability word and
  // the help sentence, field for field.
  const missing = [];
  const mismatched = [];
  for (const row of rows) {
    const found = listed.blocks.filter((b) => b.name === row.name);
    if (found.length !== 1) {
      missing.push(row.name + ' has ' + found.length + ' lines');
      continue;
    }
    const block = found[0];
    const wrong = [];
    if (block.args !== row.args) {
      wrong.push('args ' + JSON.stringify(block.args) + ' != ' + JSON.stringify(row.args));
    }
    const want = row.ok ? 'available' : 'unavailable';
    if (block.status !== want) wrong.push('status ' + JSON.stringify(block.status) + ', want ' + want);
    if (block.help !== row.help) {
      wrong.push('help ' + JSON.stringify(block.help) + ' != ' + JSON.stringify(row.help));
    }
    if (wrong.length) mismatched.push(row.name + ': ' + wrong.join('; '));
  }
  check('behaviour:the-line-matches-its-row',
    missing.length === 0 && mismatched.length === 0,
    missing.concat(mismatched));

  // The headings, in the registry's section order, each holding exactly
  // the commands the registry buckets into it — in registry order.
  const expectedGroups = [];
  for (const label of parsed.order) {
    const groupNames = rows.filter((r) => r.section === label).map((r) => r.name);
    if (groupNames.length > 0) expectedGroups.push({ label, names: groupNames });
  }
  const flat = expectedGroups.length === 0
    ? listed.groups.length === 0
      && listed.notes.some((n) => n.indexOf('no section order') !== -1)
    : false;
  const grouped = expectedGroups.length > 0
    && JSON.stringify(listed.groups) === JSON.stringify(expectedGroups);
  check('behaviour:sections-in-the-registry-order', flat || grouped,
    { expected: expectedGroups, got: listed.groups });

  // The refusal sentence, verbatim; and a command that CAN run must
  // carry no reason at all.
  const wrongReason = [];
  const strayReason = [];
  for (const row of rows) {
    const block = listed.blocks.find((b) => b.name === row.name);
    if (!block) continue;
    if (!row.ok) {
      if (block.reason !== row.reason) {
        wrongReason.push(row.name + ': ' + JSON.stringify(block.reason)
          + ' != ' + JSON.stringify(row.reason));
      }
    } else if (block.reason !== undefined) {
      strayReason.push(row.name);
    }
  }
  check('behaviour:stub-reason-is-verbatim', wrongReason.length === 0, wrongReason);
  check('behaviour:live-command-has-no-reason', strayReason.length === 0, strayReason);

  // `--json` is the registry's own wire form: the same rows, the same
  // field names the desktop's palette reads, a `reason` only when the
  // command cannot run.
  let wire = null;
  let wireError = null;
  try {
    wire = JSON.parse(jsonRun.stdout);
  } catch (e) {
    wireError = String(e);
  }
  const wireProblems = [];
  if (!Array.isArray(wire)) {
    wireError = wireError || 'the JSON is not an array';
  } else {
    if (wire.length !== rows.length) {
      wireProblems.push(wire.length + ' rows on the wire, ' + rows.length + ' in the registry');
    }
    rows.forEach((row, i) => {
      const w = wire[i];
      if (!w) return;
      for (const key of ['name', 'args', 'help', 'section', 'label']) {
        if (w[key] !== row[key]) {
          wireProblems.push(row.name + ': ' + key + ' is ' + JSON.stringify(w[key])
            + ', the registry says ' + JSON.stringify(row[key]));
        }
      }
      if (w.ok !== row.ok) wireProblems.push(row.name + ': ok is ' + w.ok + ', registry says ' + row.ok);
      if (w.needsArg !== row.needsArg) {
        wireProblems.push(row.name + ': needsArg is ' + w.needsArg
          + ', the template says ' + JSON.stringify(row.args));
      }
      if (w.sectionOrder !== row.sectionOrder) {
        wireProblems.push(row.name + ': sectionOrder is ' + w.sectionOrder
          + ', the registry ranks it ' + row.sectionOrder);
      }
      if (row.ok) {
        if ('reason' in w) wireProblems.push(row.name + ': a live command ships a reason');
      } else if (w.reason !== row.reason) {
        wireProblems.push(row.name + ': reason is ' + JSON.stringify(w.reason));
      }
    });
  }
  check('behaviour:json-is-the-registry-wire-form',
    wireError === null && wireProblems.length === 0,
    wireError !== null ? wireError : wireProblems);

  return results;
}

// ---------------------------------------------------------------------------
// Informational: which registry entries the TERMINAL maps to a subcommand
// ---------------------------------------------------------------------------

/**
 * The terminal's own subcommands (`enum Sub`) and the registry entries
 * that share a name with one.
 *
 * Informational, not a check: the two surfaces are separate on purpose
 * (`crates/cli/src/registry.rs`, "THE TWO CLI SURFACES ARE NOT THE SAME
 * THING"). The registry lists what a user types into a chat; `enum Sub`
 * lists what a user types after `milo`. A registry command with no
 * subcommand of the same name is normal and expected — but the report
 * must be able to say WHICH ones those are and why, so it is derived
 * here rather than asserted from memory.
 */
function reportMapping(tree, rows) {
  const mainCode = stripComments(fs.readFileSync(path.join(tree, PATHS.cliMain), 'utf8'));
  const enumAt = mainCode.indexOf('enum Sub {');
  if (enumAt === -1) {
    console.log('informational: enum Sub was not found in main.rs; the mapping is not derived');
    return;
  }
  const block = balancedBlock(mainCode, mainCode.indexOf('{', enumAt), '{', '}');
  const variants = [];
  if (block) {
    for (const line of block.split('\n').slice(1)) {
      const hit = /^ {4}([A-Z][A-Za-z0-9]*)\s*(?:,|\{|\()/.exec(line);
      if (hit) variants.push(hit[1]);
    }
  }
  const kebab = (s) => s.replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
  const subNames = variants.map(kebab);
  const mapped = rows.filter((r) => subNames.indexOf(r.bare) !== -1);
  const unmapped = rows.filter((r) => subNames.indexOf(r.bare) === -1);
  console.log('informational: `enum Sub` holds ' + variants.length + ' terminal subcommands: '
    + variants.join(', '));
  console.log('informational: registry entries WITH a same-named terminal subcommand ('
    + mapped.length + '): ' + mapped.map((r) => r.name).join(', '));
  console.log('informational: registry entries WITHOUT one (' + unmapped.length + ') — these are '
    + 'the product\'s chat slash commands; the terminal surface is `milo commands` and the '
    + 'help payload, per crates/cli/src/registry.rs "THE TWO CLI SURFACES ARE NOT THE SAME THING"');
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

function fail(message, code) {
  console.error('check-cli-surface: ' + message);
  process.exit(code === undefined ? 1 : code);
}

function main() {
  const argv = process.argv.slice(2);
  let tree = ROOT;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--tree') {
      i++;
      if (i >= argv.length) fail('--tree needs a directory', 2);
      tree = path.resolve(argv[i]);
      if (!fs.existsSync(tree)) fail('--tree does not exist: ' + tree, 2);
    } else {
      fail('unknown argument: ' + argv[i], 2);
    }
  }

  const missing = Object.values(PATHS)
    .filter((rel) => !fs.existsSync(path.join(tree, rel)))
    .map((rel) => rel.split(path.sep).join('/'));
  if (missing.length > 0) {
    console.log(JSON.stringify({
      check: 'inputs:exist', ok: false, detail: missing,
    }));
    process.exit(1);
  }
  if (!fs.existsSync(path.join(ROOT, HARNESS))) {
    fail('the harness is missing: ' + HARNESS.split(path.sep).join('/'));
  }

  const results = evaluate(tree);
  for (const r of results) console.log(JSON.stringify(r));
  const failures = results.filter((r) => !r.ok);
  console.log(JSON.stringify({
    summary: true, checks: results.length, failures: failures.length,
    tree: tree.split(path.sep).join('/'),
  }));
  if (tree === ROOT) {
    reportMapping(tree, parseRows(fs.readFileSync(path.join(tree, PATHS.registry), 'utf8')).rows);
  }
  process.exit(failures.length === 0 ? 0 : 1);
}

if (require.main === module) main();

module.exports = { evaluate, parseRows, parseListing, PATHS };
