// Build a standalone `rustc --test` harness that PROVES
// `ledger_state_lists_match_the_predicates` passes, without needing the cargo
// build lock.
//
// Why this exists: the cargo test run was starved for the target-directory
// lock for 50 minutes behind ~32 other `cargo` processes from parallel lanes
// and timed out with no output. The claim "the parity test passes" was resting
// on a hand-check.
//
// This is the same route the repo already documents for lock-blocked proofs
// (`renderer-harness`, `command-registry-harness` in docs/verification/):
// compile the real text with plain rustc, no cargo.
//
// The lines are SLICED by range out of `store.rs`, never retyped - a
// hand-copied predicate is a second implementation and proves nothing about
// the first. Only the three things the assertion needs are taken: the enum,
// its `impl` (as_str/parse/ALL/is_terminal/holds_reservation), and the two SQL
// state constants.
//
// Scope, stated plainly: this proves the two state lists equal the predicates
// they must equal. It does NOT prove `store.rs` compiles, that `project_ledger`
// runs, or that the SQL is valid - those are cargo claims.
//
// The harness text is assembled as an array of lines, not a template literal:
// the doc comments in it contain backticks, which terminate a template.

const fs = require('fs');
const src = 'crates/core/src/video_studio/store.rs';
const out = 'target-milo-studio/ledger-parity-harness.rs';

const lines = fs.readFileSync(src, 'utf8').split('\n');

function findLine(re, what) {
  const hit = [];
  lines.forEach((l, i) => { if (re.test(l)) hit.push(i + 1); });
  if (hit.length !== 1) {
    console.error('expected 1 match for ' + what + ', got ' + hit.length);
    process.exit(2);
  }
  return hit[0];
}

// Find a line INSIDE a block, because method names repeat across enums in this
// file: `as_str` exists on three of them, so a file-wide search for it either
// fails or (worse) picks the wrong enum's body.
function findInBlock(re, from, to, what) {
  const hit = [];
  for (let i = from; i <= to; i++) {
    if (re.test(lines[i - 1])) hit.push(i);
  }
  if (hit.length !== 1) {
    console.error('expected 1 match for ' + what + ' in lines ' + from + '-' + to + ', got ' + hit.length);
    process.exit(2);
  }
  return hit[0];
}

function slice(from, to, what) {
  const body = lines.slice(from - 1, to).join('\n');
  if (!body.trim()) { console.error('empty slice: ' + what); process.exit(2); }
  console.log('  ' + what + ': lines ' + from + '-' + to + ' (' + (to - from + 1) + ')');
  return body;
}

const enumStart = findLine(/^pub enum JobState \{/, 'enum start');
const enumDerive = enumStart - 2;                  // the #[derive(...)] line

// The impl's own closing brace is the first line that is exactly `}` at that
// indent after `impl JobState {`.
const implStart = findLine(/^impl JobState \{/, 'impl start');
let implEnd = -1;
for (let i = implStart + 1; i <= lines.length; i++) {
  if (lines[i - 1] === '}') { implEnd = i; break; }
}
if (implEnd < 0) { console.error('impl JobState has no closing brace'); process.exit(2); }
console.log('impl JobState: lines ' + implStart + '-' + implEnd);
const enumEnd = implStart - 1;

const asStrStart = findInBlock(/^    pub fn as_str\(self\)/, implStart, implEnd, 'as_str');
const labelStart = findInBlock(/^    pub fn label\(self\)/, implStart, implEnd, 'label');
const implBodyEnd = labelStart - 1;

const termLine = findLine(/^pub const TERMINAL_STATES/, 'TERMINAL_STATES');
const resvLine = findLine(/^pub const RESERVING_STATES/, 'RESERVING_STATES');

console.log('slicing from ' + src + ':');
const enumBlock = slice(enumDerive, enumEnd, 'JobState enum (with derive)');
const implBlock = slice(asStrStart, implBodyEnd, 'as_str/parse/ALL/is_terminal/holds_reservation');
// The slice ends one line before `label`, which leaves `label`'s doc comment
// orphaned at the end of the block - and a doc comment that documents nothing
// is a compile error (E0584). Trim trailing doc-comment lines.
const implBody = implBlock.split('\n');
while (implBody.length && /^\s*\/\/\//.test(implBody[implBody.length - 1])) implBody.pop();
if (implBody.length === implBlock.split('\n').length) {
  console.error('expected a trailing doc comment to trim - refusing to guess');
  process.exit(2);
}
const implBlockTrimmed = implBody.join('\n');
console.log('  trimmed ' + (implBlock.split('\n').length - implBody.length) + ' trailing doc line(s)');
const termBlock = slice(termLine, termLine, 'TERMINAL_STATES');
const resvBlock = slice(resvLine, resvLine, 'RESERVING_STATES');

// serde is only needed by the derive and the `#[serde(...)]` attribute; this
// harness links nothing. Stated rather than hidden: this changes the enum's
// trait list and its serde naming hint, NOT its variants or their wire names -
// and the wire names are what the assertions are about, because `as_str` is
// the thing that produces them and it is sliced verbatim.
const enumBlockNoSerde = enumBlock
  .replace(/#\[derive\([^)]*\)\]/, '#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]')
  .split('\n')
  .filter((l) => !/^\s*#\[serde\(/.test(l))
  .join('\n');
if (enumBlockNoSerde === enumBlock) {
  console.error('derive line not rewritten - refusing to emit a harness that needs serde');
  process.exit(2);
}
if (/serde/.test(enumBlockNoSerde)) {
  console.error('a serde attribute survived - refusing to emit');
  process.exit(2);
}

const BT = String.fromCharCode(96); // backtick, kept out of the source text

const harness = [
  '// GENERATED by target-milo-studio/build-ledger-parity.js - do not edit.',
  '//',
  '// Verbatim line slices from ' + src + '. The only edit is the enum derive,',
  '// reduced to drop serde (this harness has no dependencies and links none).',
  '',
  enumBlockNoSerde,
  '',
  'impl JobState {',
  implBlockTrimmed,
  '}',
  '',
  termBlock,
  '',
  resvBlock,
  '',
  '// ============================================================================',
  '// The assertions, the same three as the inline test in store.rs',
  '// ============================================================================',
  '',
  'fn sql_states(list: &str) -> Vec<String> {',
  "    list.split(',')",
  "        .map(|s| s.trim().trim_matches('\\'').to_string())",
  '        .collect()',
  '}',
  '',
  'fn by_predicate(f: fn(JobState) -> bool) -> Vec<String> {',
  '    JobState::ALL',
  '        .iter()',
  '        .copied()',
  '        .filter(|s| f(*s))',
  '        .map(|s| s.as_str().to_string())',
  '        .collect()',
  '}',
  '',
  '#[test]',
  'fn ledger_state_lists_match_the_predicates() {',
  '    assert_eq!(',
  '        sql_states(TERMINAL_STATES),',
  '        by_predicate(JobState::is_terminal),',
  '        "TERMINAL_STATES has drifted from JobState::is_terminal",',
  '    );',
  '    assert_eq!(',
  '        sql_states(RESERVING_STATES),',
  '        by_predicate(JobState::holds_reservation),',
  '        "RESERVING_STATES has drifted from JobState::holds_reservation",',
  '    );',
  '}',
  '',
  '/// ALL must be exhaustive, or the two assertions above compare subsets.',
  '#[test]',
  'fn all_is_exhaustive_over_the_variants() {',
  '    assert_eq!(JobState::ALL.len(), 8, "ALL is not eight states");',
  '    for s in JobState::ALL {',
  '        assert_eq!(',
  '            JobState::parse(s.as_str()),',
  '            Some(s),',
  '            "a state does not round-trip through parse: {}",',
  '            s.as_str()',
  '        );',
  '    }',
  '}',
  '',
  '/// Negative controls. If both lists were empty, or both predicates',
  '/// always-false, the equality above would hold and mean nothing.',
  '#[test]',
  'fn the_lists_are_not_vacuous() {',
  '    assert_eq!(by_predicate(JobState::is_terminal).len(), 3);',
  '    assert_eq!(by_predicate(JobState::holds_reservation).len(), 4);',
  '    let terminal = by_predicate(JobState::is_terminal);',
  '    let reserving = by_predicate(JobState::holds_reservation);',
  '    for s in terminal {',
  '        assert!(!reserving.contains(&s), "a state is both terminal and reserving: ");',
  '    }',
  '}',
  '',
].join('\n');

fs.mkdirSync('target-milo-studio', { recursive: true });
fs.writeFileSync(out, harness);
console.log('wrote ' + out);
void BT;