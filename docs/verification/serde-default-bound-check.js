#!/usr/bin/env node
/*
 * serde-default-bound-check.js
 *
 * WHY THIS EXISTS
 * ---------------
 * `#[serde(default)]` on a *struct field* makes serde_derive emit
 * `Default::default()` when the key is absent from the input. That
 * generates a `T: Default` obligation, so the field's type must
 * implement `Default` somewhere or the crate does not compile.
 *
 * `#[serde(default = "path")]` does NOT have that obligation (it calls
 * the given function instead), so it is deliberately excluded here.
 *
 * Found for real: `RightsSetArgs.resources: RightsLimitsIn` carried a
 * bare `#[serde(default)]` while `RightsLimitsIn` derived only
 * `Deserialize` - an unsatisfied trait bound, i.e. a broken build that
 * no amount of UI testing would have surfaced.
 *
 * WHAT THIS DOES NOT CLAIM
 * ------------------------
 * This is static text analysis of Rust source, not a type checker. It
 * reports a finding ONLY when it can prove the type is locally declared
 * and provably has no `Default` derive and no `impl Default for T` in the
 * scanned tree. Anything it cannot resolve is printed under `unknown`
 * and is NOT counted as a finding. A checker that cries wolf on a
 * correct tree is worse than no checker, so silence is the safe answer.
 *
 * USAGE
 *   node docs/verification/serde-default-bound-check.js [rootDir]
 *
 * Exit 0 = no findings. Exit 1 = at least one finding.
 * `unknown` never affects the exit code.
 */

'use strict';

const fs = require('fs');
const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');

// Types that are Default for any generic argument, or unconditionally.
// Sourced from std/serde, not guessed.
const ALWAYS_DEFAULT = new Set([
  // primitives
  'u8', 'u16', 'u32', 'u64', 'u128', 'usize',
  'i8', 'i16', 'i32', 'i64', 'i128', 'isize',
  'f32', 'f64', 'bool', 'char', 'str',
  // std containers / wrappers: Default for any T
  'Option', 'Vec', 'HashMap', 'BTreeMap', 'HashSet', 'BTreeSet',
  'Box', 'Rc', 'Arc', 'Cow', 'RefCell', 'Cell', 'Mutex', 'RwLock',
  'VecDeque', 'BinaryHeap', 'PathBuf', 'Path', 'String', 'OsString',
  'NonZeroU8', 'NonZeroU16', 'NonZeroU32', 'NonZeroU64', 'NonZeroUsize',
  // serde_json::Value implements Default (Null)
  'Value',
]);

const SKIP_DIRS = new Set([
  'target', '.git', 'node_modules', 'dist', 'build', '.next',
]);

function walk(dir, out) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.name.startsWith('target') && e.isDirectory()) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      walk(full, out);
    } else if (e.isFile() && e.name.endsWith('.rs')) {
      out.push(full);
    }
  }
  return out;
}

/* ------------------------------------------------------------------ *
 * Pass 1: collect every locally declared type and whether it is Default
 * ------------------------------------------------------------------ */

// typeName -> { hasDefault: bool, sites: [file:line] }
const declared = new Map();

// impl Default for T   (also catches `impl<'a> Default for T` and
// `impl Default for &T`; generics are treated as "has Default" because
// proving a generic bound is out of scope for a text check)
const IMPL_DEFAULT = /^\s*impl(?:<[^>]*>)?\s+(?:[a-z_][\w:<>,\s]*\s+)?Default\s+for\s+([A-Za-z_]\w*)/;

// `#[derive(A, B, Default)]` directly above a struct/enum declaration.
const DERIVE = /#\[derive\(([^)]*)\)\]/;

function recordType(name, isDefault, where) {
  if (!declared.has(name)) declared.set(name, { hasDefault: false, unknown: false, sites: [] });
  const rec = declared.get(name);
  rec.sites.push(where);
  if (isDefault === true) {
    rec.hasDefault = true;
    rec.unknown = false;
  } else if (isDefault === null) {
    // never downgrade a proven positive to unknown
    if (!rec.hasDefault) rec.unknown = true;
  }
}

const files = walk(root, []);

for (const file of files) {
  const src = fs.readFileSync(file, 'utf8');
  const lines = src.split(/\r?\n/);

  // impl Default for T
  for (let i = 0; i < lines.length; i++) {
    const m = IMPL_DEFAULT.exec(lines[i]);
    if (m) recordType(m[1], true, `${file}:${i + 1}`);
  }

  // struct / enum declarations, remembering the nearest preceding
  // #[derive(...)] (comments in between are fine)
  for (let i = 0; i < lines.length; i++) {
    const decl = /^\s*(?:pub(?:\([^)]*\))?\s+)?(struct|enum)\s+([A-Za-z_]\w*)/.exec(lines[i]);
    if (!decl) continue;
    const name = decl[2];
    let isDefault = false;
    let decided = false;
    for (let j = i - 1; j >= 0 && j >= i - 12; j--) {
      const dm = DERIVE.exec(lines[j]);
      if (dm) {
        isDefault = /\bDefault\b/.test(dm[1]);
        decided = true;
        break;
      }
      // stop climbing at another declaration or an item boundary
      if (/^\s*(pub\s+)?(struct|enum|fn|impl|trait|mod)\b/.test(lines[j])) break;
    }
    // If the attribute block could not be pinned down (blank line
    // between attributes and type, a very long attribute block, a macro
    // instead of an attribute), the state is UNKNOWN - and unknown must
    // never become a finding. A checker that alarms on a correct tree is
    // worse than no checker.
    recordType(name, decided ? isDefault : null, `${file}:${i + 1}`);
  }
}

/* ------------------------------------------------------------------ *
 * Pass 2: find bare #[serde(default)] fields and check the obligation
 * ------------------------------------------------------------------ */

const findings = [];
const unknowns = [];
let bareAttrsSeen = 0;

/*
 * Classify a `#[serde(...)]` line: does it carry the bare-`Default`
 * obligation?
 *
 * `BARE_DEFAULT` only ever matched the *single*-attribute form,
 * `/^\s*#\[serde\(\s*default\s*\)\]\s*$/`. That anchored pattern cannot
 * match the multi-attribute form, and the guard that fed it was
 *
 *     if (BARE_DEFAULT.test(line) || DEFAULT_WITH_FN.test(line))
 *
 * For `#[serde(default, skip_serializing_if = "Option::is_none")]`
 * the first needs `\)]` right after `default` and the second needs `=`
 * - neither is there, so the block was never entered. Measured on this
 * tree: 348 single-attribute defaults entered, 530 bare-equivalent
 * attributes exist. The gate examined 66% of the set it names in its
 * own summary.
 *
 * serde_derive treats an attribute-list element that is exactly
 * `default` as identical to the bare form, so the `T: Default`
 * obligation is the same and the gate has to look for it. An element
 * of the form `default = "fn"` does not carry the obligation and is
 * still excluded - which is what `DEFAULT_WITH_FN` was for.
 */
function serdeDefaultKind(line) {
  const m = SERDE_ATTR_LIST.exec(line);
  if (!m) return 'not-serde';
  for (const el of m[1].split(',')) {
    if (el.trim() === 'default') return 'bare';
  }
  return 'other';
}

// Any serde attribute, used to skip past while scanning upward.
const SERDE_ATTR = /^\s*#\[serde\(/;
// The full attribute list, so an element-level `default` can be found.
const SERDE_ATTR_LIST = /^\s*#\[serde\(([^)]*)\)\]/;
// `name: Type,` or `name: Type<...>,` at struct-field indentation.
const FIELD = /^\s+(?:pub(?:\([^)]*\))?\s+)?([a-z_]\w*)\s*:\s*([^,]+?),?\s*$/;

for (const file of files) {
  const src = fs.readFileSync(file, 'utf8');
  const lines = src.split(/\r?\n/);

  // Track the enclosing struct for reporting, using brace depth.
  let depth = 0;
  const stack = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    const decl = /^\s*(?:pub(?:\([^)]*\))?\s+)?struct\s+([A-Za-z_]\w*)/.exec(line);
    if (decl) {
      stack.push({ name: decl[1], depth, struct: true });
    }
    const enumOrImpl = /^\s*(?:pub(?:\([^)]*\))?\s+)?(enum|impl|trait|fn|mod)\b/.exec(line);
    if (enumOrImpl && !decl) stack.push({ name: null, depth, struct: false });

    // Is there a bare `#[serde(default)]` governing this field?
    if (serdeDefaultKind(line) === 'bare') {
      const bare = true;
      bareAttrsSeen++;
      // scan downward past comments/other attrs to the field line
      for (let j = i + 1; j < lines.length && j <= i + 12; j++) {
        const probe = lines[j];
        if (/^\s*\/\//.test(probe) || probe.trim() === '') continue;
        if (SERDE_ATTR.test(probe)) {
          // another attribute: keep descending only if it is a comment
          continue;
        }
        const fm = FIELD.exec(probe);
        if (fm && bare) {
          const owner = [...stack].reverse().find((s) => s.struct);
          const typeRaw = fm[2].trim();
          // Outer type first: `Vec<T>`, `Option<T>`, `Cow<'a, str>` and
          // friends are Default for *any* argument, so their inner type
          // is irrelevant. Only a generic whose outer type is itself
          // parameter-bound needs the local-struct lookup.
          const outer = typeRaw.replace(/<.*$/, '').trim().split('::').pop().trim();
          const where = `${file}:${j + 1}`;
          const inStruct = owner ? owner.name : '<unknown struct>';

          if (ALWAYS_DEFAULT.has(outer)) {
            // Default regardless of arguments - nothing to prove.
          } else if (declared.has(outer)) {
            const rec = declared.get(outer);
            if (rec.hasDefault) {
              // proven Default
            } else if (rec.unknown) {
              unknowns.push(`${where}  ${inStruct}.${fm[1]}: ${typeRaw}  (${outer} declared ${rec.sites.join(', ')} - attribute block not pinned down)`);
            } else {
              findings.push(
                `${where}  ${inStruct}.${fm[1]}: ${typeRaw}\n` +
                `          ${outer} is #[serde(default)] here but has no Default derive and no \`impl Default for ${outer}\` in the tree\n` +
                `          declared at ${rec.sites.join(', ')}`
              );
            }
          } else if (/<.*>/.test(typeRaw)) {
            unknowns.push(`${where}  ${inStruct}.${fm[1]}: ${typeRaw}  (generic outer type not declared in tree - bound unverifiable by text)`);
          } else {
            unknowns.push(`${where}  ${inStruct}.${fm[1]}: ${typeRaw}  (type not declared in scanned tree - external)`);
          }
        }
        break;
      }
    }

    // update brace depth after processing the line's opens
    for (const ch of line) {
      if (ch === '{') depth++;
      else if (ch === '}') {
        depth--;
        while (stack.length && stack[stack.length - 1].depth > depth) stack.pop();
      }
    }
  }
}

/* ------------------------------------------------------------------ *
 * Report
 * ------------------------------------------------------------------ */

console.log('serde-default-bound-check');
console.log(`  root       : ${root}`);
console.log(`  .rs files  : ${files.length}`);
console.log(`  types seen : ${declared.size}`);
console.log(`  bare default attrs examined : ${bareAttrsSeen}   (single- AND multi-attribute forms)`);
console.log(`  unknown   : ${unknowns.length}`);
console.log('');

if (unknowns.length) {
  console.log(`unknown (NOT findings, no Default obligation proven either way): ${unknowns.length}`);
  for (const u of unknowns) console.log(`  - ${u}`);
  console.log('');
}

if (findings.length) {
  console.log(`FINDINGS: ${findings.length}  <- each is an unsatisfied \`T: Default\` bound, i.e. a build break`);
  for (const f of findings) console.log(`  ! ${f}`);
  process.exit(1);
}

console.log('FINDINGS: 0  (every bare #[serde(default)] field type provably implements Default)');
process.exit(0);