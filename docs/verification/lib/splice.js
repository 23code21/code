'use strict';

// ---------------------------------------------------------------------------
// splice.js — DIAGNOSE spliced lines in Rust sources.
//
// WHY THIS FILE EXISTS
//
// A second session once wrote lines into the shared tree in a way that
// produced SPLICES: one physical line carrying the tail of one version of
// the code and the head of another version of the same line. The forms
// were catalogued in `docs/SPLICE_REPAIRS_2026-10-21.md`:
//
//     olet Ok(raw) = ...                       <- "ole" is the tail of another line
//     if f.symlet Some(_target) = &f.target else {"
//     for <item> in out.iter_mut().take(..)    <- an HTML placeholder
//     let mut argv: Vec<String> = vec![..];    <- the initializer is gone
//     let started = ...                        <- the binding is gone
//     const MARKERS: &[&str] = &[..];          <- the array stands in the file twice
//     struct Meta {                            <- the head stands in the wrong place
//     if let Some(pos) = lower.find(needle) { <- the block lost its indentation
//     "use tokio::fs;\n\n\                    <- the escape became a real line break
//
// `check-rust-parses.js` already finds the files that no longer PARSE.
// It cannot find the ones that still parse but are wrong: a lost binding
// is a name-resolution error, a duplicated block is a definition error, a
// lost initializer is a type error — all of them clean for the parser and
// all of them break the build later.
//
// So this file is the DIAGNOSIS half: it names the KIND of the defect, the
// LINE, the evidence (the text of the offending line) and what a human
// would have to do about it.
//
// IT DOES NOT REPAIR. Deliberately.
//
// The trees are fixed by people, and a tool that rewrites a spliced line
// has to guess WHICH of the two versions was meant. A wrong guess is worse
// than no guess: it produces code that compiles and behaves differently.
// The repair hint therefore says what has to happen ("remove lines X-Y",
// "add the declaration `visited`"), never what to write.
//
// The eight classes below are the eight forms that were actually
// observed. Each one has a SHAPE, not a keyword list, because the shape
// is what survives the next splice.
//
// Every rule here is deliberately narrow. A gate that cries wolf on a
// healthy tree gets switched off, and a switched-off gate protects
// nothing. The narrowness is documented at each rule, and the selftest
// (`check-splice-shape-selftest.js`) proves for every class that the rule
// fires on a planted defect AND stays quiet on a healthy tree.
// ---------------------------------------------------------------------------

const fs = require('fs');
const path = require('path');

const { literalEnd } = require('./rustsrc.js');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.join(__dirname, '..', '..', '..');

// ---------------------------------------------------------------------------
// The classes
// ---------------------------------------------------------------------------

const CLASSES = [
  {
    id: 'S1',
    label: 'two versions of one line spliced together',
    shape: 'a keyword glued to the end of an identifier, a keyword inside a type slot, ' +
      'or a closing brace/paren glued to the next word',
  },
  {
    id: 'S2',
    label: 'HTML placeholder in code position',
    shape: '`<word>` where a value has to stand, e.g. `for <item> in ..`',
  },
  {
    id: 'S3',
    label: 'lost initializer',
    shape: 'a binding whose value is a placeholder: `= vec![..]`, `= ..`, `= ;`',
  },
  {
    id: 'S4',
    label: 'lost binding',
    shape: 'a name that is used but never bound in the file (and never imported)',
  },
  {
    id: 'S5',
    label: 'duplicated block',
    shape: 'the same run of lines twice — once with a head, once as a fragment in the code',
  },
  {
    id: 'S6',
    label: 'moved struct head',
    shape: 'a `struct`/`enum` head in the wrong place, or fields without a head',
  },
  {
    id: 'S7',
    label: 'flattened indentation',
    shape: 'a block whose lines sit at column 0 although a block is open, plus a `}` too many',
  },
  {
    id: 'S8',
    label: 'escape turned into a real line break',
    shape: 'a plain string literal that mixes `\\`-continuations with bare line breaks',
  },
];

const CLASS_BY_ID = new Map(CLASSES.map((c) => [c.id, c]));

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

// Rust's reserved words. A reserved word is never a free name, so it can
// never be the "lost binding" of class S4.
const KEYWORDS = new Set([
  'as', 'async', 'await', 'break', 'const', 'continue', 'crate', 'dyn', 'else',
  'enum', 'extern', 'false', 'fn', 'for', 'if', 'impl', 'in', 'let', 'loop',
  'match', 'mod', 'move', 'mut', 'pub', 'ref', 'return', 'self', 'Self',
  'static', 'struct', 'super', 'trait', 'true', 'type', 'unsafe', 'use',
  'where', 'while',
]);

// Contextual keywords that may appear as ordinary identifiers.
const SOFT_KEYWORDS = new Set(['union', 'macro_rules', 'default', 'raw', 'safe', 'gen']);

// Primitive type names. They are lower case, so a naive "free lower case
// name" scan reports every `&str` as a missing binding.
const PRIMITIVE_TYPES = new Set([
  'u8', 'u16', 'u32', 'u64', 'u128', 'usize',
  'i8', 'i16', 'i32', 'i64', 'i128', 'isize',
  'f32', 'f64', 'bool', 'char', 'str',
]);

// The only lower case name the Rust prelude brings into every file.
const PRELUDE_NAMES = new Set(['drop']);

const IDENT_START = /[A-Za-z_]/;
const IDENT_CHAR = /[A-Za-z0-9_]/;

// Classify a literal that `literalEnd` accepted.
function literalKind(text) {
  if (text[0] === 'b') {
    if (text[1] === 'r') return 'rawstring';
    if (text[1] === '"') return 'string';
    return 'literal';
  }
  if (text[0] === 'r') return 'rawstring';
  if (text[0] === '"') return 'string';
  if (text[0] === "'") return 'char';
  return 'literal';
}

// Split a Rust source into tokens.
//
// Comments keep their own token type: the class S1 rule needs to know that
// a `///` line is a comment and not code, and the class S4 rule has to be
// able to look at what a comment SAYS (the lost binding of the observed
// defect was named in a comment and never declared).
function tokenize(src) {
  const tokens = [];
  const n = src.length;
  let i = 0;
  let line = 1;
  let lineStart = 0;

  const push = (type, start, end) => {
    tokens.push({
      type,
      text: src.slice(start, end),
      start,
      end,
      line,
      col: start - lineStart + 1,
    });
  };

  while (i < n) {
    const c = src[i];

    if (c === '\n') { i++; line++; lineStart = i; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }

    if (c === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i);
      const e = nl < 0 ? n : nl;
      push('comment', i, e);
      i = e;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      let depth = 0;
      let j = i;
      while (j < n) {
        if (src[j] === '/' && src[j + 1] === '*') { depth++; j += 2; continue; }
        if (src[j] === '*' && src[j + 1] === '/') {
          depth--;
          j += 2;
          if (depth === 0) break;
          continue;
        }
        if (src[j] === '\n') { line++; lineStart = j + 1; }
        j++;
      }
      push('comment', i, Math.min(j, n));
      i = Math.min(j, n);
      continue;
    }

    // Literals. `literalEnd` is the house primitive: it knows raw strings,
    // byte prefixes and the char-literal-versus-lifetime ambiguity. A
    // hand-rolled rule here would break brace counting, exactly as it did
    // in `modules.js` before that file borrowed the same primitive.
    if (c === '"' || c === "'" || c === 'r' || c === 'b') {
      const end = literalEnd(src, i);
      if (end > 0) {
        push(literalKind(src.slice(i, end)), i, end);
        for (let k = i; k < end; k++) {
          if (src[k] === '\n') { line++; lineStart = k + 1; }
        }
        i = end;
        continue;
      }
      // A lifetime: `'a`, `'static`. `literalEnd` refuses it, and without
      // this the name behind the apostrophe would be a free name — every
      // `&'a str` would report `a` as a lost binding.
      if (c === "'" && IDENT_START.test(src[i + 1] || '')) {
        let j = i + 1;
        while (j < n && IDENT_CHAR.test(src[j])) j++;
        if (src[j] !== "'") {
          push('lifetime', i, j);
          i = j;
          continue;
        }
      }
    }

    if (IDENT_START.test(c)) {
      let j = i;
      while (j < n && IDENT_CHAR.test(src[j])) j++;
      const text = src.slice(i, j);
      push(KEYWORDS.has(text) ? 'kw' : 'ident', i, j);
      i = j;
      continue;
    }

    if (/[0-9]/.test(c)) {
      let j = i;
      while (j < n && /[0-9]/.test(src[j])) j++;
      if (src[j] === '.' && /[0-9]/.test(src[j + 1] || '')) {
        j++;
        while (j < n && /[0-9]/.test(src[j])) j++;
      }
      while (j < n && /[0-9A-Za-z_]/.test(src[j])) j++;
      push('num', i, j);
      i = j;
      continue;
    }

    const three = src.substr(i, 3);
    const two = src.substr(i, 2);
    if (three === '...' || three === '<<=' || three === '>>=') { push('punct', i, i + 3); i += 3; continue; }
    if ([
      '::', '->', '=>', '==', '!=', '<=', '>=', '&&', '||', '..',
      '+=', '-=', '*=', '/=', '%=', '^=', '&=', '|=', '<<', '>>',
    ].includes(two)) { push('punct', i, i + 2); i += 2; continue; }
    push('punct', i, i + 1);
    i++;
  }

  return tokens;
}

// ---------------------------------------------------------------------------
// Class S1 — two versions of one line spliced together
// ---------------------------------------------------------------------------

// Keywords that can begin a statement. A keyword that ends an identifier
// without a separator is the classic splice tail: `olet` is `o` + `let`,
// `symlet` is `sym` + `let`, `clonlet` is `clon` + `let`.
//
// `mut`, `use`, `if`, `in`, `as`, `ref`, `type` and `move` are NOT in the
// list, because ordinary words end in them (`submit`, `because`, `elif`,
// `main`, `has`, `prefer`, `subtype`, `remove`) and a rule that fires on
// `self.because x` is a rule that cries wolf.
//
// `match` was in the list for one measurement and had to come out again:
// `glob_match`, `regex_match` and `..._typed_match` are ordinary names in
// this repository, and one rule of this kind reported 43 of them in
// `agent_wiring_v2.rs` alone. `while` went the same way: `take_while` is
// a method in eleven files. A suffix rule is only worth having for
// keywords that no ordinary word ends in.
const GLUE_KEYWORDS = [
  'let', 'fn', 'impl', 'struct', 'enum', 'trait', 'else',
  'pub', 'const', 'static', 'loop', 'return', 'for',
];

// What has to follow the glued keyword for the reading to make sense.
// The rule is deliberately about the TOKEN AFTER the keyword, not about the
// keyword itself: `let` glued to an identifier that is followed by `=` is
// an ordinary name (`let outlet = ..`), while `let` glued to an identifier
// that is followed by another identifier is a statement that starts in the
// middle of a word.
function glueAccepts(kw, code, k) {
  const next = code[k + 1];
  if (!next) return false;
  const after = code[k + 2];
  const isIdent = next.type === 'ident';
  switch (kw) {
    case 'let':
      // `let x` and `let mut x` — the second form is what the observed
      // `fn default_let mut out: Vec<ComponentKind> = ..` needs.
      if (isIdent) return true;
      return next.type === 'kw' && next.text === 'mut' && !!after && after.type === 'ident';
    case 'fn':
    case 'impl':
    case 'struct':
    case 'enum':
    case 'trait':
    case 'const':
    case 'static':
    case 'for':
      return isIdent;
    case 'while':
    case 'if':
      return isIdent || (next.type === 'punct' && next.text === '(');
    case 'return':
      return isIdent || next.type === 'punct' || next.type === 'kw';
    case 'else':
    case 'loop':
      return next.type === 'punct' && next.text === '{';
    case 'pub':
      return next.type === 'kw' &&
        ['fn', 'struct', 'enum', 'trait', 'const', 'static', 'mod', 'use', 'crate', 'super'].includes(next.text);
    default:
      return false;
  }
}

// A keyword that stands in a type slot. `<let`, `<struct`, ... cannot be
// Rust.
//
// `fn`, `impl` and `dyn` are NOT in the list, because they CAN be in a
// type slot: `PhantomData<fn() -> T>`, `Option<impl Into<String>>` and
// `Vec<dyn Error>` are ordinary Rust. The first measurement had them in
// and reported all three.
const TYPE_SLOT_KEYWORDS = new Set([
  'let', 'struct', 'enum', 'trait', 'match', 'else', 'pub',
  'const', 'static', 'loop', 'return', 'for', 'mut', 'if', 'ref',
  'move', 'unsafe', 'async', 'await', 'where', 'as', 'in', 'type', 'mod',
]);

// Punctuation that can never be followed directly by a word in healthy Rust.
// `}ections` and `)from_len` are splices: the block ended and the next
// line started in the middle of the file.
const GLUE_PUNCT = new Set(['}', ')', ';', ']']);

function detectSplicedLine(ctx) {
  const { code, tokens } = ctx;

  for (let k = 0; k < code.length; k++) {
    const t = code[k];

    if (t.type === 'ident') {
      for (const kw of GLUE_KEYWORDS) {
        const w = t.text;
        if (w.length <= kw.length || !w.endsWith(kw)) continue;
        const before = w[w.length - kw.length - 1];
        if (!IDENT_CHAR.test(before)) continue;
        const next = code[k + 1];
        if (!glueAccepts(kw, code, k)) continue;
        const at = t.start + (w.length - kw.length);
        ctx.add('S1', t.line, {
          detail: `the word "${w}" ends in the keyword "${kw}": the line carries the tail of one ` +
            `version and the head of another (splice at column ${at - ctx.lineStart(t.line) + 1})`,
          repair: `split the line at "${kw}": the head of the second version starts there. ` +
            `Keep the half that matches the neighbouring lines — the first half has to end where ` +
            `the previous line expects it, the second half has to parse on its own.`,
          evidence: ctx.lineText(t.line),
          offset: at,
        });
        break;
      }
      continue;
    }

    if (t.type === 'punct' && t.text === '<') {
      const next = code[k + 1];
      if (next && next.type === 'kw' && TYPE_SLOT_KEYWORDS.has(next.text) && t.end === next.start) {
        ctx.add('S1', t.line, {
          detail: `the keyword "${next.text}" stands in a type slot ("<${next.text}")`,
          repair: `the generic argument is gone: restore the type between "<" and ">" — the line ` +
            `has to read like the neighbouring generic uses.`,
          evidence: ctx.lineText(t.line),
          offset: t.start,
        });
      }
      continue;
    }

    if (t.type === 'punct' && GLUE_PUNCT.has(t.text)) {
      const next = code[k + 1];
      if (next && next.type === 'ident' && t.end === next.start) {
        ctx.add('S1', t.line, {
          detail: `"${t.text}" is glued to the word "${next.text}": a block ended and the next ` +
            `line began in the middle of a word`,
          repair: `the line was cut in the middle: put the break back between "${t.text}" and ` +
            `"${next.text}" — the tail after the break belongs to the next statement.`,
          evidence: ctx.lineText(t.line),
          offset: t.start,
        });
      }
    }
  }

  // The same splice, but inside a COMMENT.
  //
  // One of the observed defects was a doc comment and a line of code in
  // one line: `/// or, for an abslet Some(json) = ..`. A comment is code
  // to the reader of the file, so the rule has to look there too.
  //
  // Two restrictions keep the prose out:
  //
  //   * the parts in BACKTICKS are removed: the house style writes code in
  //     a comment inside backticks, and "// the `let x = 1;` binds" is a
  //     sentence, not a splice;
  //   * the comment has to carry an ASSIGNMENT. Without that, every
  //     English word that ends in a keyword fires: "construct an
  //     assistant message" ends in "struct", and eleven files said so.
  for (const t of tokens) {
    if (t.type !== 'comment') continue;
    if (!t.text.startsWith('//')) continue;
    const body = t.text.replace(/`[^`]*`/g, ' ');
    if (!/=/.test(body)) continue;
    const words = body.match(/[A-Za-z_][A-Za-z0-9_]*/g);
    if (!words) continue;
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      for (const kw of GLUE_KEYWORDS) {
        if (w.length <= kw.length || !w.endsWith(kw)) continue;
        const before = w[w.length - kw.length - 1];
        if (!IDENT_CHAR.test(before)) continue;
        const next = words[i + 1];
        if (!next) continue;
        if (next === kw) continue;
        // The word after the glued keyword has to look like the start of
        // the statement it begins.
        if (!/^[A-Za-z_]/.test(next)) continue;
        if (!glueAccepts(kw, [{ type: 'ident', text: next }, { type: 'ident', text: next }], 0)) continue;
        ctx.add('S1', t.line, {
          detail: `the comment carries the word "${w}", which ends in the keyword "${kw}" — ` +
            `a line of code was spliced into the comment`,
          repair: `the comment swallowed a line of code: split it. The code that follows the ` +
            `keyword belongs on its own line, below the comment.`,
          evidence: ctx.lineText(t.line),
          offset: t.start,
        });
        break;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Class S2 — HTML placeholder
// ---------------------------------------------------------------------------

// Tokens after which a `<word>` stands where a VALUE has to stand.
// A `<word>` after an identifier is a type (`Vec<usize>`, `Option<T>`), and
// that is ordinary Rust, so the context is what separates the two.
const VALUE_CONTEXT_KEYWORDS = new Set([
  'for', 'let', 'return', 'in', 'if', 'while', 'match', 'else', 'loop',
  'break', 'continue', 'yield', 'await',
]);

const VALUE_CONTEXT_PUNCT = new Set([
  '=', '==', '!=', '<', '>', '<=', '>=', '+', '-', '*', '/', '%', '^', '&', '|',
  '&&', '||', '=>', '(', '[', ',', '.', '+=', '-=', '*=', '/=', '%=', '^=',
  '&=', '|=', '<<', '>>', ';', '{', '}', '..', '..=',
]);

function detectHtmlPlaceholder(ctx) {
  const { code } = ctx;

  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'punct' || t.text !== '<') continue;

    const name = code[k + 1];
    const close = code[k + 2];
    if (!name || name.type !== 'ident' || !close || close.type !== 'punct' || close.text !== '>') continue;
    // The placeholder is a MARKUP token: no space inside it.
    if (t.end !== name.start || name.end !== close.start) continue;
    if (!/^[a-z][a-z0-9_]*$/.test(name.text)) continue;
    if (PRIMITIVE_TYPES.has(name.text)) continue;

    const prev = code[k - 1];
    if (!prev) continue;
    const inValueSlot = (prev.type === 'kw' && VALUE_CONTEXT_KEYWORDS.has(prev.text)) ||
      (prev.type === 'punct' && VALUE_CONTEXT_PUNCT.has(prev.text));
    if (!inValueSlot) continue;

    ctx.add('S2', t.line, {
      detail: `"<${name.text}>" stands where a value has to stand — an HTML placeholder, not Rust`,
      repair: `replace the placeholder by the real name: read the body of the loop and take the ` +
        `name it binds.`,
      evidence: ctx.lineText(t.line),
      offset: t.start,
    });
  }
}

// ---------------------------------------------------------------------------
// Class S3 — lost initializer
// ---------------------------------------------------------------------------

// An initializer that is a placeholder. All of these are invalid Rust, so
// this rule cannot fire on a healthy file.
const PLACEHOLDER_INITIALIZER = /^(?:\.\.\.?|\[\s*\.\.+\s*\]|vec!\s*\[\s*\.\.+\s*\])$/;

function detectLostInitializer(ctx) {
  const { code } = ctx;

  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'kw') continue;
    if (t.text !== 'let' && t.text !== 'const' && t.text !== 'static') continue;

    // The `=` of this binding: the first `=` at the same bracket depth.
    //
    // The search is bounded and index-based on purpose. Copying the rest
    // of the token array for every `let` was quadratic, and one file with
    // two thousand `let`s cost eight seconds.
    let eq = -1;
    for (let j = k + 1; j < code.length && j < k + 80; j++) {
      const u = code[j];
      if (u.type === 'punct' && (u.text === '{' || u.text === '(' || u.text === '[')) break;
      if (u.type === 'punct' && u.text === ';') break;
      if (u.type === 'punct' && u.text === '=') { eq = j; break; }
    }
    if (eq < 0) continue;

    // The initializer: the tokens up to the `;` of the statement.
    let stop = code.length;
    for (let j = eq + 1; j < code.length; j++) {
      if (code[j].type === 'punct' && code[j].text === ';') { stop = j; break; }
    }
    if (stop === eq + 1) {
      ctx.add('S3', t.line, {
        detail: `"${t.text}" has no initializer at all — the value is gone`,
        repair: `restore the initializer of the binding; the type after the colon says what it has to be.`,
        evidence: ctx.lineText(t.line),
        offset: code[eq].start,
      });
      continue;
    }

    const first = code[eq + 1];
    const last = code[stop - 1];
    const text = ctx.text(first.start, last.end);
    if (!PLACEHOLDER_INITIALIZER.test(text.trim())) continue;

    ctx.add('S3', t.line, {
      detail: `the initializer of "${t.text}" is the placeholder "${text.trim()}" — the content was lost`,
      repair: `rebuild the initializer from the context: the comment above the binding and the ` +
        `fields that are read from it say what has to be in there.`,
      evidence: ctx.lineText(t.line),
      offset: code[eq].start,
    });
  }
}

// ---------------------------------------------------------------------------
// Class S4 — lost binding
// ---------------------------------------------------------------------------

// The scanner below answers one question: is every free name in this file
// bound somewhere in this file?
//
// "Free" means: not a field access (`x.y`), not a path (`a::b`), not a
// macro (`m!`), not an attribute, not an import, not a struct-literal field
// name, not a lifetime. A free name that is bound nowhere is a
// name-resolution error — the compiler says "cannot find value" — and it
// is exactly the shape of the lost `let started = ..`.
//
// The file has to be self-contained enough for the question to have an
// answer. A glob import (`use crate::x::*;`) can bring in ANY name, so a
// file with one is not checked at all. The same holds for `extern crate`
// and for `include!`.
function detectLostBinding(ctx) {
  const bail = ctx.bailReason();
  if (bail) {
    ctx.note(`${ctx.rel()}: not checked for lost bindings — ${bail}`);
    return;
  }

  const bound = new Set();
  collectImports(ctx, bound);
  collectItemNames(ctx, bound);
  collectMacroBodies(ctx, bound);
  collectPatterns(ctx, bound);

  for (const use of collectFreeUses(ctx)) {
    if (bound.has(use.name)) continue;
    if (PRIMITIVE_TYPES.has(use.name)) continue;
    if (PRELUDE_NAMES.has(use.name)) continue;
    if (SOFT_KEYWORDS.has(use.name)) continue;

    // A name that is only ever mentioned in a comment is the other half of
    // the observed defect: the binding was described in the comment and
    // then lost.
    const mentioned = ctx.mentionsInComments(use.name);
    ctx.add('S4', use.line, {
      detail: `the name "${use.name}" is used but never bound in this file` +
        (mentioned.length
          ? ` (it is only mentioned in a comment${mentioned.length > 3 ? 's' : ''} on line ` +
            `${mentioned.slice(0, 3).join(', ')}${mentioned.length > 3 ? ', …' : ''})`
          : ''),
      repair: `declare "${use.name}" before the use. The use tells the type: ` +
        (use.hint
          ? `"${use.name}.${use.hint}" wants a mutable container, so ` +
            `let mut ${use.name}: <Container> = <Container>::new(); above the use is the usual shape.`
          : `a "let ${use.name}" above the use is the usual shape.`),
      evidence: ctx.lineText(use.line),
      offset: use.start,
    });
  }
}

// The reason a file cannot be checked for lost bindings, or null.
//
// A glob import does NOT end the check: it only makes the names in ITS
// scope undecidable. `extern crate` and `include!` do end it, because
// they can bring in anything.
function bailReason(ctx) {
  const text = ctx.codeText();
  if (/\bextern\s+crate\b/.test(text)) return 'it declares `extern crate` (unknown names)';
  if (/\binclude!\s*\(/.test(text)) return 'it includes another file (`include!`)';
  return null;
}

// Every name a `use` statement brings into the file.
function collectImports(ctx, bound) {
  const { code } = ctx;
  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'kw' || t.text !== 'use') continue;

    let end = -1;
    for (let j = k + 1; j < code.length && j < k + 200; j++) {
      if (code[j].type === 'punct' && code[j].text === ';') { end = j; break; }
    }
    if (end < 0) continue;
    const text = ctx.text(t.start, code[end].start);

    // `use a::{b, c as d};` — the names inside the braces.
    for (const m of text.matchAll(/\{([^{}]*)\}/g)) {
      for (const part of m[1].split(',')) {
        const alias = /\bas\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(part);
        const name = alias ? alias[1] : /^\s*([A-Za-z_][A-Za-z0-9_]*)/.exec(part);
        if (name) bound.add(name[1]);
      }
    }
    // The last segment of every path that is not inside braces.
    const outer = text.replace(/\{[^{}]*\}/g, '');
    for (const part of outer.split(',')) {
      const alias = /\bas\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(part);
      if (alias) { bound.add(alias[1]); continue; }
      const seg = /([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(part.replace(/^\s*use\s+/, ''));
      if (seg) bound.add(seg[1]);
    }
    k = end;
  }
}

// The names an item introduces: functions, types, constants, modules,
// macros — and the bindings of a `let`.
function collectItemNames(ctx, bound) {
  const { code } = ctx;
  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'kw') continue;
    const next = code[k + 1];
    if (!next) continue;

    if (['fn', 'struct', 'enum', 'trait', 'type', 'mod', 'union', 'const', 'static'].includes(t.text)) {
      if (next.type === 'ident') { bound.add(next.text); k += 1; }
      continue;
    }
    if (t.text === 'let') {
      // `let mut x` — `mut` is a KEYWORD, so the token type is not `ident`.
      if (next.type === 'kw' && next.text === 'mut') {
        const name = code[k + 2];
        if (name && name.type === 'ident') { bound.add(name.text); k += 2; }
        continue;
      }
      if (next.type === 'ident') { bound.add(next.text); k += 1; }
      continue;
    }
  }
}

// The names a `macro_rules!` body mentions. A macro is expanded at the
// place it is called, but its body is resolved where it is written, so a
// free name inside it may well come from a module the file does not name.
// They are collected rather than reported.
function collectMacroBodies(ctx, bound) {
  const { code } = ctx;
  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'ident' || t.text !== 'macro_rules') continue;
    const bang = code[k + 1];
    const open = code[k + 2];
    if (!bang || bang.type !== 'punct' || bang.text !== '!') continue;
    if (!open || open.type !== 'punct' || open.text !== '{') continue;
    const close = matchBracket(code, k + 2);
    if (close < 0) continue;
    for (let j = k + 3; j < close; j++) {
      const u = code[j];
      if (u.type !== 'ident') continue;
      if (KEYWORDS.has(u.text)) continue;
      if (u.text.startsWith('_')) continue;
      bound.add(u.text);
    }
    k = close;
  }
}

// The names a pattern introduces: `let` bindings, `for` bindings, function
// parameters, closure parameters and match-arm patterns.
//
// Over-collecting is the safe direction here: a name that is collected but
// is not really a binding only means one finding less, while a name that
// is NOT collected produces a false alarm.
function collectPatterns(ctx, bound) {
  const { code } = ctx;

  for (let k = 0; k < code.length; k++) {
    const t = code[k];

    if (t.type === 'kw' && t.text === 'let') {
      const stop = patternEnd(code, k + 1);
      collectPatternTokens(code.slice(k + 1, stop), bound);
      continue;
    }
    if (t.type === 'kw' && t.text === 'for') {
      // The pattern of a `for` loop. The search is bounded: the `in` of a
      // for head is a few tokens away, and an unbounded search made every
      // file with many loops quadratic.
      for (let j = k + 1; j < code.length && j < k + 40; j++) {
        if (code[j].type === 'kw' && code[j].text === 'in') {
          collectPatternTokens(code.slice(k + 1, j), bound);
          break;
        }
        if (code[j].type === 'punct' && (code[j].text === '{' || code[j].text === ';')) break;
      }
      continue;
    }
    if (t.type === 'kw' && t.text === 'fn') {
      // The parameter list of the signature. Bounded: the `(` follows the
      // name and the generics.
      let open = -1;
      for (let j = k + 1; j < code.length && j < k + 40; j++) {
        if (code[j].type === 'punct' && code[j].text === '(') { open = j; break; }
        if (code[j].type === 'punct' && (code[j].text === '{' || code[j].text === ';')) break;
      }
      if (open > 0) {
        const close = matchBracket(code, open);
        if (close > 0) collectPatternTokens(code.slice(open + 1, close), bound, true);
      }
      continue;
    }
    if (t.type === 'punct' && t.text === '|' && !(code[k + 1] && code[k + 1].text === '|')) {
      // Closure parameters: `|a, b: T|`. Bounded for the same reason.
      for (let j = k + 1; j < code.length && j < k + 40; j++) {
        const u = code[j];
        if (u.type === 'punct' && u.text === '|') {
          collectPatternTokens(code.slice(k + 1, j), bound, true);
          break;
        }
        if (u.type === 'punct' && (u.text === ';' || u.text === '{' || u.text === '}')) break;
      }
      continue;
    }
    if (t.type === 'punct' && t.text === '=>') {
      // A match arm: the pattern is everything since the last arm boundary.
      //
      // The scan has to count brackets. `ReleaseSub::Sign { dir, key } =>`
      // binds `dir` and `key`, and a scan that stops at the `{` sees only
      // the path — which is how sixteen struct-pattern bindings in
      // `cli/src/main.rs` looked like lost names.
      let start = k - 1;
      let depth = 0;
      while (start >= 0) {
        const u = code[start];
        if (u.type === 'punct') {
          if (['}', ')', ']'].includes(u.text)) { depth++; start--; continue; }
          if (['{', '(', '['].includes(u.text)) {
            if (depth === 0) break;
            depth--;
            start--;
            continue;
          }
          if (depth === 0 && [',', ';'].includes(u.text)) break;
          if (depth === 0 && u.text === '=>') break;
        }
        start--;
      }
      collectPatternTokens(code.slice(start + 1, k), bound);
      continue;
    }
  }
}

// The end of a `let` pattern: the `=` or the `;` that ends the binding.
function patternEnd(code, from) {
  for (let j = from; j < code.length; j++) {
    const u = code[j];
    if (u.type === 'punct' && (u.text === '=' || u.text === ';')) return j;
    if (u.type === 'punct' && (u.text === '{' || u.text === '(' || u.text === '[')) {
      const close = matchBracket(code, j);
      if (close > 0) return close + 1;
    }
  }
  return code.length;
}

// The index of the bracket that closes the one at `open`.
function matchBracket(code, open) {
  const pairs = { '(': ')', '[': ']', '{': '}' };
  const want = pairs[code[open].text];
  let depth = 0;
  for (let j = open; j < code.length; j++) {
    const u = code[j];
    if (u.type !== 'punct') continue;
    if (u.text === code[open].text) depth++;
    else if (u.text === want) {
      depth--;
      if (depth === 0) return j;
    }
  }
  return -1;
}

// Collect the names a pattern binds.
//
// `isParamList` says whether the tokens come from a parameter list. There
// the shape is `name: Type` and the name IS the binding; in a `let` or a
// match arm the shape `name: value` means a FIELD and the binding is the
// value behind the colon. Getting that wrong lost every parameter of
// every function in the tree.
function collectPatternTokens(tokens, bound, isParamList) {
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.type !== 'ident') continue;
    if (KEYWORDS.has(t.text)) continue;
    const prev = tokens[i - 1];
    const next = tokens[i + 1];
    // `name: Type` — in a parameter list that is the binding, everywhere
    // else it is a field name.
    if (!isParamList && next && next.type === 'punct' && next.text === ':') continue;
    // `Type::name` — a path, not a binding.
    if (prev && prev.type === 'punct' && prev.text === '::') continue;
    bound.add(t.text);
  }
}

// Every free use of a name in the file.
function collectFreeUses(ctx) {
  const { code } = ctx;
  const uses = [];

  // Ranges that cannot contain a free name: the contents of a macro call,
  // the contents of an attribute and the contents of a `use` statement. A
  // macro body is expanded elsewhere and its names are not resolved here;
  // an attribute holds a path or a literal, not a value.
  const opaque = opaqueRanges(code);

  // Struct literals: `Foo { bar }` and `Foo { bar: value }`. The bare
  // name is a field of `Foo`, which may live in another file.
  const literalFields = structLiteralFields(code);

  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'ident') continue;
    if (KEYWORDS.has(t.text)) continue;
    if (t.text === '_') continue;
    if (!/^[a-z_][a-z0-9_]*$/.test(t.text)) continue;

    if (inRange(opaque, t.start)) continue;
    if (literalFields.has(t.start)) continue;

    // A name in a scope with a glob import cannot be judged: the glob may
    // have brought it in.
    const scope = ctx.scopeAt[k] || '';
    let unknown = false;
    for (const g of ctx.globScopes) {
      if (g === '' || scope === g || scope.startsWith(g + '/')) { unknown = true; break; }
    }
    if (unknown) continue;

    const prev = code[k - 1];
    const next = code[k + 1];
    if (prev && prev.type === 'punct' && ['.', '::', '#', '$'].includes(prev.text)) continue;
    if (next && next.type === 'punct' && (next.text === '!' || next.text === ':' || next.text === '::')) continue;

    uses.push({
      name: t.text,
      line: t.line,
      start: t.start,
      hint: hintForUse(code, k),
    });
  }
  return uses;
}

// The method the name is used with — the hint that tells the reader which
// container type the missing binding has to have.
function hintForUse(code, k) {
  const next = code[k + 1];
  if (next && next.type === 'punct' && next.text === '.') {
    const after = code[k + 2];
    if (after && after.type === 'ident') return after.text;
  }
  return '';
}

// The ranges of macro calls, attributes and `use` statements.
function opaqueRanges(code) {
  const ranges = [];
  for (let k = 0; k < code.length; k++) {
    const t = code[k];

    if (t.type === 'punct' && t.text === '#') {
      // `#![..]` (an inner attribute) as well as `#[..]`.
      let open = k + 1;
      if (code[open] && code[open].type === 'punct' && code[open].text === '!') open++;
      const bracket = code[open];
      if (bracket && bracket.type === 'punct' && bracket.text === '[') {
        const close = matchBracket(code, open);
        if (close > 0) { ranges.push([code[k].start, code[close].end]); k = close; continue; }
      }
    }

    if (t.type === 'kw' && t.text === 'use') {
      for (let j = k + 1; j < code.length; j++) {
        if (code[j].type === 'punct' && code[j].text === ';') {
          ranges.push([code[k].start, code[j].end]);
          k = j;
          break;
        }
      }
      continue;
    }

    if (t.type === 'ident' || t.type === 'kw') {
      const bang = code[k + 1];
      if (!bang || bang.type !== 'punct' || bang.text !== '!') continue;
      const open = code[k + 2];
      if (!open || open.type !== 'punct') continue;
      if (!['(', '[', '{'].includes(open.text)) continue;
      const close = matchBracket(code, k + 2);
      // `k = close`, not `close + 1`: the loop increments `k` itself, and
      // skipping one token too many meant that the `#` of the next
      // attribute was never seen — `derive` was then a free name in
      // `module_registry.rs`.
      if (close > 0) { ranges.push([code[k].start, code[close].end]); k = close; }
    }
  }
  return ranges;
}

function inRange(ranges, pos) {
  for (const [a, b] of ranges) if (pos >= a && pos < b) return true;
  return false;
}

// The start offsets of the names that are struct-literal field names.
function structLiteralFields(code) {
  const fields = new Set();
  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'punct' || t.text !== '{') continue;
    // Is this brace a struct literal? The token before it has to be a type
    // name (upper case) or the end of a generic argument list after one.
    let j = k - 1;
    if (j < 0) continue;
    if (code[j].type === 'punct' && code[j].text === '>') {
      let depth = 0;
      while (j >= 0) {
        if (code[j].type === 'punct' && code[j].text === '>') depth++;
        else if (code[j].type === 'punct' && code[j].text === '<') {
          depth--;
          if (depth === 0) break;
        }
        j--;
      }
      j--;
    }
    const before = code[j];
    if (!before || before.type !== 'ident') continue;
    if (!/^[A-Z]/.test(before.text) && before.text !== 'Self') continue;

    const close = matchBracket(code, k);
    if (close < 0) continue;
    for (let m = k + 1; m < close; m++) {
      const u = code[m];
      if (u.type !== 'ident') continue;
      const nxt = code[m + 1];
      const prv = code[m - 1];
      // `field: value` — the field name.
      if (nxt && nxt.type === 'punct' && nxt.text === ':') { fields.add(u.start); continue; }
      // A value after a colon is a real value, not a field name.
      if (prv && prv.type === 'punct' && prv.text === ':') continue;
      // `field` — the shorthand.
      fields.add(u.start);
    }
  }
  return fields;
}

// ---------------------------------------------------------------------------
// Class S5 — duplicated block
// ---------------------------------------------------------------------------

// How many lines a block body has to have before the rule calls it a
// duplicate. Three is the smallest number that survives the `#[test]`
// header of two similar test functions: the header and the `assert!` are
// equal, but the function name in between is not, so the run breaks there.
const MIN_DUPLICATE_BODY = 3;

// The bodies of the block-like items: a constant or a static with an array
// value, an enum, a struct.
//
// The rule asks for the BODY, not for "three equal lines anywhere". The
// first version asked for the latter and produced 345 findings on a
// healthy tree, because two CLI commands that do the same thing share
// their first three lines. A body of a named block is a much tighter
// notion: it says "this array, this list of variants — it is here twice".
function blockItemBodies(ctx) {
  const { code, lines } = ctx;
  const out = [];

  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'kw') continue;

    let open = null;
    let limit = 60;

    if (t.text === 'const' || t.text === 'static') {
      // The value: the first bracket group after the `=`.
      for (let j = k + 1; j < code.length && j < k + limit; j++) {
        const u = code[j];
        if (u.type === 'punct' && u.text === ';') break;
        if (u.type === 'punct' && u.text === '=') {
          for (let m = j + 1; m < code.length && m < j + 12; m++) {
            const v = code[m];
            if (v.type === 'punct' && (v.text === '[' || v.text === '{')) { open = m; break; }
            if (v.type === 'punct' && v.text === ';') break;
          }
          break;
        }
      }
    } else if (t.text === 'enum' || t.text === 'struct' || t.text === 'union') {
      for (let j = k + 1; j < code.length && j < k + limit; j++) {
        const u = code[j];
        if (u.type === 'punct' && u.text === '{') { open = j; break; }
        if (u.type === 'punct' && u.text === ';') break;
      }
    }
    if (open === null) continue;

    const close = matchBracket(code, open);
    if (close < 0) continue;

    const bodyLines = [];
    for (let n = code[open].line + 1; n < code[close].line; n++) {
      const text = lines[n - 1];
      if (text === undefined) continue;
      const norm = normalizeLine(text);
      if (norm === '') continue;
      bodyLines.push({ line: n, norm });
    }
    if (bodyLines.length < MIN_DUPLICATE_BODY) continue;

    const nameTok = code[k + 1];
    out.push({
      headLine: t.line,
      kind: t.text,
      name: nameTok && nameTok.type === 'ident' ? nameTok.text : '<anonymous>',
      bodyLines,
    });
  }
  return out;
}

// The same block body twice in one file: once under its head, once as a
// fragment in the middle of the code.
function detectDuplicatedBlock(ctx) {
  const bodies = blockItemBodies(ctx);
  if (bodies.length === 0) return;

  // The significant lines of the file, in order.
  const sig = [];
  for (let i = 0; i < ctx.lines.length; i++) {
    const norm = normalizeLine(ctx.lines[i]);
    if (norm === '') continue;
    sig.push({ norm, line: i + 1 });
  }
  const indexOfLine = new Map();
  sig.forEach((s, i) => indexOfLine.set(s.line, i));

  // A cheap index: the first three lines of every stretch of significant
  // lines. Only the candidates it finds are verified in full.
  const KEY_LEN = 3;
  const index = new Map();
  for (let i = 0; i + KEY_LEN <= sig.length; i++) {
    const key = sig.slice(i, i + KEY_LEN).map((s) => s.norm).join('\n');
    if (!index.has(key)) index.set(key, []);
    index.get(key).push(i);
  }

  for (const body of bodies) {
    const key = body.bodyLines.slice(0, KEY_LEN).map((s) => s.norm).join('\n');
    const candidates = index.get(key) || [];
    for (const start of candidates) {
      const startLine = sig[start].line;
      if (startLine === body.bodyLines[0].line) continue;      // the head copy itself
      // A copy that stands inside a struct or enum body is a copy of
      // FIELDS, and two structs with the same fields are ordinary Rust.
      // The fragment of the observed defect stands in the middle of the
      // code, not in a type body.
      if (ctx.structBodyLines.has(startLine)) continue;
      // The copy has to be a WHOLE group: the line after it closes the
      // block. Without this, the five flags of `DANGEROUS` matched the
      // first five flags of `DANGEROUS_FLAGS` — a prefix, not a copy.
      const lastLine = sig[start + body.bodyLines.length - 1].line;
      const after = (ctx.lines[lastLine] || '').trim();
      if (!/[\]\}\)]/.test(after)) continue;
      // The copy has to be a STATEMENT, not the tail of an expression.
      // `Self::Owner => &[ OrgRead, ... ]` lists the same variants as the
      // enum — and that is ordinary Rust, not a fragment.
      const prev = previousSignificantLine(ctx, startLine);
      if (prev && EXPRESSION_CONTINUATION.test(prev)) continue;
      // Verify the whole body.
      let same = true;
      for (let i = 0; i < body.bodyLines.length; i++) {
        if (start + i >= sig.length || sig[start + i].norm !== body.bodyLines[i].norm) { same = false; break; }
      }
      if (!same) continue;

      ctx.add('S5', startLine, {
        detail: `the body of "${body.kind} ${body.name}" (line ${body.headLine}) stands in the file ` +
          `a second time, on lines ${startLine}–${lastLine} — there it is a fragment without a head`,
        repair: `delete the fragment: keep the copy under its head (line ${body.headLine}) and ` +
          `remove lines ${startLine}–${lastLine}.`,
        evidence: ctx.lineText(startLine),
        offset: null,
      });
    }
  }
}

// A line that ends in a way that says "the next line continues this
// expression".
const EXPRESSION_CONTINUATION = /[\[\(,=+?:.]$|\+=|&&|\|\||=>$/;

// The last significant line before `line`.
function previousSignificantLine(ctx, line) {
  for (let n = line - 1; n >= 1; n--) {
    const norm = normalizeLine(ctx.lines[n - 1]);
    if (norm === '') continue;
    return norm;
  }
  return null;
}

// The duplicate item names of one file — the same constant, function or
// type declared twice in the same scope.
//
// The `cfg` predicates are part of the identity: `#[cfg(unix)] fn f()` and
// `#[cfg(not(unix))] fn f()` are two declarations of one function, and
// Rust is happy with them. Without the predicates, `cli/src/lib.rs`
// reported `is_root` as a duplicate — the two definitions sit four lines
// apart and are mutually exclusive.
function detectDuplicateItems(ctx) {
  const seen = new Map();
  for (const item of ctx.items) {
    const key = `${item.scope}|${item.name}|${item.cfg}`;
    if (seen.has(key)) {
      ctx.add('S5', item.line, {
        detail: `"${item.name}" is declared twice in the same scope (first on line ${seen.get(key)})`,
        repair: `delete one of the two declarations. The copy that stands in the middle of the ` +
          `code without a head is the one the splice left behind.`,
        evidence: ctx.lineText(item.line),
        offset: null,
      });
    } else {
      seen.set(key, item.line);
    }
  }
}

// The `cfg` predicates that stand above an item. Two items with the same
// name but different predicates are two declarations of one thing.
function cfgSignature(lines, itemLine) {
  const cfgs = [];
  for (let n = itemLine - 1; n >= 1; n--) {
    const t = (lines[n - 1] || '').trim();
    if (t === '') break;
    if (!t.startsWith('#[')) break;
    const m = /^#\[\s*cfg\s*\((.*)\)\s*\]$/.exec(t);
    if (m) cfgs.push(m[1].replace(/\s+/g, ' ').trim());
  }
  return cfgs.sort().join(' | ');
}

function normalizeLine(text) {
  const noComment = text.replace(/\/\/.*$/, '').replace(/\/\*.*?\*\//g, '');
  return noComment.replace(/\s+/g, ' ').trim();
}

// ---------------------------------------------------------------------------
// Class S6 — moved struct head
// ---------------------------------------------------------------------------

// A field is `name: Type,`.
//
// The `(?!:)` matters: `libc::SYS_init_module,` is an element of a
// constant array, not a field, and the first version of this rule
// reported forty of them in `sandbox/linux.rs`.
const FIELD_LINE = /^\s*(?:pub(?:\s*\([^)]*\))?\s+)?([a-z_][a-z0-9_]*)\s*:(?!:)\s*[^;]+,\s*$/;

function detectMovedStructHead(ctx) {
  for (const block of ctx.blocks) {
    if (!['struct', 'enum', 'union'].includes(block.kind)) continue;

    // (6b) The head stands, but the body is empty: the fields are
    // somewhere else.
    if (block.body.length === 0) {
      ctx.add('S6', block.line, {
        detail: `"${block.kind} ${block.name} {" has an empty body — the fields stand somewhere else`,
        repair: `move the head over the fields, or move the fields back under the head.`,
        evidence: ctx.lineText(block.line),
        offset: null,
      });
      continue;
    }

    // (6c) The body holds something that cannot be a field.
    //
    // Only the lines of the body ITSELF count. A variant with a block body
    // (`Quote { cost_micros: u64, }`) holds fields one level deeper, and
    // those fields are perfectly ordinary.
    const own = block.body.filter((l) => ctx.depthAt(l.line) === block.depth + 1 &&
      !ctx.attributeLines.has(l.line));
    const bad = own.find((l) => !isFieldish(l.text, block.kind));
    if (bad) {
      ctx.add('S6', block.line, {
        detail: `the body of "${block.kind} ${block.name}" holds "${bad.text.trim()}" — a ` +
          `${block.kind} body can only hold ${block.kind === 'enum' ? 'variants' : 'fields'}`,
        repair: `the head belongs to the fields, not to this code: put the head back over the run ` +
          `of "${block.kind === 'enum' ? 'Variant,' : 'name: Type,'}" lines and leave this position ` +
          `to the code.`,
        evidence: ctx.lineText(block.line),
        offset: null,
      });
    }
  }

  // (6d) Fields without a head: at the top level of a file, a line that
  // reads like a field is not Rust.
  for (const line of ctx.topLevelFieldLines) {
    ctx.add('S6', line.line, {
      detail: `"${line.text.trim()}" reads like a struct field, but no struct head stands over it`,
      repair: `put the missing head over the fields — the struct name is usually named in the ` +
        `comment above or in the place the fields are used.`,
      evidence: ctx.lineText(line.line),
      offset: null,
    });
  }
}

// Is this line something a struct/enum body may hold?
//
// A struct body holds fields (`name: Type,`), an enum body holds variants
// (`Name,` / `Name(Type),`). Both may hold doc comments and attributes.
// Getting this wrong is what produced 1700 findings on a healthy tree:
// `Text(String),` is a variant, not a broken field.
function isFieldish(text, kind) {
  const t = text.trim();
  if (t === '') return true;
  if (t.startsWith('//')) return true;
  if (t.startsWith('#[')) return true;
  if (kind === 'enum' || kind === 'union') {
    // A variant: `Name,` / `Name(Type),` / `Name = expr,` / `Name {` (a
    // variant with a block body) / `Name { .. }` (a block body on one line).
    // The type may hold one level of nested brackets: `ToolCalls(Vec<(String,
    // String)>),` is an ordinary variant.
    const head = '(?:pub(?:\\s*\\([^)]*\\))?\\s+)?[A-Za-z_][A-Za-z0-9_]*';
    const tuple = '\\((?:[^()]|\\([^()]*\\))*\\)';
    return new RegExp(`^${head}(?:${tuple})?(?:\\s*=\\s*[^,]+)?\\s*,?$`).test(t) ||
      new RegExp(`^${head}\\s*\\{.*\\}\\s*,?$`).test(t) ||
      new RegExp(`^${head}\\s*\\{$`).test(t);
  }
  return /^(?:pub(?:\s*\([^)]*\))?\s+)?[A-Za-z_][A-Za-z0-9_]*\s*:/.test(t);
}

// ---------------------------------------------------------------------------
// Class S7 — flattened indentation
// ---------------------------------------------------------------------------

function detectFlattenedIndent(ctx) {
  const runs = [];
  let current = null;

  for (const info of ctx.depthInfo) {
    const flattened = info.depth > 0 && info.indent === 0 && info.isCode && !info.isCommentOnly &&
      !info.startsWithCloser && !info.isInsideLiteral;
    if (flattened) {
      if (!current) current = { from: info, to: info };
      else current.to = info;
      continue;
    }
    if (current) { runs.push(current); current = null; }
  }
  if (current) runs.push(current);

  for (const run of runs) {
    ctx.add('S7', run.from.line, {
      detail: `lines ${run.from.line}–${run.to.line} sit at column 0 although a block is open ` +
        `(block depth ${run.from.depth}) — the block lost its indentation`,
      repair: `indent the block again (${run.from.depth} level(s); the house style is 4 spaces per ` +
        `level) and check the closing brace: the splice usually adds one "}" too many.`,
      evidence: ctx.lineText(run.from.line),
      offset: null,
    });
  }

  // The `}` too many: the braces of the file do not balance.
  if (ctx.braceBalance !== 0) {
    const line = ctx.lastBraceLine || ctx.lineCount;
    ctx.add('S7', line, {
      detail: ctx.braceBalance < 0
        ? `the file has ${-ctx.braceBalance} closing brace(s) too many`
        : `the file is missing ${ctx.braceBalance} closing brace(s)`,
      repair: `find the brace that does not belong (the last one before the end of the file) and ` +
        `remove it — the splice usually leaves one "}" extra.`,
      evidence: ctx.lineText(line),
      offset: null,
    });
  }
}

// ---------------------------------------------------------------------------
// Class S8 — escape turned into a real line break
// ---------------------------------------------------------------------------

function detectBrokenEscape(ctx) {
  for (const lit of ctx.plainStrings) {
    const breaks = lit.breaks;
    if (breaks.length < 2) continue;
    const bare = breaks.filter((b) => !b.cont);
    const conts = breaks.filter((b) => b.cont);
    if (bare.length === 0 || conts.length === 0) continue;
    // A continuation that OPENS the literal is the house style for a
    // literal whose text starts on the next line ("\<newline>text"). It
    // does not make the literal mixed — but only when it is the ONLY
    // continuation.
    if (conts.length === 1 && conts[0] === breaks[0]) continue;

    const first = bare[0];
    ctx.add('S8', first.line, {
      detail: `the string literal mixes "\\"-continuations with a bare line break — the break on ` +
        `line ${first.line} is a "\\n" that became a real newline`,
      repair: `write the escape back: the break on line ${first.line} has to be the two characters ` +
        `\\n inside the literal, otherwise the literal ends and the rest of the file becomes code.`,
      evidence: ctx.lineText(first.line),
      offset: first.offset,
    });
  }
}

// ---------------------------------------------------------------------------
// The scan context
// ---------------------------------------------------------------------------

// Build everything the detectors need from one source text.
function buildContext(src, opts) {
  const lines = src.split(/\r?\n/);
  const tokens = tokenize(src);
  const code = tokens.filter((t) => t.type !== 'comment');

  const findings = [];
  const notes = [];

  const ctx = {
    src,
    lines,
    tokens,
    code,
    findings,
    notes,
    opts: opts || {},
    lineCount: lines.length,
    lineOffsets: null,
    maskedCode: maskForScan(src),

    lineText(n) {
      const l = lines[n - 1];
      return l === undefined ? '' : l;
    },
    lineStart(n) {
      if (!ctx.lineOffsets) {
        ctx.lineOffsets = [];
        let at = 0;
        for (const l of lines) {
          ctx.lineOffsets.push(at);
          at += l.length + 1;
        }
      }
      return ctx.lineOffsets[n - 1] || 0;
    },
    // The line an offset stands on. A binary search over the line starts,
    // because counting the newlines in front of an offset is quadratic in
    // the number of queries.
    lineOfOffset(offset) {
      if (!ctx.lineOffsets) {
        ctx.lineOffsets = [];
        let at = 0;
        for (const l of lines) {
          ctx.lineOffsets.push(at);
          at += l.length + 1;
        }
      }
      const starts = ctx.lineOffsets;
      let lo = 0;
      let hi = starts.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (starts[mid] <= offset) lo = mid;
        else hi = mid - 1;
      }
      return lo + 1;
    },
    text(from, to) {
      return src.slice(from, to);
    },
    depthAt(line) {
      const info = ctx.depthInfo[line - 1];
      return info ? info.depth : 0;
    },
    rel() {
      return ctx.opts.rel || '<source>';
    },
    codeText() {
      return ctx.maskedCode;
    },
    note(text) {
      notes.push(text);
    },
    add(classId, line, extra) {
      findings.push({
        classId,
        classLabel: (CLASS_BY_ID.get(classId) || {}).label || classId,
        line,
        file: ctx.opts.rel || '<source>',
        evidence: (extra && extra.evidence) !== undefined ? extra.evidence : ctx.lineText(line),
        detail: (extra && extra.detail) || '',
        repair: (extra && extra.repair) || '',
        offset: extra && extra.offset !== undefined ? extra.offset : null,
      });
    },
  };

  ctx.bailReason = () => bailReason(ctx);
  ctx.mentionsInComments = (name) => {
    const hits = [];
    const re = new RegExp(`\\b${name}\\b`);
    for (const t of tokens) {
      if (t.type !== 'comment') continue;
      if (re.test(t.text)) hits.push(t.line);
    }
    return hits;
  };

  // ---- the blocks, the depth and the scopes -----------------------------
  //
  // One walk does all three: every `{` opens a block, every `}` closes
  // one, and the block remembers which header introduced it.
  ctx.depthInfo = [];
  ctx.items = [];
  ctx.blocks = [];
  ctx.topLevelFieldLines = [];
  ctx.lastBraceLine = null;

  let depth = 0;
  const stack = [];                       // the open blocks
  let pending = null;                    // { kind, name, line } of the header
  let scopeCounter = 0;
  const scopeStack = [];                 // the scope path of the current position
  const scopeAt = [];                    // the scope path of every code token

  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    scopeAt[k] = scopeStack.join('/');

    if (t.type === 'kw' && ['struct', 'enum', 'union', 'trait', 'impl', 'fn', 'mod'].includes(t.text)) {
      const nameTok = code[k + 1];
      pending = {
        kind: t.text,
        name: nameTok && nameTok.type === 'ident' ? nameTok.text : '<anon>',
        line: t.line,
      };
    }

    if (t.type === 'punct' && t.text === '{') {
      const kind = pending ? pending.kind : null;
      const name = pending ? pending.name : null;
      const headerLine = pending ? pending.line : t.line;
      const block = {
        kind,
        name,
        line: headerLine,
        openLine: t.line,
        indent: indentOf(lines[t.line - 1] || ''),
        depth,
        scope: scopeStack.join('/'),
        body: [],
        bodyEnd: null,
      };
      if (kind) ctx.blocks.push(block);
      scopeCounter += 1;
      stack.push({ block, scope: scopeCounter, kind, name });
      scopeStack.push(kind ? `${kind}:${name}#${scopeCounter}` : `block#${scopeCounter}`);
      pending = null;
      depth++;
      continue;
    }

    if (t.type === 'punct' && t.text === '}') {
      depth--;
      const top = stack.pop();
      if (top) {
        if (top.block) top.block.bodyEnd = t.line;
        scopeStack.pop();
      }
      ctx.lastBraceLine = t.line;
      continue;
    }
  }
  ctx.braceBalance = depth;
  ctx.scopeAt = scopeAt;

  // The scopes in which a glob import stands. Inside such a scope every
  // name may come from somewhere else, so the free names there cannot be
  // judged.
  //
  // The scope matters: `use super::*;` inside `mod tests` says nothing
  // about the production code above it. The first version of this scanner
  // gave up on the WHOLE file when it saw a glob import anywhere, and 189
  // of the 215 files in this repository were therefore never checked for a
  // lost binding — most of them because their TEST module has a glob
  // import.
  ctx.globScopes = new Set();
  for (let k = 0; k < code.length; k++) {
    const t = code[k];
    if (t.type !== 'kw' || t.text !== 'use') continue;
    let end = null;
    for (let j = k + 1; j < code.length; j++) {
      if (code[j].type === 'punct' && code[j].text === ';') { end = code[j]; break; }
    }
    if (!end) continue;
    const text = ctx.text(t.start, end.start);
    if (!/\*/.test(text)) continue;
    ctx.globScopes.add(scopeAt[k]);
  }

  // The lines of every block body.
  for (const block of ctx.blocks) {
    const body = [];
    for (let n = block.openLine + 1; n < (block.bodyEnd || block.openLine); n++) {
      const text = lines[n - 1];
      if (text === undefined) continue;
      body.push({ line: n, text });
    }
    block.body = body;
  }

  // The lines that stand inside the body of a type. A duplicate of a type
  // body that stands there is a second type with the same fields, which is
  // ordinary Rust.
  ctx.structBodyLines = new Set();
  for (const block of ctx.blocks) {
    if (!['struct', 'enum', 'union'].includes(block.kind)) continue;
    for (const l of block.body) ctx.structBodyLines.add(l.line);
  }

  // The lines that stand inside an attribute. A `#[serde(\n default,\n ..)]`
  // spans several lines, and its continuation lines are not fields of the
  // struct they stand in.
  //
  // The line of an offset is looked up, not counted: counting the newlines
  // in front of every attribute made the scan quadratic, and one file with
  // four hundred attributes took half a minute.
  ctx.attributeLines = new Set();
  for (const [a, b] of opaqueRanges(code)) {
    const first = ctx.lineOfOffset(a);
    const last = ctx.lineOfOffset(b - 1);
    for (let n = first; n <= last; n++) ctx.attributeLines.add(n);
  }

  // The items of the file, with the scope they live in.
  {
    let d = 0;
    const scopes = [];
    let scopeCounter = 0;
    const pendingStack = [];
    for (let k = 0; k < code.length; k++) {
      const t = code[k];
      if (t.type === 'kw' && ['fn', 'struct', 'enum', 'trait', 'type', 'mod', 'union', 'const', 'static'].includes(t.text)) {
        const nameTok = code[k + 1];
        if (nameTok && nameTok.type === 'ident') {
          ctx.items.push({
            name: nameTok.text,
            kind: t.text,
            line: t.line,
            scope: scopes.join('/'),
            cfg: cfgSignature(lines, t.line),
          });
          k += 1;
        }
        continue;
      }
      if (t.type === 'punct' && t.text === '{') {
        scopeCounter += 1;
        scopes.push(`#${scopeCounter}`);
        d++;
        continue;
      }
      if (t.type === 'punct' && t.text === '}') {
        scopes.pop();
        d--;
        continue;
      }
    }
  }

  // The depth and the indentation of every line.
  {
    let d = 0;
    let parens = 0;
    const perLine = new Map();
    for (const t of code) {
      if (!perLine.has(t.line)) {
        perLine.set(t.line, { depth: d, parens, indent: indentOf(lines[t.line - 1] || '') });
      }
      if (t.type === 'punct') {
        if (t.text === '{') d++;
        else if (t.text === '}') d--;
        else if (t.text === '(') parens++;
        else if (t.text === ')') parens--;
      }
    }
    const commentOnly = new Set();
    for (const t of tokens) {
      if (t.type !== 'comment') continue;
      let other = false;
      for (const u of code) {
        if (u.line === t.line) { other = true; break; }
      }
      if (!other) commentOnly.add(t.line);
    }
    // A line that starts with a closing brace ends the block it is in, so
    // it sits one level less deep. It is not flattened.
    const firstTokenOf = new Map();
    for (const t of code) {
      if (!firstTokenOf.has(t.line)) firstTokenOf.set(t.line, t);
    }
    // The lines a multi-line literal or comment covers. The closing line
    // of a raw string stands at column 0 and belongs to the literal, not
    // to the block — without this, `extension.rs` reported fifteen
    // flattened blocks that were only the `"#` terminators of raw strings.
    const covered = new Set();
    for (const t of tokens) {
      if (t.type !== 'string' && t.type !== 'rawstring' && t.type !== 'comment') continue;
      const last = src.slice(t.start, t.end).split('\n').length;
      for (let n = t.line; n < t.line + last; n++) covered.add(n);
    }
    for (let n = 1; n <= lines.length; n++) {
      const info = perLine.get(n) || { depth: 0, parens: 0, indent: indentOf(lines[n - 1] || '') };
      const first = firstTokenOf.get(n);
      ctx.depthInfo.push({
        line: n,
        depth: info.depth,
        parens: info.parens,
        indent: info.indent,
        isCode: perLine.has(n),
        isCommentOnly: commentOnly.has(n),
        isInsideLiteral: covered.has(n),
        startsWithCloser: !!(first && first.type === 'punct' && ['}', ')', ']'].includes(first.text)),
      });
    }
  }

  // The fields that stand at the top level without a head.
  for (const info of ctx.depthInfo) {
    if (info.depth !== 0 || !info.isCode) continue;
    // A line inside a parameter list is not a field: `fn f(provider: Provider,`
    // is a signature, and it stands at brace depth 0 like a field would.
    if (info.parens > 0) continue;
    const text = lines[info.line - 1] || '';
    const m = FIELD_LINE.exec(text);
    if (!m) continue;
    if (KEYWORDS.has(m[1])) continue;
    ctx.topLevelFieldLines.push({ line: info.line, text });
  }

  // The plain string literals, with their line breaks classified.
  ctx.plainStrings = plainStringLiterals(src, tokens);

  return ctx;
}

// The source with comments and literal contents blanked. Used for the
// bail-out checks, where a word that only appears inside a string must not
// count.
function maskForScan(src) {
  const out = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i);
      const e = nl < 0 ? n : nl;
      out.push(' '.repeat(e - i));
      i = e;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      let j = i;
      let depth = 0;
      while (j < n) {
        if (src[j] === '/' && src[j + 1] === '*') { depth++; j += 2; continue; }
        if (src[j] === '*' && src[j + 1] === '/') { depth--; j += 2; if (depth === 0) break; continue; }
        j++;
      }
      const e = Math.min(j, n);
      out.push(src.slice(i, e).replace(/[^\n]/g, ' '));
      i = e;
      continue;
    }
    if (c === '"' || c === "'" || c === 'r' || c === 'b') {
      const end = literalEnd(src, i);
      if (end > 0) {
        out.push(src.slice(i, end).replace(/[^\n]/g, ' '));
        i = end;
        continue;
      }
    }
    out.push(c);
    i++;
  }
  return out.join('');
}

function indentOf(text) {
  let n = 0;
  for (const ch of text) {
    if (ch === ' ') n++;
    else if (ch === '\t') n += 4;
    else break;
  }
  return n;
}

// Every plain (non-raw) string literal, with its line breaks classified.
//
// The breaks are kept in ONE ordered list, because the question is not
// "are there continuations" but "is a continuation mixed in with a bare
// break" — and the first break of the literal is special: a continuation
// there is the house style for a literal whose text starts on the next
// line ("\<newline>text").
function plainStringLiterals(src, tokens) {
  const out = [];
  for (const t of tokens) {
    if (t.type !== 'string') continue;
    const body = src.slice(t.start, t.end);
    const breaks = [];
    // The line of the break is counted as the scan goes. Counting it from
    // the start of the literal for every break was quadratic, and the
    // corpus of `bench_corpus.rs` holds literals of ten kilobytes.
    let cur = t.line;
    for (let k = 1; k < body.length - 1; k++) {
      if (body[k] !== '\n') continue;
      breaks.push({ line: cur, offset: t.start + k, cont: body[k - 1] === '\\' });
      cur++;
    }
    out.push({ token: t, breaks });
  }
  return out;
}

// ---------------------------------------------------------------------------
// The public entry points
// ---------------------------------------------------------------------------

function analyzeSource(src, opts = {}) {
  const ctx = buildContext(src, opts);

  detectSplicedLine(ctx);
  detectHtmlPlaceholder(ctx);
  detectLostInitializer(ctx);
  detectLostBinding(ctx);
  detectDuplicatedBlock(ctx);
  detectDuplicateItems(ctx);
  detectMovedStructHead(ctx);
  detectFlattenedIndent(ctx);
  detectBrokenEscape(ctx);

  ctx.findings.sort((a, b) => (a.line - b.line) || a.classId.localeCompare(b.classId));
  return { findings: ctx.findings, notes: ctx.notes };
}

function analyzeFile(absPath, opts = {}) {
  const src = fs.readFileSync(absPath, 'utf8');
  const rel = opts.rel || path.relative(opts.root || ROOT, absPath).replace(/\\/g, '/');
  return analyzeSource(src, Object.assign({}, opts, { rel }));
}

// Every Rust file of the tree, without `attic` (parked code that is not
// declared as a module and therefore not compiled) and without `target`.
function rustFiles(dir, out = []) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    if (e.name === 'target' || e.name === 'node_modules' || e.name === '.git') continue;
    if (e.name === 'attic') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) rustFiles(p, out);
    else if (e.name.endsWith('.rs')) out.push(p);
  }
  return out;
}

function scanTree(root = ROOT) {
  const abs = path.resolve(root);
  const files = rustFiles(path.join(abs, 'crates'))
    .concat(rustFiles(path.join(abs, 'apps')))
    .sort();
  const findings = [];
  const notes = [];
  for (const f of files) {
    const res = analyzeFile(f, { root: abs });
    for (const x of res.findings) findings.push(x);
    for (const n of res.notes) notes.push(n);
  }
  return { root: abs, files, findings, notes };
}

module.exports = {
  ROOT,
  CLASSES,
  CLASS_BY_ID,
  tokenize,
  analyzeSource,
  analyzeFile,
  scanTree,
  rustFiles,
};
