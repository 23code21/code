'use strict';

// Static scanning helpers for Rust source files.
//
// Contains: productionSection (mask test-only items), fnBody (extract one
// function's body), listFns (enumerate function definitions).
//
// The brace-matching primitive lives here ONCE. It was re-implemented
// inline at least four times during the work that produced this module,
// which is exactly the duplication the gates are supposed to prevent —
// the gates were the first place that rule was missed.

// ---------------------------------------------------------------------------
// productionSection — isolate the production part of a Rust source file.
//
// ---------------------------------------------------------------------------
// WHY THIS FILE EXISTS — do not "simplify" it back to a line cut.
//
// Three gates used to do this:
//
//     const i = src.indexOf('#[cfg(test)]');
//     return i < 0 ? src : src.slice(0, i);
//
// That is wrong. `#[cfg(test)]` is not only a module attribute in this
// codebase; it is also applied to SINGLE test-only helpers that sit in the
// middle of production code. `execution_ticket.rs` has one at line 165 and
// is 3611 lines long, so the cut hid 94% of the file — including
// `normalize_rel_path`, the capability/permission path, and everything
// else a gate would need to see. `mcp_isolation.rs` lost 96%.
//
// Five production files were >90% invisible:
//
//     execution_ticket.rs   7.4 KB visible of 121.3 KB   (94% hidden)
//     mcp_isolation.rs       1.9 KB visible of  46.6 KB   (96% hidden)
//     lib.rs                 1.7 KB visible of  31.0 KB   (95% hidden)
//     phase1_proof.rs        4.9 KB visible of  76.3 KB   (94% hidden)
//     symbol_graph.rs        7.5 KB visible of  99.1 KB   (92% hidden)
//
// A gate that cannot see the code it is supposed to police is decorative.
// The cut was not a bug that caused a test failure; it was a bug that
// caused NO test failure, which is the kind that survives longest.
//
// ---------------------------------------------------------------------------
// THE RULE
//
// Mask the test-only SPANS. Never cut at the first attribute.
//
// And when a span's end cannot be established with confidence, mask
// NOTHING for that span and record a note. Scanning a little test code
// costs a false positive at worst; hiding production code is a false
// negative, and false negatives are the whole thing this file is here to
// stop. Every uncertain branch below therefore resolves toward "keep the
// code visible".

// Braces inside string/char literals and comments are the only realistic
// way to make brace counting drift, and they are skipped explicitly.
// Anything that still defeats this hits MAX_SPAN and stays visible.
const MAX_SPAN = 2 * 1024 * 1024;

const IDENT = /[A-Za-z0-9_]/;

// Is the `'` at `i` the start of a Rust char literal, or is it a LIFETIME?
//
// This distinction is not optional. `Result<(), &'static str>` contains a
// `'` that opens nothing, and a scanner that treats it as a char literal
// scans forward for a closing `'` that may be thousands of characters
// away — or may not exist at all. In this session that single mistake
// made every mask fall back to "left visible" and left all three
// validate_rel_path copies invisible.
function isCharLiteral(src, i) {
  if (src[i] !== "'") return false;
  let p = i - 1;
  // `b'a'` is a byte-char literal, so step over a trailing `b`.
  if (p >= 0 && src[p] === 'b' && !(p - 1 >= 0 && IDENT.test(src[p - 1]))) p--;
  if (p >= 0 && IDENT.test(src[p])) return false;   // an identifier or lifetime
  if (src[i + 1] === '\\') return true;             // escape
  if (src[i + 2] === "'") return true;              // single character
  if (src[i + 1] === 'u' && src[i + 2] === '{') return true;
  return false;
}

// Index just past the literal starting at `i`, or -1 if it is not a
// literal or is unterminated.
function literalEnd(src, i) {
  const c = src[i];

  // Raw string: r"..." / r#"..."# / br#"..."#
  let start = i;
  if (c === 'b') {
    if (src[i + 1] !== '"' && !(src[i + 1] === 'r')) return -1;
    start = i + 1;
  }
  const q = src[start];

  if (q === 'r') {
    // ONLY a raw string when `r` starts a token. `return`, `result`,
    // `for` and every other identifier containing `r` must not qualify —
    // treating them as raw strings breaks brace counting outright.
    if (start > 0 && IDENT.test(src[start - 1])) return -1;
    let j = start + 1;
    let hashes = 0;
    while (src[j] === '#') { hashes++; j++; }
    if (src[j] !== '"') return -1;
    const close = '"' + '#'.repeat(hashes);
    const end = src.indexOf(close, j + 1);
    return end < 0 ? -1 : end + close.length;
  }

  if (q === "'") {
    if (!isCharLiteral(src, start)) return -1;
    let j = start + 1;
    while (j < src.length) {
      if (src[j] === '\\') { j += 2; continue; }
      if (src[j] === "'") return j + 1;
      // CHAR_LITERAL → ' ( ~[' \ LF CR TAB] | ... ) ' — LF and CR are both
      // excluded here, unlike in a string literal.
      if (src[j] === '\n' || src[j] === '\r') return -1;
      j++;
    }
    return -1;
  }

  // Plain (or byte) string.
  //
  // A BARE LF IS LEGAL inside a plain string literal. Rust Reference:
  //   STRING_LITERAL → " ( ~[" \ CR] | QUOTE_ESCAPE | ASCII_ESCAPE
  //                        | UNICODE_ESCAPE | STRING_CONTINUE )* "
  //   "Line-breaks, represented by U+000A (LF), are allowed in string
  //    literals. The character U+000D (CR) may not appear in a string
  //    literal."
  //
  // An earlier version of this scanner treated LF as terminator and
  // reported 76 "parse errors" across ten files, every one of them false.
  // crates/core/src/trajectory.rs, crates/core/src/cli.rs and
  // crates/core/src/db.rs all hold multi-line SQL and help text written
  // exactly this way, and all of them compile. Only CR is an error.
  //
  // CRLF IS NOT AN ERROR — that is the correction, and it was verified
  // against the compiler rather than reasoned about:
  //
  //   $ printf 'fn main(){let s="a\r\nb";println!("{:?}",s.as_bytes());}' \
  //       > t.rs && rustc t.rs && ./t
  //   [97, 10, 98]          <- the CR is gone; only LF (0x0A) remains
  //
  // rustc normalizes CRLF to LF while reading the source, so a CRLF file
  // whose string literals span lines compiles and the CR never reaches the
  // program. Treating CRLF as an error made this gate report 76 findings on
  // a tree that compiles — a gate that cries wolf gets switched off, which is
  // strictly worse than not having it.
  //
  // A LONE CR (CR not followed by LF) is still the parse error, and still
  // reported:
  //
  //   error: bare CR not allowed in string, use `\r` instead
  let j = start + 1;
  while (j < src.length) {
    const d = src[j];
    if (d === '\\') { j += 2; continue; }
    if (d === '"') return j + 1;
    if (d === '\r') {
      // CRLF is a line break; a bare CR terminates the literal illegally.
      if (src[j + 1] === '\n') { j += 2; continue; }
      return -1;
    }
    j++;
  }
  return -1;
}

// Scan forward from `i` to the index just past the `close` that balances
// the `open` at `i`, skipping literals and comments.
//
// Returns { end, failAt, why }. `end` is -1 on failure, and the failure
// carries the index and reason. That detail is not decoration: three
// separate defects in this scanner produced a silent "-1", which is
// indistinguishable from "nothing to mask here". A tool that cannot say
// where it gave up is a tool nobody can fix.
function skipBalancedD(src, i, open, close) {
  let depth = 0;
  for (; i < src.length; i++) {
    const c = src[i];
    // COMMENTS FIRST. A `"` inside a comment is not a string opener.
    // Testing literals first turns every such comment into a bogus
    // unterminated string, and one of those aborts the entire scan.
    if (c === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i);
      i = nl < 0 ? src.length : nl;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2);
      i = e < 0 ? src.length : e + 1;
      continue;
    }
    if (c === '"' || c === "'" || c === 'r' || c === 'b') {
      const next = literalEnd(src, i);
      if (next > 0) { i = next - 1; continue; }
      if (c === '"') {
        return { end: -1, failAt: i, why: `unterminated string: ${JSON.stringify(src.slice(i, i + 40))}` };
      }
      // `'` and `r` that are not literal starts (lifetimes, identifiers)
      // are ordinary characters — fall through and keep counting.
    }
    if (c === open) depth++;
    else if (c === close) {
      depth--;
      if (depth === 0) return { end: i + 1, failAt: -1, why: null };
    }
  }
  return { end: -1, failAt: src.length, why: `ran off the end looking for ${close}` };
}

function skipBalanced(src, i, open, close) {
  return skipBalancedD(src, i, open, close).end;
}

// Does a `cfg(...)` argument list select test-only code?
// `cfg(not(test))` is the OPPOSITE, so nested `not(...)` is removed first.
function isTestOnlyCfg(content) {
  const withoutNot = content.replace(/not\s*\([^()]*\)/g, '');
  return /(^|[^A-Za-z0-9_])test([^A-Za-z0-9_]|$)/.test(withoutNot);
}

// Skip whitespace, comments and any further attributes to reach the item
// the `cfg` applies to. Also skips the `]` that closes the attribute
// itself: this is only ever called just after a `cfg(...)`'s `)`, and
// leaving that bracket in place makes the item look like `]mod t { .. }`,
// which is neither brace-bodied nor anything else.
function skipTrivia(src, i) {
  for (;;) {
    const c = src[i];
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') { i++; continue; }
    if (c === ']') { i++; continue; }
    if (c === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i);
      i = nl < 0 ? src.length : nl + 1;
      continue;
    }
    if (c === '/' && src[i + 1] === '*') {
      const e = src.indexOf('*/', i + 2);
      i = e < 0 ? src.length : e + 2;
      continue;
    }
    if (c === '#' && src[i + 1] === '[') {
      const e = skipBalanced(src, i + 1, '[', ']');
      if (e < 0) return -1;
      i = e;
      continue;
    }
    return i;
  }
}

// Is the item introduced by `head` ended by its brace block, or by a `;`?
//
//   fn f() { .. }              -> brace block ends it
//   const X: T = T { .. };     -> the `;` ends it, the block is a value
//   use a::{b, c};             -> same
//
// Getting this wrong in the "brace" direction silently consumes the
// FOLLOWING item too, which is how `mod tests { .. }` ended up masking
// past the end of the file and reporting "ran off the end".
// The parenthesised visibility form must NOT carry a trailing \b: in
// `pub(crate)` the character after `)` is a space, and `)` and ` ` are both
// non-word, so there is no boundary there. With \b attached, the regex
// backtracks to bare `pub`, leaves `(crate)` behind, and the item then
// looks like `(crate) fn f() {..}` — which is not brace-bodied.
const ITEM_MODIFIERS = /^(?:pub\s*\([^)]*\)|(?:pub|unsafe|async|default|auto|const)\b)/;
const BRACE_BODIED = /^(?:fn|struct|enum|union|trait|impl|mod|extern)\b/;

function isBraceBodied(head) {
  let rest = head.trim();
  for (;;) {
    const m = ITEM_MODIFIERS.exec(rest);
    if (!m) break;
    rest = rest.slice(m[0].length).trim();
  }
  return BRACE_BODIED.test(rest);
}

// End (exclusive) of the item beginning at `i`.
//   fn/struct/enum/impl/trait/mod{..} -> index past the matching `}`
//   use/const/static/let X = ..;      -> index past the `;`
// Returns { end, failAt, why }; end is -1 when no trustworthy end is found.
function itemEndD(src, i) {
  let braceBodied = null;              // decided at the first `{`
  for (let j = i; j < src.length; j++) {
    const c = src[j];
    // Comments before literals — see skipBalancedD.
    if (c === '/' && src[j + 1] === '/') {
      const nl = src.indexOf('\n', j);
      j = nl < 0 ? src.length : nl;
      continue;
    }
    if (c === '/' && src[j + 1] === '*') {
      const e = src.indexOf('*/', j + 2);
      j = e < 0 ? src.length : e + 1;
      continue;
    }
    if (c === '"' || c === "'" || c === 'r' || c === 'b') {
      const next = literalEnd(src, j);
      if (next > 0) { j = next - 1; continue; }
      if (c === '"') {
        return { end: -1, failAt: j, why: `unterminated string: ${JSON.stringify(src.slice(j, j + 40))}` };
      }
    }
    if (c === '{' || c === '(' || c === '[') {
      if (c === '{' && braceBodied === null) braceBodied = isBraceBodied(src.slice(i, j));
      const r = skipBalancedD(src, j, c, c === '{' ? '}' : c === '(' ? ')' : ']');
      if (r.end < 0) return { end: -1, failAt: r.failAt, why: r.why };
      // For a brace-bodied item the block IS the item.
      if (c === '{' && braceBodied) return { end: r.end, failAt: -1, why: null };
      j = r.end - 1;
      continue;
    }
    if (c === ';' || c === '}') return { end: j + 1, failAt: -1, why: null };
  }
  return { end: -1, failAt: src.length, why: 'ran off the end of the file' };
}

function itemEnd(src, i) {
  return itemEndD(src, i).end;
}

// Remove `#[cfg(test)]` items. Returns the text plus what it could not
// confidently mask.
function stripTestOnly(src) {
  const notes = [];
  let out = '';
  let cursor = 0;
  let masked = 0;
  const re = /#\[\s*cfg\(/g;
  let m;

  while ((m = re.exec(src)) !== null) {
    if (m.index < cursor) continue;             // inside an already-masked span

    const open = src.indexOf('(', m.index);
    const close = open < 0 ? -1 : skipBalanced(src, open, '(', ')');
    if (close < 0) {
      notes.push({ at: m.index, why: 'unbalanced cfg() — left visible' });
      continue;
    }
    if (!isTestOnlyCfg(src.slice(open + 1, close - 1))) continue;

    const itemStart = skipTrivia(src, close);
    const span = itemStart < 0
      ? { end: -1, failAt: close, why: 'could not find the item this cfg applies to' }
      : itemEndD(src, itemStart);
    const end = span.end;
    if (end < 0 || end - m.index > MAX_SPAN) {
      notes.push({
        at: m.index,
        line: src.slice(0, m.index).split('\n').length,
        why: `item end not trustworthy — left visible (${span.why})`,
      });
      continue;
    }

    out += src.slice(cursor, m.index);
    cursor = end;
    masked += end - m.index;
    re.lastIndex = end;
  }

  out += src.slice(cursor);
  return { text: out, notes, maskedBytes: masked, totalBytes: src.length };
}

// String-returning form, for the common case.
function productionSection(src) {
  return stripTestOnly(src).text;
}

// Full form, for gates that want to report uncertainty instead of
// silently trusting the result.
function productionSectionWithNotes(src) {
  return stripTestOnly(src);
}

// ---------------------------------------------------------------------------
// fnBody — extract the body of one function definition, brace-matched.
//
// Deliberately literal-comment agnostic: comments are NOT skipped here,
// so a `//` or `/* */` containing an unbalanced brace shifts the result.
// That is acceptable and even useful for a comparison tool (both sides
// shift the same way), but a caller must not treat the returned body as
// exactly compilable text. Returns the substring including both braces.
function fnBody(src, name) {
  const re = new RegExp('(?:pub(?:\\([^)]*\\))?\\s+)?(?:async\\s+)?(?:unsafe\\s+)?fn\\s+' + name + '\\s*(?:<[^>]*>)?\\s*\\(', 'g');
  for (const m of src.matchAll(re)) {
    // Walk from the paren to its matching close, then to the body brace.
    const open = src.indexOf('(', m.index);
    const sigEnd = skipBalanced(src, open, '(', ')');
    if (sigEnd < 0) continue;
    const brace = src.indexOf('{', sigEnd);
    if (brace < 0) continue;
    // Anything but whitespace/`->`/`where` between signature and body means
    // this is not the definition we can extract safely.
    const between = src.slice(sigEnd, brace);
    if (/[;{]/.test(between)) continue;
    const end = skipBalanced(src, brace, '{', '}');
    if (end < 0) continue;
    return src.slice(brace, end);
  }
  return null;
}

// Normalise a body for COMPARISON only: drop comments, collapse whitespace.
// Two functions that differ only in formatting or comments are the same
// policy for duplication purposes.
function normalizeForCompare(body) {
  return body
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/\/\/[^\n]*/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

// listFns — every function definition in `src`, with its body.
// Excludes bodies under 1 byte and does not attempt to resolve overloads.
function listFns(src) {
  const out = [];
  const re = /(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:<[^>]*>)?\s*\(/g;
  for (const m of src.matchAll(re)) {
    const open = src.indexOf('(', m.index);
    const sigEnd = skipBalanced(src, open, '(', ')');
    if (sigEnd < 0) continue;
    const brace = src.indexOf('{', sigEnd);
    if (brace < 0) continue;
    if (/[;{]/.test(src.slice(sigEnd, brace))) continue;
    const end = skipBalanced(src, brace, '{', '}');
    if (end < 0) continue;
    out.push({
      name: m[1],
      index: m.index,
      line: src.slice(0, m.index).split('\n').length,
      // The parameter list matters: a method taking `&self` is namespaced
      // by its type, so two `render` methods are two methods, not two
      // policies. Without the params a caller cannot tell them apart.
      params: src.slice(open + 1, sigEnd - 1),
      body: src.slice(brace, end),
    });
  }
  return out;
}

// Carriage returns inside plain (non-raw) string literals — a Rust PARSE
// ERROR.
//
// This is the corrected version of a check that was wrong in its premise.
// The first version looked for a RAW NEWLINE inside a `"..."` literal and
// reported 76 "parse errors" across ten files. All 76 were false: the Rust
// Reference allows a bare LF inside a string literal
//
//   STRING_LITERAL → " ( ~[" \ CR] | QUOTE_ESCAPE | ASCII_ESCAPE
//                      | UNICODE_ESCAPE | STRING_CONTINUE )* "
//   "Line-breaks, represented by U+000A (LF), are allowed in string
//    literals. The character U+000D (CR) may not appear in a string
//    literal."
//
// crates/core/src/trajectory.rs, cli.rs, db.rs, edit.rs, router.rs and
// others hold multi-line SQL and help text written exactly that way and
// they compile — target/ contains a libmilo_core rlib newer than every one
// of them. CR is the character that is actually forbidden, so CR is what
// gets checked.
//
// A false alarm that reads like a finding is worse than no check: it costs
// a reader the whole report.
function crInPlainString(src) {
  const found = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (c === '/' && src[i + 1] === '/') { const nl = src.indexOf('\n', i); i = nl < 0 ? src.length : nl + 1; continue; }
    if (c === '/' && src[i + 1] === '*') { const e = src.indexOf('*/', i + 2); i = e < 0 ? src.length : e + 2; continue; }

    if (c === '"' || c === "'" || c === 'r' || c === 'b') {
      const end = literalEnd(src, i);
      if (end > 0) { i = end; continue; }
      if (c === '"') {
        // Refused: find the LONE CR that stopped it, if that is why.
        // A CR followed by LF is a legal line break and is stepped over
        // here exactly as `literalEnd` now steps over it.
        let k = i + 1;
        let crAt = -1;
        while (k < src.length) {
          if (src[k] === '\\') { k += 2; continue; }
          if (src[k] === '"' || src[k] === '\n') break;
          if (src[k] === '\r') {
            if (src[k + 1] === '\n') { k += 2; continue; }
            crAt = k;
            break;
          }
          k++;
        }
        if (crAt >= 0) {
          found.push({
            line: src.slice(0, i).split('\n').length,
            offset: i,
            text: src.slice(i, Math.min(src.length, i + 70)).replace(/\r/g, '\\r').replace(/\n/g, '\\n'),
          });
        }
        // Resume PAST the closing quote. Resuming just after the CR makes
        // the next `"` look like a fresh opener and reports the same
        // offending literal twice — a selftest caught exactly that.
        let j = crAt >= 0 ? crAt : k;
        while (j < src.length) {
          if (src[j] === '\\') { j += 2; continue; }
          if (src[j] === '"') { j++; break; }
          if (src[j] === '\n') break;
          j++;
        }
        i = j + 1;
        continue;
      }
    }
    i++;
  }
  return found;
}

module.exports = {
  productionSection,
  productionSectionWithNotes,
  isTestOnlyCfg,
  fnBody,
  listFns,
  normalizeForCompare,
  crInPlainString,
  literalEnd,
};