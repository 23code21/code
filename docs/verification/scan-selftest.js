// Self-check of docs/verification/lib/rustsrc.js against inputs small
// enough to reason about completely. Run: node docs/verification/scan-selftest.js
const R = require('./lib/rustsrc.js');

let pass = 0;
let fail = 0;

function t(name, cond, detail) {
  if (cond) { pass++; console.log('  ok   ' + name); }
  else { fail++; console.log('  FAIL ' + name + (detail ? '  <- ' + detail : '')); }
}

console.log('productionSection');

// The bug that hid five files: a cfg(test) HELPER mid-file must not hide
// the production code after it.
const midHelper =
  'pub fn before() {}\n' +
  '#[cfg(test)]\npub(crate) fn helper() -> String { "x".into() }\n' +
  'pub fn after() -> Result<String> { Ok(String::new()) }\n';
let out = R.productionSection(midHelper);
t('mid-file cfg(test) helper does not hide later production code', out.includes('fn after()'), JSON.stringify(out));
t('mid-file cfg(test) helper is masked', !out.includes('fn helper()'), JSON.stringify(out));
t('code before the helper survives', out.includes('fn before()'), JSON.stringify(out));

// Lifetimes must not be mistaken for char literals.
out = R.productionSection("fn f() -> &'static str { \"x\" }\n#[cfg(test)]\nmod t { fn g() -> &'static str { \"y\" } }\n");
t('lifetime does not break the scan', !out.includes('mod t'), JSON.stringify(out));

// Identifiers containing `r` must not be mistaken for raw strings.
out = R.productionSection('fn f() -> u32 { let result = 1; for _ in 0..3 { return result; } 0 }\n#[cfg(test)]\nmod t { fn g() {} }\n');
t('identifier with `r` does not break the scan', !out.includes('mod t'), JSON.stringify(out));

// A raw string containing braces must be skipped whole.
out = R.productionSection('#[cfg(test)]\nmod t { const S: &str = r#"{"a":{"b":1}}"#; fn g() {} }\npub fn keep() {}\n');
t('raw string with braces is skipped whole', out.includes('fn keep()') && !out.includes('mod t'), JSON.stringify(out));

// A quote inside a comment must not open a string.
out = R.productionSection('#[cfg(test)]\nmod t {\n  // this "quote" is prose\n  fn g() {}\n}\npub fn keep2() {}\n');
t('quote inside a line comment is not a string', out.includes('fn keep2()') && !out.includes('mod t'), JSON.stringify(out));

// Block comment with an unbalanced brace.
out = R.productionSection('#[cfg(test)]\nmod t {\n  /* } not a brace */\n  fn g() {}\n}\npub fn keep3() {}\n');
t('brace inside a block comment is ignored', out.includes('fn keep3()') && !out.includes('mod t'), JSON.stringify(out));

// cfg(not(test)) is NOT test-only and must be kept.
out = R.productionSection('#[cfg(not(test))]\npub fn production_only() {}\n');
t('cfg(not(test)) is kept', out.includes('fn production_only()'), JSON.stringify(out));

// cfg(all(test, unix)) IS test-only.
out = R.productionSection('#[cfg(all(test, unix))]\nmod t { fn g() {} }\npub fn keep4() {}\n');
t('cfg(all(test, unix)) is masked', out.includes('fn keep4()') && !out.includes('mod t'), JSON.stringify(out));

// A file with no cfg(test) is returned untouched.
out = R.productionSection('pub fn only() {}\n');
t('file without cfg(test) is untouched', out === 'pub fn only() {}\n', JSON.stringify(out));

console.log('\nnotes');
const r = R.productionSectionWithNotes(midHelper);
t('a clean mask reports no notes', r.notes.length === 0, JSON.stringify(r.notes));
t('a clean mask actually masked bytes', r.maskedBytes > 0, String(r.maskedBytes));

// A BARE LF inside a plain string literal is LEGAL Rust. This was
// verified wrong once and the correction is pinned here.
//
// The Rust Reference:
//   STRING_LITERAL → " ( ~[" \ CR] | QUOTE_ESCAPE | ASCII_ESCAPE
//                      | UNICODE_ESCAPE | STRING_CONTINUE )* "
//   "Line-breaks, represented by U+000A (LF), are allowed in string
//    literals. The character U+000D (CR) may not appear in a string
//    literal."
//
// crates/core/src/trajectory.rs, cli.rs, db.rs, edit.rs and router.rs all
// contain multi-line SQL and help text written this way. An earlier
// version of this scanner treated LF as a terminator and reported 76
// "parse errors" across ten files, every one of them false — while
// target/ held a libmilo_core rlib newer than all of them.
{
  const multiline = 'fn f() -> &\'static str {\n    "line one\n     line two\n     line three"\n}\n';
  t('bare LF inside a string literal is accepted',
    R.productionSection(multiline).includes('line three'),
    'a multi-line string is legal Rust and must not abort the scan');

  const cont = 'fn f() -> &\'static str {\n    "line one \\\n     line two"\n}\n#[cfg(test)]\nmod t { fn g() {} }\n';
  t('backslash line-continuation still scans',
    R.productionSection(cont).includes('fn f()'),
    'STRING_CONTINUE is \\ LF and must be handled');
}

// CR is the character that IS a parse error.
t('CR inside a plain string literal is reported',
  R.crInPlainString('fn f() {\r    let s = "a\rb";\r}\r').length === 1,
  JSON.stringify(R.crInPlainString('fn f() {\r    let s = "a\rb";\r}\r')));
t('one offending literal is reported once, not twice',
  R.crInPlainString('fn f() {\r    let a = "x\ry"; let b = "p\rq";\r}\r').length === 2,
  'two literals => two reports; ' + JSON.stringify(R.crInPlainString('fn f() {\r    let a = "x\ry"; let b = "p\rq";\r}\r')));
t('bare LF is NOT reported as a parse error',
  R.crInPlainString('fn f() {\n    let s = "a\nb";\n}\n').length === 0,
  JSON.stringify(R.crInPlainString('fn f() {\n    let s = "a\nb";\n}\n')));
t('CR inside a raw string is NOT reported',
  R.crInPlainString('const S: &str = r#"a\r\nb"#;\n').length === 0,
  'raw strings take no escapes and only CR-free content');
t('a comment containing CR is NOT reported',
  R.crInPlainString('// note\r\nfn f() {}\n').length === 0,
  'a CR in a comment is not inside a literal');

console.log('\nfnBody');
const b = R.fnBody('fn f() -> Result<u8> { Ok(1) }\nfn g() {}\n', 'f');
t('fnBody extracts the right body', b === '{ Ok(1) }', JSON.stringify(b));
t('fnBody on a missing name returns null', R.fnBody('fn f() {}', 'nope') === null, 'not null');

const life = R.fnBody("pub fn validate(p: &str) -> Result<(), &'static str> { Err(\"x\") }\n", 'validate');
t('fnBody survives a lifetime in the signature', life === '{ Err("x") }', JSON.stringify(life));

console.log('\nlistFns');
const l = R.listFns('fn a() {}\npub fn b(x: u8) -> u8 { x }\n');
t('listFns finds both', l.length === 2, JSON.stringify(l.map((x) => x.name)));
t('listFns reports the right names', l.map((x) => x.name).join(',') === 'a,b', l.map((x) => x.name).join(','));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);