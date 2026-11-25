// The UI's own module contract.
//
// The desktop UI loads its scripts as `type="module"`, so a module sees
// ONLY:
//
//   * its own top-level declarations,
//   * the names it imports from another module,
//   * the names it takes apart from a parameter (`const { el } = ctx`),
//   * the names that are its own function's parameters,
//   * the globals (browser, language, Tauri).
//
// Two defects live here, and neither of them is caught by the build:
//
//   1. A call to a name that is NOT visible in the module that calls it
//      is a ReferenceError the moment that path runs. The page loads, the
//      window opens, and the feature is dead - with nothing in the log to
//      say why. This is the shape a "defined in the sibling file" mistake
//      takes: the file LOOKS right, and it is still broken.
//
//   2. A top-level call to a name from a classic (non-module) script that
//      is loaded LATER throws while the page is still loading, before any
//      handler can catch it.
//
// Both are decided by reading the real files, so this gate cannot drift
// from the code it claims to check.
//
// Run: node docs/verification/ui-module-contract-check.js
// Exit: 0 clean, 1 findings.
'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = process.env.MILO_REPO_ROOT
  ? path.resolve(process.env.MILO_REPO_ROOT)
  : path.resolve(__dirname, '..', '..');
const UI = path.join(ROOT, 'apps', 'desktop', 'ui');

const findings = [];
function finding(msg) {
  findings.push(msg);
}

// ---------------------------------------------------------------------------
// Source preparation
// ---------------------------------------------------------------------------

/// Blank out comments, string literals and regex literals, preserving
/// offsets.
///
/// Without this a German word inside a message is read as a call, a
/// `// foo(` inside a comment is read as a definition, and a `(` inside a
/// regex confuses the parenthesis matching below.
function blank(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && src[i] !== '\n') { out += ' '; i++; }
      continue;
    }
    if (c === '/' && d === '*') {
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) {
        out += src[i] === '\n' ? '\n' : ' ';
        i++;
      }
      out += '  ';
      i += 2;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      const q = c;
      out += ' ';
      i++;
      while (i < n && src[i] !== q) {
        if (src[i] === '\\') { out += ' '; i++; }
        if (i < n) { out += src[i] === '\n' ? '\n' : ' '; i++; }
      }
      out += ' ';
      i++;
      continue;
    }
    if (c === '/') {
      let b = i - 1;
      while (b >= 0 && /\s/.test(src[b])) b--;
      const afterValue = b >= 0 && /[\w$)\]]/.test(src[b]);
      if (!afterValue) {
        let j = i + 1;
        let inClass = false;
        while (j < n) {
          if (src[j] === '\\') { out += '  '; j += 2; continue; }
          if (src[j] === '[') inClass = true;
          else if (src[j] === ']') inClass = false;
          else if (src[j] === '/' && !inClass) break;
          else if (src[j] === '\n') break;
          out += src[j] === '\n' ? '\n' : ' ';
          j++;
        }
        out += ' ';
        i = j + 1;
        continue;
      }
    }
    out += c;
    i++;
  }
  return out;
}

/// Names the browser, the language and Tauri provide on their own.
const GLOBALS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'return', 'typeof', 'function',
  'console', 'Object', 'Array', 'String', 'Number', 'Boolean', 'JSON', 'Math',
  'Date', 'Promise', 'Set', 'Map', 'WeakMap', 'WeakSet', 'RegExp', 'Error',
  'TypeError', 'RangeError', 'SyntaxError', 'parseInt', 'parseFloat', 'isNaN',
  'isFinite', 'setTimeout', 'setInterval', 'clearTimeout', 'clearInterval',
  'requestAnimationFrame', 'cancelAnimationFrame', 'fetch', 'alert', 'confirm',
  'prompt', 'encodeURIComponent', 'decodeURIComponent', 'encodeURI',
  'decodeURI', 'structuredClone', 'queueMicrotask', 'Intl', 'Symbol', 'Proxy',
  'Reflect', 'URL', 'URLSearchParams', 'Blob', 'File', 'FileReader', 'FormData',
  'Headers', 'Response', 'Request', 'AbortController', 'TextDecoder',
  'TextEncoder', 'crypto', 'performance', 'history', 'location', 'navigator',
  'localStorage', 'sessionStorage', 'getComputedStyle', 'MutationObserver',
  'ResizeObserver', 'IntersectionObserver', 'CustomEvent', 'Event',
  'EventTarget', 'HTMLElement', 'Node', 'Element', 'CSS', 'atob', 'btoa',
  'BigInt', 'WeakRef', 'FinalizationRegistry', 'SharedArrayBuffer', 'Atomics',
  'globalThis', 'undefined', 'NaN', 'Infinity', 'arguments', 'this', 'super',
  'new', 'delete', 'void', 'in', 'of', 'instanceof', 'yield', 'async', 'await',
  'class', 'extends', 'import', 'export', 'else', 'do', 'try', 'finally',
  'throw', 'case', 'default', 'then', 'static', 'get', 'set', 'constructor',
  'document', 'window', 'querySelector', 'querySelectorAll', 'getElementById',
  'getElementsByClassName', 'getElementsByTagName', 'createElement',
  'createTextNode', 'createDocumentFragment', 'addEventListener',
  'removeEventListener', 'dispatchEvent', 'preventDefault', 'stopPropagation',
  'stopImmediatePropagation', 'closest', 'matches', 'contains', 'appendChild',
  'removeChild', 'insertBefore', 'replaceChild', 'cloneNode', 'setAttribute',
  'getAttribute', 'removeAttribute', 'hasAttribute', 'classList', 'style',
  'dataset', 'focus', 'blur', 'click', 'scrollTo', 'scrollIntoView',
  'getBoundingClientRect', 'observe', 'unobserve', 'disconnect', 'append',
  'prepend', 'remove', 'after', 'before', 'replaceWith', 'insertAdjacentElement',
  'assign', 'toString', 'valueOf', 'hasOwnProperty', 'toFixed', 'toPrecision',
  'trim', 'trimStart', 'trimEnd', 'padStart', 'padEnd', 'includes',
  'startsWith', 'endsWith', 'replace', 'replaceAll', 'split', 'join', 'concat',
  'slice', 'splice', 'push', 'pop', 'shift', 'unshift', 'map', 'filter',
  'reduce', 'forEach', 'find', 'findIndex', 'some', 'every', 'sort', 'reverse',
  'flat', 'flatMap', 'keys', 'values', 'entries', 'from', 'of', 'isArray',
  'freeze', 'matchMedia', 'hasFocus', 'animate', 'reportValidity',
  'setCustomValidity', 'checkValidity', 'toggleAttribute', 'insertAdjacentText',
  'normalize', 'getSelection', 'DOMParser', 'Uint8Array', 'Int8Array',
  'Uint16Array', 'Uint32Array', 'Float32Array', 'Float64Array', 'ArrayBuffer',
  'DataView', 'ReadableStream', 'WritableStream', 'AbortSignal', 'EventSource',
  'WebSocket', 'Worker', 'Notification', 'SpeechSynthesis',
  // Tauri, injected because `withGlobalTauri` is on.
  'invoke', 'listen', 'emit', 'once',
]);

const KEYWORDS = /^(if|for|while|switch|catch|return|new|delete|typeof|void|in|of|instanceof|yield|async|await|else|do|try|finally|throw|case|default|constructor|import|export|static|get|set|function|class)$/;

/// What one file can see, and what it calls.
function analyse(file) {
  const raw = fs.readFileSync(path.join(UI, file), 'utf8');
  const src = blank(raw);
  const visible = new Set();
  const called = new Set();
  const definedTop = new Set();

  // ---- what is visible -------------------------------------------------
  for (const m of raw.matchAll(/import\s*\{([^}]*)\}\s*from/g)) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split(/\s+as\s+/).pop().trim();
      if (name) visible.add(name);
    }
  }
  for (const m of raw.matchAll(/import\s+([A-Za-z_$][\w$]*)\s+from/g)) visible.add(m[1]);
  for (const m of raw.matchAll(/import\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s+from/g)) visible.add(m[1]);

  for (const m of src.matchAll(/(?:^|[\s;{}()=,\[])(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)/g)) {
    visible.add(m[1]);
    definedTop.add(m[1]);
  }
  for (const m of src.matchAll(/(?:^|[\s;{}()=,\[])(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/g)) {
    visible.add(m[1]);
    definedTop.add(m[1]);
  }
  for (const m of src.matchAll(/(?:^|[\s;{}()=,\[])(?:async\s+)?class\s+([A-Za-z_$][\w$]*)/g)) {
    visible.add(m[1]);
    definedTop.add(m[1]);
  }
  for (const m of raw.matchAll(/export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/g)) {
    visible.add(m[1]);
    definedTop.add(m[1]);
  }
  for (const m of raw.matchAll(/export\s*\{([^}]*)\}/g)) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split(/\s+as\s+/).pop().trim();
      if (name) {
        visible.add(name);
        definedTop.add(name);
      }
    }
  }
  // Destructured names: `const { el, notice } = ctx;`
  for (const m of raw.matchAll(/(?:const|let|var)\s*\{([^}]*)\}\s*=/g)) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split(':').pop().trim().split('=')[0].trim();
      if (/^[A-Za-z_$][\w$]*$/.test(name)) visible.add(name);
    }
  }
  // Parameters are visible in the body.
  for (const m of raw.matchAll(/function\s*\*?\s*[A-Za-z_$][\w$]*\s*\(([^)]*)\)/g)) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split('=')[0].trim();
      if (/^[A-Za-z_$][\w$]*$/.test(name)) visible.add(name);
    }
  }
  for (const m of raw.matchAll(/\(([^()]*)\)\s*=>/g)) {
    for (const part of m[1].split(',')) {
      const name = part.trim().split('=')[0].trim();
      if (/^[A-Za-z_$][\w$]*$/.test(name)) visible.add(name);
    }
  }

  // ---- what it calls ---------------------------------------------------
  const n = src.length;
  let i = 0;
  const isIdent = (c) => /[A-Za-z_$]/.test(c);
  const isPart = (c) => /[\w$]/.test(c);
  let depth = 0;
  while (i < n) {
    const c = src[i];
    if (c === '{') { depth++; i++; continue; }
    if (c === '}') { depth--; if (depth < 0) depth = 0; i++; continue; }
    if (!isIdent(c) || (i > 0 && isPart(src[i - 1]))) { i++; continue; }

    let b = i - 1;
    while (b >= 0 && /\s/.test(src[b])) b--;
    const member = b >= 0 && src[b] === '.';

    let j = i;
    while (j < n && isPart(src[j])) j++;
    const name = src.slice(i, j);
    let k = j;
    while (k < n && /\s/.test(src[k])) k++;

    if (src[k] === '(' && !member && !GLOBALS.has(name) && !KEYWORDS.test(name)) {
      // Find the matching close paren: a signature may span lines.
      let p = k;
      let inner = 0;
      while (p < n) {
        if (src[p] === '(') inner++;
        else if (src[p] === ')') { inner--; if (inner === 0) break; }
        p++;
      }
      let q = p + 1;
      while (q < n && /\s/.test(src[q])) q++;
      if (src[q] === '{') {
        // A method or function shorthand: a definition.
        visible.add(name);
        if (depth === 0) definedTop.add(name);
      } else {
        called.add(name);
      }
      i = p + 1;
      continue;
    }
    i = j;
  }
  return { visible, called, definedTop };
}

const files = fs.readdirSync(UI).filter((f) => f.endsWith('.js')).sort();
if (files.length === 0) {
  console.log('ui-module-contract-check');
  console.log('  UNANALYSABLE  no .js files under ' + UI);
  process.exit(1);
}
const analyses = new Map();
for (const f of files) analyses.set(f, analyse(f));

// ---------------------------------------------------------------------------
// 1. every called name is VISIBLE where it is called
// ---------------------------------------------------------------------------
for (const f of files) {
  const a = analyses.get(f);
  for (const call of a.called) {
    if (a.visible.has(call)) continue;
    let elsewhere = null;
    for (const [g, s] of analyses) {
      if (g === f) continue;
      if (s.visible.has(call)) { elsewhere = g; break; }
    }
    finding(
      f + ': calls `' + call + '()`, which is not visible in that module' +
      (elsewhere ? ' (it is defined in ' + elsewhere + ', but neither imported nor passed in)' : '') +
      '. That is a ReferenceError the moment the path runs.'
    );
  }
}

// ---------------------------------------------------------------------------
// 2. no top-level call into a classic script that is loaded later
// ---------------------------------------------------------------------------
// A `type="module"` script has its own scope, so the ORDER of the tags
// does not matter for it. The order only matters for a CLASSIC script,
// which shares the global scope with every other classic script.
for (const html of fs.readdirSync(UI).filter((f) => f.endsWith('.html')).sort()) {
  const content = fs.readFileSync(path.join(UI, html), 'utf8');
  const tags = [...content.matchAll(/<script([^>]*)src="([^"]+)"/g)].map((m) => ({
    file: path.basename(m[2]),
    classic: !/type\s*=\s*"module"/.test(m[1]),
  }));
  for (let i = 0; i < tags.length; i++) {
    if (!tags[i].classic) continue;
    const own = analyses.get(tags[i].file);
    if (!own) continue;
    const later = new Map();
    for (const g of tags.slice(i + 1)) {
      if (!g.classic) continue;
      for (const n of analyses.get(g.file).definedTop) if (!later.has(n)) later.set(n, g.file);
    }
    for (const call of own.called) {
      if (own.visible.has(call)) continue;
      if (later.has(call)) {
        finding(
          html + ': ' + tags[i].file + ' calls `' + call + '()` at the top level, ' +
          'but it is defined in ' + later.get(call) + ', which is loaded after it. ' +
          'That throws while the page is still loading.'
        );
      }
    }
  }
}

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------
console.log('ui-module-contract-check  (static, no Rust toolchain)');
console.log('');
console.log('inputs');
console.log('  .js files analysed   : ' + files.length);
console.log('  .html files scanned  : ' + fs.readdirSync(UI).filter((f) => f.endsWith('.html')).length);
console.log('');
if (findings.length === 0) {
  console.log('findings: 0');
  console.log('  every name a module calls is visible in that module, and no');
  console.log('  classic script calls a later-loaded script at the top level.');
  process.exit(0);
}
console.log('findings: ' + findings.length);
for (const f of findings) console.log('  ' + f);
process.exit(1);
