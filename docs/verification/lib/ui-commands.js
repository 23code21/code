// Shared extraction of the frontend's COMMAND SURFACE.
//
// Two checks need the same thing: the surface's own behaviour
// (`command-bar-check.js`) and the contract between the backend's
// registry and that surface (`command-surface-contract-check.js`). Both
// must read the REAL source, never a copy — a copy is a second truth
// that drifts.
//
// So: this file extracts the functions from `apps/desktop/ui/ide.js` by
// brace matching and hands back a factory that runs them outside a
// browser. `commandBlurb` and `slashItems` are pure (they read the
// command rows and the composer text); `isStubCommand` is pure too.

'use strict';

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..', '..');
const IDE = path.join(ROOT, 'apps', 'desktop', 'ui', 'ide.js');

function readIde() {
  return fs.readFileSync(IDE, 'utf8');
}

// Extract a declaration by brace matching, from the real source.
// A regex would stop at the first `}` inside a nested block, which is
// exactly the kind of quiet truncation that makes a test lie.
function decl(src, kind, name) {
  const head = new RegExp('(?:const|let|function)\\s+' + name + '\\b[^\\n]*');
  const m = head.exec(src);
  if (!m) throw new Error('could not find ' + kind + ' ' + name + ' in ide.js');
  const start = m.index;
  if (kind === 'function') {
    const brace = src.indexOf('{', src.indexOf('(', start));
    let depth = 0;
    for (let i = brace; i < src.length; i++) {
      const ch = src[i];
      if (ch === '{') depth++;
      else if (ch === '}') { depth--; if (depth === 0) return src.slice(start, i + 1); }
    }
    throw new Error('unbalanced braces in ' + name);
  }
  // const/let: to the end of the statement
  const semi = src.indexOf(';', start);
  return src.slice(start, semi + 1);
}

// The extracted functions, ready to run.
//
// `els` and `state` are the two things the real code reads; the caller
// supplies them, so the functions run outside a browser. `rows` are the
// command rows the frontend is supposed to show.
function surface(rows) {
  const src = readIde();
  const blurbSrc = decl(src, 'function', 'commandBlurb');
  const slashItemsSrc = decl(src, 'function', 'slashItems');
  const isStubSrc = decl(src, 'function', 'isStubCommand');
  const renderSrc = decl(src, 'function', 'renderSlashMenu');
  const factory = new Function(
    'els',
    'state',
    blurbSrc + '\n' + slashItemsSrc + '\n' + isStubSrc +
    '\nreturn { commandBlurb, slashItems, isStubCommand };',
  );
  const M = factory({ input: { value: '' } }, { commands: rows || [] });
  return { M, renderSrc, src, blurbSrc, slashItemsSrc, isStubSrc };
}

module.exports = { ROOT, IDE, readIde, decl, surface };
