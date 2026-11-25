// Vault contract checks for the current ide.js/ide.html (minimal surface).
// UNVERIFIED (no node run in this pass — external tool executes).
// The old suite extracted askVaultPassphrase, which no longer exists.
// These checks pin the CURRENT contract: masked inputs, field clearing,
// create/unlock flows through the typed commands, no native prompt.
const fs = require('fs');
const path = require('path');
const uiDir = path.join(__dirname, '..', '..', 'apps', 'desktop', 'ui');
const js = fs.readFileSync(path.join(uiDir, 'ide.js'), 'utf8');
const html = fs.readFileSync(path.join(uiDir, 'ide.html'), 'utf8');

const out = [];
const jhas = (s) => js.includes(s);
const hhas = (s) => html.includes(s);

// 1. Masked inputs with per-flow autocomplete (create=new, unlock=current).
out.push(['t1-masked', hhas('type="password"') && hhas('autocomplete="current-password"') && hhas('autocomplete="new-password"')]);
// 2. Fields are cleared on close (no secret lingers in the DOM).
//    The dialog addresses its inputs by id (`$('vault-pass')`) rather than
//    through an `els` alias; the guarantee is the same two assignments.
out.push([
  't2-cleared',
  jhas("$('vault-pass').value = ''") && jhas("$('vault-pass2').value = ''"),
]);
// 3. Create/unlock go through the typed commands.
out.push(['t3-typed-commands', jhas("invoke('vault_create'") && jhas("invoke('vault_unlock'") && jhas("invoke('vault_status'")]);
// 4. No native prompt() (would echo the master password on screen).
out.push(['t4-no-prompt', js.indexOf('prompt(') < 0]);

console.log(JSON.stringify(out));
if (out.some((pair) => !pair[1])) { console.error('HARNESS-FAIL vault contract'); process.exit(1); }
