const fs=require('fs');
const src=fs.readFileSync('C:\\Users\\Toru\\Downloads\\Text (3).txt','utf8');
const deck=fs.readFileSync('pitch.html','utf8').replace(/<[^>]+>/g,' ').toLowerCase();
// Die inhaltlich traegenden Aussagen der Quelle, die im Deck stehen sollten
const claims=[
 ['Buerositz Portugal 3 Jahre 450.000','450.000','450.000'],
 ['Web Summit Lissabon','web summit','web summit'],
 ['Gründung einmalig 6.520-15.660','6.520','6.520'],
 ['LSP + MCP','lsp','lsp'],
 ['Installer / Code-Signing','code-signing','code-signing'],
 ['Mobile App iOS + Android','mobile app','mobile app'],
 ['SSO / SAML / SIEM / RBAC','sso','sso'],
 ['Audit-Trail','audit-trail','audit-trail'],
 ['Mirobrücke 17-33 Abos','17','17'],
 ['5 % Provision','provision','provision'],
 ['Kimi / Qwen lokal','qwen','qwen'],
 ['Argon2id','argon2id','argon2id'],
 ['ChaCha20','chacha20','chacha20'],
 ['seccomp / Firecracker','firecracker','firecracker'],
 ['MicroVM','microvm','microvm'],
 ['Moonshot','moonshot','moonshot'],
 ['DSGVO','dsgvo','dsgvo'],
 ['AI Act','ai act','ai act'],
 ['AdQUA / Boosterz','adqua','adqua'],
 ['Vertex CGI','vertex','vertex'],
 ['Fantasmagorie','fantasmagorie','fantasmagorie'],
 ['Sinecera','sinecera','sinecera'],
 ['Purga Cannes','cannes','cannes'],
 ['One of One','one of one','one of one'],
 ['DeepSWE 74,2','74,2','74,2'],
 ['Terminal-Bench 90,6','90,6','90,6'],
 ['CyberGym 88,1','88,1','88,1'],
 ['NL2Repo 65,4','65,4','65,4'],
 ['Tauri','tauri','tauri'],
 ['Stripe','stripe','stripe'],
 ['Lokal-Proof / Provenance','provenance','provenance'],
];
let miss=0;
for(const [label,inS,inD] of claims){
  const a=src.toLowerCase().includes(inS), b=deck.includes(inD);
  if(!b){ console.log('  FEHLT  '+label+'   (Quelle: '+(a?'ja':'nein')+')'); miss++; }
}
console.log('\n'+claims.length+' Schlagproben, '+miss+' fehlen im Deck.');
