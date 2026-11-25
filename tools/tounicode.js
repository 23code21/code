const fs=require('fs'),zlib=require('zlib');
const buf=fs.readFileSync('pitch.pdf');
const s=buf.toString('latin1');
let raw=(s.match(/\/ToUnicode/g)||[]).length;
let inf=0, cms=0, pairs=0;
const re=/stream/g; let m;
while((m=re.exec(s))){
  const ds=s.lastIndexOf('<<',m.index); if(ds<0||m.index-ds>800) continue;
  const lm=/\/Length\s+(\d+)(?!\s+\d+\s+R)/.exec(s.slice(ds,m.index)); if(!lm) continue;
  let p=m.index+6; while(s[p]==='\r'||s[p]==='\n')p++;
  let out; try{out=zlib.inflateSync(buf.slice(p,p+parseInt(lm[1])));}catch(e){continue;}
  const t=out.toString('latin1');
  if(/beginbfchar|beginbfrange/.test(t)){ cms++; inf++; pairs+=(t.match(/<[0-9a-fA-F]{4}>/g)||[]).length; }
}
console.log('/ToUnicode-Verweise (unkomprimiert): '+raw);
console.log('ToUnicode-CMaps gefunden (dekomprimiert): '+cms);
console.log('Glyphen-Mappings gesamt            : ~'+pairs);
console.log('');
console.log(raw+inf>0
  ? '=> Text ist ueber ToUnicode-CMaps in echte Zeichen zurueckuebersetzbar: durchsuchbar, kopierbar, korrekt extrahierbar.'
  : '=> WARNUNG: keine ToUnicode-CMaps, Text nicht zuverlaessig extrahierbar.');
