const fs=require('fs');const s=fs.readFileSync('pitch.html','utf8');
const VOID=new Set(['br','hr','img','input','meta','link','source','path','circle','line','stop','use']);
const stack=[];const errs=[];
let i=0;
while(i<s.length){
  const lt=s.indexOf('<',i); if(lt<0)break;
  if(s[lt+1]==='!'||s[lt+1]==='?'){const g=s.indexOf('>',lt);i=g<0?s.length:g+1;continue;}
  const gt=s.indexOf('>',lt); if(gt<0)break;
  const raw=s.slice(lt+1,gt);
  const m=/^(\/?)([a-zA-Z0-9]+)/.exec(raw);
  if(!m){i=gt+1;continue;}
  const [,close,name]=m; const low=name.toLowerCase();
  const selfClose=raw.endsWith('/')||VOID.has(low);
  if(close){
    const top=stack.pop();
    if(top!==name){
      const ctx=s.slice(Math.max(0,lt-70),lt+40).replace(/\s+/g,' ');
      errs.push(`</${name}> schliesst <${top||'NICHTS'}>  ...${ctx}...`);
      if(errs.length>12)break;
    }
  } else if(!selfClose){ stack.push(name); }
  i=gt+1;
}
if(stack.length) errs.push('Offen am Ende: '+stack.join(' > '));
console.log(errs.length? errs.join('\n') : 'Markup wohlgeformt: keine offenen oder falsch verschachtelten Tags.');
