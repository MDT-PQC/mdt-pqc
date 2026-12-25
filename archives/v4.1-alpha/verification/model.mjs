import assert from 'node:assert/strict';
// Small finite abstraction of one directional rekey channel. All crypto is ideal.
// A signed request, signed offer/response and authenticated ACK are abstract predicates.
const MAX=3, bit=g=>1<<(g-1);
const initial={s:0,r:0,p:0,offer:false,reply:false,old:0,sent:0,seen:0,aborted:false};
const actions=[{k:'request'},{k:'offer'},{k:'response'},{k:'ack'},{k:'send'},{k:'retire'},{k:'abort'},{k:'lose'},{k:'forged-ack'},{k:'forged-response'}];
for(let g=1;g<=MAX;g++)actions.push({k:'deliver',g});
function step(s,a,mutation){
 const t={...s};let accepted=false;
 switch(a.k){
  case 'request':if(!s.aborted&&s.s===s.r&&s.s<MAX&&!s.p){t.p=s.s+1;t.offer=false;t.reply=false}break;
  case 'offer':if(s.p===s.s+1&&!s.aborted)t.offer=true;break;
  case 'response':if(s.offer&&s.p===s.s+1&&!s.aborted){t.r=s.p;t.p=0;t.old=s.r;t.reply=true;t.offer=false}break;
  case 'ack':if(s.reply&&s.r===s.s+1&&!s.aborted){t.s=s.r;t.reply=false}break;
  case 'forged-ack':if(mutation==='unauthenticated-ack'&&!s.aborted&&s.s<MAX)t.s=s.s+1;break;
  case 'forged-response':break;
  case 'send':if(!s.aborted&&s.s>0)t.sent|=bit(s.s);break;
  case 'deliver':if((s.sent&bit(a.g))&&(a.g===s.r||a.g===s.old||mutation==='retired')&&(!(s.seen&bit(a.g))||mutation==='replay')){t.seen|=bit(a.g);accepted=true}break;
  case 'retire':t.old=0;break;
  case 'abort':t.aborted=true;break;
  case 'lose':break;
 }
 return {t,accepted}
}
function verify(mutation='none'){
 const key=s=>JSON.stringify(s),seen=new Set([key(initial)]),q=[{s:initial,trace:[]}];let transitions=0,accepted=0,rekeys=0;
 for(let i=0;i<q.length;i++)for(const a of actions){
  const {s,trace}=q[i],{t,accepted:accept}=step(s,a,mutation);transitions++;let violation;
  if(t.s>t.r||t.s<s.s||t.r<s.r||t.r>MAX||t.r-t.s>1)violation='generation/authentication';
  if(accept){accepted++;if(!(s.sent&bit(a.g))||s.seen&bit(a.g)||!(a.g===s.r||a.g===s.old))violation='replay or retired generation'}
  if(t.r>s.r)rekeys++;
  if(violation)return {passed:false,violation,trace:[...trace,a],states:seen.size,transitions};
  if(!seen.has(key(t))){seen.add(key(t));q.push({s:t,trace:[...trace,a]})}
 }
 return {passed:true,states:seen.size,transitions,accepted,rekeys}
}
const normal=verify(),mutants=Object.fromEntries(['unauthenticated-ack','replay','retired'].map(x=>[x,verify(x)]));
assert.ok(normal.passed&&normal.accepted>0&&normal.rekeys>0);
for(const x of Object.values(mutants))assert.equal(x.passed,false);
console.log(JSON.stringify({normal,mutants,scope:'Three generations, one message identifier per generation, ideal authentication, explicit retirement, loss as no-op. No secrecy, timing, liveness, concurrent direction, or implementation proof.'},null,2));
