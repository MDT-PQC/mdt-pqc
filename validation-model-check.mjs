/*
 * Exhaustive finite-state receiver model of v4-alpha Session.open.
 * Ideal authentication; small cap and skip bound. Not a cryptographic proof.
 */
import assert from 'node:assert/strict';
const CAP=5, SKIP=2, LIMIT=4;
const bit=i=>1<<i, pop=x=>x.toString(2).replaceAll('0','').length;
const init={next:0,skipped:0,accepted:0,closed:false,clock:0};
const key=s=>JSON.stringify(s);
function step(s,a,mutant){
 if(a.kind==='tick')return {s:{...s,clock:Math.min(LIMIT,s.clock+1)},ok:false};
 if(a.kind==='close')return {s:{...s,closed:true,skipped:0},ok:false};
 if(s.closed||s.clock>=LIMIT||!a.sameSession||a.seq>=CAP||(!a.fresh&&mutant!=='expiry'))return {s,ok:false};
 let n=s.next,k=s.skipped;
 if(a.seq<n){if(!(k&bit(a.seq))&&mutant!=='replay')return {s,ok:false};k&=~bit(a.seq)}
 else {const gap=a.seq-n;if(gap>SKIP||pop(k)+gap>SKIP)return {s,ok:false};for(let i=n;i<a.seq;i++)k|=bit(i);n=a.seq+1}
 if(!a.auth)return {s:mutant==='commit-before-auth'?{...s,next:n,skipped:k}:s,ok:false};
 return {s:{...s,next:n,skipped:k,accepted:s.accepted|bit(a.seq)},ok:true};
}
const actions=[{kind:'tick'},{kind:'close'}];
for(let seq=0;seq<=CAP;seq++)for(const auth of [false,true])for(const sameSession of [false,true])for(const fresh of [false,true])actions.push({kind:'packet',seq,auth,sameSession,fresh});
function check(mutant='none'){
 const seen=new Set([key(init)]),queue=[{s:init,trace:[]}];let transitions=0,accepts=0,rejected=0;
 for(let i=0;i<queue.length;i++){
  const {s,trace}=queue[i];
  for(const a of actions){
   transitions++;const r=step(s,a,mutant),t=r.s;let why;
   if(pop(t.skipped)>SKIP||t.next>CAP||t.next<s.next)why='state bounds';
   if(t.skipped&t.accepted)why='accepted message retained as skipped';
   if(r.ok){accepts++;if(a.kind!=='packet'||!a.auth||!a.sameSession||!a.fresh||s.closed||s.clock>=LIMIT||a.seq>=CAP)why='unauthorized acceptance';
    else if(s.accepted&bit(a.seq))why='duplicate acceptance';
   }else if(a.kind==='packet'){rejected++;if(key(t)!==key(s))why='rejected packet mutated chain state'}
   if(why)return {passed:false,why,trace:[...trace,a],states:seen.size,transitions};
   const tk=key(t);if(!seen.has(tk)){seen.add(tk);queue.push({s:t,trace:[...trace,a]})}
  }
 }
 return {passed:true,states:seen.size,transitions,accepts,rejected};
}
const normal=check(),mutants=Object.fromEntries(['replay','expiry','commit-before-auth'].map(m=>[m,check(m)]));
assert.equal(normal.passed,true);assert.ok(normal.accepts>0&&normal.rejected>0);
for(const [name,r] of Object.entries(mutants))assert.equal(r.passed,false,'mutant not detected: '+name);
console.log(JSON.stringify({model:'finite abstract receiver: cap=5 skip=2 clock=4; independent freshness/authentication/session predicates',normal,mutants,limitations:'Ideal crypto; no KEM, signatures, HKDF, TOTP entropy, forward secrecy, handshake, distributed clocks or side-channel proof. Not an implementation refinement proof.'},null,2));
