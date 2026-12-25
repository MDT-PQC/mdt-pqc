import assert from 'node:assert/strict';
import { createIdentity, localSession, PROFILES } from './v4-alpha/src/session.js';
import { randomBytes } from 'node:crypto';
const a=createIdentity(),b=createIdentity(),now=1800000001000;
let seed=0x3952a;const rand=n=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return seed%n};
let accepted=0,rejected=0,cases=0;
for(const mode of ['balanced','performance']){
 const limit=128,skip=PROFILES[mode].skip;
 for(let round=0;round<20;round++){
  const roots={totp:randomBytes(32),epoch:randomBytes(32)},s=localSession(a,b,roots,{context:'conformance',now,mode});
  let high=0;const skipped=new Set(),seen=new Set(),payloads=Array.from({length:limit},(_,i)=>Buffer.from('msg:'+i));
  try{
   const packets=payloads.map(p=>s.tx.seal(p,{now}));
   for(let j=0;j<512;j++){
    const i=j%5===0?Math.min(high,limit-1):rand(limit),tampered=rand(4)===0;
    const p=Buffer.from(packets[i]);if(tampered)p[p.length-1]^=1;
    const should=!tampered&&!seen.has(i)&&(i<high?skipped.has(i):(i-high<=skip&&skipped.size+i-high<=skip));
    let result,err;try{result=s.rx.open(p,{now})}catch(e){err=e}
    assert.equal(!err,should,'implementation differs from receiver abstraction');
    if(should){assert.deepEqual(result,payloads[i]);if(i<high)skipped.delete(i);else{for(let k=high;k<i;k++)skipped.add(k);high=i+1}seen.add(i);accepted++}else rejected++;
    cases++;
   }
  }finally{s.close();roots.totp.fill(0);roots.epoch.fill(0)}
 }
}
console.log(JSON.stringify({cases,accepted,rejected,profiles:['balanced','performance'],seed:'0x3952a',passed:true,limitations:'Bounded deterministic scheduling and random real crypto; fixed clock; not formal equivalence.'},null,2));
