import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {createIdentity} from '../src/session41.js';
import {Sender,Receiver,pack,unpack,wireSizes} from '../src/ratchet.js';
import {createTemporalFactor} from '../src/factor.js';
const alice=createIdentity(),bob=createIdentity();
function pair(opts={}){
 let time=1800000001000,mono=1000;
 const roots={totp:randomBytes(32),epoch:randomBytes(32)},seed=randomBytes(32),fs=createTemporalFactor(seed,{clock:()=>time+(opts.skew??0)}),fr=createTemporalFactor(opts.wrongFactor?randomBytes(32):seed,{clock:()=>time});
 const common={roots,context:'test',mode:opts.mode??'balanced',clock:()=>time,mono:()=>mono,pad:opts.pad??true};
 const tx=new Sender({...common,identity:alice,peer:bob.public,factor:fs,clock:()=>time+(opts.skew??0),rekeyEvery:opts.rekeyEvery??256});
 const rx=new Receiver({...common,identity:bob,peer:alice.public,factor:fr,pad:opts.receiverPad??common.pad});
 const exchange=p=>rx.handle(p);
 return {tx,rx,exchange,fs,fr,advance(n){time+=n;mono+=n},close(){tx.close();rx.close();fs.close();fr.close();seed.fill(0);roots.totp.fill(0);roots.epoch.fill(0)}}
}
const payload=Buffer.from('MDT-PQC 4.1');
function run(name,fn,opts){test(name,async()=>{let p=pair(opts);try{await fn(p)}finally{p.close()}})}
run('real ML-KEM hybrid handshake, message round trip and padding',async p=>{const w=await p.tx.seal(payload,p.exchange);assert.equal(w.length,256+wireSizes.dataOverhead-4);assert.deepEqual(p.rx.handle(w),payload);assert.equal(p.tx.generation,1);assert.equal(p.rx.generation,1)});
run('automatic count-based rekey, bounded delayed delivery, replay',async p=>{const w1=await p.tx.seal(payload,p.exchange),w2=await p.tx.seal(payload,p.exchange),w3=await p.tx.seal(payload,p.exchange);assert.equal(p.tx.generation,2);assert.deepEqual(p.rx.handle(w3),payload);assert.deepEqual(p.rx.handle(w1),payload);assert.throws(()=>p.rx.handle(w1));p.advance(10001);assert.throws(()=>p.rx.handle(w2),/retired/)},{rekeyEvery:2});
run('automatic time-based rekey',async p=>{assert.deepEqual(p.rx.handle(await p.tx.seal(payload,p.exchange)),payload);p.advance(45000);assert.deepEqual(p.rx.handle(await p.tx.seal(payload,p.exchange)),payload);assert.equal(p.tx.generation,2)});
run('offer and ack lost after receiver processing, retries are idempotent',async p=>{let lostOffer=false,lostAck=false;const x=wire=>{const r=p.exchange(wire);if(r[4]===2&&!lostOffer){lostOffer=true;throw Error('lost offer')}if(r[4]===4&&!lostAck){lostAck=true;throw Error('lost ack')}return r};assert.deepEqual(p.rx.handle(await p.tx.seal(payload,x)),payload);assert.equal(p.rx.generation,1);assert.ok(lostOffer&&lostAck)});
run('wrong independent factor rejects confirmation',async p=>{await assert.rejects(p.tx.seal(payload,p.exchange),/confirmation/);assert.equal(p.tx.dead,true)},{wrongFactor:true});
run('padding policy mismatch rejected by signed request',async p=>await assert.rejects(p.tx.seal(payload,p.exchange),/transport failed/),{receiverPad:false});
run('tamper data and replay, same packet remains usable',async p=>{const w=await p.tx.seal(payload,p.exchange),bad=Buffer.from(w);bad[bad.length-1]^=1;assert.throws(()=>p.rx.handle(bad));assert.deepEqual(p.rx.handle(w),payload);assert.throws(()=>p.rx.handle(w))});
run('generation envelope substitution rejected',async p=>{const w=await p.tx.seal(payload,p.exchange),b=Buffer.from(w);b.writeUInt32BE(2,5);assert.throws(()=>p.rx.handle(b));assert.deepEqual(p.rx.handle(w),payload)});
run('request signature tampering rejected',async p=>{const x=w=>{const b=Buffer.from(w);b[b.length-1]^=1;return p.exchange(b)};await assert.rejects(p.tx.seal(payload,x));assert.equal(p.rx.generation,0)});
run('response signature tampering rejected; no receiving generation installed',async p=>{const x=w=>{const b=Buffer.from(w);if(b[4]===3)b[b.length-1]^=1;return p.exchange(b)};await assert.rejects(p.tx.seal(payload,x));assert.equal(p.rx.generation,0)});
run('ack forgery fails closed',async p=>{const x=w=>{const b=p.exchange(w);if(b[4]===4)b[b.length-1]^=1;return b};await assert.rejects(p.tx.seal(payload,x),/confirmation/);assert.equal(p.tx.dead,true)});
run('cross-session replay rejected',async p=>{const q=pair();try{const w=await p.tx.seal(payload,p.exchange);await q.tx.seal(payload,q.exchange);assert.throws(()=>q.rx.handle(w))}finally{q.close()}});
run('clock skew +4 s accepted',async p=>assert.deepEqual(p.rx.handle(await p.tx.seal(payload,p.exchange)),payload),{skew:4000});
run('clock skew -4 s accepted',async p=>assert.deepEqual(p.rx.handle(await p.tx.seal(payload,p.exchange)),payload),{skew:-4000});
run('clock skew beyond policy rejected',async p=>await assert.rejects(p.tx.seal(payload,p.exchange)),{skew:6000});
run('expiry rejected on genuine packet',async p=>{const w=await p.tx.seal(payload,p.exchange,{ttl:1000});p.advance(1001);assert.throws(()=>p.rx.handle(w))});
run('clock rollback fails closed',async p=>{await p.tx.seal(payload,p.exchange);p.advance(-1);await assert.rejects(p.tx.seal(payload,p.exchange),/clock rollback/);assert.equal(p.tx.dead,true)});
run('multiple loss and reordering within current generation',async p=>{const ws=[];for(let i=0;i<12;i++)ws.push(await p.tx.seal(Buffer.from(''+i),p.exchange));for(const i of [7,1,11,0,2,3,4,5,6,8,9,10])assert.equal(p.rx.handle(ws[i]).toString(),''+i)});
run('old signed request cannot rekey after later generation',async p=>{let saved;const x=w=>{if(w[4]===1&&!saved)saved=Buffer.from(w);return p.exchange(w)};await p.tx.seal(payload,x);await p.tx.seal(payload,x);assert.equal(p.rx.generation,2);assert.throws(()=>p.rx.handle(saved),/generation/)},{rekeyEvery:1});
run('factor unavailable fails closed',async p=>{const w=await p.tx.seal(payload,p.exchange);p.fr.close();assert.throws(()=>p.rx.handle(w),/factor closed/)});
run('random malformed wire input never accepted',async p=>{const w=await p.tx.seal(payload,p.exchange);for(let i=0;i<1000;i++)assert.throws(()=>p.rx.handle(randomBytes(i%180)));assert.deepEqual(p.rx.handle(w),payload)});
run('no-pad explicitly agreed',async p=>{const w=await p.tx.seal(payload,p.exchange);assert.equal(w.length,payload.length+wireSizes.dataOverhead);assert.deepEqual(p.rx.handle(w),payload)},{pad:false});
test('padding bucket boundaries',()=>{for(const n of [0,252,253,1020,1021,4092,4093,16380,16381,65532]){const b=randomBytes(n),p=pack(b);assert.deepEqual(unpack(p),b)}assert.throws(()=>pack(Buffer.alloc(65533)))});

test('external factor refuses expired slots and slot rollback',()=>{let now=1800000001000;const seed=randomBytes(32),f=createTemporalFactor(seed,{clock:()=>now}),scope=randomBytes(32),session=randomBytes(32),slot=Math.floor(now/30000);try{const k=f.derive('packet',session,scope,slot);assert.equal(k.length,32);now+=60000;assert.throws(()=>f.derive('packet',session,scope,slot),/factor window/);now-=30000;assert.throws(()=>f.derive('packet',session,scope,slot),/rollback/)}finally{f.close();seed.fill(0)}});
