import {Worker,isMainThread,parentPort,workerData} from 'node:worker_threads';
import {performance} from 'node:perf_hooks';
import {randomBytes} from 'node:crypto';
import {cpus,availableParallelism} from 'node:os';
import {writeFileSync} from 'node:fs';
import {createIdentity,localSession,PROFILES} from '../src/session.js';
import {Sender,Receiver} from '../src/ratchet.js';
import {createTemporalFactor} from '../src/factor.js';
if(!isMainThread){
 const {n,profile,version,pad}=workerData,a=createIdentity(),b=createIdentity(),roots={totp:randomBytes(32),epoch:randomBytes(32)},seed=randomBytes(32),now=1800000001000,fa=createTemporalFactor(seed,{clock:()=>now}),fb=createTemporalFactor(seed,{clock:()=>now}),payload=Buffer.alloc(256,65);
 let count=0,bytes=0,handshakeBytes=0,handshakes=0,peakHeap=0,peakRSS=0,maxMs=0,tx,rx,s;
 const sample=()=>{const m=process.memoryUsage();peakHeap=Math.max(peakHeap,m.heapUsed);peakRSS=Math.max(peakRSS,m.rss)};
 try{
  if(version==='4.1'){
   const options={context:'bench',mode:profile,roots,pad,clock:()=>now};
   tx=new Sender({...options,identity:a,peer:b.public,factor:fa});rx=new Receiver({...options,identity:b,peer:a.public,factor:fb});
   const exchange=p=>{const r=rx.handle(p);handshakeBytes+=p.length+r.length;return r};
   for(let i=0;i<n;i++){const t=performance.now(),p=await tx.seal(payload,exchange),out=rx.handle(p);if(!out.equals(payload))throw Error('plaintext mismatch');out.fill(0);bytes+=p.length;count++;maxMs=Math.max(maxMs,performance.now()-t);if(i%1024===0)sample()}
   handshakes=tx.generation
  }else{
   for(let i=0;i<n;i++){if(i%PROFILES[profile].cap===0){s?.close();s=localSession(a,b,roots,{context:'bench',mode:profile,now});handshakes++}const t=performance.now(),p=s.tx.seal(payload,{now}),out=s.rx.open(p,{now});if(!out.equals(payload))throw Error('plaintext mismatch');out.fill(0);bytes+=p.length;count++;maxMs=Math.max(maxMs,performance.now()-t);if(i%1024===0)sample()}
  }
  sample();parentPort.postMessage({count,bytes,handshakeBytes,handshakes,peakHeap,peakRSS,maxMs})
 }finally{tx?.close();rx?.close();s?.close();fa.close();fb.close();seed.fill(0);roots.totp.fill(0);roots.epoch.fill(0)}
}else{
 const n=Number(process.argv[2]??100000),threads=Number(process.argv[3]??4),profile=process.argv[4]??'performance',version=process.argv[5]??'4.1',pad=process.argv[6]!=='no-pad',file=process.argv[7];
 if(!Number.isInteger(n)||n<1||n>100000000||!Number.isInteger(threads)||threads<1||threads>16||!Object.hasOwn(PROFILES,profile)||!['4.0','4.1'].includes(version))throw Error('invalid benchmark');
 const start=performance.now(),cpu=process.cpuUsage();let peakRSS=process.memoryUsage.rss();const timer=setInterval(()=>{peakRSS=Math.max(peakRSS,process.memoryUsage.rss())},100);
 try{
 const rows=await Promise.all(Array.from({length:threads},(_,i)=>new Promise((ok,fail)=>{const w=new Worker(new URL(import.meta.url),{workerData:{n:Math.floor(n/threads)+(i<n%threads?1:0),profile,version,pad}});let row;w.on('message',r=>row=r);w.on('error',fail);w.on('exit',c=>c||!row?fail(Error('worker failed')):ok(row))})));
 const elapsed=(performance.now()-start)/1000,c=process.cpuUsage(cpu),sum=k=>rows.reduce((a,r)=>a+r[k],0);
 const result={version,profile,pad:version==='4.1'?pad:false,requested:n,processed:sum('count'),errors:0,threads,seconds:elapsed,messagesPerSecond:n/elapsed,cpuSeconds:(c.user+c.system)/1e6,cpuPercent:(c.user+c.system)/10000/elapsed,peakSampledRssMiB:Math.max(peakRSS,...rows.map(r=>r.peakRSS))/1048576,maxSampledWorkerHeapMiB:Math.max(...rows.map(r=>r.peakHeap))/1048576,dataBytesPerMessage:sum('bytes')/n,handshakes:sum('handshakes'),serializedHandshakeBytesPerMessage:version==='4.1'?sum('handshakeBytes')/n:null,payloadBytes:256,node:process.version,cpu:cpus()[0].model,availableParallelism:availableParallelism(),notes:'Synthetic fixed wall clock, real monotonic clock; in-process wire round trips; no OS network/disk; elapsed includes handshakes; sampled RSS; 4.0 lacks serialized handshake and external factor.'};
 if(result.processed!==n)throw Error('lost messages');if(file)writeFileSync(file,JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result,null,2))
 }finally{clearInterval(timer)}
}
