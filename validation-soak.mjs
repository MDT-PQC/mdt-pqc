import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { performance } from 'node:perf_hooks';
import { randomBytes } from 'node:crypto';
import { mkdirSync, appendFileSync, writeFileSync } from 'node:fs';
import { cpus, platform, arch } from 'node:os';
import { resolve } from 'node:path';
import { createIdentity, localSession, PROFILES } from './v4-alpha/src/session.js';
const MiB=1048576;
if(!isMainThread){
 const {duration,mode,id,rate}=workerData;
 const start=performance.now(), end=start+duration;
 const alice=createIdentity(), bob=createIdentity(), roots={totp:randomBytes(32),epoch:randomBytes(32)};
 let s, count=0, probes=0, handshakes=0, maxMs=0, peakHeap=0, last=0;
 function expectReject(fn){let rejected=false;try{fn()}catch{rejected=true}if(!rejected)throw Error('invalid packet accepted');probes++}
 function report(done=false){const x=process.memoryUsage();peakHeap=Math.max(peakHeap,x.heapUsed);parentPort.postMessage({id,mode,count,probes,handshakes,maxMs,peakHeapMiB:peakHeap/MiB,elapsedSeconds:(performance.now()-start)/1000,done});last=performance.now()}
 try{
  while(performance.now()<end){
   const born=Date.now();s=localSession(alice,bob,roots,{context:'soak-'+id,mode,now:born});handshakes++;
   try{
    let seq=0;
    // Fresh session, real clock, bounded cap; reserve safety margin before time cap.
    while(seq<PROFILES[mode].cap&&Date.now()-born<55000&&performance.now()<end){
     const t=performance.now(), payload=randomBytes(256), p=s.tx.seal(payload);
     if(count%4096===0){const q=Buffer.from(p);q[q.length-1]^=1;expectReject(()=>s.rx.open(q));}
     const out=s.rx.open(p);
     if(!out.equals(payload))throw Error('plaintext mismatch');
     if(count%4096===0)expectReject(()=>s.rx.open(p));
     out.fill(0);payload.fill(0);seq++;count++;maxMs=Math.max(maxMs,performance.now()-t);
     if(performance.now()-last>=10000)report();
     if(rate>0 && count%128===0){const delay=start+count*1000/rate-performance.now();if(delay>0)await new Promise(r=>setTimeout(r,Math.min(delay,10000)))}
    }
   }finally{s.close();s=null}
  }
  report(true)
 }catch(e){parentPort.postMessage({id,error:e.stack??String(e)});process.exitCode=1}
 finally{s?.close();roots.totp.fill(0);roots.epoch.fill(0)}
}else{
 const hours=Number(process.argv[2]??72),workers=Number(process.argv[3]??4),rate=Number(process.argv[4]??100),dir=resolve(process.argv[5]??'soak-results');
 if(!Number.isFinite(hours)||hours<=0||hours>72||!Number.isInteger(workers)||workers<2||workers>16||!Number.isInteger(rate)||rate<0||rate>100000)throw Error('usage: node soak.mjs hours workers rate-per-worker output-dir');
 mkdirSync(dir,{recursive:true});const run=Date.now()+'-'+process.pid,log=resolve(dir,run+'.jsonl'),summary=resolve(dir,run+'.json');
 const start=performance.now(),wallStart=Date.now(),cpu=process.cpuUsage(),rows=new Map(),active=[],lastSeen=new Map();let peak=0,previousT=start,previousCpu=process.cpuUsage(),failed=false,reason=null;
 const event=(obj)=>appendFileSync(log,JSON.stringify({at:new Date().toISOString(),...obj})+'\n');
 event({event:'start',hours,workers,rate,environment:{node:process.version,cpu:cpus()[0].model,platform:platform(),arch:arch()},note:'Local full seal/open; real time, volatile state; not network/transport test'});
 const abort=e=>{if(!failed){failed=true;reason=String(e);event({event:'failure',reason});for(const w of active)void w.terminate()}};
 const sample=()=>{const now=performance.now(),m=process.memoryUsage(),c=process.cpuUsage(previousCpu);peak=Math.max(peak,m.rss/MiB);event({event:'sample',elapsedSeconds:(now-start)/1000,rssMiB:m.rss/MiB,peakSampledRssMiB:peak,cpuPercent:(c.user+c.system)/10/(now-previousT),workers:[...rows.values()]});previousT=now;previousCpu=process.cpuUsage();for(const [i,t] of lastSeen)if(now-t>90000&&!rows.get(i)?.done)abort('worker heartbeat timeout '+i)};
 const timer=setInterval(sample,15000);const signals=['SIGINT','SIGTERM'];for(const sig of signals)process.on(sig,()=>abort(sig));
 const jobs=Array.from({length:workers},(_,id)=>new Promise(resolveDone=>{const w=new Worker(new URL(import.meta.url),{workerData:{id,duration:hours*3600000,mode:id%2?'balanced':'performance',rate}});active.push(w);lastSeen.set(id,performance.now());w.on('message',m=>{if(m.error){abort(m.error);return}rows.set(id,m);lastSeen.set(id,performance.now());if(m.done)event({event:'worker-done',...m})});w.on('error',abort);w.on('exit',code=>{if(code||!rows.get(id)?.done)abort('worker exit '+id+' code '+code);resolveDone()})}));
 await Promise.all(jobs);clearInterval(timer);sample();
 const elapsed=(performance.now()-start)/1000,c=process.cpuUsage(cpu),rr=[...rows.values()],result={requestedHours:hours,wallStart:new Date(wallStart).toISOString(),wallEnd:new Date().toISOString(),elapsedSeconds:elapsed,passed:!failed&&rr.length===workers&&rr.every(r=>r.done&&r.elapsedSeconds>=hours*3600)&&elapsed>=hours*3600,failed,reason,processed:rr.reduce((a,r)=>a+r.count,0),rejectedAttackProbes:rr.reduce((a,r)=>a+r.probes,0),peakSampledRssMiB:peak,cpuSeconds:(c.user+c.system)/1e6,cpuPercent:(c.user+c.system)/10000/elapsed,workers:rr};
 writeFileSync(summary,JSON.stringify(result,null,2)+'\n');console.log(JSON.stringify(result,null,2));if(!result.passed)process.exitCode=1;
}
