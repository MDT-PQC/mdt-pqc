import {performance} from 'node:perf_hooks';import {writeFileSync} from 'node:fs';
import {createIdentity,Receiver} from '../src/protocol.js';import {createTemporalSecrets,clearRoots} from '../src/temporal.js';import {SealPool} from '../src/parallel.js';
const n=Number(process.argv[2]||512),runs=[];
for(const workers of [1,2,4]){
 const a=createIdentity(),b=createIdentity(),roots=createTemporalSecrets(),opts={context:'parallel33',temporalSecrets:roots},r=new Receiver(b,[a.public],opts),p=new SealPool(a,b.public,{...opts,workers,maxQueued:32});let count=0,sealMs=0,peak=process.memoryUsage().rss;const start=performance.now();
 try{while(count<n){const size=2**Math.floor(Math.log2(Math.min(32,n-count))),c=p.installBatch(r.issueBatch(a.public.id,{count:size}));const t=performance.now();const packets=await Promise.all(Array.from({length:size},(_,i)=>p.seal('x'.repeat(256),c.id,i)));sealMs+=performance.now()-t;for(const packet of packets){if(r.open(packet)!=='x'.repeat(256))throw Error('Mismatch');count++}peak=Math.max(peak,process.memoryUsage().rss)}
 const seconds=(performance.now()-start)/1000,report={workers,count,seconds,rate:count/seconds,sealRate:count/(sealMs/1000),peakSampleRSSMiB:peak/1048576,pending:r.pendingPrekeys};runs.push(report);console.log(report)}
 finally{await p.close();r.close();clearRoots(roots)}
}
writeFileSync(new URL('./pool-results.json',import.meta.url),JSON.stringify({note:'One conversation, bounded parent reservations, actual worker sealing, sequential receiver, includes worker startup, while million test active.',runs},null,2));
