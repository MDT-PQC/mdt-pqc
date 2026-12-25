import {parentPort,workerData} from 'node:worker_threads';
import {createIdentity,Sender,Receiver} from '../src/protocol.js';
import {createTemporalSecrets,clearRoots} from '../src/temporal.js';
import {performance} from 'node:perf_hooks';
const {target,index,bounded}=workerData,alice=createIdentity(),bob=createIdentity(),context='load33-'+index;
let roots=createTemporalSecrets();const opts={context,temporalSecrets:roots,maxSeen:1000000,maxBatches:4096,maxPrekeys:128},s=new Sender(alice,bob.public,opts),r=new Receiver(bob,[alice.public],opts);
let count=0,batches=0,batchBytes=0,wireBytes=0,replay=0,tamper=0,rotations=0,stale=0;
const text='x'.repeat(256),start=performance.now();
const sample=()=>{const m=process.memoryUsage();parentPort.postMessage({index,count,batches,batchBytes,wireBytes,replay,tamper,rotations,stale,heap:m.heapUsed,external:m.external,rss:m.rss,elapsedMs:performance.now()-start,pending:r.pendingPrekeys})};
try{
 while(count<target){
  if(count&&count%8192===0){const prev=r.issueBatch(alice.public.id,{count:1}),info=s.installBatch(prev),old=s.seal('stale',info.id,0);const next=createTemporalSecrets();s.rotateTemporal(next,s.generation+1);r.rotateTemporal(next,r.generation+1);clearRoots(roots);roots=next;rotations++;try{r.open(old);throw Error('Old generation accepted')}catch(e){if(!/geração/.test(e.message))throw e;stale++}}
  const n=2**Math.floor(Math.log2(Math.min(32,target-count))),cert=r.issueBatch(alice.public.id,{count:n}),info=s.installBatch(cert);batches++;batchBytes+=cert.length;
  for(let j=0;j<n;j++){
   const p=s.seal(text,info.id,j);if(r.open(p)!==text)throw Error('roundtrip mismatch');wireBytes+=p.length;count++;
   if(count%1000===0){try{r.open(p);throw Error('Replay accepted')}catch(e){if(!/Replay/.test(e.message))throw e;replay++}
    const bad=Buffer.from(p);bad[bad.length-1]^=1;try{r.open(bad);throw Error('Tamper accepted')}catch(e){if(!/Assinatura/.test(e.message))throw e;tamper++}}
  }
  if(r.pendingPrekeys!==0)throw Error('prekey retained');
  if(bounded&&batches%8===0)global.gc?.();
  if(batches%16===0||count===target)sample();
 }
}finally{s.close();r.close();clearRoots(roots)}
