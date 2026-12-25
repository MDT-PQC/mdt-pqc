import {performance} from 'node:perf_hooks';
const version=process.argv[2]||'33',n=Number(process.argv[3]||2500);
const {createIdentity,Sender,Receiver}=await import(version==='32'?'../baseline-v32/protocol.js':'../src/protocol.js');
const {createTemporalSecrets,clearRoots}=await import(version==='32'?'../baseline-v32/temporal.js':'../src/temporal.js');
const a=createIdentity(),b=createIdentity(),roots=createTemporalSecrets(),opts={context:'matched33',temporalSecrets:roots,maxSeen:1000000},s=new Sender(a,b.public,opts),r=new Receiver(b,[a.public],opts);
const text='x'.repeat(256);let wire=0,cert=0,batches=0,count=0;
global.gc?.();const start=performance.now(),cpu=process.cpuUsage(),rss0=process.memoryUsage().rss;
while(count<n){
 if(version==='32'){const c=r.issuePrekey(a.public.id),p=s.seal(text,c);cert+=c.length;batches++;wire+=p.length;if(r.open(p)!==text)throw Error('Mismatch');count++;}
 else{const size=2**Math.floor(Math.log2(Math.min(32,n-count))),c=r.issueBatch(a.public.id,{count:size}),info=s.installBatch(c);cert+=c.length;batches++;for(let i=0;i<size;i++){const p=s.seal(text,info.id,i);wire+=p.length;if(r.open(p)!==text)throw Error('Mismatch');count++}}
}
const seconds=(performance.now()-start)/1000,u=process.cpuUsage(cpu),rss=process.memoryUsage().rss/1048576,peak=process.resourceUsage().maxRSS/1024,pending=r.pendingPrekeys??null;
s.close();r.close();clearRoots(roots);global.gc?.();
console.log(JSON.stringify({version,n,count,batches,seconds,rate:n/seconds,cpuMsPerMessage:(u.user+u.system)/1000/n,certBytesPerMessage:cert/n,wireBytesPerMessage:wire/n,totalBytesPerMessage:(cert+wire)/n,rssStartMiB:rss0/1048576,rssMiB:rss,peakRSSMiB:peak,postGCRSSMiB:process.memoryUsage().rss/1048576,pending}));
