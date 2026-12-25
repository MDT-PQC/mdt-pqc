import {Worker} from 'node:worker_threads';
import {performance} from 'node:perf_hooks';
import {cpus,availableParallelism} from 'node:os';
import {writeFileSync,renameSync} from 'node:fs';
const target=Number(process.argv[2]||1000000),workers=Number(process.argv[3]||8);
if(!Number.isSafeInteger(target)||target<1||!Number.isInteger(workers)||workers<1||workers>32||target%workers)throw Error('Bad target/workers');
const output=process.env.MDT_BENCH_OUT||'million-results.json',bounded=process.env.MDT_BOUNDED==='1';
if(!/^[a-zA-Z0-9_-]+\.json$/.test(output))throw Error('Invalid report name');
const start=performance.now(),cpu=process.cpuUsage(),state=new Map(),samples=[],pool=[];let exited=0,failure=null,peak=0,lastTime=start,lastCPU=cpu;
const counters=['count','batches','batchBytes','wireBytes','replay','tamper','rotations','stale','pending','heap','external'];
function snapshot(){
 const t=performance.now(),c=process.cpuUsage(),elapsed=(t-start)/1000,sum=Object.fromEntries(counters.map(k=>[k,0]));for(const x of state.values())for(const k of counters)sum[k]+=x[k];
 const used=(c.user+c.system-cpu.user-cpu.system)/1e6,rss=process.memoryUsage().rss/1048576;peak=Math.max(peak,rss);
 const sample={...sum,elapsedSec:elapsed,cpuSec:used,cpuCoresMean:used/elapsed,cpuCoresInstant:(c.user+c.system-lastCPU.user-lastCPU.system)/1000/(t-lastTime),rssMiB:rss,peakRSSMiB:peak,heapMiB:sum.heap/1048576,externalMiB:sum.external/1048576};lastTime=t;lastCPU=c;samples.push(sample);
 const report={status:failure?'failed':exited===workers?'complete':'running',failure,target,workers,exited,bounded,node:process.version,cpu:cpus()[0]?.model,availableParallelism:availableParallelism(),latest:sample,samples};
 const temp=new URL('./'+output+'.tmp',import.meta.url),out=new URL('./'+output,import.meta.url);writeFileSync(temp,JSON.stringify(report,null,2));renameSync(temp,out);
 console.log(JSON.stringify({status:report.status,count:sum.count,seconds:elapsed,rssMiB:rss,peakRSSMiB:peak,heapMiB:sample.heapMiB,cores:sample.cpuCoresMean,rotations:sum.rotations,failure}));
}
for(let index=0;index<workers;index++){
 const w=new Worker(new URL('./million-worker.mjs',import.meta.url),{workerData:{target:target/workers,index,bounded},...(bounded?{resourceLimits:{maxOldGenerationSizeMb:48,maxYoungGenerationSizeMb:12}}:{})});pool.push(w);
 w.on('message',m=>state.set(index,m));
 w.on('error',e=>{failure??=e.stack;for(const x of pool)void x.terminate()});
 w.on('exit',code=>{if(code&&!failure){failure='Worker exit '+code;for(const x of pool)void x.terminate()}if(++exited===workers){clearInterval(timer);snapshot();if(failure)process.exitCode=1}});
}
const timer=setInterval(snapshot,10000);
