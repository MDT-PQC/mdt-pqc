import {spawnSync} from 'node:child_process';import {writeFileSync} from 'node:fs';
const n=process.argv[2]||'2500',runs=[];
for(const version of ['32','33','33','32']){const p=spawnSync(process.execPath,['--expose-gc',new URL('./profile.mjs',import.meta.url).pathname,version,n],{encoding:'utf8'});if(p.status!==0)throw Error(p.stderr||p.stdout);const x=JSON.parse(p.stdout.trim());runs.push(x);console.log(x)}
const summary={};for(const v of ['32','33']){const a=runs.filter(x=>x.version===v);summary[v]=Object.fromEntries(['rate','cpuMsPerMessage','certBytesPerMessage','wireBytesPerMessage','totalBytesPerMessage','peakRSSMiB','postGCRSSMiB'].map(k=>[k,a.reduce((s,x)=>s+x[k],0)/a.length]))}
writeFileSync(new URL('./comparison-results.json',import.meta.url),JSON.stringify({note:'ABBA, independent processes, 256 bytes, concurrently with 8-worker million workload; matched settings, not isolated-machine performance.',runs,summary},null,2));console.log(summary);
