import {MemoryReplay as Old} from '../baseline-v32/replay.js';import {BucketReplay as New} from '../src/replay.js';import {spawnSync} from 'node:child_process';import {writeFileSync} from 'node:fs';
if(process.argv[2]){
 const type=process.argv[2],N=200000,r=new (type==='32'?Old:New)(N+1);
 global.gc();const start=process.memoryUsage().heapUsed;
 for(let i=0;i<N;i++)r.commit('a'.repeat(64)+':'+i.toString(16).padStart(32,'0'),60000,1000);
 global.gc();const after=process.memoryUsage().heapUsed;
 let replays=0;for(let i=0;i<100;i++)try{r.check('a'.repeat(64)+':'+i.toString(16).padStart(32,'0'),60000)}catch(e){if(!/Replay/.test(e.message))throw e;replays++}
 console.log(JSON.stringify({type,N,heapDeltaMiB:(after-start)/1048576,replays}));r.close();
}else{
 const runs=['32','33','33','32'].map(v=>{const p=spawnSync(process.execPath,['--expose-gc',new URL(import.meta.url).pathname,v],{encoding:'utf8'});if(p.status!==0)throw Error(p.stderr);return JSON.parse(p.stdout)});
 writeFileSync(new URL('./replay-memory-results.json',import.meta.url),JSON.stringify({note:'isolated replay data structures, 200000 same-shape live IDs, heap after explicit GC; not whole-system RSS',runs},null,2));console.log(runs)
}
