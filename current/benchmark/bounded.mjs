import {spawnSync} from 'node:child_process';
const env={...process.env,MDT_BOUNDED:'1',MDT_BENCH_OUT:'bounded-results.json'};
if(process.platform==='linux')env.MALLOC_ARENA_MAX='2';
const p=spawnSync(process.execPath,['--expose-gc',new URL('./million.mjs',import.meta.url).pathname,process.argv[2]||'1000000',process.argv[3]||'8'],{env,stdio:'inherit'});if(p.error)throw p.error;process.exitCode=p.status??1;
