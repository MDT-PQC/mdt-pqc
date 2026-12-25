import {parentPort,workerData} from 'node:worker_threads';
import {sealReserved} from './protocol.js';
import {copyRoots,clearRoots,rotatedRoots} from './temporal.js';
const {identity,recipient,context}=workerData;let generation=workerData.generation,roots=copyRoots({totp:Buffer.from(workerData.roots.totp),epoch:Buffer.from(workerData.roots.epoch)});
workerData.roots.totp.fill(0);workerData.roots.epoch.fill(0);
parentPort.on('message',m=>{
 if(m.type==='close'){clearRoots(roots);parentPort.postMessage({type:'closed'});parentPort.close();return}
 if(m.type==='rotate'){
  try{const incoming={totp:Buffer.from(m.roots.totp),epoch:Buffer.from(m.roots.epoch)};let n;try{n=rotatedRoots(roots,incoming,generation,m.generation)}finally{clearRoots(incoming);m.roots.totp.fill(0);m.roots.epoch.fill(0)}clearRoots(roots);roots=n;generation=m.generation;parentPort.postMessage({type:'rotated',generation})}
  catch(e){parentPort.postMessage({type:'rotation-error',error:e.message})}return;
 }
 try{const raw=sealReserved(m.text,m.reservation,identity,recipient,context,generation,roots,{ttl:m.ttl});const packet=Uint8Array.from(raw);parentPort.postMessage({type:'result',id:m.id,packet},[packet.buffer])}
 catch(e){parentPort.postMessage({type:'result',id:m.id,error:e.message})}
});
