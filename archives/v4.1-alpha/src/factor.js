import { createHmac } from 'node:crypto';
import { frame, stepAt } from './strict/temporal.js';
// Reference provider. It is NOT a hardware boundary, nor safe against full process compromise.
// Production implementations would isolate the secret and authorize requests independently.
export function createTemporalFactor(seed,{clock=Date.now}={}){
 if(!Buffer.isBuffer(seed)||seed.length!==32)throw Error('factor seed must be 32 random bytes');
 const k=Buffer.from(seed);let closed=false,last=-1;
 return Object.freeze({
  derive(label,session,scope,slot){
   if(closed)throw Error('factor closed');if(!['confirm','packet'].includes(label)||!Buffer.isBuffer(session)||session.length!==32||!Buffer.isBuffer(scope)||scope.length!==32)throw Error('factor request');
   const current=stepAt(clock());if(current<last)throw Error('factor clock rollback');last=current;if(!Number.isSafeInteger(slot)||slot<0||Math.abs(current-slot)>1)throw Error('factor window');const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(slot));return createHmac('sha256',k).update(frame(['MDT-PQC/4.1/external-temporal-factor',label,session,scope,counter])).digest();
  },close(){if(!closed){closed=true;k.fill(0)}}
 });
}
