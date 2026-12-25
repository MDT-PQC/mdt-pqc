import {randomBytes} from 'node:crypto';
import {createIdentity} from './src/session41.js';
import {Sender,Receiver} from './src/ratchet.js';
import {createTemporalFactor} from './src/factor.js';
const a=createIdentity(),b=createIdentity(),roots={totp:randomBytes(32),epoch:randomBytes(32)},seed=randomBytes(32),fa=createTemporalFactor(seed),fb=createTemporalFactor(seed);
const common={context:'demo',mode:'balanced',roots};
const tx=new Sender({...common,identity:a,peer:b.public,factor:fa,rekeyEvery:2}),rx=new Receiver({...common,identity:b,peer:a.public,factor:fb});
try{for(let i=0;i<5;i++){const msg=Buffer.from('Synthetic message '+i),wire=await tx.seal(msg,b=>rx.handle(b)),out=rx.handle(wire);console.log({generation:tx.generation,wireBytes:wire.length,match:out.equals(msg)});out.fill(0)}}
finally{tx.close();rx.close();fa.close();fb.close();seed.fill(0);roots.totp.fill(0);roots.epoch.fill(0)}
