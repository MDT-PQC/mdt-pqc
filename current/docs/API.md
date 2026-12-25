# API — v3.3
Node.js 24.7+. Synchronous core:
```js
import {createIdentity, Sender, Receiver, inspectPacket} from './src/protocol.js';
import {createTemporalSecrets,clearRoots} from './src/temporal.js';
const alice=createIdentity(), bob=createIdentity();
let roots=createTemporalSecrets();
const opts={context:'local-demo',temporalSecrets:roots};
const s=new Sender(alice,bob.public,opts),r=new Receiver(bob,[alice.public],opts);
try {
 const cert=r.issueBatch(alice.public.id,{count:32}); // transfer full public batch
 const b=s.installBatch(cert); // verifies both signatures + entire ordered tree
 const raw=s.seal('Hello',b.id,0);
 console.log(inspectPacket(raw),r.open(raw));
 // remaining slots are one time; unused slots discarded on coordinated rotation
 const next=createTemporalSecrets();s.rotateTemporal(next,2);r.rotateTemporal(next,2);
 clearRoots(roots);roots=next;
} finally {s.close();r.close();clearRoots(roots)}
```
Parallel sending (use instead of Sender, not alongside it):
```js
import {SealPool} from './src/parallel.js';
// fresh conversation, roots and identities as above
const pool=new SealPool(alice,bob.public,{...opts,workers:4,maxQueued:32});
try {
 const b=pool.installBatch(r.issueBatch(alice.public.id,{count:32}));
 const packets=await Promise.all(Array.from({length:32},(_,i)=>pool.seal('Message '+i,b.id,i)));
 for(const p of packets) console.log(r.open(p));
 // rotate only once all jobs have completed and with new roots at both endpoints
} finally {await pool.close()}
```
The second example assumes a fresh, open receiver and valid roots. One sender authority per conversation/generation; no multi-process distribution. Queue counts waiting jobs, in addition to active workers; retry backpressure only if no reservation happened. Failed or expired reservations are burned, never reissued. Worker failure closes pool and rejects outstanding jobs. A pool must be idle for rotation. V8 resourceLimits bound old/young JS heap generation sizes, not RSS/external allocations. Trust all worker code.

Receiver: maxPrekeys 128 default, 1024 max; maxSeen 10000 default, 1000000 max; generation positive uint32. Sender maxBatches 1024 default, 16384 max. Batches 1/2/4/8/16/32; ttl 1000–60000ms. Time overrides test-only. `replayPath` and `initializeReplay:true` create a fresh SQLite database explicitly; reopen same valid database without initializeReplay. DB does not contain KEM keys. Restart loses unused prekeys; request fresh batch. Do not rollback external state. Root provision and identity pinning are external; never transmit roots in clear, or share between conversations. `sealReserved` is trusted internal worker entry, not an untrusted network API.
