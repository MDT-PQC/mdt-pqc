# MDT-PQC 4.0.0-alpha.1 — Temporal hybrid research

Fernando Bueno (@SkylineNando) · Apache-2.0 (original MDT-PQC code). Experimental, not audited, no formal proof, NOT for sensitive production data.

The four pillars remain: ML-KEM-768 + X25519, RFC 6238 TOTP with full HMAC, HKDF-SHA256, AES-256-GCM + replay rejection. Ultra preserves v3.3 unchanged. Balanced/Performance replace per-packet asymmetric operations with fresh signed directional KEM sessions, chain keys, independent provisioned temporal seeds and bounded message counts. This trades per-message public signatures and encapsulation for efficiency. Fresh exchanges are explicit; not an automatic post-compromise ratchet.

## Run (Node.js >=24.7, no npm dependencies)
```sh
npm test
node benchmark/bench.mjs 10000 4 ultra
node benchmark/bench.mjs 10000 4 balanced
node benchmark/bench.mjs 10000 4 performance
npm run million
```
The benchmark runs synthetic independent conversations in worker threads. Includes handshake computation, excludes network and persistent state. Fixed simulated time. See JSON logs and docs. The original v3.3 tests are included separately. Native Rust and formal verification remain pending.

## API
```js
import { createIdentity, localSession } from './src/session.js';
import { randomBytes } from 'node:crypto';
const alice = createIdentity(), bob = createIdentity();
const roots = {totp: randomBytes(32), epoch: randomBytes(32)};
const session = localSession(alice, bob, roots, {context:'demo', mode:'balanced'});
try {
  const packet = session.tx.seal(Buffer.from('Olá'));
  console.log(session.rx.open(packet).toString());
} finally { session.close(); roots.totp.fill(0); roots.epoch.fill(0); }
```
Local harness only. Network integration must independently authenticate and provision identity/roots and use createOffer, answerOffer, accept, confirm; see specification.
