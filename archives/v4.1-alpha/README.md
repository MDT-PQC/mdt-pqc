# MDT-PQC 4.1.0-alpha.1 — temporal session ratchet research
Fernando Bueno (@SkylineNando). Apache-2.0. **Not independently audited, not production-ready.**
This standalone research snapshot leaves 4.0 unchanged. `src/session.js` and `src/strict/` retain 4.0 and Ultra for regression/baseline; new work is `src/session41.js`, `src/ratchet.js`, and `src/factor.js`. Wire incompatible with 4.0; no downgrade negotiation.
 
## Four pillars
1. Real ML-KEM-768 + X25519 on each directional session rekey; signed ML-DSA-65 + Ed25519 requests/offers/responses.
2. RFC 6238 six-digit TOTP, full-strength temporal HMAC and independent provisioned temporal roots. Additional independently provisioned 32-byte factor service interface with slot policy.
3. Contextual HKDF-SHA256 per message, HMAC chain advance, transcript and metadata binding.
4. AES-256-GCM, authenticated metadata, bounded out-of-order receive, replay rejection, validity window and fail-closed expiration.

## Run (Node 24.24.0 recommended; no dependencies)
```sh
npm test
npm run verify
node demo.mjs
node benchmark/bench.mjs 100000 4 performance 4.1 pad benchmark/custom.json
```
The demo is local, in-process, and uses ephemeral synthetic credentials. The TCP test binds only 127.0.0.1. See `docs/SPECIFICATION.md`, `docs/SECURITY.md`, `docs/MATHEMATICAL-ANALYSIS.md`, `docs/BENCHMARKS.md`.

## Status
Automatic directional session renewal, retry of identical request/response, authenticated generation and reordering grace, strict padding policy and a reference temporally gated factor provider. Not a complete multi-device, asynchronous, distributed messaging protocol. No independent audit, machine-checked cryptographic proof, Rust build, real HSM integration or 72-hour endurance run. Do not use for sensitive communications.
