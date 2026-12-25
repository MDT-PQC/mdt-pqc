# MDT-PQC 3.3.0 — Batched prekeys, bounded parallel sealing
**Multidimensional Temporal Post-Quantum Cryptography** · Fernando Bueno (@skylinenando)

Research prototype, not independently audited, not certified, no formal security proof. Do not deploy for sensitive communication. Wire format incompatible with 3.2 and earlier.

[Português](README.pt-BR.md) · [Specification](docs/SPECIFICATION.md) · [Threat model](docs/THREAT-MODEL.md) · [API](docs/API.md) · [Benchmarks](docs/BENCHMARKS.md)

## Four pillars preserved
1. Native ML-KEM-768 + X25519 per message, both using fresh certified one-time recipient prekeys and fresh encapsulations.
2. RFC 6238 TOTP (SHA-256, 6 ASCII digits, 30s), with independent 32-byte OTP and epoch roots. Full domain-separated OTP-root HMAC is also mandatory; the six digits are not the sole contribution.
3. HKDF-SHA256 binds both KEM secrets, full epoch HMAC, full OTP HMAC and six TOTP digits to the authenticated binary header, context, message and prekey IDs.
4. AES-256-GCM (96-bit IV, 128-bit tag), ML-DSA-65 **and** Ed25519 signatures, expiry, bounded replay protection, optional durable SQLite.

## What's new
- A signed Merkle root authenticates an ordered batch of 1, 2, 4, 8, 16 or 32 independent recipient prekey pairs. The entire public vector is transferred and recomputed at installation; each slot remains one-time. One pair of signatures per batch, not per prekey. Each encrypted packet still has both signatures.
- Sender reserves one slot atomically, retains a 32-bit bitmap and a tiny batch tombstone, and drops consumed public slots. Receiver drops consumed private key references before releasing plaintext.
- Replay expiry buckets replace the per-entry heap pairs, retaining exact duplicate checks and failing closed at capacity.
- `SealPool` parallelizes sealing within one conversation with a central reservation authority, bounded queue and worker heap limits. Only trusted workers get outbound signing keys and temporal roots; receiver KEM private keys never enter them. Receive and rotation stay centrally coordinated.
- Eight independent conversations can run concurrently without sharing secrets or one-time keys.

## Run
Node.js 24.7+; tested 24.24.0; no npm dependencies.
```sh
npm test
npm run demo -- "Hello"
npm start
node protocolo-hibrido.mjs "Standalone"
npm run bench
node benchmark/pool.mjs
node benchmark/memory-replay.mjs
npm run million
# Optional memory-tuned run; heap limits are NOT an RSS cap:
node benchmark/bounded.mjs 32000 8
```
Local UI at http://127.0.0.1:8787 simulates both parties. Standalone includes synchronous core only. Max plaintext 65536 UTF-8 bytes; no large-file protocol. See measured results, including limitations; no claim that RSS always improves.

## Key lifecycle and limitations
Provision both independent random roots and pinned identity keys via an external authenticated confidential channel. Rotate both roots to consecutive generation g+1 in a coordinated idle cutover. Old outstanding prekeys and packets become invalid. Keep generation durable externally; no automatic distributed ratchet, negotiation, revocation or post-compromise security. The design aims at **conditional forward secrecy** of completed messages if old one-time private keys and ephemeral material are unrecoverable. Native/OpenSSL and managed JS memory erasure is not guaranteed. Process compromises, malicious workers, root backups, host rollback, DoS and metadata leakage are outside the claimed protections. No static-KEM fallback.

Underlying references: [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162) (Merkle structural inspiration only, not compatibility), [Node Crypto](https://nodejs.org/api/crypto.html).

[Disclosure](SECURITY.md) · [Roadmap](docs/ROADMAP.md) · [Publication](docs/PUBLICATION.md) · [License pending](LICENSING.md). No GitHub upload.
