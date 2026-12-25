# Specification — MDT-PQC 3.3.0 (experimental)
Author: Fernando Bueno (@skylinenando). This is a description of the implementation, not an Internet standard or security proof.

## Cryptographic suite and scope
Native Node.js crypto: ML-KEM-768 and X25519 KEM, ML-DSA-65 and Ed25519 signatures, SHA-256, HMAC-SHA256, HKDF-SHA256, AES-256-GCM. Both KEM contributions and both signatures mandatory. All domains below begin D = ASCII "MDT-PQC/v3.3". Identity ID is lowercase hex SHA256(F(suite, signing public ML-DSA SPKI DER, Ed25519 SPKI DER)); suite exactly as exported by protocol.js. F is concatenation of uint32 big-endian byte length followed by bytes for every argument. Text arguments UTF-8; context ASCII [A-Za-z0-9._:-], length 1–128. Integer types unsigned big endian; clock values ms since epoch and safe JS integers.

## Public batch certificate
A receiver generates N independent ML-KEM-768/X25519 key pairs freshly with cryptographic RNG, N in {1,2,4,8,16,32}. No static KEM key. Leaves L_i = SHA256(F(D+"/leaf",uint32(i),pqSPKI,ecSPKI)); interior nodes SHA256(F(D+"/node",left,right)); fixed complete ordered tree, N=1 root=L_0. This is a protocol-specific Merkle tree, not an RFC 9162 wire implementation.

Certificate:
| field | bytes |
|---|---:|
| magic | 5 (hex 4d44544321) |
| context length | 1 |
| count N | 1 |
| sender ID | 32 |
| recipient ID | 32 |
| generation | 4 |
| issued, expires | 8 each |
| context | n |
| Merkle root | 32 |
| ML-DSA signature | 3309 |
| Ed25519 signature | 64 |
| ordered vector N entries | each uint32(pq len), pq SPKI DER, uint32(ec len), ec SPKI DER |

Sign both over UTF-8 D+"/batch" + NUL + all bytes through root. Batch ID = SHA256(all bytes through both signatures). Prekey ID = SHA256(F(D+"/prekey-id",batch ID raw bytes,uint32(i),L_i)). Max total cert 65536 bytes. Sender verifies full vector/root, scope, generation, lifetime (1–60s), and both signatures against pinned recipient before cache insertion. DER type and canonical encoding checked before encapsulating each reserved key. Full vector is transmitted once; no per-message Merkle paths. Cache has bounded batch count, 32-bit bitmap, drops consumed leaf references and retains tombstone until expiry. A failed reservation burns the slot, never recycles. Receiver indexes private pairs by prekey ID, rejects unknown or consumed slot. Batch expiry bounded; caps reject new work, not live cache entries.

## Message format
| field | bytes |
|---|---:|
| magic | 5 (hex 4d44543121) |
| context length | 1 |
| sender and recipient IDs | 32 each |
| message ID | 16 random |
| prekey ID | 32 |
| generation | 4 |
| context | n |
| TOTP slot, created, expires | 8 each |
| ML-KEM ciphertext | 1088 |
| X25519 ciphertext | 32 |
| random IV | 12 |
| ciphertext length | 4 |
| ciphertext | 0–65536 |
| GCM tag | 16 |
| ML-DSA-65 signature | 3309 |
| Ed25519 signature | 64 |

AAD = all bytes through ciphertext length. Sign = UTF-8 D+"/signature" + NUL + AAD + ciphertext + tag. Both signature checks required. Max packet input 71000 bytes. Unknown/trailing/truncated bytes rejected. IDs in KDF scope are lowercase hex strings, not raw, except batch/prekey hash explicitly defined above.

## Temporal derivation
Independent secret roots R_t and R_e, 32 random bytes each, unequal; both endpoints provision confidentially and authentically per conversation. S=F(D,context,senderHex,recipientHex,decimalGeneration).
- otpKey = HMAC(R_t,F(S,"rfc6238-key"))
- OTP = six ASCII digits of RFC 6238 SHA256 dynamic truncation using otpKey and 8-byte slot = floor(created/30000)
- T = HMAC(R_t,F(S,"totp-full",uint64(slot)))
- E = HMAC(R_e,F(S,"epoch",uint64(slot)))
- IKM = F(sharedMLKEM,sharedX25519,E,T,OTP)
- AES key = HKDF-SHA256(IKM, salt=SHA256(AAD), info=F(D+"/AEAD",context,messageHex,prekeyHex), 32 bytes)
- cipher AES-256-GCM 96-bit random IV, 16-byte tag.

No OTP code on the wire. Independent HMAC is not capped at the six-digit code's ~20 bits; OTP alone is not a high-entropy key. Acceptance: |currentSlot-slot| <= 1, created <= now+configuredSkew (0–30s), now<=expires. Expires <= min(created+TTL, end of next slot, certificate expiry); lifetime >=1000ms and <=60000ms. Rejected when rollback detected during endpoint lifetime; SQLite stores high-water mark for accepted messages. Wall clock policy, external generation persistence, synchronization and secure provisioning required. Expiry is an acceptance rule, not cryptographic self-destruction of captured ciphertext.

## Receiver order
Validate syntax, pinned sender/recipient/context/generation/time, both signatures, replay check, correct unused prekey. Decapsulate both; derive; verify GCM tag before releasing plaintext. Drop one-time private references before replay commit; fail closed if commit fails; clear temporary secret buffers best effort. Memory replay Map exact ID expiry + one-second buckets (may retain expired entries up to 999 ms, never remove live entries), capacity rejection; SQLite durable atomic commit with full sync (no tamper/rollback protection). No persistent prekey storage. Distinct receiver authorities must not duplicate private key state.

## Parallel operation
Single parent owns installed batches and reservations; only trusted worker code seals packets; each gets signing identity, temporal roots and reserved public prekey. Queue bounded, no replay/receiver private state shared. Worker failure rejects pending jobs and closes pool. Idle-only rotation: consecutive generation, both new roots unequal to prior, old roots cleared, sender cache discarded, all workers acknowledge; application coordinates receiver. Old generation invalid after cutover. No distributed transactional rotation, key recovery, revocation, ratchet or post-compromise security. Signature keys not rotated by root rotation. No claim of secure erasure in managed/native runtimes. Incompatible with v3.2.
