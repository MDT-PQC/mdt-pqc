# 4.1 wire and session specification (experimental)

All integers unsigned big-endian. Each direction is a separate channel with a pre-pinned peer identity (ML-DSA-65 and Ed25519), agreed context, mode and padding policy; provision three mutually independent 32-byte random seeds (TOTP root, epoch root, external factor seed). Bootstrap must be trusted out of band. Separate contexts/seeds recommended per peer/direction. No network key-directory or revocation system.

## Outer wire
Magic MDR1 (4 bytes), type (1), generation (4), random request nonce (32), body. Generation starts at 1, increases by exactly one, max uint32; nonce generated freshly for each request. Fixed lengths reject malformed frames before cryptography.
 
| Type | Body | Total bytes |
|---|---|---:|
| 1 request | timestamp u64 + 3373-byte dual signature | 3422 |
| 2 offer | timestamp u64, nonce 32, ML-KEM SPKI 1206, X25519 SPKI 44, dual signature | 4704 |
| 3 response | ML-KEM ct 1088, X25519 ct 32, dual signature | 4534 |
| 4 confirmation | 32-byte HMAC | 73 |
| 5 data | inner MD41 packet | 130 + padded plaintext |

Request signature binds domain, agreed context/mode/pad, ordered peer fingerprints, generation, request nonce and timestamp. The inner context is v41:SHA256(length-framed request). Offer/response signatures in session41.js bind context, roles, mode, canonical keys, nonce, signed offer digest and ciphertexts. Receiver confirms the handshake with an HMAC under an HKDF-derived key mixing both KEM shared secrets, both temporal roots and an external factor output. Sender commits only after verification. No wire downgrade fallback.

Sender triggers a new authenticated exchange before the configured message limit (256 Balanced/4096 Performance by default) or 45 seconds, whichever arrives first, on next send. Lower count/time limits allowed. It retries identical requests and responses at most 3 times (2 seconds per attempt, total exchange must finish in 10 seconds); transport adapter can still cause late side effects, so receiver deduplicates exact frames. Receiver pending offer expires after 15 s monotonic; an invalid response consumes pending offer and can cause DoS. No unauthenticated generation change. On irrecoverable failure sender closes; both endpoints must establish a fresh trusted channel to recover sync. Receiver may retain one previous receive session for at most 10 seconds after cutover, capped by original 60-second deadline. No new messages sent with old chain. Idle timer prunes state, not a hard real-time erasure promise. No liveness guarantee under network obstruction; no durable state or snapshot rollback protection.

## Inner wire and derivation
Magic MD41 instead of MDT4; rest matches the 4.0 73-byte header: profile, 32-byte transcript ID, sequence, creation and expiry times, padded length, random IV 96 bits. Header is AAD, followed by ciphertext and 16-byte tag. Context includes outer generation and nonce via signed request hash, so tampering/selecting another session fails. Per-message HMAC chain separates message secret from next chain. HKDF combines message secret, RFC6238 TOTP digits, full HMAC of TOTP root + session/slot, epoch HMAC, and separate external factor output. HKDF context includes header hash, roles, context and domain. Two roots are derived jointly with KEM; they are not independent of entire session state.

Factor provider supplies HMAC-SHA256(seed, framed domain, purpose, transcript, scope digest, slot). Purposes distinguish confirm and packet; scope for packet is hash(header, slot), for confirm hash(context). It checks a trusted clock's current slot +/-1, rejects backwards slots, and refuses after close. Reference provider is in-process only. A genuine isolation boundary would enforce authenticated scoped requests, independent clock, allow policy, non-exportability and rate limits. Node.js cannot promise physical zeroization; code erases accessible buffers best effort.

## Time and padding
Request clock offset PLUS transport delay must fit +/-5 s. Offer max age 15s, future tolerance 5s; packet future skew max 5s; RFC 6238 step 30s, +/-1 slot, absolute signed expiry at most 60s and end of next slot; monotonic timer limits sessions. Late messages fail closed; no offline backlog beyond policy. One previous generation receive grace does not extend expiry. Local clock rollback rejected. Transport attacker can deny service and see timing, generation, profile, session identifiers, padding bucket and IPs.
 
Plaintext prefix u32 original length; zero padding to nearest 256,512,1024,2048,4096,8192,16384,32768,65536 bucket. Padding flag agreed and authenticated in request. Without padding exact length remains public. Maximum payload 65532. Padding hides exact length only within bucket. Authenticated malformed inner plaintext consumes message key before application framing rejection.
 
## Profiles
Ultra remains 3.3/4.0 legacy, unchanged, not integrated with new transport. Balanced and Performance 4.1 use per-session KEM, not per-message KEM. They are not equivalent to Ultra, Signal or PQ3.
