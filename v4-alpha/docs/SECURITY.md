# Security status — 4.0.0-alpha.1

Experimental, no independent audit, no formal cryptographic proof, not production-ready.
Report vulnerabilities privately to the maintainer; use no real secrets in reports.

## Boundaries
Ultra is the original v3.3 wire protocol preserved unchanged, not a new v4 wire format.
Balanced and Performance are NEW research profiles, with DIFFERENT guarantees: fresh ML-KEM-768 + X25519 on each directional session, not each packet; symmetric HMAC chain and authenticated encryption per packet, not public signatures per packet.
Both signatures authenticate offer and response; sender confirms receiver possession of the derived confirmation key. Receiver authenticates first data through AEAD. Requires pre-pinned identity keys and independently provisioned random 32-byte TOTP and epoch seeds. No trust-on-first-use, key directory, identity revocation, group or multi-device handling. No automatic fallback or negotiation.
An adversary may read metadata, delay, discard, reorder, tamper or replay packets. No delivery guarantee. Authentication failures do not advance the receive chain; bounded skipped keys protect against unbounded gaps.
Conditional forward secrecy follows from destroying old chain/message and skipped keys, assuming HKDF/HMAC and AEAD security and no recovered copies. Skipped keys remain until consumed or session close. JavaScript/OpenSSL cannot guarantee physical erasure. Absolute expiry is not cryptographic destruction.
Fresh authenticated KEM exchanges can restore confidentiality after session-state compromise if the attacker no longer controls either endpoint, identity authentication remains intact, and fresh private material is not exposed. NO formal PCS claim; no distributed rekey state machine, asynchronous recovery or automatic rekey negotiation. Caller must close retired sessions and perform a fresh handshake. A compromised identity requires trusted re-enrollment.
A fresh session on reboot fails closed; storing/restoring chain state is unsupported and unsafe. No general durable rollback protection for host snapshots. Ultra retains its optional SQLite replay database, not a durable key store.
The trusted local clock is an input; rollback is rejected in-process and a monotonic deadline bounds active session lifetime. Clock synchronization, safe restart, denial-of-service controls, rate limiting and transport admission are integration requirements. No protection if host time/control/entropy is malicious. Bound pending handshakes externally; a replayed offer can trigger computation but cannot be accepted twice by its original responder.
Traffic overhead excludes handshake, network framing, retransmission and prekey provisioning. No mobile, network, multi-device or side-channel measurements.

## Remaining gates
- Rust native implementation and audited dependency selection.
- Formal protocol model in Tamarin/ProVerif and computational review of KEM combiner and temporal claims.
- Network handshake encoding, authenticated key directory, distributed cutover and explicit confirmation/expiry policies.
- Cross-platform, 72h soak, 100M load, persistent state/rollback, side-channel, memory sanitization and independent cryptanalysis.
- Equal-security head-to-head benchmarks with Signal and PQ3 (not performed).
