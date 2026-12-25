# Changelog
## 3.3.0 — 2026-12-25
- Batch of up to 32 independent one-time recipient prekeys, signed Merkle root; both signatures preserved on every message.
- Central reservation authority, bounded outbound worker pool, idle coordinated rotation.
- Compact replay buckets instead of per-entry heap pairs; bounded cache and slot bitmap.
- New wire domain and certificate format; incompatible with previous versions.
- Preserve native ML-KEM-768 + X25519, TOTP/HMAC roots, HKDF and AES-GCM; no fallback.
- Updated tests, comparison, memory microbenchmark, worker test, one-million-message load harness and docs.
## 3.2.0
Independent TOTP and epoch roots, coordinated rotation, certified one-time KEM prekeys; conditional forward secrecy.
## 3.1.0
Binary packets, persistent replay option, parallel independent conversations.
## 3.0.0
Native post-quantum cryptography, temporal key derivation and authenticated messages.
