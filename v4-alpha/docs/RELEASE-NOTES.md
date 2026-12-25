# 4.0.0-alpha.1 — Research preview

- Original v3.3 strict mode retained byte-compatible.
- New Balanced and Performance directional sessions use signed ML-KEM-768 + X25519 handshake and mandatory key confirmation.
- TOTP-SHA256 with full HMAC binding and separate temporal roots remains mandatory.
- Unique chain-derived message keys, random 96-bit GCM IV, authenticated binary header, bounded skip storage, replay rejection, monotonic session deadline and explicit rekey requirement.
- 72 automated tests (48 inherited, 24 new), synthetic benchmarks and documentation.
- NOT an implementation of Signal or Apple protocols; no comparative benchmark or proof of superiority.
- No formal verification, native Rust implementation, automated distributed rekey or production assurance. Research preview only.
