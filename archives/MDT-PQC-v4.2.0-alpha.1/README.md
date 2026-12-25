# MDT-PQC 4.2.0-alpha.1

**Fernando Bueno / SkylineNando — Apache-2.0 — experimental research release.**
Not cleared for production or sensitive data. New Rust native research branch of 4.1,
not wire compatible and not a drop-in replacement. Linux, Rust 1.85+, OpenSSL 3.5+
(default provider), Python 3.10+, C compiler and archive tool. No external Rust crates.
The cryptographic backend is a small C FFI wrapper around real OpenSSL EVP primitives;
the session and packet state machine is Rust.

## Four pillars
1. Real ML-KEM-768 plus X25519 KEM at each fresh directional session; ML-DSA-65 and
   Ed25519 authenticate both signed handshake messages. A fresh chain message key
   is then derived for every packet. This is **not** ML-KEM encapsulation per packet:
   amortization is intentional and differs from the earliest original proposal.
2. TOTP RFC 6238 (HMAC-SHA256, 6 digits, 30-second step) participates in HKDF, with
   full HMAC binding, independent epoch root, and an extra independent temporal
   factor isolated in a dedicated daemon. The TOTP-derived local root is still in
   Rust session memory; the external factor seed is never sent to Rust.
3. Context-bound HKDF-SHA256, framed transcript, session, generation, message chain
   and packet header. Independent root provisioning required.
4. AES-256-GCM, 96-bit random IV, 128-bit tag, AAD, replay rejection and bounded
   out-of-order receive keys; commit only after authentication.

## Commands
    ./scripts/validate.sh
    ./scripts/formal.sh

Run on a Linux machine with the dependencies installed. The formal script runs
positive and negative control candidate models; inspect output, not just exit
status. No formal solver was available in the development environment.

## Layout
- native/ — Rust library, OpenSSL backend, embedded Rust test candidates.
- factor/ — separate Linux Unix-domain-socket service, externally provisioned seed.
- tests/ — factor policy tests and socket integration test.
- formal/ — Tamarin and ProVerif candidate symbolic models, and deliberately
  compromised counterparts.
- deployment/ — sample systemd service (administrative setup required).
- evidence/ — actual test logs and unavailable tools.
- docs/ — protocol, assumptions, release limitations, formal verification plan.
- .github/workflows/native.yml — prospective CI; unexecuted.

The status is alpha. No formal proof, Rust execution, deployed isolation, external
audit, or new large-scale benchmark is claimed. See docs before use.
